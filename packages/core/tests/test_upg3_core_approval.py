"""Exact approvals through a real Core peer; no effects before user decision."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime,timezone,timedelta

from veritas.zr_abi_v05 import PeerV05
from veritas.durable_authority import AuthorityRefused


class ExactApprovalTests(unittest.TestCase):
    def _host_for_meta_root(self, meta_root, host=None):
        result=dict(self.host if host is None else host)
        meta_root=Path(meta_root)
        result['workspace_registry_path']=str(meta_root.parent/(meta_root.name+'-workspace-registry.sqlite3'))
        return result

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        from veritas.owner_migration import workspace_identity
        from veritas.contracts import TaskSpec,PermissionProfileV2,PermissionRule,Capability
        from veritas.authority import TaskAuthority
        spec=TaskSpec(task_id='task',repo_root=str(self.root),request='read',
            allowed_paths=['.'],success_conditions=[dict(criterion_id='read',description='inspect',evidence_method='human_review')])
        (self.root/'spec.json').write_text(spec.model_dump_json(),encoding='utf-8')
        authority=TaskAuthority(task_id='task',authority_revision=1,spec=spec,
            admission_id='upg3-approval-fixture',intent_digest='upg3-approval-intent')
        host=dict(task_id='task',workspace_id=workspace_identity(self.root)['workspace_id'],
            authority=authority.model_dump(mode='json'),
            budget=dict(requests=10,tool_calls=10,tokens=100,output_bytes=100,wall_seconds=100),
            capabilities=['read'],holder='runtime',lease_expires_at='2999-01-01T00:00:00Z',
            approval_capability='a'*64,approval_ttl_seconds=60,entry_qualification='offline_disposable_v05')
        self.host=self._host_for_meta_root(self.root/'state',host)
        self.profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='prompt')])
        # Assert the prerequisite as a behavior failure before the new DTO exists.
        import veritas.zr_abi_v05 as wire
        self.assertIn('list_approvals',wire.MODELS,'Core must expose durable approvals, not local pregrants')
        self.peer=PeerV05(meta_root=self.root/'state',host_config=self.host,profile=self.profile)
        self.addCleanup(self.peer.close)
        self.call('open_run',dict(task_id='task',idempotency_key='run',holder='runtime',owner_epoch=1))
        self.bound=dict(run_id='task:run',holder='runtime',owner_epoch=1)
        self.args=dict(path='input.txt')
        args_digest=hashlib.sha256(json.dumps(self.args,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()[:32]
        self.action=dict(invocation_id='inv',action='read_file',args_digest=args_digest,
            binding_digest=hashlib.sha256(f'read_file|{args_digest}'.encode()).hexdigest()[:32],effect_class='PURE_READ',actual_args=self.args)
        reservation=self.call('reserve_budget',dict(self.bound,idempotency_key='tool',action_class='tool_call',
            bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=10,wall_seconds=90),expires_at='2999-01-01T00:00:00Z'))
        self.action['reservation_id']=reservation['reservation_id']

    def call(self,op,payload,epoch=1):return self.peer.dispatch(op,payload,epoch)

    def ask(self):return self.call('authorize_action',dict(self.bound,**self.action))

    def decide(self,request_id,decision='allow',cap=None):
        return self.call('host_decide_approval',dict(self.bound,request_id=request_id,decision=decision,
            host_capability=self.host['approval_capability'] if cap is None else cap))

    def resume(self,request_id,action=None):
        return self.call('resume_approval',dict(self.bound,request_id=request_id,**(action or self.action)))

    def test_ask_has_durable_id_and_no_dispatch_then_exact_once_allow_and_settle(self):
        asked=self.ask();self.assertEqual(asked['outcome'],'prompt')
        approval_id=asked['approval_request_id'];self.assertTrue(approval_id)
        records=self.call('list_approvals',self.bound)['approvals']
        self.assertEqual(len(records),1);self.assertEqual(records[0]['actual_args'],self.args)
        self.assertEqual(records[0]['status'],'PENDING')
        self.assertNotIn('approval_capability',records[0])
        with self.peer.store._tx() as db:
            self.assertEqual(db.execute('SELECT started FROM reservations').fetchone()[0],0)
        self.assertEqual(self.peer.store.view('task')['occupied']['tool_calls'],1)
        self.assertEqual(self.decide(approval_id)['status'],'ALLOWED')
        self.assertEqual(self.resume(approval_id)['outcome'],'allow')
        with self.assertRaises(AuthorityRefused) as reused:self.resume(approval_id)
        self.assertEqual(reused.exception.code,'APPROVAL_CONSUMED')
        effect={k:self.action[k] for k in ('invocation_id','args_digest','binding_digest','effect_class')}
        result=self.call('settle_effect',dict(self.bound,**effect,tool='read_file',outcome='SUCCEEDED',affected_paths=[],
            read_result=dict(capture_complete=True,output_bytes=3,output_digest=hashlib.sha256(b'abc').hexdigest())))
        self.assertEqual(result['settlement_state'],'SETTLED')

    def test_host_channel_only_and_denial_proves_no_dispatch(self):
        approval_id=self.ask()['approval_request_id']
        with self.assertRaises(AuthorityRefused) as bad:self.decide(approval_id,cap='b'*64)
        self.assertEqual(bad.exception.code,'HOST_CHANNEL_REQUIRED')
        with self.assertRaises(AuthorityRefused) as malformed:self.decide(approval_id,cap='无权限')
        self.assertEqual(malformed.exception.code,'HOST_CHANNEL_REQUIRED')
        self.assertEqual(self.decide(approval_id,'deny')['status'],'DENIED')
        with self.assertRaises(AuthorityRefused) as denied:self.resume(approval_id)
        self.assertEqual(denied.exception.code,'APPROVAL_DENIED')
        self.assertEqual(self.peer.store.view('task')['occupied']['tool_calls'],0)

    def test_changed_actual_args_digest_or_descriptor_never_consumes_approval(self):
        approval_id=self.ask()['approval_request_id'];self.decide(approval_id)
        changed=dict(self.action,actual_args=dict(path='other.txt'))
        with self.assertRaises(AuthorityRefused):self.resume(approval_id,changed)
        self.peer.config['tool_effects']['read_file']='RECONCILABLE_WRITE'
        with self.assertRaises(AuthorityRefused):self.resume(approval_id)
        self.assertEqual(self.call('list_approvals',self.bound)['approvals'][0]['status'],'ALLOWED')

    def test_core_expiry_and_revision_refuse_resume(self):
        approval_id=self.ask()['approval_request_id'];self.decide(approval_id)
        self.peer.store.clock=lambda:datetime.now(timezone.utc)+timedelta(seconds=61)
        with self.assertRaises(AuthorityRefused) as expired:self.resume(approval_id)
        self.assertEqual(expired.exception.code,'APPROVAL_EXPIRED')
        self.assertEqual(self.peer.store.view('task')['occupied']['tool_calls'],0)
        self.peer.store.clock=lambda:datetime.now(timezone.utc)
        with self.peer.store._tx() as db:db.execute('UPDATE tasks SET revision=2 WHERE task_id=?',('task',))
        with self.assertRaises(AuthorityRefused) as stale:self.resume(approval_id)
        self.assertEqual(stale.exception.code,'AUTHORITY_STALE')

    def test_budget_started_operation_cannot_turn_ask_intent_into_dispatch(self):
        asked=self.ask()
        with self.assertRaises(AuthorityRefused) as bypass:
            self.call('dispatch_started',dict(self.bound,reservation_id=self.action['reservation_id']))
        self.assertEqual(bypass.exception.code,'ACTION_AUTHORIZATION_REQUIRED')
        with self.peer.store._tx() as db:self.assertEqual(db.execute('SELECT started FROM reservations').fetchone()[0],0)

    def test_persisted_expiry_cannot_be_revived_by_clock_rollback_or_new_host_nonce(self):
        approval_id=self.ask()['approval_request_id']
        original=self.peer.store.clock
        self.peer.store.clock=lambda:datetime.now(timezone.utc)+timedelta(seconds=61)
        self.assertEqual(self.call('list_approvals',self.bound)['approvals'][0]['status'],'EXPIRED')
        self.peer.store.clock=original
        self.peer.config['approval_capability']='e'*64;self.host['approval_capability']='e'*64
        with self.assertRaises(AuthorityRefused) as expired:self.decide(approval_id)
        self.assertEqual(expired.exception.code,'APPROVAL_EXPIRED')

    def test_host_decision_cannot_replace_parameters_or_accept_confirmation_flags(self):
        request=self.ask()['approval_request_id']
        for extra in (dict(actual_args=dict(path='other.txt')),dict(confirmed_by_user=True)):
            payload=dict(self.bound,request_id=request,decision='allow',host_capability=self.host['approval_capability'],**extra)
            with self.assertRaises(ValueError):self.call('host_decide_approval',payload)
        self.assertEqual(self.call('list_approvals',self.bound)['approvals'][0]['status'],'PENDING')

    def test_policy_and_engine_binding_changes_cannot_consume_original_approval(self):
        from veritas.contracts import PermissionProfileV2,PermissionRule,Capability
        request=self.ask()['approval_request_id'];self.decide(request)
        original=self.peer.legacy.profile
        self.peer.legacy.profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='allow')])
        with self.assertRaises(AuthorityRefused) as policy:self.resume(request)
        self.assertEqual(policy.exception.code,'APPROVAL_POLICY_CHANGED')
        self.peer.legacy.profile=original
        with self.peer.store._tx() as db:db.execute('UPDATE tasks SET generation=2 WHERE task_id=?',('task',))
        with self.assertRaises(AuthorityRefused) as generation:self.resume(request)
        self.assertEqual(generation.exception.code,'ENGINE_GENERATION_IMMUTABLE')

    def test_same_tool_effect_with_changed_descriptor_version_refuses_approval(self):
        request=self.ask()['approval_request_id'];self.decide(request)
        self.peer.config['tool_descriptors']['read_file']=dict(version='changed',parameters=dict(path=dict(type='string')))
        with self.assertRaises(AuthorityRefused) as changed:self.resume(request)
        self.assertEqual(changed.exception.code,'APPROVAL_DESCRIPTOR_CHANGED')

    def test_restart_identical_decision_is_idempotent_nonce_does_not_revive_consumed(self):
        approval_id=self.ask()['approval_request_id'];self.decide(approval_id)
        self.peer.close();self.host['approval_capability']='c'*64
        self.peer=PeerV05(meta_root=self.root/'state',host_config=self.host,profile=self.profile);self.addCleanup(self.peer.close)
        self.call('open_run',dict(task_id='task',idempotency_key='run',holder='runtime',owner_epoch=1))
        self.assertEqual(self.decide(approval_id)['status'],'ALLOWED')
        with self.assertRaises(AuthorityRefused):self.decide(approval_id,'deny')
        self.resume(approval_id)
        self.peer.close();self.host['approval_capability']='d'*64
        self.peer=PeerV05(meta_root=self.root/'state',host_config=self.host,profile=self.profile);self.addCleanup(self.peer.close)
        self.call('open_run',dict(task_id='task',idempotency_key='run',holder='runtime',owner_epoch=1))
        with self.assertRaises(AuthorityRefused) as consumed:self.resume(approval_id)
        self.assertEqual(consumed.exception.code,'APPROVAL_CONSUMED')
