"""Explicit 0.5 wire and subprocess guard regressions, never real providers."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from veritas.contracts import TaskSpec
from veritas.zr_abi import read_frame, write_frame


class AbiV05Tests(unittest.TestCase):
    def _host_for_meta_root(self, meta_root, config=None):
        result=dict(self.config if config is None else config)
        meta_root=Path(meta_root)
        result['workspace_registry_path']=str(meta_root.parent/(meta_root.name+'-workspace-registry.sqlite3'))
        return result

    @staticmethod
    def _read_args(path):
        import hashlib
        from veritas.settlement_seam import expected_binding_digest
        actual_args={'path':path}
        digest=hashlib.sha256(json.dumps(actual_args,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()[:32]
        return actual_args,digest,expected_binding_digest('read_file',digest)

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('veritas.zr_abi_v05'),
                             'An explicit 0.5 peer must guard actual legacy dispatch')
        from veritas.owner_migration import workspace_identity
        from veritas.zr_abi_v05 import PeerV05, SCHEMA_DIGEST, PROTOCOL_VERSION
        from veritas.authority import TaskAuthority
        self.Peer, self.digest, self.version = PeerV05, SCHEMA_DIGEST, PROTOCOL_VERSION
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        spec = TaskSpec(task_id='task', repo_root=str(self.root), request='read only',
                        allowed_paths=['.'], success_conditions=[dict(criterion_id='read',
                        description='inspect file',evidence_method='human_review')])
        self.spec = self.root / 'spec.json'
        self.spec.write_text(spec.model_dump_json(), encoding='utf-8')
        # G07.2: the raw spec_ref route is pre-admission; Core's current acceptance
        # requires a schema-3 TaskAuthority with an admission id.
        authority = TaskAuthority(task_id='task',authority_revision=1,spec=spec,
            admission_id='upg1-abi-fixture',intent_digest='upg1-abi-intent')
        config = dict(task_id='task',workspace_id=workspace_identity(self.root)['workspace_id'],
            authority=authority.model_dump(mode='json'),
            budget=dict(requests=10,tool_calls=10,tokens=100,output_bytes=100,wall_seconds=100),
            capabilities=['read'], holder='runtime',lease_expires_at='2999-01-01T00:00:00Z',
            entry_qualification='offline_disposable_v05')
        self.config=self._host_for_meta_root(self.root/'state',config)
        self.config_path = self.root / 'host.json'
        self.config_path.write_text(json.dumps(self.config), encoding='utf-8')
        self.peer = self.Peer(meta_root=self.root / 'state', host_config=self.config)
        self.addCleanup(self.peer.close)
        self.epoch = self.peer.owner['epoch']
        self.run = self.call('open_run',dict(task_id='task',idempotency_key='run',
                                           holder='runtime',owner_epoch=self.epoch))['run_id']

    def call(self, operation, payload):
        return self.peer.dispatch(operation, payload, authority_epoch=1)

    def bound(self, **kw):
        return dict(run_id=self.run,holder='runtime',owner_epoch=self.epoch,**kw)

    def test_authorize_without_reservation_is_refused(self):
        from veritas.durable_authority import AuthorityRefused
        (self.root/'input.txt').write_text('abc',encoding='utf-8')
        actual_args,args_digest,binding_digest=self._read_args('input.txt')
        with self.assertRaises((AuthorityRefused, ValueError)):
            self.call('authorize_action',self.bound(invocation_id='inv',action='read_file',
                args_digest=args_digest,binding_digest=binding_digest,effect_class='PURE_READ',actual_args=actual_args))

    def test_guest_cannot_mint_human_admission_or_drain_evidence(self):
        from veritas.durable_authority import AuthorityRefused
        with self.assertRaises(AuthorityRefused):
            self.call('admit_task',dict(confirmed_by_user=True))
        with self.assertRaises(ValueError):
            self.call('control_execution_owner',self.bound(op='drain',active_dispatches=0,unknown_effects=[]))

    def test_pending_budget_blocks_finish_before_legacy_verifier(self):
        from veritas.durable_authority import AuthorityRefused
        self.call('reserve_budget',self.bound(idempotency_key='request',action_class='model_request',
            bounds=dict(requests=1,tool_calls=0,tokens=20,output_bytes=20,wall_seconds=10),
            expires_at='2999-01-01T00:00:00Z'))
        with self.assertRaises(AuthorityRefused) as error:
            self.call('propose_finish',self.bound(criterion_evidence_refs={}))
        self.assertEqual(error.exception.code,'PENDING_BUDGET_OR_EFFECT')

    def test_owner_generation_is_checked_on_view_and_execution(self):
        from veritas.durable_authority import AuthorityRefused
        with self.assertRaises(AuthorityRefused):
            self.call('view',dict(run_id=self.run,holder='other',owner_epoch=1,what='authority'))

    def test_subprocess_handshake_and_wrong_version_refusal(self):
        frames=io.BytesIO()
        for number, protocol in enumerate([self.version,'ZR-ABI/0.4']):
            write_frame(frames,dict(protocol=protocol,schema_digest=self.digest,direction='request',
                request_id=str(number),operation='handshake',authority_epoch=0,payload={}))
        env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'))
        meta_root=self.root/'process'
        host_path=self.root/'process-host.json'
        host_path.write_text(json.dumps(self._host_for_meta_root(meta_root)),encoding='utf-8')
        result=subprocess.run([sys.executable,'-B','-m','veritas.zr_abi_v05','--meta-root',str(meta_root),
            '--host-config',str(host_path)],input=frames.getvalue(),capture_output=True,env=env,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        output=io.BytesIO(result.stdout)
        hello=json.loads(read_frame(output)); refused=json.loads(read_frame(output))
        self.assertTrue(hello['ok']); self.assertEqual(hello['request_id'],'0')
        self.assertIn('reserve_budget',hello['result']['operations'])
        self.assertFalse(refused['ok']); self.assertEqual(refused['refusal']['code'],'VERSION_MISMATCH')

    def test_trusted_host_draft_runs_core_admission_and_guest_cannot_confirm(self):
        from veritas.authority import TaskDraft, DraftField, DraftOrigin
        from veritas.durable_authority import AuthorityRefused
        draft=TaskDraft(draft_id='host-draft',user_intent='inspect file',repo_root=str(self.root),
            request=DraftField(value='inspect file',origin=DraftOrigin.USER),
            success_conditions=[DraftField(value=dict(criterion_id='manual',description='user reviews result',
                evidence_method='human'),origin=DraftOrigin.USER)],
            allowed_paths=[DraftField(value='.',origin=DraftOrigin.USER)])
        config=dict(self.config); config.pop('spec_ref',None); config.pop('authority',None); config['draft']=draft.model_dump(mode='json')
        draft_root=self.root/'draft-state'
        peer=self.Peer(meta_root=draft_root,host_config=self._host_for_meta_root(draft_root,config))
        self.addCleanup(peer.close)
        self.assertEqual(peer.store.view('task')['authority']['schema_version'],3)
        model=draft.model_copy(update={'success_conditions':[DraftField(value='model says done',origin=DraftOrigin.MODEL)]})
        config['draft']=model.model_dump(mode='json')
        model_root=self.root/'model-draft'
        with self.assertRaises(AuthorityRefused):
            self.Peer(meta_root=model_root,host_config=self._host_for_meta_root(model_root,config))

    def test_permission_denial_is_known_not_dispatched_and_releases_quota(self):
        from veritas.settlement_seam import expected_binding_digest
        from veritas.contracts import PermissionProfileV2,PermissionRule,Capability
        self.peer.close()
        self.peer=self.Peer(meta_root=self.root/'state',host_config=self.config,
            profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='forbidden')]))
        self.addCleanup(self.peer.close)
        r=self.call('reserve_budget',self.bound(idempotency_key='tool',action_class='tool_call',
            bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=10,wall_seconds=10),
            expires_at='2999-01-01T00:00:00Z'))
        (self.root/'input.txt').write_text('abc',encoding='utf-8')
        actual_args,args_digest,binding_digest=self._read_args('input.txt')
        result=self.call('authorize_action',self.bound(reservation_id=r['reservation_id'],
            invocation_id='denied',action='read_file',args_digest=args_digest,
            binding_digest=binding_digest,effect_class='PURE_READ',actual_args=actual_args))
        self.assertNotEqual(result['outcome'],'ALLOW')
        self.assertEqual(self.peer.store.view('task')['occupied']['tool_calls'],0)

    def test_second_real_peer_cannot_claim_same_holder_and_restart_releases_lock(self):
        from veritas.durable_authority import AuthorityRefused
        with self.assertRaises(AuthorityRefused) as error:
            self.Peer(meta_root=self.root/'state',host_config=self.config)
        self.assertEqual(error.exception.code,'SECOND_ACTOR_REFUSED')
        self.peer.close()
        replacement=self.Peer(meta_root=self.root/'state',host_config=self.config)
        self.addCleanup(replacement.close)
        hello=replacement.dispatch('handshake',{},0)
        self.assertEqual(hello['holder'],'runtime')

    def test_second_subprocess_is_refused_while_first_peer_is_alive(self):
        env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'))
        result=subprocess.run([sys.executable,'-B','-m','veritas.zr_abi_v05','--meta-root',str(self.root/'state'),
            '--host-config',str(self.config_path)],input=b'',capture_output=True,env=env,timeout=20)
        self.assertEqual(result.returncode,3)
        self.assertEqual(result.stderr.strip(),b'SECOND_ACTOR_REFUSED')

    def test_real_subprocess_crash_retains_dispatch_and_refuses_replay(self):
        env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'))
        meta_root=self.root/'crash-state'
        host_config=self._host_for_meta_root(meta_root)
        host_path=self.root/'crash-host.json'
        host_path.write_text(json.dumps(host_config),encoding='utf-8')
        cmd=[sys.executable,'-B','-m','veritas.zr_abi_v05','--meta-root',str(self.root/'crash-state'),
             '--host-config',str(host_path)]
        process=None
        try:
            process=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
            def request(op,payload,epoch=1):
                write_frame(process.stdin,dict(protocol=self.version,schema_digest=self.digest,direction='request',
                    request_id=op,operation=op,authority_epoch=epoch,payload=payload))
                return json.loads(read_frame(process.stdout))
            hello=request('handshake',{},0)['result']; owner=hello['owner_epoch']
            run=request('open_run',dict(task_id='task',idempotency_key='crash',holder='runtime',owner_epoch=owner))['result']['run_id']
            bound=dict(run_id=run,holder='runtime',owner_epoch=owner)
            reservation=request('reserve_budget',dict(bound,idempotency_key='model',action_class='model_request',
                bounds=dict(requests=1,tool_calls=0,tokens=80,output_bytes=80,wall_seconds=20),
                expires_at='2999-01-01T00:00:00Z'))['result']['reservation_id']
            self.assertTrue(request('dispatch_started',dict(bound,reservation_id=reservation))['ok'])
            process.kill(); process.wait(timeout=10)
            for stream in (process.stdin,process.stdout,process.stderr): stream.close()
            process=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
            hello=request('handshake',{},0)['result']; bound['owner_epoch']=hello['owner_epoch']
            replay=request('dispatch_started',dict(bound,reservation_id=reservation))
            self.assertFalse(replay['ok']); self.assertEqual(replay['refusal']['code'],'DISPATCH_ALREADY_STARTED')
            unknown=request('settle_usage',dict(bound,reservation_id=reservation,outcome_certainty='unknown',actual=None))
            self.assertTrue(unknown['ok'])
            budget=request('view',dict(bound,what='budget'))['result']
            self.assertEqual(budget['occupied']['tokens'],80)
            self.assertFalse(request('propose_finish',dict(bound,criterion_evidence_refs={}))['ok'])
        finally:
            if process is not None:
                if process.poll() is None: process.kill()
                process.wait(timeout=10)
                for stream in (process.stdin,process.stdout,process.stderr): stream.close()

    def test_real_core_permission_and_effect_settlement_are_budget_gated(self):
        from veritas.contracts import PermissionProfileV2,PermissionRule,Capability
        from veritas.settlement_seam import expected_binding_digest
        from veritas.durable_authority import AuthorityRefused
        profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='allow')])
        self.peer.close()
        self.peer=self.Peer(meta_root=self.root/'state',host_config=self.config,profile=profile)
        self.addCleanup(self.peer.close)
        r=self.call('reserve_budget',self.bound(idempotency_key='allowed-tool',action_class='tool_call',
            bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=10,wall_seconds=10),
            expires_at='2999-01-01T00:00:00Z'))
        (self.root/'input.txt').write_text('abc',encoding='utf-8')
        actual_args,args_digest,binding_digest=self._read_args('input.txt')
        authorization=self.bound(reservation_id=r['reservation_id'],invocation_id='allowed',action='read_file',
            args_digest=args_digest,binding_digest=binding_digest,effect_class='PURE_READ',actual_args=actual_args)
        self.assertEqual(self.call('authorize_action',authorization)['outcome'].upper(),'ALLOW')
        with self.assertRaises(AuthorityRefused): self.call('authorize_action',authorization)
        settled=self.call('settle_effect',self.bound(invocation_id='allowed',tool='read_file',args_digest=args_digest,
            binding_digest=binding_digest,effect_class='PURE_READ',outcome='SUCCEEDED',affected_paths=['input.txt']))
        self.assertEqual(settled['outcome'],'applied')
        usage=self.call('settle_usage',self.bound(reservation_id=r['reservation_id'],
            actual=dict(requests=0,tool_calls=0,tokens=0,output_bytes=3,wall_seconds=0),outcome_certainty='known'))
        self.assertEqual(usage['actual']['tool_calls'],1)

    def test_guest_cannot_disguise_delete_as_read(self):
        from veritas.settlement_seam import expected_binding_digest
        from veritas.durable_authority import AuthorityRefused
        r=self.call('reserve_budget',self.bound(idempotency_key='fake-read',action_class='tool_call',
            bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=10,wall_seconds=10),
            expires_at='2999-01-01T00:00:00Z'))
        (self.root/'input.txt').write_text('abc',encoding='utf-8')
        actual_args,args_digest,_=self._read_args('input.txt')
        with self.assertRaises(AuthorityRefused) as error:
            self.call('authorize_action',self.bound(reservation_id=r['reservation_id'],invocation_id='delete',
                action='delete_path',args_digest=args_digest,binding_digest=expected_binding_digest('delete_path',args_digest),
                effect_class='PURE_READ',actual_args=actual_args))
        self.assertEqual(error.exception.code,'TOOL_EFFECT_MISMATCH')

    def test_core_unknown_cannot_be_closed_by_guest_succeeded_or_refund_usage(self):
        from veritas.contracts import PermissionProfileV2,PermissionRule,Capability
        from veritas.settlement_seam import expected_binding_digest
        from veritas.durable_authority import AuthorityRefused
        profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='allow')])
        self.peer.close()
        self.peer=self.Peer(meta_root=self.root/'state',host_config=self.config,profile=profile)
        self.addCleanup(self.peer.close)
        bounds=dict(requests=10,tool_calls=10,tokens=100,output_bytes=100,wall_seconds=100)
        reservation=self.call('reserve_budget',self.bound(idempotency_key='unknown-file',action_class='tool_call',
            bounds=bounds,expires_at='2999-01-01T00:00:00Z'))
        actual_args,args_digest,digest=self._read_args('missing.txt')
        self.assertEqual(self.call('authorize_action',self.bound(reservation_id=reservation['reservation_id'],
            invocation_id='missing-file',action='read_file',args_digest=args_digest,binding_digest=digest,
            effect_class='PURE_READ',actual_args=actual_args))['outcome'].upper(),'ALLOW')
        result=self.call('settle_effect',self.bound(invocation_id='missing-file',tool='read_file',
            args_digest=args_digest,binding_digest=digest,effect_class='PURE_READ',outcome='SUCCEEDED',
            affected_paths=['missing.txt']))
        self.assertEqual(result['settlement_state'],'AWAITING_HUMAN')
        self.assertEqual(result['outcome'],'OUTCOME_UNKNOWN')
        with self.assertRaises(AuthorityRefused) as error:
            self.call('settle_usage',self.bound(reservation_id=reservation['reservation_id'],
                actual=dict(requests=1,tool_calls=1,tokens=1,output_bytes=1,wall_seconds=1),outcome_certainty='known'))
        self.assertEqual(error.exception.code,'EFFECT_NOT_SETTLED')
        self.assertEqual(self.peer.store.view('task')['occupied']['tokens'],100)
        self.call('settle_usage',self.bound(reservation_id=reservation['reservation_id'],
            actual=None,outcome_certainty='unknown'))
        self.call('control_execution_owner',self.bound(op='quiesce'))
        with self.assertRaises(AuthorityRefused) as drain:
            self.call('control_execution_owner',self.bound(op='drain'))
        self.assertEqual(drain.exception.code,'UNKNOWN_EFFECTS_UNRESOLVED')

    def test_authority_views_use_durable_revision_matching_handshake(self):
        hello=self.call('handshake',{})
        for name in ('AUTHORITY','TASK_AUTHORITY'):
            answer=self.call('view',self.bound(what=name))
            self.assertEqual(answer['projection']['authority_revision'],str(hello['authority_revision']))

    def _allow_read(self,invocation):
        from veritas.contracts import PermissionProfileV2,PermissionRule,Capability
        profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability('read')],authorization='allow')])
        self.peer.close();self.peer=self.Peer(meta_root=self.root/'state',host_config=self.config,profile=profile)
        self.addCleanup(self.peer.close)
        reservation=self.call('reserve_budget',self.bound(idempotency_key=invocation,action_class='tool_call',
            bounds=dict(requests=0,tool_calls=2,tokens=10,output_bytes=100,wall_seconds=100),
            expires_at='2999-01-01T00:00:00Z'))
        (self.root/'input.txt').write_text('abc',encoding='utf-8')
        actual_args,args_digest,digest=self._read_args('input.txt')
        self.call('authorize_action',self.bound(reservation_id=reservation['reservation_id'],
            invocation_id=invocation,action='read_file',args_digest=args_digest,binding_digest=digest,effect_class='PURE_READ',actual_args=actual_args))
        return reservation,args_digest,digest

    def test_complete_authorized_read_is_core_no_effect_without_evidence_or_done(self):
        import hashlib
        reservation,args_digest,digest=self._allow_read('no-effect')
        payload=self.bound(invocation_id='no-effect',tool='read_file',args_digest=args_digest,binding_digest=digest,
            effect_class='PURE_READ',outcome='SUCCEEDED',affected_paths=[],
            read_result=dict(capture_complete=True,output_bytes=3,output_digest=hashlib.sha256(b'abc').hexdigest()))
        result=self.call('settle_effect',payload)
        self.assertEqual(result['settlement_state'],'SETTLED');self.assertEqual(result['outcome'],'not_applied')
        self.assertEqual(result['locators'],[])
        self.assertTrue(self.call('settle_effect',payload)['idempotent'])
        run=self.peer.legacy.runs[self.run]
        self.assertEqual([e for e in run.store.events(self.run) if e['event_type']=='OBSERVATION'],[])
        self.assertNotEqual(str(run.state.phase),'DONE')
        self.call('settle_usage',self.bound(reservation_id=reservation['reservation_id'],outcome_certainty='known',
            actual=dict(requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=0)))
        self.assertEqual(self.peer.store.view('task')['occupied']['output_bytes'],3)

    def test_incomplete_read_remains_unknown_and_cannot_refund(self):
        import hashlib
        from veritas.durable_authority import AuthorityRefused
        reservation,args_digest,digest=self._allow_read('incomplete-read')
        result=self.call('settle_effect',self.bound(invocation_id='incomplete-read',tool='read_file',args_digest=args_digest,
            binding_digest=digest,effect_class='PURE_READ',outcome='SUCCEEDED',affected_paths=[],
            read_result=dict(capture_complete=False,output_bytes=3,output_digest=hashlib.sha256(b'abc').hexdigest())))
        self.assertEqual(result['settlement_state'],'AWAITING_HUMAN')
        self.assertEqual(result['outcome'],'OUTCOME_UNKNOWN')
        with self.assertRaises(AuthorityRefused):
            self.call('settle_usage',self.bound(reservation_id=reservation['reservation_id'],outcome_certainty='known',
                actual=dict(requests=0,tool_calls=1,tokens=0,output_bytes=3,wall_seconds=0)))

    def test_read_result_cannot_settle_unclaimed_invocation_or_disguised_write(self):
        import hashlib
        from veritas.durable_authority import AuthorityRefused
        payload=self.bound(invocation_id='never-allowed',tool='read_file',args_digest='a',binding_digest='b',
            effect_class='PURE_READ',outcome='SUCCEEDED',affected_paths=[],
            read_result=dict(capture_complete=True,output_bytes=0,output_digest=hashlib.sha256(b'').hexdigest()))
        with self.assertRaises(AuthorityRefused):self.call('settle_effect',payload)
        reservation,args_digest,digest=self._allow_read('wrong-type')
        payload.update(invocation_id='wrong-type',tool='delete_path',args_digest=args_digest,effect_class='RECONCILABLE_WRITE')
        with self.assertRaises(AuthorityRefused):self.call('settle_effect',payload)
