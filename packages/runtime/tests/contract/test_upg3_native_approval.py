"""Host decision and resumed exact invocation over a real 0.5 subprocess."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from datetime import datetime,timedelta,timezone
import time

from zonghe_runtime.abi import OpenRunRequest,AuthorizeActionRequest,SettleEffectRequest
from zonghe_runtime.runtime.real_core_client_v05 import RealCoreClientV05,ResourceBounds,ReadResult,CoreV05Refused

CORE=Path(__file__).resolve().parents[2].parent/'core'
# Core is a sibling checkout, not an installed dependency of this venv; the authority
# and workspace-identity helpers it owns are needed to build a legal host config.
if str(CORE/'src') not in sys.path:sys.path.insert(0,str(CORE/'src'))
from veritas.authority import TaskDraft
from veritas.owner_migration import workspace_identity


class NativeExactApprovalTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(RealCoreClientV05,'host_decide_approval'),'Native host needs a dedicated approval method')
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        # A host config must name ONE authority source (Core: HOST_AUTHORITY_SOURCE_REQUIRED).
        # The old spec_ref route stores the raw spec as the authority record, which carries no
        # schema_version/admission_id, so a qualified Core refuses every non-view operation.
        # The legal route is Core's own draft admission (authority.admit_task), the same route
        # production uses; it yields a schema_version=3 authority with an admission id.
        draft=dict(draft_id='native-approval-draft',schema_version=3,user_intent='read',
            request=dict(value='read',origin='user'),
            success_conditions=[dict(value=dict(criterion_id='manual',description='inspect',
                evidence_method='human_review'),origin='user')],
            allowed_paths=[dict(value='.',origin='user')],repo_root=str(self.root))
        confirmation=dict(confirmation_id='native-approval-confirmation',
            draft_digest=TaskDraft.model_validate(draft).digest(),
            confirmed_by='fixture-operator',confirmed_by_user=True)
        host=dict(task_id='task',workspace_id=workspace_identity(str(self.root))['workspace_id'],
            draft=draft,confirmation=confirmation,
            workspace_registry_path=str(self.root/'workspace-registry.sqlite3'),
            entry_qualification='offline_disposable_v05',runtime_source_root=None,
            budget=dict(requests=10,tool_calls=10,tokens=100,output_bytes=100,wall_seconds=100),
            capabilities=['read'],holder='native',lease_expires_at='2999-01-01T00:00:00Z')
        self.host=self.root/'host.json';self.host.write_text(json.dumps(host),encoding='utf-8')
        # The approval path this module proves is a Core ASK, and Core only asks when the
        # peer profile prompts: a missing profile is not "ask" (Core substitutes an
        # allow-read/write default). The profile is the fixture's authorization input,
        # not a Host grant.
        self.profile=self.root/'ask-profile.json'
        self.profile.write_text(json.dumps(dict(policy_version='v2',
            rules=[dict(capabilities=['read'],authorization='prompt')])),encoding='utf-8')
        started=time.monotonic()
        self.client=RealCoreClientV05(core_root=CORE,meta_root=self.root/'state',host_config=self.host,
            permission_profile=self.profile)
        self.addCleanup(self.client.close)
        # One measured peer startup, reused by the expiry test to size its lease window.
        self.construction_seconds=time.monotonic()-started
        self.client.open_run(OpenRunRequest(spec_ref='task',idempotency_key='run'))
        self.args=dict(path='input.txt')
        digest=hashlib.sha256(json.dumps(self.args,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()[:32]
        self.request=AuthorizeActionRequest(invocation_id='inv',action='read_file',args_digest=digest,
            binding_digest=hashlib.sha256(f'read_file|{digest}'.encode()).hexdigest()[:32],effect_class='PURE_READ')
        self.bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=10,wall_seconds=80)
        self.client.prepare_tool_budget('inv',bounds=self.bounds,actual_args=self.args)

    def test_host_decision_resumes_same_request_once_and_settles(self):
        ask=self.client.authorize_action(self.request,authority_epoch=self.client.current_epoch())
        self.assertEqual(ask.outcome.value,'REQUIRE_HUMAN');self.assertTrue(ask.approval_request_id)
        record=self.client.pending_approval_for('inv')
        self.assertEqual(record.request_id,ask.approval_request_id)
        self.assertEqual(record.actual_args,self.args)
        self.assertNotIn('approval_capability',record.model_dump())
        self.assertEqual(self.client.host_decide_approval(record.request_id,decision='allow').status,'ALLOWED')
        allow=self.client.resume_approval(record.request_id,self.request,authority_epoch=self.client.current_epoch())
        self.assertEqual(allow.outcome.value,'ALLOW')
        with self.assertRaises(CoreV05Refused) as duplicate:
            self.client.resume_approval(record.request_id,self.request,authority_epoch=self.client.current_epoch())
        self.assertEqual(duplicate.exception.code,'APPROVAL_CONSUMED')
        result=self.client.settle_effect(SettleEffectRequest(invocation_id='inv',tool='read_file',effect_class='PURE_READ',
            args_digest=self.request.args_digest,binding_digest=self.request.binding_digest,outcome='SUCCEEDED',affected_paths=()),
            authority_epoch=self.client.current_epoch(),read_result=ReadResult(capture_complete=True,output_bytes=3,
                output_digest=hashlib.sha256(b'abc').hexdigest()))
        self.assertEqual(result.settlement_state,'SETTLED')

    def test_restart_rehydrates_bound_budget_and_host_decision_without_new_model_action(self):
        approval=self.client.authorize_action(self.request,authority_epoch=1).approval_request_id
        self.client.host_decide_approval(approval,decision='allow');self.client.close()
        self.client=RealCoreClientV05(core_root=CORE,meta_root=self.root/'state',host_config=self.host,
            permission_profile=self.profile)
        self.addCleanup(self.client.close);self.client.open_run(OpenRunRequest(spec_ref='task',idempotency_key='run'))
        self.client.prepare_tool_budget('inv',bounds=self.bounds,actual_args=self.args)
        self.assertEqual(self.client.host_decide_approval(approval,decision='allow').status,'ALLOWED')
        # The existing Broker call can resume only this original Core-bound request.
        self.assertEqual(self.client.authorize_action(self.request,authority_epoch=1).outcome.value,'ALLOW')
        self.assertEqual(len(self.client.list_approvals()),1)

    def test_expired_owner_can_finish_owned_effect_usage_without_fresh_approval_query(self):
        reservation_expiry=self.client._tool_budgets['inv'].expires_at
        self.client.close()
        host=json.loads(self.host.read_text(encoding='utf-8'))
        # Core reads the lease at peer startup, so the deadline must be in the host file
        # before construction. The window therefore has to cover construction itself
        # (two Core subprocesses plus the source qualification); it is derived from the
        # measured startup cost so a loaded machine cannot spend the whole lease before
        # the first authorization. The expiry fact the test proves is unchanged.
        deadline=datetime.now(timezone.utc)+timedelta(seconds=max(6,self.construction_seconds+4))
        host['lease_expires_at']=deadline.strftime('%Y-%m-%dT%H:%M:%SZ')
        self.host.write_text(json.dumps(host),encoding='utf-8')
        self.client=RealCoreClientV05(core_root=CORE,meta_root=self.root/'state',host_config=self.host,
            permission_profile=self.profile)
        self.addCleanup(self.client.close);self.client.open_run(OpenRunRequest(spec_ref='task',idempotency_key='run'))
        self.client.prepare_tool_budget('inv',bounds=self.bounds,actual_args=self.args,expires_at=reservation_expiry)
        request=self.client.authorize_action(self.request,authority_epoch=1).approval_request_id
        self.client.host_decide_approval(request,decision='allow');self.client.resume_approval(request,self.request,authority_epoch=1)
        time.sleep(max(0,(deadline-datetime.now(timezone.utc)).total_seconds()+.1))
        self.client.settle_effect(SettleEffectRequest(invocation_id='inv',tool='read_file',effect_class='PURE_READ',
            args_digest=self.request.args_digest,binding_digest=self.request.binding_digest,outcome='SUCCEEDED',affected_paths=()),
            authority_epoch=1,read_result=ReadResult(capture_complete=True,output_bytes=3,output_digest=hashlib.sha256(b'abc').hexdigest()))
        usage=self.client.settle_tool_usage('inv',actual=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=3,wall_seconds=0))
        self.assertEqual(usage.actual.output_bytes,3)
