"""Native v0.5 client against an actual Core subprocess and disposable state."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_upg1_session_v05_composition import native_files

from zonghe_runtime.abi import OpenRunRequest, ViewRequest, ViewName, AuthorizeActionRequest,SettleEffectRequest

CORE_ROOT=Path(__file__).resolve().parents[2].parent/'core'


class NativeClientTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('zonghe_runtime.runtime.real_core_client_v05'),
                             'Native needs an explicit v0.5 client')
        from zonghe_runtime.runtime.real_core_client_v05 import RealCoreClientV05,ResourceBounds,CoreV05Refused
        self.Client,self.Bounds,self.Refused=RealCoreClientV05,ResourceBounds,CoreV05Refused
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.workspace, self.host, self.profile = native_files(self.root)
        host = json.loads(self.host.read_text(encoding="utf-8"))
        self.task_id = host["task_id"]
        host["budget"] = self.bounds(20)
        self.host.write_text(json.dumps(host), encoding="utf-8")
        self.client=self.Client(core_root=CORE_ROOT,meta_root=self.root/'state',host_config=self.host)
        self.addCleanup(self.client.close)
        self.run=self.client.open_run(OpenRunRequest(spec_ref=self.task_id,idempotency_key='native'))

    @staticmethod
    def bounds(n):
        return dict(requests=n,tool_calls=n,tokens=n,output_bytes=n,wall_seconds=n)

    def test_explicit_publication_handshake_and_coreclient_seam(self):
        from zonghe_runtime.runtime.core_client import CoreClient
        self.assertIsInstance(self.client,CoreClient)
        self.assertEqual(self.client.protocol,'ZR-ABI/0.5')
        self.assertGreaterEqual(self.client.owner_epoch,1)
        self.assertEqual(self.run.authority_epoch,self.client.current_epoch())
        authority=self.client.task_authority(authority_epoch=self.run.authority_epoch)
        self.assertTrue(authority.available)
        self.assertEqual(authority.projection.spec_ref,self.task_id)
        self.assertEqual(authority.projection.authority_revision,str(self.client.current_epoch()))

    def test_real_total_budget_and_restart_ack_idempotency(self):
        r=self.client.reserve_budget(idempotency_key='model',action_class='model_request',bounds=self.Bounds(**self.bounds(12)))
        self.client.dispatch_started(r.reservation_id)
        usage=self.Bounds(**self.bounds(4))
        first=self.client.settle_usage(r.reservation_id,actual=usage,outcome_certainty='known')
        self.client.close()
        self.client=self.Client(core_root=CORE_ROOT,meta_root=self.root/'state',host_config=self.host)
        self.addCleanup(self.client.close)
        self.client.open_run(OpenRunRequest(spec_ref=self.task_id,idempotency_key='native'))
        second=self.client.settle_usage(r.reservation_id,actual=usage,outcome_certainty='known')
        self.assertEqual(first,second)
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],4)
        self.client.reserve_budget(idempotency_key='second',action_class='model_request',bounds=self.Bounds(**self.bounds(12)))
        with self.assertRaises(self.Refused):
            self.client.reserve_budget(idempotency_key='third',action_class='model_request',bounds=self.Bounds(**self.bounds(12)))

    @staticmethod
    def read_request(invocation_id, args):
        encoded = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:32]
        return AuthorizeActionRequest(
            invocation_id=invocation_id,
            action="read_file",
            args_digest=digest,
            binding_digest=hashlib.sha256(f"read_file|{digest}".encode()).hexdigest()[:32],
            effect_class="PURE_READ",
        )

    def test_authorize_requires_prepared_invocation_budget(self):
        prompt = json.loads(self.profile.read_text(encoding="utf-8"))
        prompt["rules"][0]["authorization"] = "prompt"
        self.profile.write_text(json.dumps(prompt), encoding="utf-8")
        self.client.close()
        self.client = self.Client(
            core_root=CORE_ROOT, meta_root=self.root / "state",
            host_config=self.host, permission_profile=self.profile,
        )
        self.addCleanup(self.client.close)
        run = self.client.open_run(OpenRunRequest(spec_ref=self.task_id, idempotency_key="native"))
        actual_args = {"path": "notes.txt"}
        request = self.read_request("inv", actual_args)
        with self.assertRaises(self.Refused) as error:
            self.client.authorize_action(request,authority_epoch=run.authority_epoch)
        self.assertEqual(error.exception.code,'INVOCATION_BUDGET_REQUIRED')
        self.client.prepare_tool_budget('inv',bounds=self.Bounds(**self.bounds(5)),actual_args=actual_args)
        answer=self.client.authorize_action(request,authority_epoch=run.authority_epoch)
        self.assertEqual(answer.outcome.value,'REQUIRE_HUMAN')
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],5)
        self.assertTrue(answer.approval_request_id)

    def test_host_spec_cannot_be_overridden_and_wrong_root_has_no_fallback(self):
        with self.assertRaises(self.Refused):
            self.client.open_run(OpenRunRequest(spec_ref='other',idempotency_key='bad'))
        from zonghe_runtime.runtime.real_core_client import CoreUnavailable
        with self.assertRaises(CoreUnavailable):
            self.Client(core_root=self.root/'absent',meta_root=self.root/'other',host_config=self.host)

    def test_core_subprocess_does_not_inherit_provider_or_private_environment(self):
        from unittest.mock import patch
        self.client.close()
        with patch.dict('os.environ',{'ZONGHE_SYNTHETIC_PRIVATE':'synthetic-only','SYNTHETIC_API_KEY':'synthetic-only'}):
            self.client=self.Client(core_root=CORE_ROOT,meta_root=self.root/'state',host_config=self.host)
            self.addCleanup(self.client.close)
            self.assertEqual(self.client._run_process(['-c',
                "import os;assert 'ZONGHE_SYNTHETIC_PRIVATE' not in os.environ;assert 'SYNTHETIC_API_KEY' not in os.environ"]),b'')

    def test_nonobject_response_fails_closed_with_typed_contract_error(self):
        from zonghe_runtime.runtime.real_core_client import CoreContractViolation
        self.client._responses.put([]) # malformed stream input in front of a real peer's response
        with self.assertRaises(CoreContractViolation):self.client.budget_view()
        self.assertIsNone(self.client._proc)

    def test_child_budget_and_owner_migration_use_real_core_state(self):
        parent=self.client.reserve_budget(idempotency_key='parent',action_class='subagent',bounds=self.Bounds(**self.bounds(10)))
        self.client.allocate_child_budget(reservation_id=parent.reservation_id,child_session_id='child',
            bounds=self.Bounds(**self.bounds(7)),capabilities=['read'])
        with self.assertRaises(self.Refused):
            self.client.allocate_child_budget(reservation_id=parent.reservation_id,child_session_id='other',
                bounds=self.Bounds(**self.bounds(7)),capabilities=['read'])
        child=self.client.reserve_budget(idempotency_key='child-request',action_class='model_request',
            bounds=self.Bounds(**self.bounds(3)),parent_reservation_id=parent.reservation_id,child_session_id='child')
        self.client.dispatch_started(child.reservation_id)
        self.client.settle_usage(child.reservation_id,actual=self.Bounds(**self.bounds(2)),outcome_certainty='known')
        self.assertTrue(self.client.close_child_budget('child').closed)
        self.assertEqual(self.client.close_parent_budget(parent.reservation_id).actual.tokens,2)
        self.assertTrue(self.client.verify_owner().valid)
        self.assertEqual(self.client.control_owner('quiesce').migration_state,'QUIESCING')
        self.assertEqual(self.client.control_owner('drain').migration_state,'DRAINED')

    def test_read_capture_is_settled_by_real_core_without_fake_paths_or_evidence(self):
        from zonghe_runtime.runtime.real_core_client_v05 import ReadResult

        self.client.close()
        self.client = self.Client(
            core_root=CORE_ROOT, meta_root=self.root / "state",
            host_config=self.host, permission_profile=self.profile,
        )
        self.addCleanup(self.client.close)
        run = self.client.open_run(OpenRunRequest(spec_ref=self.task_id, idempotency_key="native"))
        args = {"path": "notes.txt"}
        request = self.read_request("read", args)
        self.client.prepare_tool_budget("read", bounds=self.Bounds(**self.bounds(15)), actual_args=args)
        answer = self.client.authorize_action(request, authority_epoch=run.authority_epoch)
        self.assertEqual(answer.outcome.value, "ALLOW")
        captured = (self.workspace / args["path"]).read_bytes()
        receipt = self.client.settle_effect(
            SettleEffectRequest(
                invocation_id="read", tool="read_file", effect_class="PURE_READ",
                args_digest=request.args_digest, binding_digest=request.binding_digest,
                outcome="SUCCEEDED", affected_paths=(),
            ),
            authority_epoch=run.authority_epoch,
            read_result=ReadResult(
                capture_complete=True, output_bytes=len(captured),
                output_digest=hashlib.sha256(captured).hexdigest(),
            ),
        )
        self.assertEqual(receipt.settlement_state, "SETTLED")
        self.assertEqual(receipt.outcome, "not_applied")
        self.assertEqual(receipt.locators, ())
        usage = self.client.settle_tool_usage(
            "read", actual=self.Bounds(**self.bounds(0)), source="test_raw_capture",
        )
        self.assertEqual(usage.actual.output_bytes, len(captured))
        self.assertEqual(usage.actual.tool_calls, 1)
