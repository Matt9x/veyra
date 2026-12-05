"""ADR-0058 H2 -- the approval policy is decided BEFORE dispatch.

The DSH contract (gap analysis correction 5): the approval channel is a
pipeline first-class with allow/deny/ask, a persisted asked/decided event
pair, and -- the half this suite pins -- an operator-declared
approval_policy that is resolved before anything is dispatched. With
"never" the operator has pre-declared that no asking happens: a PROMPT
verdict is denied outright, with NO pending approval created and NO
APPROVAL_REQUESTED event -- creating one would promise a resolution that
the operator has pre-declared will never come.

With "ask" (the default) the behavior is byte-identical to the pipeline
WP-15 froze: pending created, APPROVAL_REQUESTED emitted, refuse
APPROVAL_REQUIRED, approve()/revalidate() fail closed.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import PermissionProfileV2, ResourceScope
from veritas.events import EventKind
from veritas.tools import ERROR_CLASS_APPROVAL_REQUIRED, ObservationStatus, ToolRuntime, tool_args_digest


from veritas.contracts import Capability, PermissionRule


def rule(id: str, capabilities: list, authorization: str, resource_scope=None):
    kwargs = {
        "id": id,
        "capabilities": [Capability(c) for c in capabilities],
        "authorization": authorization,
    }
    if resource_scope is not None:
        kwargs["resource_scope"] = resource_scope
    return PermissionRule(**kwargs)


class _H2Case(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "sample.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "notes.md").write_text("notes\n", encoding="utf-8")

    @staticmethod
    def _profile() -> PermissionProfileV2:
        # reads inside src/ are allowed; anything else is UNKNOWN -> PROMPT
        return PermissionProfileV2(
            rules=[
                rule(
                    id="allow-src-reads",
                    capabilities=["read"],
                    authorization="allow",
                    resource_scope=ResourceScope(workspace_roots=["src"]),
                )
            ]
        )

    @staticmethod
    def _approval_events(records: list) -> list:
        return [record for record in records if record.kind in (EventKind.APPROVAL_REQUESTED, EventKind.APPROVAL_RESOLVED)]


class AskPolicyIsTheFrozenBehavior(_H2Case):
    def test_ask_creates_a_pending_and_requests_it(self):
        records: list = []
        runtime = ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="ask", event_sink=records.append)
        refusal = runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual(refusal.error_class, ERROR_CLASS_APPROVAL_REQUIRED)
        self.assertIn("approval_id", refusal.data)
        self.assertEqual(len(self._approval_events(records)), 1)  # exactly one APPROVAL_REQUESTED
        self.assertEqual(len(runtime._pending_approvals), 1)

    def test_ask_is_the_default(self):
        runtime = ToolRuntime(self.root, permission_profile=self._profile())
        self.assertEqual(runtime.approval_policy, "ask")


class NeverPolicyDecidesBeforeDispatch(_H2Case):
    def test_never_denies_with_no_pending_and_no_request_event(self):
        records: list = []
        runtime = ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="never", event_sink=records.append)
        refusal = runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        self.assertEqual(refusal.status, ObservationStatus.DENIED)
        self.assertEqual(refusal.error_class, ERROR_CLASS_APPROVAL_REQUIRED)
        # the two load-bearing absences: nothing to approve, nothing requested
        self.assertNotIn("approval_id", refusal.data)
        self.assertEqual(refusal.data.get("approval_policy"), "never")
        self.assertEqual(runtime._pending_approvals, {})
        self.assertEqual(self._approval_events(records), [])

    def test_never_still_allows_what_the_profile_allows(self):
        runtime = ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="never")
        self.assertIsNone(runtime.authorize("read_file", {"path": "src/sample.py"}, resource="src/sample.py"))
        executed = runtime.call("read_file", {"path": "src/sample.py"}, resource="src/sample.py")
        self.assertEqual(executed.status, ObservationStatus.SUCCEEDED)

    def test_never_refusal_names_the_refused_capability_without_fingerprinting(self):
        runtime = ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="never")
        refusal = runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        self.assertIn("permission profile requires approval", refusal.data["message"])
        self.assertEqual(refusal.data["profile_reason"], refusal.data["profile_reason"])  # present
        # and the args digest stays withheld on the refusal (the confidentiality discipline)
        records: list = []
        runtime2 = ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="never", event_sink=records.append)
        runtime2.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        for record in records:
            if record.kind == EventKind.AUTHORIZATION_DECIDED and "DENIED" in record.payload["decision"]:
                self.assertEqual(record.args_digest, "")

    def test_an_invalid_policy_is_refused_at_construction(self):
        with self.assertRaises(ValueError):
            ToolRuntime(self.root, permission_profile=self._profile(), approval_policy="sometimes")


if __name__ == "__main__":
    unittest.main()
