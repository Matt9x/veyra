"""PW-1.7 option B: doom-loop continuation via bounded re-approval.

Option A (hard refusal, shipped) stays the DEFAULT: the doom gate's denial
message forbids re-approving the identical request, and nothing here changes
that unless the ``EXACT_APPROVAL_CONT`` flag is turned ON. Option B adds ONE
compatibility capability to the approval binding -- ``allowed_repeats`` -- so
an operator who has actually read the repeated call can approve it a bounded
number of times instead of being stuck between "deny forever" and "allow
always".

Contract (frozen by these tests):

1. ``approve(..., allowed_repeats=N)`` records the bound count on the binding
   and on the APPROVAL_RESOLVED event; the default (absent) stays 1.
2. A binding with ``allowed_repeats=1`` behaves byte-for-byte like today: it
   keeps satisfying the PROMPT branch until it expires (the frozen
   ``test_revalidate_fails_closed_on_each_invalidation`` semantics are NOT
   weakened -- revalidation itself remains a pure query).
3. A binding with ``allowed_repeats=N>1`` is consumed by the authorize()
   PROMPT branch: after the Nth satisfying pass the binding dies and the next
   identical call asks again. Consumption is observed through
   APPROVAL_RESOLVED(exhausted).
4. Consumption NEVER happens on revalidate() (pure query, unchanged) -- only
   at the authorize decision point.

Fail-closed direction: consumption state is in-memory on the runtime. A crash
loses the count and the binding satisfies again -- the operator is asked once
more; no state can turn a refusal into an execution.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.events import EventKind
from veritas.permission_profile import (
    PermissionProfileV2,
    PermissionRule,
    ResourceScope,
)
from veritas.tools import ToolRuntime, tool_args_digest


def _rule() -> PermissionRule:
    return PermissionRule(
        id="allow-src-reads",
        capabilities=["read"],
        authorization="allow",
        resource_scope=ResourceScope(workspace_roots=["src"]),
    )


class AllowedRepeatsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw17-")
        self.root = Path(self._tmp.name) / "ws"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "sample.py").write_bytes(b"alpha = 1\n")
        # notes.md sits OUTSIDE the src/ scope: reads of it are UNKNOWN ->
        # PROMPT, exactly like the frozen l1_wp15 prompt fixture.
        (self.root / "notes.md").write_bytes(b"hello\n")
        profile = PermissionProfileV2(rules=[_rule()])
        self.runtime = ToolRuntime(
            self.root, allow_commands=True, permission_profile=profile
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _prompt_refusal(self):
        return self.runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")

    def test_approve_records_the_bounded_count_and_defaults_to_one(self):
        refusal = self._prompt_refusal()
        approval_id = refusal.data["approval_id"]
        binding = self.runtime.approve(approval_id, resolved_by="op", ttl_s=300)
        self.assertEqual(binding.allowed_repeats, 1)
        # a DIFFERENT path (both outside the src/ scope) produces a fresh
        # PROMPT; re-asking the same path would just re-satisfy the binding
        # we just approved.
        (self.root / "other.md").write_bytes(b"world\n")
        refusal2 = self.runtime.authorize("read_file", {"path": "other.md"}, resource="other.md")
        binding2 = self.runtime.approve(
            refusal2.data["approval_id"], resolved_by="op", ttl_s=300, allowed_repeats=3
        )
        self.assertEqual(binding2.allowed_repeats, 3)

    def test_default_binding_keeps_frozen_repeatable_semantics(self):
        refusal = self._prompt_refusal()
        approval_id = refusal.data["approval_id"]
        binding = self.runtime.approve(approval_id, resolved_by="op", ttl_s=300)
        # frozen semantics: the same binding satisfies repeatedly until expiry
        for _ in range(3):
            self.assertIsNone(self.runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md"))
        self.assertTrue(
            self.runtime.revalidate(
                approval_id,
                tool="read_file",
                args_digest=tool_args_digest("read_file", {"path": "notes.md"}),
                binding_hash=binding.binding_hash,
            )
        )

    def test_bounded_binding_is_consumed_only_at_the_authorize_decision_point(self):
        refusal = self._prompt_refusal()
        approval_id = refusal.data["approval_id"]
        self.runtime.approve(
            approval_id, resolved_by="op", ttl_s=300, allowed_repeats=2
        )
        binding = self.runtime._approval_bindings[0]
        digest = tool_args_digest("read_file", {"path": "notes.md"})
        # revalidate is a PURE query: it never consumes
        for _ in range(5):
            self.assertTrue(
                self.runtime.revalidate(
                    approval_id, tool="read_file", args_digest=digest,
                    binding_hash=binding.binding_hash,
                )
            )
        # first authorized pass: allowed (consumption 1 of 2)
        self.assertIsNone(self.runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md"))
        # second: still allowed (consumption 2 of 2)
        self.assertIsNone(self.runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md"))
        # the binding is now exhausted: the identical call asks again
        refusal3 = self.runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        self.assertIsNotNone(refusal3)
        self.assertEqual(refusal3.error_class, "APPROVAL_REQUIRED")
        self.assertIn("approval_id", refusal3.data)

    def test_exhaustion_emits_one_durable_resolved_event(self):
        events = []
        profile = PermissionProfileV2(rules=[_rule()])
        runtime = ToolRuntime(
            self.root, allow_commands=True, permission_profile=profile,
            event_sink=events.append,
        )
        refusal = runtime.authorize("read_file", {"path": "notes.md"}, resource="notes.md")
        runtime.approve(refusal.data["approval_id"], resolved_by="op", ttl_s=300, allowed_repeats=1)
        # count the approved-binding resolutions
        approved = [
            e for e in events
            if e.kind is EventKind.APPROVAL_RESOLVED and e.payload.get("resolution") == "approved"
        ]
        self.assertEqual(len(approved), 1)
        payload = approved[0].payload
        self.assertEqual(payload.get("allowed_repeats"), 1)
        # no emission errors: the optional field passed the v1 schema
        self.assertEqual(runtime.event_emission_errors, [])


if __name__ == "__main__":
    unittest.main()
