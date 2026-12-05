"""R9 C2-R2A (RUNTIME-A) — the durable settlement input.

The crash window §13 names is: world effect happened -> before Core settlement
succeeded -> process dies. After restart the Runtime must possess, **durably**, what a
re-issued settlement needs — without repeating the effect. Three properties prove it:

1. the SETTLED entry carries the result digest and the effect receipt on the typed
   `AttemptRef` (chain-covered, not prose);
2. historical rows without the new fields read back unchanged (additive, not a rewrite);
3. the adapter's settlement facts — the workspace-relative affected path — are derived
   from the real write, omitted rather than mangled when the path lies outside the
   settlement workspace root.
"""

from __future__ import annotations

import pathlib

from zonghe_runtime.runtime import ActionIdentity, ActionProposal
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.log import AttemptRef, ExecutionLog
from zonghe_runtime.runtime.tools import (
    FileWriteAdapter,
    ToolInvocation,
    ToolRegistry,
    ToolRegistration,
)

from fakecore import FakeCore


def _write_broker(tmp_path: pathlib.Path, *, workspace_root: pathlib.Path):
    binding = ActionIdentity(attempt_id="x", tool_id="file_write", args_digest="a").body_digest()
    core = FakeCore(authority_epoch=0, allow_actions={binding})
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.effect_class import EffectClass, PermissionClass

    adapter = FileWriteAdapter(
        path=workspace_root / "effect.txt",
        content_template="body",
        workspace_root=workspace_root,
    )
    workspace_root.mkdir(parents=True, exist_ok=True)
    broker = Broker(
        registry=ToolRegistry(
            (ToolRegistration(tool_id="file_write", effect_class=EffectClass.RECONCILABLE_WRITE,
                              permission_class=PermissionClass.WRITE),)
        ),
        authorizer=ActionAuthorizer(core=core),
        adapter=adapter,
    )
    return broker, adapter


def test_settled_entry_carries_the_settlement_material_durably(tmp_path):
    """The durable SETTLED ref holds the result digest and receipt — the exact material
    a post-crash settlement replay needs, inside the digest-chained entry."""
    broker, _adapter = _write_broker(tmp_path, workspace_root=tmp_path / "workspace")
    log = ExecutionLog(run_id="run", start_wall_time=0.0)
    result = broker.dispatch(
        proposal=ActionProposal(tool_id="file_write", args_digest="a"),
        attempt_id="run:att-1", invocation_id="run:inv-1", authority_epoch=0,
        log=log, wall_time=1.0, attempt_number=1,
    )
    assert result.observation is not None
    settled = [chained.entry for chained in log.entries
               if chained.entry.attempt is not None
               and chained.entry.attempt.phase in ("SETTLED_KNOWN", "SETTLED_UNKNOWN",
                                                   "OBSERVED_KNOWN", "OBSERVED_UNKNOWN")]
    assert settled, "no durable SETTLED entry"
    ref = settled[-1].attempt
    assert ref.effect_receipt == result.observation.effect_receipt
    assert ref.payload_digest == result.observation.payload_digest
    # The receipt is derived from the real write, so it cannot be empty for one that happened.
    assert ref.effect_receipt.startswith("file-write:effect.txt:")


def test_historical_refs_without_the_new_fields_read_back_unchanged():
    """A row written before the settlement-durability change has no outcome fields; it
    must read back exactly as before, with the fields empty — not defaulted to junk."""
    historical = {
        "attempt_id": "run:att-1", "invocation_id": "run:inv-1", "tool_id": "file_write",
        "effect_class": "RECONCILABLE_WRITE", "args_digest": "a", "phase": "SETTLED",
        "attempt_number": 1,
    }
    ref = AttemptRef.from_payload(historical)
    assert ref.attempt_id == "run:att-1"
    assert ref.phase == "SETTLED"
    assert ref.payload_digest == "" and ref.effect_receipt == ""
    # Round-tripping the historical shape keeps it historical: no new keys demanded.
    assert AttemptRef.from_payload(ref.to_payload()) == ref


def test_adapter_reports_workspace_relative_affected_paths(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    inside = workspace / "effect.txt"
    adapter = FileWriteAdapter(path=inside, content_template="body", workspace_root=workspace)
    outcome = adapter.invoke(
        ToolInvocation(attempt_id="a", tool_id="file_write", args_digest="d")
    )
    assert outcome.affected_paths == ("effect.txt",)

    outside = tmp_path / "elsewhere" / "effect.txt"
    outside.parent.mkdir(parents=True)
    outside_adapter = FileWriteAdapter(
        path=outside, content_template="body", workspace_root=workspace
    )
    outcome = outside_adapter.invoke(
        ToolInvocation(attempt_id="a", tool_id="file_write", args_digest="d")
    )
    # A path outside the settlement workspace is not a portable settlement fact: omitted,
    # never mangled into something Core might mis-verify.
    assert outcome.affected_paths == ()
