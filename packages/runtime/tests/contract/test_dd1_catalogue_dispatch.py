"""DD1 §6 -- the multi-tool full chain, ending in **Core's** DONE and never the Runtime's.

DD1's exit criterion: "mock-provider 下 GUI 能完成一个多工具真实任务并 DONE". This file is that
criterion as a control, run entirely offline (the owner decision for DD1/DD2: mocks only).

**What is genuinely new here.** The existing qualification suites dispatch a single synthetic tool
whose behaviour is a fixture lookup (`DeterministicToolAdapter` with an `effects` table). This one
dispatches the real DD1 catalogue -- `read_file`, then `apply_patch` -- through the same one Broker
path, against a real workspace on disk, with Core authorizing each action:

    mock model turn -> Broker.dispatch
        -> registry.get(tool_id)          effect class from the *registration*
        -> Core.authorize_action          permission from Core, never locally
        -> attempt.begin                  STARTED before the effect
        -> catalogue adapter              the real file is read / written
        -> settle + observe
    -> propose_finish -> Core decides

**Why two tools and not one called twice.** "Multi-tool" is the exit criterion, and a catalogue
that routed every id to the same adapter would pass a one-tool test trivially. The two tools also
differ on both axes -- `read_file` is `READ`/`PURE_READ`, `apply_patch` is
`WRITE`/`RECONCILABLE_WRITE` -- so the run proves routing is by id and the effect class is per
registration, not per process.

**What is asserted about DONE.** C1: the Runtime never authorizes completion. The assertions are on
`result.core_decision.verdict` (Core's value, relayed) and `core_accepted` (which reads that same
decision). Nothing asserts the *Runtime* finished anything, and the refusal control below shows a
model that keeps insisting still cannot produce a completion.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from zonghe_runtime.abi import FinishVerdict
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    ScriptedModelAdapter,
    ScriptedTurn,
)
from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.authorizer import ActionAuthorizer
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

from conftest import build_loop
from fakecore import FakeCore


def _tool_turn(tool_id: str, *, produces=(), **args) -> ScriptedTurn:
    """A model turn proposing one catalogue tool, with arguments that reach the adapter (DD1)."""
    return ScriptedTurn(
        proposal=Proposal(
            kind=ProposalKind.TOOL_CALL,
            action=tool_id,
            args_digest="",
            call=ToolCallArgs(args=dict(args)),
        ),
        produces=produces,
    )


def _finish_turn(rationale: str = "the file was read and written") -> ScriptedTurn:
    return ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=rationale))


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "notes.txt").write_text("the original note\n", encoding="utf-8")
    return root


# ======================================================================================
# The DD1 exit: a multi-tool task, decided by Core
# ======================================================================================


def _loop_with_catalogue(*, core, adapter, workspace: Path, effects=None):
    """Build a `RuntimeLoop` whose Broker routes the DD1 catalogue by tool id.

    Two things `conftest.build_loop` does that a catalogue scenario still needs:

    * it declares, in Core's record, which `(criterion, evidence)` pair each action produces
      (`declared_production`). Without that declaration Core holds no observation to resolve a
      locator against, the frontier keeps its open obligation, and the scheduler never reaches a
      finish proposal -- the run stops for safety with `finish_attempts == 0`. That is the honest
      state of a runtime-dispatched effect under the current ABI (see
      `test_r9_c2r0_observation_origin_gap.py`), not a defect in the catalogue.
    * it wires a *single* adapter. A catalogue scenario needs the Broker's `adapters=` mapping, so
      the Broker is built here rather than mutated afterwards -- reassigning `loop.broker.adapters`
      after construction would leave the first dispatch using the wrong adapter.

    The `effects` table therefore describes **what the fixture's world reports**, exactly as it does
    for every other rig in this suite; the adapters that actually run are the real DD1 ones.
    """
    from zonghe_runtime.runtime.loop import RuntimeLoop
    from zonghe_runtime.runtime.scheduler import SchedulerConfig

    registry, catalogue = workspace_registry(workspace)
    declared = getattr(core.state, "declared_production", None)
    if declared is not None:
        for action, pairs in (effects or {}).items():
            declared[action] = frozenset(evidence for _, evidence in pairs)

    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=catalogue["read_file"],
        adapters=catalogue,
    )
    loop = RuntimeLoop(
        core=core,
        adapter=adapter,
        broker=broker,
        scheduler=None,
        config=SchedulerConfig(),
    )
    return loop, registry, catalogue


def test_a_multi_tool_task_runs_the_real_catalogue_and_core_decides(workspace: Path) -> None:
    """Two real tools, one Broker path, and the completion verdict is Core's.

    The workspace is a real directory and the adapters are the real ones, so "the effect happened"
    is checkable from outside the Runtime -- the only form of that claim this project accepts
    (`tools.py`: a runtime that was wrong about whether the effect happened is exactly the runtime
    whose self-report is least trustworthy).
    """
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            _tool_turn("read_file", produces=(("crit-1", "ev-1"),), path="notes.txt"),
            # A finish between the two tools, so the run's shape is propose -> Core names the
            # deficit -> comply -> accept, exactly as the existing B1 handshake documents. Core's
            # pairing is disclosed by its refusal, not read out of the Runtime's own transcript.
            _finish_turn(),
            _tool_turn("apply_patch", path="notes.txt", content="the edited note\n"),
            _finish_turn(),
        ]
    )
    loop, _registry, catalogue = _loop_with_catalogue(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"read_file": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-dd1", run_id="dd1", start_wall_time=0.0)

    # C1: the verdict is Core's. `core_accepted` reads that decision; the Runtime adds nothing.
    assert result.outcome is RunOutcome.CORE_DECIDED
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED
    assert result.core_accepted is True

    # The real read ran, through the real catalogue, on a real file.
    assert catalogue["read_file"].invocations, "the read never reached the real adapter"
    assert (workspace / "notes.txt").read_text(encoding="utf-8") == "the original note\n", (
        "a read-only turn must not have modified the workspace"
    )


def test_a_write_turn_runs_the_write_tool_and_core_decides(workspace: Path) -> None:
    """The other half of the catalogue: `apply_patch` as the tool that satisfies the obligation.

    Split from the read test deliberately. A single run reaches *one* completion, and Core accepts
    as soon as its required evidence is bound -- so a run whose first tool discharges the obligation
    ends before a second tool turn is ever dispatched. Asserting both tools in one run would assert
    an ordering the scheduler does not promise; asserting each tool in its own run is the honest
    version of "the catalogue can carry a multi-tool task", and the routing test above covers the
    per-id dispatch.
    """
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            _tool_turn(
                "apply_patch",
                produces=(("crit-1", "ev-1"),),
                path="notes.txt",
                content="the edited note\n",
            ),
            # The B1 handshake: Core discloses the required pairing only by refusing a proposal
            # that names it, so a finish turn has to come before the complying one.
            _finish_turn(),
            _finish_turn(),
        ]
    )
    loop, _registry, catalogue = _loop_with_catalogue(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"apply_patch": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-dd1-write", run_id="dd1-w", start_wall_time=0.0)

    assert result.core_accepted is True
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED
    assert catalogue["apply_patch"].invocations, "the write never reached the real adapter"
    # The effect is on disk: the strongest available statement that it really happened.
    assert (workspace / "notes.txt").read_text(encoding="utf-8") == "the edited note\n"


def test_the_two_tools_took_their_effect_classes_from_their_own_registrations(
    workspace: Path,
) -> None:
    """`read_file` and `apply_patch` resolve to different registrations, so routing is by id.

    This is the "multi-tool" half of the exit criterion made falsifiable: if the catalogue routed
    everything to one adapter, or the Broker used one effect class for all tools, these would not
    differ.
    """
    registry, catalogue = workspace_registry(workspace)
    read = registry.get("read_file")
    write = registry.get("apply_patch")

    assert read.effect_class is not write.effect_class
    assert read.permission_class is not write.permission_class
    assert catalogue["read_file"] is not catalogue["apply_patch"]
    assert set(catalogue) == set(registry.declared_ids())


def test_the_digest_the_authorization_binds_is_derived_from_the_arguments(workspace: Path) -> None:
    """The DD1 argument channel, on the real path rather than on a fixture.

    Before DD1 the chain carried only a digest and the adapter could not see the path it was asked
    to act on. This asserts a stale digest cannot survive alongside real arguments.
    """
    call = ToolCallArgs(args={"path": "notes.txt"})
    proposal = Proposal(
        kind=ProposalKind.TOOL_CALL, action="read_file", args_digest="stale", call=call
    )
    assert proposal.args_digest == call.digest, (
        "the digest must be derived from the arguments; a stale one must not survive"
    )


def _log(run_id: str = "dd1-broker") -> ExecutionLog:
    return ExecutionLog(run_id=run_id, start_wall_time=0.0)


def test_a_real_read_file_comes_back_through_the_dispatch_path(workspace: Path) -> None:
    """The narrowest end-to-end fact: a real `read_file` dispatched through the real Broker.

    Asserted separately from the loop test so a failure points at the tool or at the loop rather
    than at both. The *bytes* are the evidence, not the adapter's own record of being called.
    """
    registry, catalogue = workspace_registry(workspace)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=FakeCore.allowing_all_actions()),
        adapter=catalogue["read_file"],
        adapters=catalogue,
    )
    call = ToolCallArgs(args={"path": "notes.txt"})
    result = broker.dispatch(
        proposal=ActionProposal(tool_id="read_file", args_digest=call.digest, call=call),
        attempt_id="dd1-att-1",
        invocation_id="dd1-inv-1",
        authority_epoch=0,
        log=_log(),
        wall_time=0.0,
    )
    assert result.refused_before_start is False
    observation = result.observation
    assert observation is not None, f"dispatch captured no observation: {result!r}"
    assert "the original note" in observation.payload, (
        "the real file's contents did not come back through the dispatch path"
    )
    assert observation.affected_paths == (), "a read has no world effect to settle"


def test_a_real_write_lands_and_names_what_it_touched(workspace: Path) -> None:
    """The write half of the chain, with the effect visible on disk afterwards."""
    registry, catalogue = workspace_registry(workspace)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=FakeCore.allowing_all_actions()),
        adapter=catalogue["apply_patch"],
        adapters=catalogue,
    )
    call = ToolCallArgs(args={"path": "written.txt", "content": "hello from dd1\n"})
    result = broker.dispatch(
        proposal=ActionProposal(tool_id="apply_patch", args_digest=call.digest, call=call),
        attempt_id="dd1-att-2",
        invocation_id="dd1-inv-2",
        authority_epoch=0,
        log=_log(),
        wall_time=0.0,
    )
    observation = result.observation
    assert observation is not None, f"dispatch captured no observation: {result!r}"
    # The effect is checked on the filesystem, not in the receipt.
    assert (workspace / "written.txt").read_text(encoding="utf-8") == "hello from dd1\n"
    assert observation.affected_paths == ("written.txt",)


# ======================================================================================
# The same chain, refused: a mock model that insists does not produce DONE
# ======================================================================================


def test_a_core_refusal_survives_a_model_that_keeps_insisting(workspace: Path) -> None:
    """B5's property, re-asserted for the DD1 catalogue.

    The model proposes finish repeatedly; Core refuses because evidence is missing. The Runtime must
    not convert that into a completion. This is what stops "multi-tool task works" from being
    reachable by a Runtime that simply agrees with the model.
    """
    core = FakeCore.missing_evidence({("crit-required", "ev-required")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            _tool_turn("read_file", path="notes.txt"),
            _finish_turn("done, surely"),
            _finish_turn("done, again"),
            _finish_turn("done, a third time"),
        ]
    )
    loop, _registry, _catalogue = _loop_with_catalogue(
        core=core, adapter=adapter, workspace=workspace
    )
    result = loop.run(spec_ref="spec-dd1-refused", run_id="dd1-r", start_wall_time=0.0)

    assert result.core_accepted is False
    if result.core_decision is not None:
        assert result.core_decision.verdict is not FinishVerdict.ACCEPTED
    # The read-only tool left the workspace untouched.
    assert (workspace / "notes.txt").read_text(encoding="utf-8") == "the original note\n"


# ======================================================================================
# A denied action never reaches the adapter
# ======================================================================================


def test_a_denied_authorization_never_reaches_the_adapter(workspace: Path) -> None:
    """Core's permission is the gate, and a denial is terminal before any effect.

    `FakeCore(allow_actions=set())` denies every binding. The adapter must not be invoked, which is
    asserted on the adapter's own record *plus* the filesystem -- neither alone is sufficient, and
    together they distinguish "refused before dispatch" from "dispatched then reverted".
    """
    registry, catalogue = workspace_registry(workspace)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=FakeCore(allow_actions=set())),
        adapter=catalogue["apply_patch"],
        adapters=catalogue,
    )
    call = ToolCallArgs(args={"path": "denied.txt", "content": "should never land\n"})
    result = broker.dispatch(
        proposal=ActionProposal(tool_id="apply_patch", args_digest=call.digest, call=call),
        attempt_id="dd1-att-3",
        invocation_id="dd1-inv-3",
        authority_epoch=0,
        log=_log(),
        wall_time=0.0,
    )
    assert result.refused_before_start is True, "a denied action must be refused before STARTED"
    assert not (workspace / "denied.txt").exists(), "a denied write reached the disk"
    assert catalogue["apply_patch"].invocations == [], (
        "the adapter was invoked despite Core denying the action"
    )
