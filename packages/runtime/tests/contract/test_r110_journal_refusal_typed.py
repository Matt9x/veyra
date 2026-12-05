"""R110 — journal refusals are typed and never escape the dispatch boundary.

Two diagnosed defects (Core ``docs/upgrade/G01-G22-R80-82-G10-EDIT-CHAIN-DIAGNOSIS-2026-11-21.md``
§1, offline-reproduced 6/6 by ``r82_offline_journal_repro.py``):

  ① ``NativeEditJournalRefused(ValueError)`` carried no ``.code`` attribute — the refusal code
    existed only inside the exception message, so the owner-thread fallback
    (``desktop/backend.py`` ``getattr(exc, "code", "BACKEND_UNAVAILABLE")``) masked a typed
    journal refusal as ``BACKEND_UNAVAILABLE`` and the task terminated UNKNOWN.

  ② ``Broker.dispatch``'s DD3 pre-capture (``journal.capture_before(...)``) runs **after**
    STARTED and before the effect; its ``NativeEditJournalRefused`` escaped the Broker and
    killed the owner thread (journal→broker→loop→session→facade→backend). The Broker's own
    dispatch contract says *"Every branch returns a `DispatchResult`; none raises for a
    refusal"* — this capture site was the one violation.

The fix follows the product's one existing post-STARTED exception semantic (``_invoke``'s §14
mapping): the refusal is recorded in the log with its typed code, the attempt settles UNKNOWN
(the attempt lifecycle deliberately has no STARTED→DENIED edge), and the run stops with a named
termination reason — BLOCKED at the surface — instead of crashing. The DD3 refusal keeps Core's
rule the dispatch comment already pins ("a refusal is not an edit"): the adapter is never
invoked, and the declared write target is byte-untouched on disk.

Every test here is offline: no model provider, no real Core peer.
"""

from __future__ import annotations

import pathlib

import pytest

from zonghe_runtime.runtime import (
    LifecycleState,
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
)
from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.authorizer import ActionAuthorizer
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.log import Actor, ExecutionLog
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.native_edit_journal import (
    NativeEditJournal,
    NativeEditJournalRefused,
)
from zonghe_runtime.runtime.native_paths import NativePathPolicy
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

from fakecore import FakeCore

BIG_FILE_BYTES = 656_000  # the R73 frozen fixture's size (~2.5x the 256 KiB preimage limit)
LIMIT = 256 * 1024


# ======================================================================================
# fixtures
# ======================================================================================


@pytest.fixture()
def big_workspace(tmp_path: pathlib.Path) -> pathlib.Path:
    """A real workspace holding one file over the journal's preimage limit and one within it."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "big.txt").write_bytes(b"a" * BIG_FILE_BYTES)
    (ws / "small.txt").write_text("small original\n", encoding="utf-8")
    return ws


def _policy_for(ws: pathlib.Path):
    """The same real policy shape the R82 offline repro used (default 256 KiB preimage limit)."""
    return lambda: NativePathPolicy(workspace_root=ws, read_scopes=(".",), write_scopes=(".",))


def _native_journal(tmp_path: pathlib.Path, ws: pathlib.Path) -> NativeEditJournal:
    return NativeEditJournal(
        tmp_path / "journal" / "native-edit-journal.json",
        policy=_policy_for(ws),
        task_id="r110-task",
        run_id="r110-run",
    )


def _dispatch_log() -> ExecutionLog:
    return ExecutionLog(run_id="r110-run", start_wall_time=0.0)


def _apply_patch_proposal(path: str, content: str = "patched\n") -> ActionProposal:
    return ActionProposal(
        tool_id="apply_patch",
        args_digest="",
        call=ToolCallArgs(args={"path": path, "content": content}),
    )


class _RefusingJournal:
    """A journal double whose capture refuses with the diagnosed typed code (test ②'s trigger)."""

    def __init__(self, code: str = "EDIT_PREIMAGE_BYTE_LIMIT") -> None:
        self.code = code
        self.calls: list[tuple[object, list[str], str]] = []

    def capture_before(self, workspace_root, paths, tool) -> None:
        self.calls.append((workspace_root, list(paths), tool))
        raise NativeEditJournalRefused(self.code)


def _broker_with_catalogue(core, ws: pathlib.Path):
    """Build the Broker over ONE catalogue instance; returns (broker, catalogue) so the
    test reads the same adapter instances the Broker routes to."""
    registry, catalogue = workspace_registry(ws)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=catalogue["read_file"],
        adapters=catalogue,
        workspace_root=ws,
    )
    return broker, catalogue


# ======================================================================================
# ① the typed code attribute
# ======================================================================================


def test_journal_refusal_carries_its_code_as_an_attribute() -> None:
    """The code must be machine-readable, not only embedded in the message string.

    RED (pre-fix): ``NativeEditJournalRefused`` is a bare ``ValueError``, so ``.code`` raises
    ``AttributeError`` and ``desktop/backend.py``'s ``getattr(exc, "code", "BACKEND_UNAVAILABLE")``
    falls into the generic bucket — the diagnosed masking mechanism.
    """
    exc = NativeEditJournalRefused("EDIT_PREIMAGE_BYTE_LIMIT")
    assert exc.code == "EDIT_PREIMAGE_BYTE_LIMIT"
    # The message still carries the code: existing raise sites stay one-positional-argument
    # and every consumer that reads the message keeps seeing the typed code.
    assert "EDIT_PREIMAGE_BYTE_LIMIT" in str(exc)


def test_a_code_only_refusal_reads_back_identically_through_str() -> None:
    """The zero-detail form (every existing raise site) keeps message == code."""
    exc = NativeEditJournalRefused("JOURNAL_INVOCATION_INVALID")
    assert str(exc) == "JOURNAL_INVOCATION_INVALID"
    assert exc.code == "JOURNAL_INVOCATION_INVALID"


def test_the_real_capture_refusal_exposes_the_same_code(big_workspace, tmp_path) -> None:
    """The real preimage-limit raise site produces the typed code as an attribute."""
    ws = big_workspace
    journal = _native_journal(tmp_path, ws)
    with pytest.raises(NativeEditJournalRefused) as excinfo:
        journal.capture_before(ws, ["big.txt"], "apply_patch", invocation_id="r110:v2:0")
    assert excinfo.value.code == "EDIT_PREIMAGE_BYTE_LIMIT"


# ======================================================================================
# ② the dispatch-boundary conversion (fake journal)
# ======================================================================================


def test_dispatch_converts_a_journal_refusal_instead_of_escaping(tmp_path) -> None:
    """A capture refusal after STARTED must come back as a settled DispatchResult, not raise.

    The attempt lifecycle deliberately has no STARTED→DENIED edge, so the product's one honest
    post-STARTED exception semantic is ``_invoke``'s §14 mapping: settle UNKNOWN, carry the
    typed code in the observation, and record it in the log. The adapter is never invoked and
    ``refused_before_start`` stays False (the attempt DID start — that flag means "never became
    real", and claiming it for a STARTED attempt would lie about the durable STARTED record).
    """
    ws = tmp_path / "ws-fake"
    ws.mkdir()
    (ws / "target.txt").write_text("original\n", encoding="utf-8")
    core = FakeCore.allowing_all_actions()
    broker, catalogue = _broker_with_catalogue(core, ws)
    journal = _RefusingJournal("EDIT_PREIMAGE_BYTE_LIMIT")
    log = _dispatch_log()

    dispatch = broker.dispatch(
        proposal=_apply_patch_proposal("target.txt"),
        attempt_id="r110-run:att-1",
        invocation_id="r110:v2:fake:0",
        authority_epoch=0,
        log=log,
        wall_time=0.0,
        journal=journal,
    )

    # The refusal reached the caller as a typed result, not as an exception.
    assert journal.calls, "the DD3 capture never ran — the scenario is empty"
    assert dispatch.refused_before_start is False
    # The lifecycle machine's honest exit for a STARTED attempt: UNKNOWN, never DENIED.
    assert dispatch.attempt.state in {LifecycleState.SETTLED_UNKNOWN, LifecycleState.OBSERVED_UNKNOWN}
    # The typed journal code is visible in the attempt's observation record.
    assert dispatch.observation is not None
    assert "EDIT_PREIMAGE_BYTE_LIMIT" in str(dispatch.observation.payload)
    # Core's rule the dispatch comment pins: a refusal is not an edit — the effect never ran.
    assert catalogue["apply_patch"].invocations == []
    assert (ws / "target.txt").read_text(encoding="utf-8") == "original\n"
    # The refusal is durably named in the run log with its typed code.
    details = " | ".join(chained.entry.detail for chained in log.entries)
    assert "EDIT_PREIMAGE_BYTE_LIMIT" in details


def test_dispatch_unknown_settlement_is_not_recorded_as_applied(tmp_path) -> None:
    """A journal-refused attempt must not reach the journal's applied bookkeeping."""
    ws = tmp_path / "ws-fake-2"
    ws.mkdir()
    (ws / "target.txt").write_text("original\n", encoding="utf-8")
    core = FakeCore.allowing_all_actions()
    broker, catalogue = _broker_with_catalogue(core, ws)
    journal = _RefusingJournal("EDIT_PREIMAGE_BYTE_LIMIT")
    dispatch = broker.dispatch(
        proposal=_apply_patch_proposal("target.txt"),
        attempt_id="r110-run:att-2",
        invocation_id="r110:v2:fake:1",
        authority_epoch=0,
        log=_dispatch_log(),
        wall_time=0.0,
        journal=journal,
    )
    assert dispatch.observation is not None
    assert not dispatch.known, "an UNKNOWN settlement is not a known outcome"


# ======================================================================================
# ② the real path (R82 technique): real policy + real journal + over-limit file
# ======================================================================================


def test_real_preimage_limit_refusal_never_escapes_dispatch(big_workspace, tmp_path) -> None:
    """The exact R80/R81 failure, at the dispatch boundary: no escape, code visible, no effect."""
    ws = big_workspace
    core = FakeCore.allowing_all_actions()
    broker, catalogue = _broker_with_catalogue(core, ws)
    journal = _native_journal(tmp_path, ws)
    log = _dispatch_log()

    dispatch = broker.dispatch(
        proposal=_apply_patch_proposal("big.txt"),
        attempt_id="r110-run:att-3",
        invocation_id="r110:v2:real:0",
        authority_epoch=0,
        log=log,
        wall_time=0.0,
        journal=journal,
    )

    assert dispatch.refused_before_start is False
    assert dispatch.attempt.state in {LifecycleState.SETTLED_UNKNOWN, LifecycleState.OBSERVED_UNKNOWN}
    assert dispatch.observation is not None
    assert dispatch.observation.payload == "EDIT_PREIMAGE_BYTE_LIMIT"
    # The strongest available statement that no effect happened: the over-limit file's bytes.
    assert (ws / "big.txt").read_bytes() == b"a" * BIG_FILE_BYTES
    assert catalogue["apply_patch"].invocations == []


def test_boundary_control_small_file_still_dispatches_normally(big_workspace, tmp_path) -> None:
    """The conversion must not refuse files the journal can capture — the within-limit write runs."""
    ws = big_workspace
    core = FakeCore.allowing_all_actions()
    broker, catalogue = _broker_with_catalogue(core, ws)
    journal = _native_journal(tmp_path, ws)
    log = _dispatch_log()

    dispatch = broker.dispatch(
        proposal=_apply_patch_proposal("small.txt", content="small edited\n"),
        attempt_id="r110-run:att-4",
        invocation_id="r110:v2:real:1",
        authority_epoch=0,
        log=log,
        wall_time=0.0,
        journal=journal,
    )

    assert dispatch.known, "a within-limit write settles KNOWN"
    assert dispatch.observation is not None
    assert dispatch.observation.verdict.value == "SUCCEEDED"
    assert catalogue["apply_patch"].invocations, "the write never reached the real adapter"
    assert (ws / "small.txt").read_text(encoding="utf-8") == "small edited\n"
    # The journal holds the capture record for the file the write touched.
    view = journal.change_view()
    assert view["available"] is True
    assert any(item["path"] == "small.txt" for item in view["items"])


# ======================================================================================
# ② loop level: the run survives, stops with a named reason, the owner thread never dies
# ======================================================================================


def _loop_with_journal(core, adapter, ws: pathlib.Path, journal):
    registry, catalogue = workspace_registry(ws)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=catalogue["read_file"],
        adapters=catalogue,
        workspace_root=ws,
    )
    return (
        RuntimeLoop(
            core=core,
            adapter=adapter,
            broker=broker,
            scheduler=None,
            config=SchedulerConfig(),
            edit_journal=journal,
        ),
        catalogue,
    )


class _BudgetCapableCore(FakeCore):
    """The v2 loop's 0.5 budget-owner shape (`MODEL_V2_REQUIRES_CORE_0_5_BUDGET_OWNER`),
    satisfied by the rig: reservations are accepted, usage settles as known."""

    protocol = "ZR-ABI/0.5"

    def prepare_tool_budget(self, *args, **kw) -> None:
        return None

    def settle_tool_usage(self, invocation_id, actual=None, source=""):
        from zonghe_runtime.runtime.real_core_client_v05 import UsageSettlementResult

        return UsageSettlementResult(reservation_id="r110-res", actual=actual,
                                     outcome_certainty="known", released=False, overrun=False)


def _fake_v2_adapter(actions):
    """The wp05 rig's v2 shape: one complete batch proposing the given tool calls."""
    from types import SimpleNamespace

    from zonghe_runtime.runtime.model_turns import (
        ModelAction,
        ModelTurnResult,
        ModelUsage,
        TurnTermination,
    )

    recorded: list[tuple[str, str, str]] = []

    class _FakeV2:
        contract_version = 2

        def name(self):
            return "fake-v2-r110"

        def bind_tools(self, *args, **kwargs):
            pass

        def next_turn(self, turn_input):
            if actions:
                call_id, tool_id, args = actions.pop(0)
                action = ModelAction(call_id, tool_id, dict(args), "digest", "binding")
                return ModelTurnResult("t1", "chat_completions", TurnTermination.ACTIONS, "",
                                       (action,), ModelUsage(total_tokens=10))
            return ModelTurnResult("t2", "chat_completions", TurnTermination.RESPONSE_ENDED,
                                   "done", (), ModelUsage(total_tokens=10))

        def validate_action(self, action, allow_shape_feedback=False):
            return SimpleNamespace(ok=True, error=None, argument=None, detail=None)

        def record_tool_result(self, action, text, artifact_id=""):
            recorded.append((action.call_id, text, artifact_id))

        def restore_history(self, entries):
            pass

    return _FakeV2(), recorded


def test_loop_run_survives_journal_refusal_and_stops_with_named_reason(big_workspace, tmp_path) -> None:
    """End to end over the v2 loop (the product path): no exception escapes ``run``; the stop
    is the named UNKNOWN_ACTION_REQUIRES_REVIEW; the file is byte-untouched.

    Core requires the write's evidence pair, so the run actually schedules the apply_patch
    action instead of finishing before any dispatch. This is the exact escape the R80/R81
    windows died from — pre-fix, ``run`` raised ``NativeEditJournalRefused`` out of this same
    call (see RED-loop-test-console.log).
    """
    ws = big_workspace
    core = _BudgetCapableCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    declared = getattr(core.state, "declared_production", None)
    if declared is not None:
        declared["apply_patch"] = frozenset({"ev-1"})
    adapter, recorded = _fake_v2_adapter(
        [("c1", "apply_patch", {"path": "big.txt", "content": "nope\n"})]
    )
    journal = _native_journal(tmp_path, ws)
    loop, catalogue = _loop_with_journal(core, adapter, ws, journal)
    loop.broker.budget_core = core
    log = ExecutionLog(run_id="r110-loop", start_wall_time=0.0)

    result = loop.run_opened(
        spec_ref="spec-r110", run_id="r110-loop", log=log, authority_epoch=0, start_wall_time=0.0
    )

    # The owner-thread killer is gone: the run returned a RunResult, not an exception.
    assert result.outcome is RunOutcome.STOPPED_FOR_SAFETY
    # A named, processable termination reason — the BLOCKED surface semantics
    # (desktop/backend.py maps STOPPED_FOR_SAFETY to BLOCKED with this reason).
    assert result.termination_reason == "UNKNOWN_ACTION_REQUIRES_REVIEW"
    # The typed journal code is in the durable run log.
    details = " | ".join(chained.entry.detail for chained in log.entries)
    assert "EDIT_PREIMAGE_BYTE_LIMIT" in details
    # No fabricated tool result was fed back to the model.
    assert recorded == []
    # And the world is untouched: a refusal is not an edit.
    assert (ws / "big.txt").read_bytes() == b"a" * BIG_FILE_BYTES
    assert catalogue["apply_patch"].invocations == []


def test_the_broker_refusal_entry_is_a_typed_runtime_log_record(tmp_path) -> None:
    """The conversion leaves an ACTION_PROPOSED record naming the code (durably inspectable)."""
    ws = tmp_path / "ws-log"
    ws.mkdir()
    (ws / "target.txt").write_text("original\n", encoding="utf-8")
    core = FakeCore.allowing_all_actions()
    broker, catalogue = _broker_with_catalogue(core, ws)
    journal = _RefusingJournal("EDIT_PREIMAGE_BYTE_LIMIT")
    log = _dispatch_log()
    broker.dispatch(
        proposal=_apply_patch_proposal("target.txt"),
        attempt_id="r110-run:att-5",
        invocation_id="r110:v2:fake:2",
        authority_epoch=0,
        log=log,
        wall_time=0.0,
        journal=journal,
    )
    refused = [
        chained.entry
        for chained in log.entries
        if chained.entry.kind is RuntimeEventKind.ACTION_PROPOSED
        and "EDIT_PREIMAGE_BYTE_LIMIT" in chained.entry.detail
    ]
    assert refused, "the typed refusal was not recorded as a runtime log entry"
    assert refused[0].actor is Actor.RUNTIME
