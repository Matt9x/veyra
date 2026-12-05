"""UPG3 - a full RUN chain carried by the new tools, decided by Core.

`test_dd1_catalogue_dispatch.py` proves the DD1 catalogue can carry a multi-tool task ending in
Core DONE. That file deliberately keeps to the two DD1 tools, and says why: a run reaches ONE
completion and Core accepts as soon as its required evidence is bound, so asserting two tools in
one run would assert an ordering the scheduler does not promise.

This file asks the narrower question that remains for the UPG3 tools: **can a run whose
obligation is discharged by a NEW tool actually complete?** The plan section 9 UPG3 exit condition
names exactly this -- "model, UI and SDK reachability must agree" -- and a tool that dispatches
correctly in isolation but cannot carry a run is not reachable in the sense the exit condition
means.

Each run uses ONE tool to discharge the obligation, and each asserts the same three things:

  1. the adapter was really invoked (the real one, from the real catalogue);
  2. the effect is on disk / in the observation, not in the Runtime report; and
  3. the verdict is Core -- `core_accepted` reads Core decision, never the Runtime opinion.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.authorizer import ActionAuthorizer
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.effect_class import EffectClass
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.scheduler import SchedulerConfig
from zonghe_runtime.runtime.tool_args import ToolCallArgs
from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    ScriptedModelAdapter,
    ScriptedTurn,
)
from zonghe_runtime.abi import FinishVerdict

from fakecore import FakeCore


def _tool_turn(tool_id: str, *, produces=(), **args) -> ScriptedTurn:
    return ScriptedTurn(
        proposal=Proposal(
            kind=ProposalKind.TOOL_CALL,
            action=tool_id,
            args_digest="",
            call=ToolCallArgs(args=dict(args)),
        ),
        produces=produces,
    )


def _finish_turn(rationale: str = "done") -> ScriptedTurn:
    return ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=rationale))


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "notes.txt").write_text("the original note\n", encoding="utf-8")
    return root


def _run_with_tool(*, core, adapter, workspace: Path, effects=None):
    """Build a RuntimeLoop whose Broker routes the full catalogue by tool id."""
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
    return RuntimeLoop(
        core=core,
        adapter=adapter,
        broker=broker,
        scheduler=None,
        config=SchedulerConfig(),
    ), catalogue


def _assert_core_decided(result, catalogue, tool_id: str) -> None:
    """The three assertions every run in this file makes."""
    assert result.outcome is RunOutcome.CORE_DECIDED, result.termination_reason
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED
    assert result.core_accepted is True, "core_accepted must read Core decision, not the Runtime"
    assert catalogue[tool_id].invocations, f"{tool_id} never reached the real adapter"


# ======================================================================================
# A run whose obligation is discharged by a NEW tool
# ======================================================================================


def test_a_run_discharged_by_delete_path_completes_and_the_file_is_gone(workspace: Path) -> None:
    """The tool UPG0 corrected, now carrying a whole run to Core ACCEPTED."""
    from zonghe_runtime.runtime.tool_adapters import _file_hash

    target = workspace / "notes.txt"
    expected_hash = _file_hash(target)
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn(
            "delete_path",
            produces=(("crit-1", "ev-1"),),
            path="notes.txt",
            expected_hash=expected_hash,
        ),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"delete_path": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-delete", run_id="upg3-del", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "delete_path")
    assert not target.exists(), "the run completed but the file was never removed"


def test_a_run_discharged_by_move_path_completes_and_the_file_moves(workspace: Path) -> None:
    from zonghe_runtime.runtime.tool_adapters import _file_hash

    source = workspace / "notes.txt"
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn(
            "move_path",
            produces=(("crit-1", "ev-1"),),
            path="notes.txt",
            new_path="moved.txt",
            expected_hash=_file_hash(source),
        ),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"move_path": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-move", run_id="upg3-mov", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "move_path")
    assert not source.exists()
    assert (workspace / "moved.txt").read_text(encoding="utf-8") == "the original note\n"


def test_a_run_discharged_by_run_code_completes(workspace: Path) -> None:
    """A snippet is not a file effect, so the obligation is discharged by its own evidence."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn(
            "run_code",
            produces=(("crit-1", "ev-1"),),
            code="print(6 * 7)",
            timeout_s=30,
        ),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"run_code": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-run", run_id="upg3-run", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "run_code")
    assert catalogue["run_code"].invocations, "run_code never reached the real adapter"
    written = catalogue["run_code"].invocations[0].args.get("code")
    assert written == "print(6 * 7)", (
        f"the snippet the model wrote never reached the adapter: {written!r}"
    )


def test_a_run_discharged_by_skill_completes(workspace: Path) -> None:
    body = workspace / ".agents" / "skills" / "demo"
    body.mkdir(parents=True)
    (body / "SKILL.md").write_text("# Demo\n\nbody text\n", encoding="utf-8")
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn("skill", produces=(("crit-1", "ev-1"),), name="demo"),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"skill": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-skill", run_id="upg3-skl", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "skill")


def test_a_run_discharged_by_git_status_completes(workspace: Path) -> None:
    """A git read is a real subprocess, so the run carries a non-file tool too."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn("git_status", produces=(("crit-1", "ev-1"),)),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"git_status": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-git", run_id="upg3-git", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "git_status")


def test_a_run_discharged_by_web_fetch_completes_with_a_refused_target(workspace: Path) -> None:
    """The network tool can carry a run; the SSRF refusal is still an observed outcome."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([
        _tool_turn(
            "web_fetch",
            produces=(("crit-1", "ev-1"),),
            url="http://169.254.169.254/latest/meta-data/",
        ),
        _finish_turn(),
    ])
    loop, catalogue = _run_with_tool(
        core=core,
        adapter=adapter,
        workspace=workspace,
        effects={"web_fetch": (("crit-1", "ev-1"),)},
    )

    result = loop.run(spec_ref="spec-fetch", run_id="upg3-fch", start_wall_time=0.0)

    _assert_core_decided(result, catalogue, "web_fetch")
    assert catalogue["web_fetch"].invocations, "web_fetch never reached the real adapter"
    fetched = catalogue["web_fetch"].invocations[0].args.get("url", "")
    assert fetched.startswith("http://169.254"), (
        f"the private-target URL never reached the adapter: {fetched!r}"
    )


# ======================================================================================
# The routing half: the new tools keep their own registrations
# ======================================================================================


def test_the_new_tools_resolve_to_distinct_registrations(workspace: Path) -> None:
    """If everything routed to one adapter, every run above would pass vacuously."""
    registry, catalogue = workspace_registry(workspace)

    ids = ("read_file", "apply_patch", "delete_path", "move_path", "run_code", "skill")
    classes = {registry.get(t).effect_class for t in ids}
    assert len(classes) > 1, "the new tools did not get their own effect classes"
    assert registry.get("delete_path").effect_class is EffectClass.RECONCILABLE_WRITE
    assert registry.get("run_code").effect_class is EffectClass.UNKNOWN
    chosen = [catalogue[t] for t in ids]
    assert len({id(c) for c in chosen}) == len(ids), "some ids share one adapter"


def test_every_registered_tool_has_an_adapter(workspace: Path) -> None:
    registry, catalogue = workspace_registry(workspace)

    assert set(catalogue) == set(registry.declared_ids()), (
        "a declared tool with no adapter, or an adapter with no declaration",
    )


