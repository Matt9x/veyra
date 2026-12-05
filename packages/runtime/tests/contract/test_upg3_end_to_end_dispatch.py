"""UPG3 - the new tools dispatched through the REAL Broker, not merely constructed.

Every previous round verified the new tools at the adapter level: given an invocation, this is
what the adapter returns. That is necessary and not sufficient. The plan section 10.2 layer 3 asks
for **real Core/Runtime** evidence, and a tool that is declared, classified and constructible but
never actually dispatched is the "dead module" shape the UPG8 report measured: complete, tested,
and unreachable.

So these tests drive the same path `test_dd1_catalogue_dispatch.py` drives:

    mock model turn -> Broker.dispatch
        -> registry.get(tool_id)     effect class from the REGISTRATION
        -> Core.authorize_action     permission from Core, never locally
        -> attempt.begin             STARTED before the effect
        -> the real adapter          the real file / process
        -> settle + observe

What each test proves is narrow and stated: the dispatch REACHES the adapter, the effect is visible
from OUTSIDE the Runtime (on disk, not in the Runtime report about itself), and the effect class
the Broker bound is the one the manifest declares.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.authorizer import ActionAuthorizer
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.effect_class import EffectClass
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.tool_args import ToolCallArgs, args_digest_of
from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

from fakecore import FakeCore


def _dispatch(workspace: Path, tool_id: str, args: dict, log: ExecutionLog | None = None):
    """One real dispatch of `tool_id` through the real Broker over the real catalogue.

    `permit_every_binding=True` because this file is about the DISPATCH reaching the adapter, not
    about Core permission policy -- the binding rules have their own controls. Core still
    authorizes: a refusal would surface as `refused_before_start`.
    """
    registry, catalogue = workspace_registry(workspace)
    core = FakeCore.accepting_after(set(), permit_every_binding=True)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=catalogue["read_file"],
        adapters=catalogue,
    )
    journal = log if log is not None else ExecutionLog(run_id="upg3-e2e", start_wall_time=0.0)
    return broker.dispatch(
        proposal=ActionProposal(
            tool_id=tool_id,
            args_digest=args_digest_of(args),
            rationale="UPG3 end-to-end dispatch",
            # DD1: the Broker copies THIS into the ToolInvocation it hands the adapter, so a
            # proposal without a call reaches the adapter with NO arguments at all -- which
            # is exactly what this file first did, and the adapters correctly refused.
            call=ToolCallArgs(args=dict(args)),
        ),
        attempt_id="upg3-1",
        invocation_id="upg3-inv-1",
        authority_epoch=0,
        log=journal,
        wall_time=0.0,
    )


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    (root / "notes.txt").write_text("the original note\n", encoding="utf-8")
    return root


# ======================================================================================
# The dispatch reaches the adapter, and the effect is visible from outside
# ======================================================================================


def test_read_file_dispatches_and_returns_the_real_bytes(workspace: Path) -> None:
    result = _dispatch(workspace, "read_file", {"path": "notes.txt"})

    assert not result.refused_before_start, result.refusal_reason
    assert result.observation is not None
    assert "the original note" in result.observation.payload


def test_the_effect_class_comes_from_the_registration(workspace: Path) -> None:
    """Routing is by id and the class is per registration, not per process."""
    result = _dispatch(workspace, "read_file", {"path": "notes.txt"})

    assert result.attempt.effect_class is EffectClass.PURE_READ


def test_apply_patch_dispatches_and_the_FILE_CHANGES(workspace: Path) -> None:
    """The effect is checked on disk, not from the Runtime report about itself."""
    result = _dispatch(
        workspace, "apply_patch", {"path": "notes.txt", "content": "rewritten by the broker\n"}
    )

    assert not result.refused_before_start, result.refusal_reason
    assert result.attempt.effect_class is EffectClass.RECONCILABLE_WRITE
    assert (workspace / "notes.txt").read_text(encoding="utf-8") == "rewritten by the broker\n"


def test_delete_path_dispatches_and_the_file_is_gone(workspace: Path) -> None:
    """UPG0 corrected this tool classification; this proves it now executes."""
    from zonghe_runtime.runtime.tool_adapters import _file_hash

    target = workspace / "notes.txt"
    result = _dispatch(
        workspace, "delete_path", {"path": "notes.txt", "expected_hash": _file_hash(target)}
    )

    assert not result.refused_before_start, result.refusal_reason
    assert result.attempt.effect_class is EffectClass.RECONCILABLE_WRITE
    assert not target.exists(), "the dispatched delete did not remove the file"


def test_move_path_dispatches_and_the_file_moves(workspace: Path) -> None:
    from zonghe_runtime.runtime.tool_adapters import _file_hash

    source = workspace / "notes.txt"
    result = _dispatch(
        workspace,
        "move_path",
        {"path": "notes.txt", "new_path": "moved.txt", "expected_hash": _file_hash(source)},
    )

    assert not result.refused_before_start, result.refusal_reason
    assert not source.exists()
    assert (workspace / "moved.txt").read_text(encoding="utf-8") == "the original note\n"


def test_run_code_dispatches_and_returns_stdout(workspace: Path) -> None:
    """The snippet really ran: its output is in the observation, not a canned reply."""
    result = _dispatch(workspace, "run_code", {"code": "print(2 + 2)", "timeout_s": 30})

    assert not result.refused_before_start, result.refusal_reason
    assert result.observation is not None
    assert "4" in result.observation.payload
    assert "run_code:exit(0)" in result.observation.effect_receipt


def test_web_fetch_dispatches_and_refuses_a_private_target(workspace: Path) -> None:
    """The SSRF boundary holds on the real dispatch path, not only in the unit test."""
    result = _dispatch(
        workspace, "web_fetch", {"url": "http://169.254.169.254/latest/meta-data/"}
    )

    assert not result.refused_before_start
    assert result.observation is not None
    assert "private" in result.observation.payload
    assert result.observation.effect_receipt == ""


def test_skill_dispatches_and_loads_the_body(workspace: Path) -> None:
    body = workspace / ".agents" / "skills" / "demo"
    body.mkdir(parents=True)
    (body / "SKILL.md").write_text("# Demo\n\nbody text\n", encoding="utf-8")

    result = _dispatch(workspace, "skill", {"name": "demo"})

    assert not result.refused_before_start, result.refusal_reason
    assert result.observation is not None
    assert "body text" in result.observation.payload


def test_git_status_dispatches_and_reports_a_failure_not_an_empty_tree(workspace: Path) -> None:
    """An unconfigured workspace is a FAILURE, not a clean tree."""
    result = _dispatch(workspace, "git_status", {})

    assert not result.refused_before_start, result.refusal_reason
    assert result.observation is not None
    assert result.observation.payload, "git_status returned an empty payload"


# ======================================================================================
# Refusals happen BEFORE the effect, through the same path
# ======================================================================================


def test_an_undeclared_tool_never_reaches_an_adapter(workspace: Path) -> None:
    result = _dispatch(workspace, "no_such_tool", {})

    assert result.refused_before_start
    assert result.attempt.effect_class is EffectClass.UNKNOWN
    assert result.observation is None


def test_a_stale_hash_refuses_and_the_file_SURVIVES(workspace: Path) -> None:
    """The guard checked from disk: a refused delete must leave the file alone."""
    result = _dispatch(
        workspace, "delete_path", {"path": "notes.txt", "expected_hash": "deadbeefdeadbeef"}
    )

    assert result.observation is not None
    assert result.observation.effect_receipt == ""
    assert (workspace / "notes.txt").exists(), "a refused delete removed the file anyway"


def test_a_path_outside_the_workspace_is_refused_at_the_adapter(workspace: Path) -> None:
    result = _dispatch(workspace, "read_file", {"path": "../outside.txt"})

    assert result.observation is not None
    assert result.observation.effect_receipt == ""


def test_delegate_subagent_dispatches_and_is_DENIED_without_a_bridge(workspace: Path) -> None:
    """Unconfigured is DENIED, not unsafe -- and that holds on the real dispatch path."""
    result = _dispatch(workspace, "delegate_subagent", {"brief": {"objective": "read it"}})

    assert not result.refused_before_start
    assert result.observation is not None
    assert "not configured" in result.observation.payload


def test_delegate_subagent_refuses_a_brief_naming_its_own_authority(workspace: Path) -> None:
    result = _dispatch(
        workspace, "delegate_subagent", {"brief": {"objective": "x", "profile": "full"}}
    )

    assert result.observation is not None
    assert "must not carry" in result.observation.payload


def test_the_whole_dispatch_is_recorded_in_the_log(workspace: Path) -> None:
    """A dispatch that left no durable record would not be the one audited path."""
    log = ExecutionLog(run_id="upg3-e2e", start_wall_time=0.0)
    _dispatch(workspace, "read_file", {"path": "notes.txt"}, log=log)

    assert len(log) > 0, "the dispatch wrote nothing to the durable log"
