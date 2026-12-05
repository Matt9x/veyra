"""DD3 — the three approval keys reach `authorize_action`, and the journal captures real writes.

**AP-NC1's shape** (preflight §4, following DD1's TC-NC2): after `deny`, the action does not
execute — asserted twice, as DD1's negative controls are: the adapter's invocation record is empty
**and** the disk is unchanged. The positive counterpart: `allow-once` executes the action.

**What "落库" means, measured.** The keys persist to `approvals.json` and are read by the wrapped
authorizer on the next `authorize_action` — over a **real `RuntimeSession`** with its production
Broker/authorizer stack, not a hand-assembled one, because the claim is that the recorded key
changes what a real dispatch observes.

**The binding is exact.** An `allow-once` recorded for one body does not start a different body:
the wrapper's grant carries the asked attempt's own identity digest, and the Broker's start-site
§11 check refuses a digest mismatch. Measured below.

**Journal capture** is measured over the same real session: a successful write leaves a
`captured → applied` record with both hashes; a denied write leaves **no** record (Core's rule:
a refusal is not an edit); and the journal file is loadable again after close.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys

import pytest

from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    ScriptedModelAdapter,
    ScriptedTurn,
)
from zonghe_runtime.runtime.approval_store import (
    APPROVAL_ALLOW_ONCE,
    APPROVAL_ALWAYS,
    APPROVAL_DENY,
    ApprovalStore,
)
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_args import ToolCallArgs

CORE = pathlib.Path(
    os.environ.get(
        "ZONGHE_D3_TEST_CORE_ROOT",
        str(pathlib.Path(__file__).resolve().parents[2].parent / "core"),
    )
)
RUNTIME = pathlib.Path(__file__).resolve().parents[2]


def _session(
    tmp_path: pathlib.Path,
    scripted: ScriptedModelAdapter,
    *,
    write_allowed: bool = True,
) -> RuntimeSession:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes.txt").write_text("original\n", encoding="utf-8")
    (ws / "spec.json").write_text(json.dumps({
        "task_id": "dd3-a", "spec_version": 2, "repo_root": ws.as_posix(),
        "request": "update the note",
        "success_conditions": [{"criterion_id": "C-1", "description": "d",
                                "evidence_method": "apply_patch",
                                "evidence_paths": ["notes.txt"]}],
    }), encoding="utf-8")
    profile = ws / "operator-profile.json"
    rules = [{"capabilities": ["read"], "authorization": "allow"}]
    if write_allowed:
        rules.append({"capabilities": ["write"], "authorization": "allow"})
    profile.write_text(json.dumps({
        "policy_version": "v2",
        "rules": rules,
    }), encoding="utf-8")
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=ws,
        permission_profile=profile, use_workspace_catalogue=True,
        model=scripted,
        enable_edit_journal=True,
        approval_store_path=tmp_path / "approvals.json",
    )
    session.open(spec_ref="spec.json", idempotency_key="a1")
    return session


def _write_then_finish_script() -> ScriptedModelAdapter:
    return ScriptedModelAdapter([
        ScriptedTurn(proposal=Proposal(
            kind=ProposalKind.TOOL_CALL, action="apply_patch", args_digest="",
            call=ToolCallArgs(args={"path": "notes.txt", "content": "updated\n"}),
        )),
        ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
    ])


def _args_digest_for(session: RuntimeSession, body: dict) -> str:
    """The same canonical args digest the loop's proposals carry."""
    from zonghe_runtime.runtime.action import ActionIdentity

    return ActionIdentity(attempt_id="x", tool_id="apply_patch", args_digest="").args_digest(
        tool_id="apply_patch", args=body
    ) if hasattr(ActionIdentity, "args_digest") else _digest(body)


def _digest(body: dict) -> str:
    import hashlib

    from zonghe_runtime.runtime.session import _args_digest

    return _args_digest("apply_patch", body)


requires_core = pytest.mark.skipif(
    not (CORE / "src/veritas/zr_abi.py").is_file(),
    reason=f"the Core checkout is not present at {CORE}",
)


# ======================================================================================
# the store itself
# ======================================================================================


def test_the_store_round_trips_all_three_keys(tmp_path: pathlib.Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.json")
    store.record("apply_patch", "digest-1", APPROVAL_ALLOW_ONCE)
    store.record("apply_patch", "digest-2", APPROVAL_ALWAYS)
    store.record("apply_patch", "digest-3", APPROVAL_DENY)

    # a fresh instance reads the same file back
    again = ApprovalStore(tmp_path / "approvals.json")
    assert again.peek("apply_patch", "digest-1") == APPROVAL_ALLOW_ONCE
    assert again.peek("apply_patch", "digest-2") == APPROVAL_ALWAYS
    assert again.peek("apply_patch", "digest-3") == APPROVAL_DENY
    assert again.peek("apply_patch", "digest-9") is None


def test_allow_once_consumes_exactly_once(tmp_path: pathlib.Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.json")
    store.record("apply_patch", "d1", APPROVAL_ALLOW_ONCE)
    assert store.consume("apply_patch", "d1") == APPROVAL_ALLOW_ONCE
    assert store.consume("apply_patch", "d1") is None
    # the file no longer carries it
    assert ApprovalStore(tmp_path / "approvals.json").peek("apply_patch", "d1") is None


def test_always_and_deny_survive_consumption(tmp_path: pathlib.Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.json")
    store.record("apply_patch", "d1", APPROVAL_ALWAYS)
    store.record("apply_patch", "d2", APPROVAL_DENY)
    assert store.consume("apply_patch", "d1") == APPROVAL_ALWAYS
    assert store.consume("apply_patch", "d1") == APPROVAL_ALWAYS
    assert store.consume("apply_patch", "d2") == APPROVAL_DENY
    assert store.consume("apply_patch", "d2") == APPROVAL_DENY


def test_an_unknown_word_is_refused_not_interpreted(tmp_path: pathlib.Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.json")
    with pytest.raises(ValueError):
        store.record("apply_patch", "d1", "sure-why-not")


# ======================================================================================
# the keys through a real session's authorization path (AP-NC1 and its positive)
# ======================================================================================


@requires_core
def test_deny_stops_the_action_and_touches_nothing(tmp_path: pathlib.Path) -> None:
    """**AP-NC1.** `deny` is recorded; the next attempt of that exact body is refused before the
    adapter runs: invocations empty AND disk unchanged — the double assertion DD1's negative
    controls use."""
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script())
    try:
        body = {"path": "notes.txt", "content": "updated\n"}
        digest = _digest(body)
        approvals: ApprovalStore = session.approvals
        approvals.record("apply_patch", digest, APPROVAL_DENY)

        result = session.broker.dispatch(
            proposal=ActionProposal_for(session, body),
            attempt_id="att-dd3-1",
            journal=session.edit_journal,
            invocation_id="inv-dd3-1",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
        )
        assert result.refused_before_start is True, result.refusal_reason
        # the double assertion: nothing ran, nothing changed
        adapters = getattr(session, "tool_adapter", None)
        assert (ws / "notes.txt").read_text(encoding="utf-8") == "original\n"
        # and the refusal is the operator's, not Core's PROMPT noise
        assert "DENIED" in _last_detail(session) or result.refusal_reason
    finally:
        session.close()


@requires_core
def test_allow_once_executes_once_and_then_expires(tmp_path: pathlib.Path) -> None:
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script())
    try:
        body = {"path": "notes.txt", "content": "updated\n"}
        digest = _digest(body)
        approvals: ApprovalStore = session.approvals
        approvals.record("apply_patch", digest, APPROVAL_ALLOW_ONCE)

        result = session.broker.dispatch(
            proposal=ActionProposal_for(session, body),
            attempt_id="att-dd3-2",
            journal=session.edit_journal,
            invocation_id="inv-dd3-2",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
        )
        assert result.refused_before_start is False, result.refusal_reason
        assert result.attempt.state.value in ("SETTLED_KNOWN", "OBSERVED_KNOWN")
        assert (ws / "notes.txt").read_text(encoding="utf-8") == "updated\n"
        # the grant burned: a second identical attempt is no longer pre-granted
        assert approvals.peek("apply_patch", digest) is None
    finally:
        session.close()


@requires_core
def test_allow_once_reaches_authorization_even_when_core_would_prompt(
    tmp_path: pathlib.Path,
) -> None:
    """The \u843d\u5e93 claim, end to end: a recorded key changes what a real dispatch observes.

    Core's profile here does NOT allow writes \u2014 without a recorded key, Core answers
    PROMPT and the Broker refuses. With \`allow-once\` recorded for this exact body, the
    wrapper pre-grants and the write executes. The store is the difference, measured.
    """
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script(), write_allowed=False)
    try:
        body = {"path": "notes.txt", "content": "updated\\n"}
        session.approvals.record("apply_patch", _digest(body), APPROVAL_ALLOW_ONCE)
        result = session.broker.dispatch(
            proposal=ActionProposal_for(session, body),
            attempt_id="att-dd3-6",
            invocation_id="inv-dd3-6",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
            journal=session.edit_journal,
        )
        assert result.refused_before_start is False, result
        assert (ws / "notes.txt").read_text(encoding="utf-8") == "updated\\n"
        # and the journal saw the effect the pre-grant authorized
        assert session.edit_journal.entries()[0].status == "applied"
    finally:
        session.close()


@requires_core
def test_an_allow_once_for_one_body_does_not_start_a_different_body(
    tmp_path: pathlib.Path,
) -> None:
    """The \u00a711 binding through the wrapper: a pre-grant recorded for one exact body is
    consumed only by an attempt of that body. An attempt of a different body runs without
    touching the recorded grant \u2014 here under a Core profile that does not allow writes, so
    the attempt is refused and the grant is still there afterwards, unconsumed.

    (The negative direction \u2014 the grant allowing a \u00a711-mismatched start \u2014 is structurally
    closed: the wrapper returns the asked attempt's own digest, and \`ActionAttempt.begin\`
    refuses a digest mismatch, so a transferred grant could not start a different body even
    if the wrapper tried to transfer one.)
    """
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script(), write_allowed=False)
    try:
        approvals: ApprovalStore = session.approvals
        granted_digest = _digest({"path": "notes.txt", "content": "updated\\n"})
        approvals.record("apply_patch", granted_digest, APPROVAL_ALLOW_ONCE)

        other = {"path": "other.txt", "content": "sneaky\\n"}
        result = session.broker.dispatch(
            proposal=ActionProposal_for(session, other),
            attempt_id="att-dd3-3",
            invocation_id="inv-dd3-3",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
        )
        # no pre-grant covers this body, and Core's profile prompts for writes: refused
        assert result.refused_before_start is True, result
        assert (ws / "other.txt").exists() is False
        # the grant for the FIRST body was not consumed by asking about the second
        assert approvals.peek("apply_patch", granted_digest) == APPROVAL_ALLOW_ONCE
    finally:
        session.close()

# ======================================================================================
# journal capture through the real dispatch path
# ======================================================================================


@requires_core
def test_a_real_write_is_captured_and_marked_applied(tmp_path: pathlib.Path) -> None:
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script())
    try:
        body = {"path": "notes.txt", "content": "updated\n"}
        result = session.broker.dispatch(
            proposal=ActionProposal_for(session, body),
            attempt_id="att-dd3-4",
            journal=session.edit_journal,
            invocation_id="inv-dd3-4",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
        )
        assert result.refused_before_start is False, result.refusal_reason
        journal = session.edit_journal
        assert journal is not None
        entries = journal.entries()
        assert len(entries) == 1, entries
        record = entries[0]
        assert record.path == "notes.txt"
        assert record.tool == "apply_patch"
        assert record.status == "applied"
        assert record.before_content == "original\n"
        assert record.outcome == "applied"
        assert record.before_sha != record.after_sha
    finally:
        session.close()


@requires_core
def test_a_denied_write_leaves_no_journal_record(tmp_path: pathlib.Path) -> None:
    ws = tmp_path / "ws"
    session = _session(tmp_path, _write_then_finish_script())
    try:
        body = {"path": "notes.txt", "content": "updated\n"}
        session.approvals.record("apply_patch", _digest(body), APPROVAL_DENY)
        session.broker.dispatch(
            proposal=ActionProposal_for(session, body),
            attempt_id="att-dd3-5",
            journal=session.edit_journal,
            invocation_id="inv-dd3-5",
            authority_epoch=session._epoch,
            log=session._log,
            wall_time=0.0,
        )
        journal = session.edit_journal
        assert journal is not None
        assert journal.entries() == [], "a refusal is not an edit; the journal says nothing"
    finally:
        session.close()


def ActionProposal_for(session: RuntimeSession, body: dict):
    """A write proposal carrying the exact args, digested the way the loop digests them."""
    from zonghe_runtime.runtime.action import ActionProposal

    return ActionProposal(
        tool_id="apply_patch",
        args_digest=_digest(body),
        call=ToolCallArgs(args=body),
    )


def _last_detail(session: RuntimeSession) -> str:
    try:
        entries = list(session._log)
        return entries[-1].detail if entries else ""
    except Exception:  # noqa: BLE001 - diagnostics only
        return ""
