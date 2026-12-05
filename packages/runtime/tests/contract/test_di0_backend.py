"""DI0 — the integrated Desktop's backend contract, over the REAL Core peer.

These are the scenarios a human UAT would exercise, run automatically and offline. They are the
D-E2E suite's backend half: the Qt shell renders what the facade returns, so proving the facade
against a real peer proves the substance of D-E2E-1..D-E2E-7 without needing a display.

**Why the assertions are shaped the way they are.** Each one names the property a wrong
implementation would violate, rather than checking that a call returned. "The effect ran" is
not evidence; "the effect ran EXACTLY ONCE and Core derived a locator for it" is.
"""

from __future__ import annotations

import json
import os
import pathlib
import sqlite3

import pytest

from zonghe_runtime.desktop import IntegratedDesktopFacade, completion_of
from zonghe_runtime.desktop.status import CompletionVerdict

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"

SPEC = {
    "task_id": "T-DI0", "spec_version": 1, "repo_root": None,
    "request": "create hello.txt containing exactly: zonghe uat ok",
    "success_conditions": [{
        "criterion_id": "C-1",
        "description": "hello.txt exists in the workspace with the requested content",
        "evidence_method": "read_file",
        "evidence_paths": ["hello.txt"],
    }],
}


@pytest.fixture()
def uat(tmp_path, monkeypatch):
    """A disposable workspace, a canonical spec, an operator profile, a private run home."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    (meta / "spec.json").write_text(
        json.dumps(dict(SPEC, repo_root=str(workspace))), encoding="utf-8")
    profile = tmp_path / "operator-profile.json"
    profile.write_text(
        json.dumps({"policy_version": "v2",
                    "rules": [{"capabilities": ["write"], "authorization": "allow"}]}),
        encoding="utf-8")
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "run-home"))
    facade = IntegratedDesktopFacade(
        core_root=CORE_ROOT, runtime_root=REPO_ROOT, default_meta_root=meta,
        permission_profile=profile,
    )
    facade.choose_workspace(workspace)
    yield facade, workspace, meta
    facade.stop()


# ======================================================================================
# D-E2E-1 / D-E2E-2 — startup and task load
# ======================================================================================


def test_startup_uses_the_real_core_client_and_reports_its_build(uat):
    """**D-E2E-1.** The Desktop's Core is a real subprocess peer, and it says which build."""
    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    view = facade.view()
    assert view.identity.core_client == "RealCoreClient", view.identity.core_client
    assert view.identity.core_connected is True
    assert view.identity.protocol == "ZR-ABI/0.4"
    assert view.identity.schema_digest == "f18a2cbff3a71b3b"
    # The build identity is readable and product-branded (§11/§21).
    assert "综核 Zonghe" in view.identity.lines()[0]
    assert view.identity.core_head and view.identity.runtime_head


def test_the_canonical_task_spec_loads_and_authority_comes_from_core(uat):
    """**D-E2E-2.** The spec is the existing canonical one; the authority is Core's."""
    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    status = facade.view().status
    assert status is not None
    assert status.run_id == "T-DI0:di0"
    assert status.core_reachable is True
    # The authority revision is read from Core, not remembered.
    assert status.authority_revision != "", "no authority revision was read"
    assert facade.refresh_epoch() >= 0


# ======================================================================================
# D-E2E-3 — the real effect, exactly once
# ======================================================================================


def test_the_real_effect_executes_exactly_once_and_core_settles_it(uat):
    """**D-E2E-3.** The file is written once, and Core derives the locator for it.

    Two claims, and both matter: the *effect* happened once in the world, and the *observation*
    is Core's. A run where the UI wrote the file itself would satisfy the first and fail the
    second — which is the distinction the integrated architecture exists to keep.
    """
    facade, workspace, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    target = workspace / "hello.txt"
    assert not target.is_file(), "the effect happened before it was requested"

    assert facade.run_effect() is None, "the effect reported a failure"
    assert target.is_file(), "no effect landed"
    assert target.read_text(encoding="utf-8").strip() == "zonghe uat ok"

    # Core recorded exactly one Observation, from what IT verified in ITS workspace.
    store = meta / "T-DI0" / "state.sqlite3"
    con = sqlite3.connect(store)
    observations = con.execute(
        "SELECT COUNT(*) FROM events WHERE event_type='OBSERVATION'").fetchone()[0]
    con.close()
    assert observations == 1, f"Core holds {observations} Observations, expected 1"


def test_rerunning_the_effect_does_not_duplicate_its_observable_content(uat):
    """The effect is idempotent in observable content; a second dispatch is not a second file."""
    facade, workspace, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    assert facade.run_effect() is None
    first = (workspace / "hello.txt").read_text(encoding="utf-8")
    assert facade.run_effect() is None
    second = (workspace / "hello.txt").read_text(encoding="utf-8")
    assert first == second, "a re-run changed the observable effect"
    assert second.strip() == "zonghe uat ok"


# ======================================================================================
# D-E2E-4 — completion is Core's
# ======================================================================================


def test_the_ui_is_not_complete_until_core_is(uat):
    """**D-E2E-4.** The wire can reach PASS and the UI must still not say complete."""
    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    assert facade.run_effect() is None
    view = facade.view()
    assert view.status.core_phase != "DONE", (
        "the wire must not be able to produce DONE — see the sole-finisher controls"
    )
    assert not view.completion.is_complete
    assert view.completion.verdict is not CompletionVerdict.COMPLETE


def test_propose_finish_can_reach_core_and_still_leave_the_run_short_of_done(uat):
    """The sharpest completion claim available over the wire still is not completion.

    R9 measured that the ZR-ABI peer has no `finish()` call at all. This asserts the *UI* reads
    that honestly: after the strongest available proposal the Desktop still reports a
    non-terminal verdict unless Core's phase says DONE.

    The claim is built from the **locator Core itself derived** at settlement — not from
    `admitted_evidence`, which is Core's record of what a *verification* admitted and is
    therefore empty until a verification has happened. Using the derived locator is what makes
    this the strongest honest proposal rather than a guess.
    """
    from zonghe_runtime.abi import ProposeFinishRequest

    facade, workspace, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    session = facade._session
    result = session.run_hello_effect()
    settlement = result.get("core_settlement") or {}
    assert settlement.get("state") == "SETTLED", settlement
    locators = list(settlement.get("locators") or ())
    assert locators, "Core derived no locator, so there is nothing to propose against"

    decision = session.core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", locators[0]),)),
        authority_epoch=session.authority_epoch,
    )
    # Whatever Core answered, it did not transition the run: the peer cannot.
    view = facade.view()
    assert view.status.core_phase != "DONE"
    assert not view.completion.is_complete, (
        f"verdict={view.completion.verdict.value} after Core answered "
        f"{getattr(decision, 'verdict', decision)}"
    )
    assert (workspace / "hello.txt").is_file()


def test_a_model_claiming_done_never_completes_the_ui(uat):
    """§12's named failure shape, asserted at the facade a UI actually reads."""
    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    honest = facade.view(model_said_done=False)
    lied = facade.view(model_said_done=True)
    assert not honest.completion.is_complete
    assert not lied.completion.is_complete
    assert "model message said 'done'" in lied.completion.basis
    assert "model message said 'done'" not in honest.completion.basis


# ======================================================================================
# D-E2E-5 — restart and recovery
# ======================================================================================


def test_a_restart_recovers_the_same_run_and_does_not_duplicate_the_effect(uat):
    """**D-E2E-5.** Close and reopen: same run, Core truth re-read, one effect.

    The second session is built from scratch — new facade, new Core peer process — so anything
    that survived did so through Core's store and the Runtime's durable log, not through this
    process's memory. That is what makes it a recovery test rather than a cache test.
    """
    facade, workspace, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    run_id = facade.view().run_id
    assert facade.run_effect() is None
    first = (workspace / "hello.txt").read_text(encoding="utf-8")
    facade.stop()

    profile = meta.parent / "operator-profile.json"
    second = IntegratedDesktopFacade(
        core_root=CORE_ROOT, runtime_root=REPO_ROOT, default_meta_root=meta,
        permission_profile=profile,
    )
    second.choose_workspace(workspace)
    try:
        assert second.start(spec_ref="spec.json", idempotency_key="di0") is None
        view = second.view()
        assert view.run_id == run_id, "the restart bound a DIFFERENT run"
        assert view.status.core_reachable is True
        # The effect did not happen again.
        assert (workspace / "hello.txt").read_text(encoding="utf-8") == first
        # And recovery ran, because the durable log already existed.
        assert second._session.recovery is not None
        assert second._session.recovery.authority_epoch >= 0
    finally:
        second.stop()


# ======================================================================================
# D-E2E-6 / D-E2E-7 — errors and diagnostics
# ======================================================================================


def test_recovery_keeps_the_effect_on_the_run_that_was_opened(uat):
    """**The bootstrap-rebind defect.** After `recover()`, the effect must still land on the
    run the session opened.

    `_bootstrap_epoch` used to call `open_run(idempotency_key=run_id)`. Core derives
    `run_id = f"{task_id}:{key}"`, so that minted a NEW run — `T:desktop` produced
    `T:T:desktop` — and because the run binding is per-connection, every later settlement
    landed on the spurious run instead. It went unnoticed because the spurious run is
    internally consistent, so "no duplicate effect" and "same locator" both still held; which
    run the observation landed on was never asserted.

    The assertion is therefore about ATTRIBUTION, not about whether an effect happened.
    """
    facade, workspace, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="desktop") is None
    intended = facade.view().run_id
    assert intended == "T-DI0:desktop", intended

    # Recovery runs on open, and again explicitly here: the bootstrap must not rebind.
    facade._session.recover()
    assert facade.run_effect() is None
    assert (workspace / "hello.txt").is_file()

    store = meta / "T-DI0" / "state.sqlite3"
    con = sqlite3.connect(store)
    runs = [r[0] for r in con.execute("SELECT run_id FROM runs ORDER BY run_id")]
    holders = [
        r[0] for r in con.execute(
            "SELECT DISTINCT run_id FROM events WHERE event_type='OBSERVATION'")
    ]
    con.close()
    assert runs == ["T-DI0:desktop"], f"recovery created extra runs: {runs}"
    assert holders == ["T-DI0:desktop"], (
        f"the observation landed on {holders}, not {intended!r}: the recovery bootstrap "
        "rebound the peer to a different run"
    )


def test_a_self_referential_idempotency_key_is_refused_before_core_creates_a_run(uat):
    """A key equal to the task id would make a doubled run id: refused, with nothing created.

    Refused BEFORE `open_run`, because Core creates the run as a side effect of admitting it.
    A guard placed afterwards still leaves a `RUN_CREATED` row for a run nothing will drive —
    measured, and it is what makes "which run was mine?" a question the operator must ask.
    """
    facade, _ws, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="desktop") is None
    facade.stop()

    # A fresh session, so a refusal cannot be satisfied by the run already open.
    fresh = IntegratedDesktopFacade(core_root=CORE_ROOT, runtime_root=REPO_ROOT,
                                    default_meta_root=meta)
    fresh.choose_workspace(_ws)
    failure = fresh.start(spec_ref="spec.json", idempotency_key="T-DI0")
    assert failure is not None, "a self-referential key was accepted"
    assert "repeats the task id" in failure.technical, failure.technical
    assert not fresh.running, "no session may be composed for a refused key"
    fresh.stop()

    # And the operator's own key still works afterwards.
    again = IntegratedDesktopFacade(core_root=CORE_ROOT, runtime_root=REPO_ROOT,
                                    default_meta_root=meta)
    again.choose_workspace(_ws)
    try:
        assert again.start(spec_ref="spec.json", idempotency_key="desktop") is None
        assert again.view().run_id == "T-DI0:desktop"
    finally:
        again.stop()


def test_a_missing_workspace_produces_an_actionable_failure_not_a_traceback(uat):
    """**D-E2E-6.** The three registers a human needs: summary, action, technical."""
    facade, _ws, _meta = uat
    fresh = IntegratedDesktopFacade(core_root=CORE_ROOT, runtime_root=REPO_ROOT)
    failure = fresh.start()
    assert failure is not None, "starting with no workspace was allowed"
    assert failure.code == "WORKSPACE_NOT_SELECTED"
    assert failure.summary and failure.action
    message = failure.message()
    assert "Traceback" not in message and 'File "' not in message
    assert "What to do:" in message


def test_an_unsafe_workspace_is_refused_before_a_real_effect_can_happen(uat, tmp_path):
    """§15: the refusal is at the composition root, so no path to an effect bypasses it."""
    facade = IntegratedDesktopFacade(core_root=CORE_ROOT, runtime_root=REPO_ROOT)
    choice = facade.choose_workspace(REPO_ROOT)
    assert not choice.safe
    failure = facade.start()
    assert failure is not None
    assert failure.code in ("WORKSPACE_UNSAFE", "WORKSPACE_NOT_SELECTED")
    # No session was ever created, so no effect is reachable.
    assert not facade.running


def test_the_diagnostics_bundle_carries_build_identity_and_no_secret(uat, monkeypatch,
                                                                    tmp_path):
    """**D-E2E-7.** The bundle is useful and cannot leak.

    The secret is planted into three provider-shaped variables *and* the bundle is inspected on
    disk, because a redaction property that only holds in memory is not the property an operator
    relies on when they attach a file to a message.
    """
    secret = "sk-ARCHIVEFIXTUREARCHIVEFIXTUREARCHIVEF5914"
    monkeypatch.setenv("OPENAI_API_KEY", secret)
    monkeypatch.setenv("DEEPSEEK_API_KEY", secret)
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)

    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    assert facade.run_effect() is None
    out = facade.export_diagnostics(tmp_path / "bundle.json")

    text = out.read_text(encoding="utf-8")
    assert secret not in text, "the support bundle leaked a planted credential"
    document = json.loads(text)
    assert document["build"]["schema_digest"] == "f18a2cbff3a71b3b"
    assert document["build"]["core_client"] == "RealCoreClient"
    assert document["redaction"]["policy"] == "allow-list"
    assert document["selection"]["run_id"] == "T-DI0:di0"
    # The allow-list is the mechanism, so assert the mechanism too.
    assert set(document["environment_allowlisted"]) <= {"ZONGHE_RUN_HOME", "VERITAS_RUN_HOME"}


def test_export_diagnostics_uses_the_existing_rh0_implementation(uat):
    """§19 forbids a second redaction implementation: two redactors means one is stale."""
    import zonghe_runtime.desktop.facade as facade_module
    import zonghe_runtime.runtime.diagnostics as diagnostics

    source = pathlib.Path(facade_module.__file__).read_text(encoding="utf-8")
    assert "build_support_bundle" in source
    assert "write_support_bundle" in source
    assert "ALLOWED_ENV_KEYS" not in source, "the facade must not restate the allow-list"
    assert diagnostics.ALLOWED_ENV_KEYS == ("ZONGHE_RUN_HOME", "VERITAS_RUN_HOME")


# ======================================================================================
# §33 — process lifetime
# ======================================================================================


def test_stopping_the_desktop_reaps_the_core_peer(uat):
    """§33: on normal exit the Core peer terminates and no orphan child remains."""
    facade, _ws, _meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    pid = facade._session.core._proc.pid
    assert pid > 0
    assert facade.stop() == 0
    assert not facade.running
    import subprocess
    listed = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True,
                            text=True, encoding="utf-8", errors="replace")
    assert str(pid) not in (listed.stdout or ""), f"peer {pid} outlived the Desktop"
    assert facade.stop() == 0, "stop() must be idempotent"


def test_the_effect_is_refused_when_no_run_is_active(uat):
    """A refused dispatch must not be reported as a success (the blank-window failure)."""
    facade, workspace, _meta = uat
    failure = facade.run_effect()
    assert failure is not None
    assert failure.code == "NOT_STARTED"
    assert not (workspace / "hello.txt").is_file(), "an effect happened with no run"


# ======================================================================================
# completion_of — the pure invariant, exercised directly
# ======================================================================================


@pytest.mark.parametrize("phase", ["CREATED", "RUNNING", "VERIFYING", "PAUSED", "BLOCKED",
                                   "", "UNKNOWN"])
def test_only_core_done_is_complete(phase):
    verdict = completion_of(core_phase=phase, verification_status="PASS",
                            admitted_evidence=("C-1::ev",))
    assert not verdict.is_complete
    assert verdict.verdict is not CompletionVerdict.COMPLETE


def test_a_repeated_effect_changes_nothing_in_the_world(uat):
    """**DI-N7's control.** A second press must not become a second, different world effect.

    What is guarded, and what is not. The registered residual RH0-R1 (accepted for V1) is that
    repeated dispatches append repeated Observation ROWS in Core's store; that count is asserted
    below so the residual stays pinned and visible rather than wished away. The property DI0 §16
    needs is stronger and different: the world and Core's reading of it must not move. So this
    asserts the things a duplicate effect would break --

    * the workspace still holds exactly one file, and it is still hello.txt;
    * its bytes are still the exact requested content, not a second write of something else;
    * Core derived the SAME locator both times, i.e. it verified the same object;
    * no second run was created.

    Comparing the file to itself would pass while Core's locator moved; counting rows would fail for
    the accepted residual instead of the real defect. Both mistakes are avoided on purpose.
    """
    facade, workspace, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    store = meta / "T-DI0" / "state.sqlite3"

    def fact(sql: str):
        con = sqlite3.connect(store)
        try:
            return con.execute(sql).fetchall()
        finally:
            con.close()

    assert facade.run_effect() is None
    first_files = sorted(p.name for p in workspace.iterdir())
    first_text = (workspace / "hello.txt").read_text(encoding="utf-8")
    last_locator = "SELECT payload_json FROM events WHERE event_type='OBSERVATION' " \
                   "ORDER BY sequence DESC LIMIT 1"
    first_locator = fact(last_locator)
    assert first_files == ["hello.txt"], first_files

    assert facade.run_effect() is None, "the second press reported a failure"
    again_files = sorted(p.name for p in workspace.iterdir())
    assert again_files == first_files, f"a retry added files: {again_files}"
    assert (workspace / "hello.txt").read_text(encoding="utf-8") == first_text, (
        "a retry changed the observable world effect")
    assert fact(last_locator) == first_locator, (
        "Core derived a different locator for the same effect, so it verified a different object")
    assert fact("SELECT COUNT(*) FROM runs")[0][0] == 1, "a retry created a second run"
    # RH0-R1, accepted for V1: the row count does grow. Pinned so that fixing the residual is the
    # event that changes this line -- not a quiet edit that makes a control agree with a regression.
    assert fact("SELECT COUNT(*) FROM events WHERE event_type='OBSERVATION'")[0][0] == 2, (
        "the duplicate-Observation-rows residual changed shape; re-read RH0-R1 before editing this")


def test_reopening_the_desktop_adds_no_second_observation(uat):
    """**DI-N7/DI-N6 together, at the store.** A reopen reads Core; it does not re-write the world.

    The distinction matters because the file content is the same either way: only the row count
    says whether the reopen re-executed the effect or re-read the truth.
    """
    facade, _workspace, meta = uat
    assert facade.start(spec_ref="spec.json", idempotency_key="di0") is None
    assert facade.run_effect() is None
    store = meta / "T-DI0" / "state.sqlite3"

    def observations() -> int:
        con = sqlite3.connect(store)
        try:
            return con.execute(
                "SELECT COUNT(*) FROM events WHERE event_type='OBSERVATION'").fetchone()[0]
        finally:
            con.close()

    before = observations()
    run_id = facade.view().run_id
    facade.stop()

    reopened = IntegratedDesktopFacade(core_root=CORE_ROOT, runtime_root=REPO_ROOT,
                                       default_meta_root=meta)
    reopened.choose_workspace(_workspace)
    try:
        assert reopened.start(spec_ref="spec.json", idempotency_key="di0") is None
        assert reopened.view().run_id == run_id, "the reopen bound a different run"
        assert observations() == before, (
            f"the reopen changed Core's Observation count {before} -> {observations()}")
    finally:
        reopened.stop()


@pytest.mark.parametrize("phase", ["DONE", "done", " DONE "])
def test_core_done_is_complete(phase):
    assert completion_of(core_phase=phase, verification_status="PASS").is_complete


def test_a_pass_without_the_terminal_transition_is_its_own_verdict():
    """The R9 distinction: the best wire answer still is not completion."""
    verdict = completion_of(core_phase="VERIFYING", verification_status="PASS")
    assert verdict.verdict is CompletionVerdict.VERIFIED_NOT_TERMINAL
    assert not verdict.is_complete