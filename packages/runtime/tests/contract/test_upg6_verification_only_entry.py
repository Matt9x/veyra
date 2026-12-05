"""UPG6/7 -- a FRESH verification-only task through the real Backend and CLI.

The seven-file v1 Native slice (phase_version=1) was already proven against
`RuntimeSession` + `NativeVerificationDispatcher` directly. What was missing is the consumer
entry: no Backend method and no CLI verb could create a NEW record and admit it with a
version-1 `verification_hooks` policy, because:

  * `_bind_facade` only mints the policy when `verification_only=True and no run_id`, and
  * `_start` passes `verification_only=False` (and demands a configured provider), while
  * `workbench.verify` requires an already-selected, already-admitted record.

These tests drive the actual consumer surface -- a real `DesktopService` over a real
`NativeDesktopBackend` built by `load_native_backend` from a trusted host config, with the real
Core peer and a real checker process -- and assert the same facts Core's own proof asserts.
"""
import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest

from zonghe_runtime.desktop.contracts import READ_METHODS, RequestError, validate_request
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_cli import command_request, main as cli_main, parser

from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def _verification_config(tmp_path, workspace, *, executable, endpoint="http://127.0.0.1:9/v1"):
    """Trusted host config with exactly one declared check and no provider use."""
    candidates = (executable, Path("/usr/bin/python3")) if sys.platform.startswith("linux") else (executable,)
    checker = workspace / "checker.py"
    checker_size = checker.stat().st_size if checker.is_file() else 0
    for candidate in candidates:
        candidate = candidate.resolve()
        # Some standalone Linux builds bundle more than Core's complete
        # resource snapshot limit in the executable. The test checker only
        # needs stdlib, so register the regular system interpreter if needed.
        if candidate.is_file() and candidate.stat().st_size + checker_size <= 8 * 1024 * 1024:
            executable = candidate
            break
    else:
        raise AssertionError("No test checker executable fits the Core resource snapshot limit")

    value = config_value(workspace, endpoint)
    value["capabilities"] = ["read", "command"]
    value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
    value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=str(executable))], max_timeout_s=30)
    profile = tmp_path / "permission.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read"], authorization="allow"),
        dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
    value["permission_profile"] = str(profile)
    return save_config(tmp_path, value)


def _checker(workspace, *, ok=True):
    (workspace / "requirement.py").write_bytes(b"class Requirement: pass\n")
    body = ("import pathlib,sys\n"
            "p=pathlib.Path('execution-count.txt')\n"
            "p.write_text(str(int(p.read_text())+1) if p.exists() else '1')\n"
            "assert pathlib.Path('requirement.py').read_text().strip()=='class Requirement: pass'\n"
            "print('ACTUAL PHASE CHECK')\n"
            "sys.exit(0 if " + ("True" if ok else "False") + " else 1)\n")
    (workspace / "checker.py").write_text(body, encoding="utf-8")


PROMPT = '\u9a8c\u6536\u547d\u4ee4\uff1a["python","-I","checker.py"]\n\u9884\u671f\u9000\u51fa\u7801\uff1a0'


def test_closed_surface_exposes_start_verification_as_a_durable_mutation():
    """The new verb is one namespaced, closed, durable command -- and it carries no authority."""
    assert validate_request(dict(requestId="v", method="workbench.startVerification",
        payload=dict(workspacePath="C:/tmp", prompt="check"))).method == "workbench.startVerification"
    # Identical closed shape to workbench.start: no extra field can cross the boundary.
    for extra in ({"verificationOnly": True}, {"phaseVersion": 1}, {"policy": {}}, {"budget": {"tokens": 9}}):
        with pytest.raises(RequestError):
            validate_request(dict(requestId="v", method="workbench.startVerification",
                payload=dict(workspacePath="C:/tmp", prompt="check", **extra)))
    # A durable mutation, never a read.
    assert "workbench.startVerification" not in READ_METHODS
    # The CLI maps its verb onto exactly this method and payload.
    request = command_request(parser().parse_args(
        ["--request-id", "stable", "start-verification", "--workspace", str(RUNTIME), "check"]))
    assert request["method"] == "workbench.startVerification"
    assert set(request["payload"]) == {"workspacePath", "prompt"}


def test_a_fresh_verification_only_task_runs_the_v1_native_chain_end_to_end(tmp_path, monkeypatch):
    """Admission -> Hook/approval -> checker -> Core acceptance, through the real Backend."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            ack = service.handle(dict(requestId="fresh-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert ack["ok"], ack
            assert ack["result"]["state"] == "QUEUED"
            # Idempotent replay returns the same task and starts nothing new.
            assert service.handle(dict(requestId="fresh-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT))) == ack

            # The policy is minted while the record still has NO run id -- that is the only
            # window Core accepts a version-1 phase on -- and it is derived from the host's
            # trusted command configuration, not from anything the caller supplied.
            opened = wait_snapshot(service, lambda s: s["header"]["runId"] is not None
                and s["availability"]["state"] == "available")
            queued = json.loads(next((native_state / "start-queue").glob("*.json")).read_text(encoding="utf-8"))
            assert queued["verification_only"] is True
            assert queued["host"]["verification_hooks"] == dict(version=1, enabled_generation=1,
                enabled_tool_ids=[], environment_profiles={})
            assert set(queued["host"]["check_profiles"]) == {"default"}
            assert queued["run_id"] == opened["header"]["runId"]
            assert opened["header"]["execution"] in {"WAITING_FOR_INPUT", "WAITING_FOR_APPROVAL"}
            assert opened["header"]["verdict"] == "UNKNOWN"
            run_id = opened["header"]["runId"]

            # The declared check needs a Core approval before it may start; nothing ran yet.
            pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"])
                or (s.get("verification") or {}).get("state") in {"WAITING_FOR_APPROVAL", "OUTCOME_UNKNOWN", "REFUSED"})
            assert pending["pendingApprovals"], pending.get("verification")
            assert not (workspace / "execution-count.txt").exists()

            approval = pending["pendingApprovals"][0]
            assert service.handle(dict(requestId="allow-check", method="workbench.approve",
                payload=dict(requestId=approval["requestId"], decision="allow")))["ok"]

            final = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") in {"EVIDENCE_RECORDED", "REFUSED", "OUTCOME_UNKNOWN"}, timeout_s=60)
        # Core's verdict, the actual process, and the single execution are the real facts.
        assert final["verification"]["state"] == "EVIDENCE_RECORDED", final["verification"]
        assert final["header"]["verdict"] == "PASS", final["header"]
        assert final["verification"]["checks"][0]["exit_code"] == 0
        assert (workspace / "execution-count.txt").read_text() == "1"

        # Core admitted exactly one version-1 phase and qualified exactly the scheduled
        # members. With no Hook package configured the policy enabled set is explicitly empty,
        # so the sealed schedule is the single CHECK -- and it still had to satisfy Core own
        # stage, ordering, usage and artifact proof to reach EVIDENCE_RECORDED.
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as db:
            members = db.execute("SELECT count(*) FROM native_verification_members").fetchone()[0]
            phases = db.execute("SELECT count(*) FROM native_verification_phases").fetchone()[0]
            kinds = [row[0] for row in db.execute("SELECT json_extract(payload,'$.kind') FROM native_verification_members")]
            approvals = db.execute("SELECT status FROM exact_approvals").fetchall()
            checks = db.execute("SELECT count(*) FROM native_checks").fetchone()[0]
            receipts = db.execute("SELECT result FROM native_receipts WHERE operation='finish'").fetchall()
        assert (phases, members, checks) == (1, 1, 1)
        assert kinds == ["CHECK"]
        assert [row[0] for row in approvals] == ["CONSUMED"]
        assert json.loads(receipts[-1][0])["verdict"] == "PASS"
        assert run_id
    finally:
        backend.close()


def _hook_package(tmp_path):
    """A reviewed, host-approved Hook package: one script bound to the closed points."""
    import importlib.util

    helper = RUNTIME / "tests" / "contract" / "test_upg5_extension_packages.py"
    spec = importlib.util.spec_from_file_location("upg67_hook_fixture", helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    marker = tmp_path / "hook-points.txt"
    # The Hook runs under the SEALED profile from host.check_profiles -- never ambient env.
    # It records each lifecycle point it is actually invoked at, and asserts the sealed
    # replacement did not leak the ambient marker the test sets below.
    script = ("import json,sys,pathlib,os\n"
              "assert 'HOOK_AMBIENT_MARKER' not in os.environ\n"
              "point=sys.argv[sys.argv.index('--point')+1]\n"
              "with pathlib.Path(" + repr(str(marker)) + ").open('a') as f:f.write(point+chr(10))\n"
              "print(json.dumps({'outcome':'ALLOW','reason':'actual reviewed fixture'}))\n")
    package, digest = module.package(tmp_path, script_text=script, manifest_overrides={"kind": "PLUGIN"})
    tool, descriptor = module.reviewed_hook_descriptor("reviewed-hook", "check")
    return package, tool, descriptor, marker


def test_a_hook_package_is_qualified_under_the_full_v1_schedule(tmp_path, monkeypatch):
    """With a real Hook package the phase seals the whole ordered schedule and Core sees it.

    session0 -> pre_tool -> CHECK -> post_tool -> turn -> stop -> session1, each an independent
    Core member with its own reservation, effect and process fact.
    """
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    package, tool, descriptor, marker = _hook_package(tmp_path)
    # Ambient marker: it must NOT reach the Hook child, which gets the sealed profile only.
    monkeypatch.setenv("HOOK_AMBIENT_MARKER", "must-not-reach-child")

    value = json.loads(_verification_config(tmp_path, workspace, executable=Path(sys.executable)).read_text(encoding="utf-8"))
    value["extension_packages"] = [dict(package_root=package["package_root"],
        manifest_path=package["manifest_path"], approved_source_digest=package["approved_source_digest"])]
    value["enabled_extensions"] = ["reviewed-hook"]
    value["tool_descriptors"] = {tool: descriptor}
    value["tool_effects"] = dict(value["tool_effects"])
    value["tool_effects"][tool] = "NON_IDEMPOTENT_COMMAND"
    configuration = save_config(tmp_path, value)

    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    decided = set()
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="hook-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            wait_snapshot(service, lambda s: s["header"]["runId"] is not None, timeout_s=60)

            # Every ASK is answered exactly once: a consumed ticket is never re-decided, and the
            # phase advances only because the existing dispatcher re-enters on the new receipt.
            # Each boundary asks for its own approval. Between applying a decision and the next
            # ASK the projection can be briefly empty, so this waits for a CHANGE rather than
            # asserting an immediate one: the contract under test is the end state, not the
            # intermediate sampling.
            terminal = {"EVIDENCE_RECORDED", "REFUSED", "OUTCOME_UNKNOWN"}

            def closed(snapshot):
                state = (snapshot.get("verification") or {}).get("state")
                if state not in terminal:
                    return False
                # A recorded phase is only settled once its verdict is a real Core verdict.
                return state != "EVIDENCE_RECORDED" or snapshot["header"]["verdict"] != "UNKNOWN"

            final = None
            for attempt in range(40):
                snapshot = wait_snapshot(service, lambda s: closed(s)
                    or any(t["requestId"] not in decided for t in s["pendingApprovals"]),
                    timeout_s=60)
                if closed(snapshot):
                    final = snapshot
                    break
                fresh = [t for t in snapshot["pendingApprovals"] if t["requestId"] not in decided]
                if not fresh:
                    # Transient projection; wait for the next observable change.
                    time.sleep(0.1)
                    continue
                ticket = fresh[0]
                decided.add(ticket["requestId"])
                receipt = service.handle(dict(requestId="allow-%d" % attempt, method="workbench.approve",
                    payload=dict(requestId=ticket["requestId"], decision="allow")))
                assert receipt["ok"], receipt
            if final is None:
                raise AssertionError("the v1 phase never closed: " + repr(snapshot.get("verification")))

        assert final["verification"]["state"] == "EVIDENCE_RECORDED", final["verification"]
        assert final["header"]["verdict"] == "PASS", final["header"]
        assert (workspace / "execution-count.txt").read_text() == "1"
        # The Hook really ran, at every declared boundary, in the sealed order.
        assert marker.read_text().splitlines() == ["session", "pre_tool", "post_tool", "turn", "stop", "session"]
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as db:
            members = db.execute("SELECT count(*) FROM native_verification_members").fetchone()[0]
            phases = db.execute("SELECT count(*) FROM native_verification_phases").fetchone()[0]
            checks = db.execute("SELECT count(*) FROM native_checks").fetchone()[0]
            facts = db.execute("SELECT count(*) FROM native_verification_members WHERE fact IS NOT NULL").fetchone()[0]
            kinds = sorted(row[0] for row in db.execute("SELECT json_extract(payload,'$.kind') FROM native_verification_members"))
            statuses = [row[0] for row in db.execute("SELECT status FROM exact_approvals")]
        assert (phases, members, checks, facts) == (1, 7, 1, 7)
        assert kinds == ["CHECK"] + ["HOOK"] * 6
        assert statuses and all(status == "CONSUMED" for status in statuses)
    finally:
        backend.close()

def test_an_ordinary_task_cannot_be_turned_into_a_v1_phase(tmp_path):
    """The v1 policy is not reachable through the ordinary start path, or by a bare re-bind."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    with DesktopService(state_root=tmp_path / "service",
                        backend=load_native_backend(configuration, tmp_path / "native")) as service:
        # An ordinary start keeps the record legacy: the phase-1 candidate flag is dropped.
        assert service.handle(dict(requestId="ordinary", method="workbench.start",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        opened = wait_snapshot(service, lambda s: s["header"]["runId"] is not None)
        assert opened["header"]["runId"]
        record = json.loads(next((tmp_path / "native" / "start-queue").glob("*.json")).read_text(encoding="utf-8"))
        assert record["host"].get("verification_hooks") is None
        assert "verification_only" not in record
        assert "verification_phase_candidate" not in record


def test_verification_only_refuses_a_task_that_declares_no_check(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    with DesktopService(state_root=tmp_path / "service",
                        backend=load_native_backend(configuration, tmp_path / "native")) as service:
        response = service.handle(dict(requestId="no-check", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt="just explain this repository")))
        assert response["ok"] is False
        assert response["error"]["code"] == "NO_DECLARED_VERIFICATION"
        assert not list((tmp_path / "native" / "tasks").glob("*"))


def test_verification_only_refuses_without_a_trusted_command_configuration(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:9/v1")  # no commands block at all
    backend = load_native_backend(save_config(tmp_path, value), tmp_path / "native")
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            response = service.handle(dict(requestId="no-command", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert response["ok"] is False and response["error"]["code"] == "COMMAND_NOT_CONFIGURED"
    finally:
        backend.close()


def test_cli_and_backend_share_one_authoritative_run_fact(tmp_path):
    """The CLI reads what the Backend is running: one session, one Core run, one verdict."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    import contextlib
    import io
    from zonghe_runtime.desktop.local_channel import LocalChannelServer

    def cli(args):
        # A real CLI invocation against the same state root the Backend owns. Its stdout is
        # captured locally so the assertion reads exactly the bytes a shell would.
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            status = cli_main(["--state-root", str(native_state), *args])
        return status, json.loads(stream.getvalue())

    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=native_state, backend=backend) as service:
            with LocalChannelServer(service):
                status, ack = cli(["--request-id", "cli-verify",
                    "start-verification", "--workspace", str(workspace), PROMPT])
                assert status == 0 and ack["result"]["state"] == "QUEUED"
                pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"])
                    or (s.get("verification") or {}).get("state") in {"OUTCOME_UNKNOWN", "REFUSED"})
                assert pending["pendingApprovals"]
                # The CLI sees the SAME run the Backend opened -- no second session.
                status, viewed = cli(["status"])
                assert status == 0
                assert viewed["result"]["header"]["runId"] == pending["header"]["runId"]
                assert viewed["result"]["header"]["taskId"] == pending["header"]["taskId"]
                # ...and decides the SAME approval.
                approval = pending["pendingApprovals"][0]
                status, decided = cli(["--request-id", "cli-approve", "approve",
                    approval["requestId"], "allow"])
                assert status == 0 and decided["result"]["state"] == "ACKNOWLEDGED"
                final = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") in {"EVIDENCE_RECORDED", "REFUSED"}, timeout_s=60)
                assert final["verification"]["state"] == "EVIDENCE_RECORDED"
                assert final["header"]["runId"] == pending["header"]["runId"]
                status, viewed = cli(["status"])
                assert viewed["result"]["header"]["verdict"] == "PASS"
    finally:
        backend.close()

def _decided_then(snapshot, decided):
    """The next ticket this session has not already answered."""
    return [t for t in snapshot["pendingApprovals"] if t["requestId"] not in decided]


def test_approval_deny_stops_the_chain_and_is_not_retried(tmp_path):
    """A DENY at the entry closes the phase without running the checker, and never replays."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="deny-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            ticket = waiting["pendingApprovals"][0]
            assert service.handle(dict(requestId="deny-it", method="workbench.approve",
                payload=dict(requestId=ticket["requestId"], decision="deny")))["ok"]
            # A DENY is a refusal, not a retry. The phase may not advance, and the only
            # acceptable projections are "closed" or "unavailable/refused" -- never a success.
            for _ in range(600):
                closed = service.handle(dict(requestId="s%d" % _, method="workbench.snapshot", payload={}))["result"]
                if (closed.get("verification") or {}).get("state") in {"EVIDENCE_RECORDED", "REFUSED", "OUTCOME_UNKNOWN"}:
                    break
                if closed["availability"]["state"] == "unavailable" and closed["availability"]["reason"] != "CORE_ADMISSION_PENDING":
                    break
                time.sleep(.05)
            # Nothing may ever run: a refused approval is a refusal, not a retry.
            assert not (workspace / "execution-count.txt").exists(), closed.get("verification")
            assert closed["header"]["verdict"] != "PASS"
            assert (closed.get("verification") or {}).get("state") != "EVIDENCE_RECORDED"
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as db:
            checks = db.execute("SELECT count(*) FROM native_checks").fetchone()[0]
            statuses = sorted(row[0] for row in db.execute("SELECT status FROM exact_approvals"))
            processes = db.execute("SELECT count(*) FROM native_process_results").fetchone()[0]
        assert checks == 0
        assert "DENIED" in statuses
        assert processes == 0
    finally:
        backend.close()


def test_waiting_for_approval_survives_a_restart_and_resumes_the_same_run(tmp_path):
    """The consumer rebuilds the SAME ticket and run after a host restart; no new model or check."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    decided = set()

    def open_service():
        # Same state root, same trusted config: this is a host restart, not a new task.
        return DesktopService(state_root=native_state,
            backend=load_native_backend(configuration, native_state))

    first = open_service()
    try:
        assert first.handle(dict(requestId="restart-verify", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        # Both facts must be projected before the restart: the pending ticket AND the phase
        # checkpoint state. Waiting only for the ticket can observe the half-applied projection.
        waiting = wait_snapshot(first, lambda s: bool(s["pendingApprovals"])
            and (s.get("verification") or {}).get("state") == "WAITING_FOR_APPROVAL", timeout_s=60)
        run_id = waiting["header"]["runId"]
        ticket_id = waiting["pendingApprovals"][0]["requestId"]
    finally:
        first.close()
    assert not (workspace / "execution-count.txt").exists()

    # Restart: the persisted projection recovers, and the same original ticket is offered again.
    second = open_service()
    try:
        recovered = second.handle(dict(requestId="snap", method="workbench.snapshot", payload={}))["result"]
        assert recovered["header"]["runId"] == run_id
        resumed = second.handle(dict(requestId="resume-after-restart", method="workbench.control",
            payload=dict(verb="resume")))
        assert resumed["ok"], resumed
        again = wait_snapshot(second, lambda s: bool(_decided_then(s, decided)))
        assert again["header"]["runId"] == run_id
        assert again["pendingApprovals"][0]["requestId"] == ticket_id
        assert not (workspace / "execution-count.txt").exists()
        assert second.handle(dict(requestId="allow-after-restart", method="workbench.approve",
            payload=dict(requestId=ticket_id, decision="allow")))["ok"]
        final = wait_snapshot(second, lambda s: (s.get("verification") or {}).get("state") in
            {"EVIDENCE_RECORDED", "REFUSED", "OUTCOME_UNKNOWN"}, timeout_s=60)
        assert final["verification"]["state"] == "EVIDENCE_RECORDED", final["verification"]
        assert final["header"]["runId"] == run_id
        assert (workspace / "execution-count.txt").read_text() == "1"
    finally:
        second.close()


def test_an_already_recorded_phase_never_reexecutes_the_check(tmp_path):
    """Re-asking for the result of a closed phase is a read: no new process, no new verdict."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="replay-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            assert service.handle(dict(requestId="allow", method="workbench.approve",
                payload=dict(requestId=waiting["pendingApprovals"][0]["requestId"], decision="allow")))["ok"]
            final = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED", timeout_s=60)
            assert final["header"]["verdict"] == "PASS"
            before = (workspace / "execution-count.txt").read_text()
            # The same command again is a durable replay, not a second verification.
            again = service.handle(dict(requestId="replay-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert again["ok"] and again["result"]["state"] == "QUEUED"
            after = service.handle(dict(requestId="snap", method="workbench.snapshot", payload={}))["result"]
            assert (workspace / "execution-count.txt").read_text() == before
            assert after["header"]["verdict"] == "PASS"
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as conn:
            # Exactly one executed check. The v1 phase legitimately holds two demands: the
            # original planning anchor plus the single activated execution demand (R11 §7-9).
            assert conn.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM native_demands").fetchone()[0] == 2
    finally:
        backend.close()

def test_a_cached_pass_never_outlives_a_changed_sealed_checker(tmp_path):
    """A stored PASS is not a cache: changing the sealed check input invalidates it at the entry.

    The admitted contract seals the check argv, cwd, recipe AND the checker bytes as immutable
    execution input (R11 clause 4). Editing that file after the verdict was recorded must make any
    later query refuse to re-affirm the old result -- the Runtime may never hand back a fresh PASS
    derived from a snapshot that no longer matches the disk.
    """
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    sealed = (workspace / "checker.py").read_bytes()
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="stale-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            assert service.handle(dict(requestId="allow", method="workbench.approve",
                payload=dict(requestId=waiting["pendingApprovals"][0]["requestId"], decision="allow")))["ok"]
            passed = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED", timeout_s=60)
            assert passed["header"]["verdict"] == "PASS"
            run_id = passed["header"]["runId"]
            executions = (workspace / "execution-count.txt").read_text()

            # The sealed execution input changes after the verdict was recorded.
            (workspace / "checker.py").write_bytes(sealed.replace(b"ACTUAL PHASE CHECK", b"TAMPERED CHECK"))

            # A second cycle cannot reinterpret the sealed phase: Core refuses the cycle, the
            # header leaves PASS, and the checker is NOT re-run to manufacture a fresh verdict.
            receipt = service.handle(dict(requestId="verify-again", method="workbench.verify", payload={}))
            assert receipt["ok"]
            def second_cycle_settled(s):
                if s["header"]["verdict"] == "PASS":
                    return False
                # The write is applied on the owner thread; wait for the projection to settle
                # rather than for the first observable change.
                return s["availability"]["state"] == "unavailable" or s["header"]["execution"] == "UNKNOWN"
            after = wait_snapshot(service, second_cycle_settled, timeout_s=60)
            assert after["header"]["verdict"] != "PASS", after["header"]
            assert after["availability"]["reason"] == "PHASE_CYCLE_CONFLICT", after["availability"]
            assert after["header"]["runId"] == run_id
            # And it definitely did not re-run the check to manufacture a new verdict.
            assert (workspace / "execution-count.txt").read_text() == executions
    finally:
        backend.close()


def test_cancel_before_the_declared_check_runs_nothing_and_does_not_replay(tmp_path):
    """A cancel while WAITING_FOR_APPROVAL must not start the check, and must not replay later."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="cancel-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            assert not (workspace / "execution-count.txt").exists()
            assert service.handle(dict(requestId="cancel-it", method="workbench.control",
                payload=dict(verb="cancel")))["ok"]
            time.sleep(1.0)
            snapshot = service.handle(dict(requestId="s", method="workbench.snapshot", payload={}))["result"]
            # Nothing ran, and the run identity is preserved for diagnosis.
            assert not (workspace / "execution-count.txt").exists(), snapshot["header"]
            assert snapshot["header"]["runId"] == waiting["header"]["runId"]
            assert snapshot["header"]["verdict"] != "PASS"
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as db:
            assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 0
            assert db.execute("SELECT count(*) FROM native_process_results").fetchone()[0] == 0
    finally:
        backend.close()

def test_deciding_the_same_approval_twice_is_refused_without_a_second_dispatch(tmp_path):
    """A consumed ticket cannot be decided again: the Core record is the fence, not the UI cache."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="twice-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            ticket = waiting["pendingApprovals"][0]["requestId"]
            assert service.handle(dict(requestId="first-allow", method="workbench.approve",
                payload=dict(requestId=ticket, decision="allow")))["ok"]
            final = wait_snapshot(service, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED", timeout_s=60)
            assert final["header"]["verdict"] == "PASS"
            before = (workspace / "execution-count.txt").read_text()

            # The ticket is gone from the pending surface, so a second decision must be refused
            # as unknown rather than re-entering the consumed Core record.
            again = service.handle(dict(requestId="second-allow", method="workbench.approve",
                payload=dict(requestId=ticket, decision="allow")))
            assert again["ok"] is False
            assert again["error"]["code"] == "UNKNOWN_APPROVAL"
            # A conflicting decision on a NEW request id is also refused by the same surface.
            conflicting = service.handle(dict(requestId="second-deny", method="workbench.approve",
                payload=dict(requestId=ticket, decision="deny")))
            assert conflicting["ok"] is False
            assert conflicting["error"]["code"] == "UNKNOWN_APPROVAL"
            assert (workspace / "execution-count.txt").read_text() == before
        database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database) as db:
            assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 1
            assert [r[0] for r in db.execute("SELECT status FROM exact_approvals")] == ["CONSUMED"]
    finally:
        backend.close()


def test_approving_an_unknown_or_foreign_ticket_is_refused(tmp_path):
    """The approval surface only accepts a ticket this session actually published."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            # No session at all yet: nothing can be approved.
            none_yet = service.handle(dict(requestId="early", method="workbench.approve",
                payload=dict(requestId="approval-does-not-exist", decision="allow")))
            assert none_yet["ok"] is False and none_yet["error"]["code"] == "UNKNOWN_APPROVAL"
            assert service.handle(dict(requestId="u-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingApprovals"]))
            real = waiting["pendingApprovals"][0]["requestId"]
            bogus_tickets = ("approval-" + "0" * 32, real + "-suffix", "verification-" + "a" * 64)
            for index, bogus in enumerate(bogus_tickets):
                # Each attempt needs its OWN idempotency key: reusing one is REQUEST_CONFLICT,
                # which is a different (also correct) refusal and would mask this one.
                refused = service.handle(dict(requestId="bogus-%d" % index, method="workbench.approve",
                    payload=dict(requestId=bogus, decision="allow")))
                assert refused["ok"] is False, refused
                assert refused["error"]["code"] == "UNKNOWN_APPROVAL", refused
            # The real ticket is still pending and still usable: the refusals changed nothing.
            assert not (workspace / "execution-count.txt").exists()
            still = service.handle(dict(requestId="snap", method="workbench.snapshot", payload={}))["result"]
            assert [t["requestId"] for t in still["pendingApprovals"]] == [real]
    finally:
        backend.close()

def test_a_disabled_or_changed_extension_cannot_inherit_its_old_authorization(tmp_path, monkeypatch):
    """After admission, a changed Hook enablement must be refused rather than silently reused."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    monkeypatch.setenv("HOOK_AMBIENT_MARKER", "must-not-reach-child")
    package, tool, descriptor, marker = _hook_package(tmp_path)
    base = json.loads(_verification_config(tmp_path, workspace, executable=Path(sys.executable)).read_text(encoding="utf-8"))
    base["extension_packages"] = [dict(package_root=package["package_root"],
        manifest_path=package["manifest_path"], approved_source_digest=package["approved_source_digest"])]
    base["enabled_extensions"] = ["reviewed-hook"]
    base["tool_descriptors"] = {tool: descriptor}
    base["tool_effects"] = dict(base["tool_effects"])
    base["tool_effects"][tool] = "NON_IDEMPOTENT_COMMAND"
    configuration = save_config(tmp_path, base)
    native_state = tmp_path / "native"
    first = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        assert first.handle(dict(requestId="ext-verify", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        waiting = wait_snapshot(first, lambda s: bool(s["pendingApprovals"]), timeout_s=60)
        run_id = waiting["header"]["runId"]
        assert run_id
    finally:
        first.close()

    # The admitted policy is sealed on the record: it is the only enablement that run may use.
    record_path = next((native_state / "start-queue").glob("*.json"))
    record = json.loads(record_path.read_text(encoding="utf-8"))
    sealed = record["host"]["verification_hooks"]
    assert sealed["version"] == 1 and sealed["enabled_tool_ids"] == [tool]
    assert record["run_id"] == run_id
    # A DIFFERENT generation for the same already-admitted run must be refused, not adopted.
    record["host"]["verification_hooks"] = dict(sealed, enabled_generation=2)
    record_path.write_text(json.dumps(record), encoding="utf-8")

    # A restart is what re-binds the record through _bind_facade; the changed sealed policy must
    # be caught there, before any Hook or checker process can start.
    second = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        resumed = second.handle(dict(requestId="resume-changed", method="workbench.control",
            payload=dict(verb="resume")))
        assert resumed["ok"], resumed
        snapshot = wait_snapshot(second, lambda s: s["availability"]["state"] == "unavailable"
            or s["header"]["execution"] == "UNKNOWN", timeout_s=60)
        assert snapshot["availability"]["reason"] == "HOOK_POLICY_CHANGED", snapshot["availability"]
        # Nothing ran under the changed policy.
        assert not (workspace / "execution-count.txt").exists()
        assert not marker.exists()
    finally:
        second.close()


def test_the_agent_cannot_start_a_second_v1_phase_on_the_same_session(tmp_path):
    """One admitted session drives one v1 phase; a concurrent start is refused, not queued."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            first = service.handle(dict(requestId="one", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert first["ok"]
            second = service.handle(dict(requestId="two", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert second["ok"] is False
            assert second["error"]["code"] in {"SESSION_IN_USE", "NATIVE_JOBS_ACTIVE"}, second
            # Exactly one task was durably admitted.
            assert len(list((native_state / "start-queue").glob("*.json"))) == 1
    finally:
        backend.close()

def test_an_ambiguous_dispatch_checkpoint_is_never_replayed(tmp_path):
    """A checkpoint left in DISPATCHING is UNKNOWN: the entry reports it and never re-dispatches."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    first = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        assert first.handle(dict(requestId="unknown-verify", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        waiting = wait_snapshot(first, lambda s: bool(s["pendingApprovals"]), timeout_s=60)
        run_id = waiting["header"]["runId"]
        assert run_id
    finally:
        first.close()
    assert not (workspace / "execution-count.txt").exists()

    # Simulate the crash window the dispatcher itself recognises: the persisted checkpoint says a
    # dispatch was entered but no Core completion exists. That is UNKNOWN, by definition not
    # evidence, and it must never be retried.
    checkpoints = list((native_state / "tasks").glob("*/runtime/native-verifications/*.json"))
    assert len(checkpoints) == 1, checkpoints
    state = json.loads(checkpoints[0].read_text(encoding="utf-8"))
    # With the declared check already awaiting Core approval, the phase checkpoint is at
    # WAITING_FOR_APPROVAL; from there the legitimate continuations are approve-then-dispatch
    # or refuse. A checkpoint saying DISPATCHING with no Core completion is the ambiguous
    # crash window this test is about.
    assert state["state"] == "WAITING_FOR_APPROVAL", state["state"]
    assert state["checks"][0]["state"] == "WAITING_FOR_APPROVAL", state["checks"][0]["state"]
    state["checks"][0]["state"] = "DISPATCHING"
    checkpoints[0].write_text(json.dumps(state), encoding="utf-8")

    second = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        resumed = second.handle(dict(requestId="resume-unknown", method="workbench.control",
            payload=dict(verb="resume")))
        assert resumed["ok"], resumed
        settled = wait_snapshot(second, lambda s: (s.get("verification") or {}).get("state")
            in {"OUTCOME_UNKNOWN", "REFUSED", "EVIDENCE_RECORDED"}
            or s["availability"]["state"] == "unavailable", timeout_s=60)
        verification = settled.get("verification") or {}
        assert verification.get("state") == "OUTCOME_UNKNOWN", verification
        # The ambiguity is recorded on the affected check row, not on the phase envelope.
        assert verification["checks"][0]["state"] == "OUTCOME_UNKNOWN", verification["checks"]
        assert verification["checks"][0]["reason"] == "AMBIGUOUS_DISPATCH_CHECKPOINT", verification["checks"]
        # Core must not have been given a fabricated result, and nothing ran.
        assert not (workspace / "execution-count.txt").exists()
        assert settled["header"]["verdict"] != "PASS"
    finally:
        second.close()
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM native_process_results").fetchone()[0] == 0

    # Re-asking repeatedly stays UNKNOWN: the entry has no replay path.
    third = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        third.handle(dict(requestId="resume-unknown-2", method="workbench.control", payload=dict(verb="resume")))
        again = wait_snapshot(third, lambda s: (s.get("verification") or {}).get("state")
            in {"OUTCOME_UNKNOWN", "REFUSED"} or s["availability"]["state"] == "unavailable", timeout_s=60)
        assert (again.get("verification") or {}).get("state") == "OUTCOME_UNKNOWN"
        assert not (workspace / "execution-count.txt").exists()
    finally:
        third.close()

def test_a_stale_owner_epoch_cannot_advance_the_phase(tmp_path):
    """After an epoch bump, the old epoch must be refused by Core before any dispatch."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    first = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        assert first.handle(dict(requestId="epoch-verify", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        waiting = wait_snapshot(first, lambda s: bool(s["pendingApprovals"]), timeout_s=60)
        run_id = waiting["header"]["runId"]
        ticket = waiting["pendingApprovals"][0]["requestId"]
        assert run_id
    finally:
        first.close()

    # Bump the persisted owner epoch behind the Runtime: this is the real "another owner took
    # over" fact, and the old epoch must no longer be able to authorize anything.
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with sqlite3.connect(database) as db:
        before = db.execute("SELECT epoch, holder FROM owners").fetchone()
        assert before is not None
        db.execute("UPDATE owners SET epoch = epoch + 1")
        db.commit()
        after = db.execute("SELECT epoch FROM owners").fetchone()[0]
    assert after == before[0] + 1

    second = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        contested = second.handle(dict(requestId="resume-stale-epoch", method="workbench.control",
            payload=dict(verb="resume")))
        assert contested["ok"], contested
        settled = wait_snapshot(second, lambda s: s["availability"]["state"] == "unavailable"
            or s["header"]["execution"] == "UNKNOWN", timeout_s=60)
        assert settled["header"]["verdict"] != "PASS"
        assert settled["availability"]["state"] == "unavailable", settled["availability"]
        # Approval for the old epoch must not start the checker.
        approve = second.handle(dict(requestId="allow-stale-epoch", method="workbench.approve",
            payload=dict(requestId=ticket, decision="allow")))
        # Failed owner recovery withdraws historical tickets at the consumer boundary.
        # An obsolete decision must be rejected before it can enter the owner queue.
        assert not approve["ok"] and approve["error"]["code"] == "UNKNOWN_APPROVAL", approve
        assert not settled["pendingApprovals"]
        time.sleep(1.0)
        assert not (workspace / "execution-count.txt").exists()
    finally:
        second.close()
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM native_process_results").fetchone()[0] == 0

def test_an_expired_approval_cannot_start_the_checker(tmp_path):
    """A ticket past its Core deadline is expired: approving it must not dispatch anything."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    first = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        assert first.handle(dict(requestId="expiry-verify", method="workbench.startVerification",
            payload=dict(workspacePath=str(workspace), prompt=PROMPT)))["ok"]
        waiting = wait_snapshot(first, lambda s: bool(s["pendingApprovals"]), timeout_s=60)
        ticket = waiting["pendingApprovals"][0]["requestId"]
        assert waiting["header"]["runId"]
    finally:
        first.close()
    assert not (workspace / "execution-count.txt").exists()

    # Move the persisted Core deadline into the past. This IS the real expiry fact Core reads:
    # Exact.decide compares the stored expires_at against Core own clock, so an expired ticket
    # cannot be approved afterwards, and expiry must never be silently renewed.
    database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
    with sqlite3.connect(database) as db:
        original = db.execute("SELECT expires_at, status FROM exact_approvals WHERE request_id=?",
            (ticket,)).fetchone()
        assert original is not None, ticket
        assert original[1] != "CONSUMED"
        db.execute("UPDATE exact_approvals SET expires_at=? WHERE request_id=?",
            ("2020-01-01T00:00:00Z", ticket))
        db.commit()
        assert db.execute("SELECT expires_at FROM exact_approvals WHERE request_id=?",
            (ticket,)).fetchone()[0] == "2020-01-01T00:00:00Z"

    second = DesktopService(state_root=native_state, backend=load_native_backend(configuration, native_state))
    try:
        approve = second.handle(dict(requestId="allow-expired", method="workbench.approve",
            payload=dict(requestId=ticket, decision="allow")))
        assert approve["ok"], approve
        # Core refuses the decision itself (APPROVAL_EXPIRED), and the owner thread records
        # that exact refusal rather than inventing a grant.
        settled = wait_snapshot(second, lambda s: any(
            row["kind"] == "APPROVAL_REFUSED" and row["summary"] == "APPROVAL_EXPIRED"
            for row in s["timeline"]["rows"]), timeout_s=60)
        assert any(row["kind"] == "APPROVAL_REFUSED" and row["summary"] == "APPROVAL_EXPIRED"
            for row in settled["timeline"]["rows"]), settled["timeline"]["rows"]
        assert settled["header"]["verdict"] != "PASS"
        # The expired grant never became a dispatch.
        assert not (workspace / "execution-count.txt").exists()
        # Give the owner thread a moment to settle anything it was going to do.
        time.sleep(0.5)
        assert not (workspace / "execution-count.txt").exists()
    finally:
        second.close()

    with sqlite3.connect(database) as db:
        row = db.execute("SELECT status, consumed_at, decision FROM exact_approvals WHERE request_id=?",
            (ticket,)).fetchone()
        assert row is not None
        status, consumed_at, decision = row
        # Not consumed, and no consumption timestamp fabricated by the refusal path.
        assert status != "CONSUMED", row
        assert consumed_at is None, row
        assert decision is None, row
        # No check, no process fact, no settlement invented for the expired ticket.
        assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM native_process_results").fetchone()[0] == 0
        reservations = db.execute("SELECT started, settlement FROM reservations").fetchall()
        for started, settlement in reservations:
            if settlement is None:
                # An untouched reservation is fine; a started-but-unsettled one would mean
                # something dispatched under an expired grant.
                assert not started, (started, settlement)
            else:
                payload = json.loads(settlement)
                assert payload["outcome_certainty"] != "unknown", payload

# ---------------------------------------------------------------------------------------
# Draft-confirmation routing for a verification-only task.
# ---------------------------------------------------------------------------------------

#: Same trusted declaration as PROMPT but WITHOUT the expected-exit line. That is exactly what
#: makes the host require draft confirmation (`needs_confirmation = ... or not exits`), while the
#: declared verification plan is still complete.
PROMPT_NEEDS_CONFIRMATION = '\u9a8c\u6536\u547d\u4ee4\uff1a["python","-I","checker.py"]'


def _draft_state(record):
    return record.get("host", {}).get("verification_hooks")


def test_confirming_a_verification_only_draft_keeps_its_execution_type(tmp_path):
    """Accepting the draft must re-enter the verification path, not become a model task."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="draft-verify", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT_NEEDS_CONFIRMATION)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingDraft"]), timeout_s=60)
            assert waiting["header"]["execution"] == "WAITING_FOR_CONFIRMATION", waiting["header"]
            draft = waiting["pendingDraft"]
            receipt = service.handle(dict(requestId="accept-draft", method="workbench.confirmDraft",
                payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))
            assert receipt["ok"], receipt
            admitted = wait_snapshot(service, lambda s: s["header"]["runId"] is not None
                or s["availability"]["state"] == "unavailable", timeout_s=60)
            assert admitted["header"]["runId"], admitted["availability"]
            record = json.loads(next((native_state / "start-queue").glob("*.json")).read_text(encoding="utf-8"))
            # The accepted draft must still be the verification-only task it was created as.
            assert record.get("verification_only") is True, sorted(record)
            assert _draft_state(record) == dict(version=1, enabled_generation=1,
                enabled_tool_ids=[], environment_profiles={}), record.get("host", {}).get("verification_hooks")
            assert record.get("run_id") == admitted["header"]["runId"]
    finally:
        backend.close()


def test_rejecting_a_verification_only_draft_admits_nothing(tmp_path):
    """A rejected draft must not be admitted, and must not leave a run behind."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="draft-reject", method="workbench.startVerification",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT_NEEDS_CONFIRMATION)))["ok"]
            waiting = wait_snapshot(service, lambda s: bool(s["pendingDraft"]), timeout_s=60)
            draft = waiting["pendingDraft"]
            assert service.handle(dict(requestId="reject-draft", method="workbench.confirmDraft",
                payload=dict(draftId=draft["draftId"], digest=draft["digest"], decision="reject")))["ok"]
            rejected = wait_snapshot(service, lambda s: s["header"]["execution"] == "CANCELLED", timeout_s=60)
            assert rejected["header"]["runId"] is None
            record = json.loads(next((native_state / "start-queue").glob("*.json")).read_text(encoding="utf-8"))
            assert record["state"] == "DRAFT_REJECTED", record["state"]
            assert "run_id" not in record or record.get("run_id") is None
        # No Core admission was ever written for the rejected draft.
        assert not list((native_state / "tasks").glob("*/authority-v05.sqlite3"))
        assert not (workspace / "execution-count.txt").exists()
    finally:
        backend.close()


# ---------------------------------------------------------------------------------------
# Startup identity: one requestId names one start method.
# ---------------------------------------------------------------------------------------


def test_one_request_id_cannot_start_two_different_kinds_of_task(tmp_path):
    """A reused requestId with a different start METHOD must be refused, not aliased."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    payload = dict(workspacePath=str(workspace), prompt=PROMPT)
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            first = service.handle(dict(requestId="shared-id", method="workbench.startVerification", payload=payload))
            assert first["ok"], first
            # Same requestId, same payload, DIFFERENT method: this is not a replay of the first
            # request, so handing back its task id would silently alias two different intents.
            second = service.handle(dict(requestId="shared-id", method="workbench.start", payload=payload))
            assert second["ok"] is False, second
            assert second["error"]["code"] == "REQUEST_CONFLICT", second
    finally:
        backend.close()

    # ...and the reverse order, on its own host so the first task does not make it SESSION_IN_USE.
    reverse_state = tmp_path / "native-reverse"
    reverse = DesktopService(state_root=reverse_state,
        backend=load_native_backend(configuration, reverse_state))
    try:
        third = reverse.handle(dict(requestId="shared-other", method="workbench.start", payload=payload))
        assert third["ok"], third
        fourth = reverse.handle(dict(requestId="shared-other", method="workbench.startVerification", payload=payload))
        assert fourth["ok"] is False, fourth
        assert fourth["error"]["code"] == "REQUEST_CONFLICT", fourth
    finally:
        reverse.close()


def test_the_same_start_method_and_payload_is_still_a_replay(tmp_path):
    """The identity check must not break ordinary idempotent replay."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _checker(workspace)
    configuration = _verification_config(tmp_path, workspace, executable=Path(sys.executable))
    native_state = tmp_path / "native"
    payload = dict(workspacePath=str(workspace), prompt=PROMPT)
    backend = load_native_backend(configuration, native_state)
    try:
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            first = service.handle(dict(requestId="replay-ok", method="workbench.startVerification", payload=payload))
            assert first["ok"], first
            again = service.handle(dict(requestId="replay-ok", method="workbench.startVerification", payload=payload))
            assert again == first, again
            # Only one task was ever created.
            assert len(list((native_state / "start-queue").glob("*.json"))) == 1
    finally:
        backend.close()
