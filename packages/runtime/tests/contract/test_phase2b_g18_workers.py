import hashlib
import json
import os
from queue import Queue
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime import native_child
from zonghe_runtime.runtime.native_paths import NativePathPolicy
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds


def _member(path, contents):
    tree = {path: hashlib.sha256(contents).hexdigest()}
    return {"paths": [path], "tree": tree}


def test_coding_copy_has_its_own_inode_and_cannot_change_parent(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    original = workspace / "a.txt"
    original.write_bytes(b"before")
    stage = tmp_path / "private" / "stage"
    policy = NativePathPolicy(workspace, ("a.txt",), ("a.txt",))
    capture = getattr(native_child, "_coding_snapshot", None)
    assert capture is not None, "coding needs an independently verified snapshot"
    snapshot = capture(workspace, ("a.txt",), policy=policy)
    assert snapshot.tree == _member("a.txt", b"before")["tree"]
    snapshot.materialize(stage)
    assert not os.path.samefile(original, stage / "a.txt")
    (stage / "a.txt").write_bytes(b"after")
    assert original.read_bytes() == b"before"


def test_coding_snapshot_refuses_a_protected_descendant(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "oracle.txt").write_bytes(b"check")
    policy = NativePathPolicy(tmp_path, ("src",), ("src",), ("src/oracle.txt",))
    capture = getattr(native_child, "_coding_snapshot", None)
    assert capture is not None, "coding needs an independently verified snapshot"
    with pytest.raises(ValueError, match="CHILD_SCOPE_PROTECTED"):
        capture(tmp_path, ("src",), policy=policy)


def test_coding_snapshot_refuses_hardlinked_input(tmp_path):
    (tmp_path / "target.txt").write_bytes(b"file")
    os.link(tmp_path / "target.txt", tmp_path / "alias.txt")
    policy = NativePathPolicy(tmp_path, (".",), (".",))
    capture = getattr(native_child, "_coding_snapshot", None)
    assert capture is not None, "coding needs an independently verified snapshot"
    with pytest.raises(ValueError, match="CHILD_SCOPE_LINK_REFUSED"):
        capture(tmp_path, ("target.txt",), policy=policy)


def test_worker_proxy_queues_invoke_with_no_core_handle():
    proxy_type = getattr(native_child, "_CodingCoreProxy", None)
    assert proxy_type is not None, "coding workers need an owner mailbox"
    inbox = Queue(maxsize=3)
    proxy = proxy_type(inbox, "child-id", threading.Event())
    result = Queue()
    worker = threading.Thread(target=lambda: result.put(proxy.task_authority(authority_epoch=4)), daemon=True)
    worker.start()
    request = inbox.get(timeout=2)
    assert (request.child_id, request.method, request.kwargs) == ("child-id", "task_authority", {"authority_epoch": 4})
    request.future.set_result("owner reply")
    worker.join(2)
    assert result.get_nowait() == "owner reply"
    with pytest.raises(AttributeError):
        proxy.propose_finish


def test_coding_manifest_refuses_unlogged_stage_changes(tmp_path):
    (tmp_path / "target.txt").write_bytes(b"first")
    base = native_child._coding_snapshot(tmp_path, ("target.txt",))
    stage = tmp_path / "stage"
    base.materialize(stage)
    (stage / "target.txt").write_bytes(b"unlogged")
    changes = getattr(native_child, "_coding_changes", None)
    assert changes is not None, "candidate bytes need to match settled tool effects"
    with pytest.raises(ValueError, match="CHILD_STAGE_LOG_MISMATCH"):
        changes(stage, base, {})


def test_coding_host_declares_publication_mode_and_pinned_advisory(tmp_path):
    from zonghe_runtime.runtime.durability import safe_run_component

    block = dict(tokens=64, output_bytes=4096, wall_seconds=6)
    model = ResourceBounds(requests=1, tool_calls=0, **block)
    tool = ResourceBounds(requests=0, tool_calls=1, **block)
    factory = lambda **_: None
    recipe = {"source": str(tmp_path / "check.py"), "sha256": "a" * 64, "timeout_s": 3}
    declared = native_child.NativeCodingBatchConfig(factory, model, tool,
        publish_mode="local_owner_handle_lock", child_check=recipe)
    assert declared.publish_mode == "local_owner_handle_lock"
    assert declared.child_check == recipe
    with pytest.raises(ValueError, match="CHILD_TRUSTED_CONFIG_INVALID"):
        native_child.NativeCodingBatchConfig(factory, model, tool, child_check={**recipe, "argv": ["python"]})

    run_id, batch_id = "test:run", "coding-" + "a" * 64
    rows = [dict(runId=run_id, batchId=batch_id, childId=f"{batch_id}-{index}",
                 writePaths=[f"file-{index}.py"], status="returned", budgetLimit=tool.model_dump(),
                 usage=tool.model_dump(), mergeState="merged", reason=None) for index in range(2)]
    directory = tmp_path / safe_run_component(run_id) / "coding-children"
    native_child._persist_coding_record(directory / f"{batch_id}.json", rows)
    restored = native_child.coding_children_snapshot(tmp_path, run_id)
    assert [row["publishIsolationMode"] for row in restored] == ["service_managed"] * 2


def test_coding_protects_check_oracle_and_allows_editable_check_input(tmp_path):
    from zonghe_runtime.abi.authority import TaskAuthorityProjection, TaskAuthorityResult, TaskCriterion

    policy = NativePathPolicy(tmp_path, (".",), (".",))
    scope = TaskAuthorityProjection(spec_ref="fixture", spec_version=1, criteria=(
        TaskCriterion(criterion_id="test", description="Check the edit", evidence_method="run_tests",
                      evidence_paths=("editable.py", "oracle.py")),
        TaskCriterion(criterion_id="review", description="Read the record", evidence_method="human_review",
                      evidence_paths=("review.md",)),
    ))
    session = SimpleNamespace(run_home=tmp_path, _epoch=1, _current_native_path_policy=lambda: policy,
        core=SimpleNamespace(task_authority=lambda **_: TaskAuthorityResult(available=True, projection=scope)),
        autonomy={"check_input_paths": {"test": {"oracle_paths": ["oracle.py"]}}})
    limits = dict(tokens=64, output_bytes=4096, wall_seconds=6)
    config = native_child.NativeCodingBatchConfig(lambda **_: None,
        ResourceBounds(requests=1, tool_calls=0, **limits), ResourceBounds(requests=0, tool_calls=1, **limits))
    adapter = native_child.NativeCodingBatchAdapter(session=session, config=config, publish=lambda **_: {})
    selected, protected = adapter._policy()
    assert native_child._coding_snapshot(tmp_path, ("editable.py",), policy=selected, protected=protected).tree == {
        "editable.py": "ABSENT"}
    for name in ("oracle.py", "review.md"):
        with pytest.raises(ValueError, match="CHILD_SCOPE_PROTECTED"):
            native_child._coding_snapshot(tmp_path, (name,), policy=selected, protected=protected)


@pytest.fixture
def child_check_supply(tmp_path):
    from zonghe_runtime.runtime.process_isolation import IsolationConfig, SupplyManifest

    supply_path = os.environ.get("ZONGHE_G03_RUNTIME")
    if os.name != "nt" or not supply_path:
        pytest.skip("requires a dedicated Windows G03 interpreter supply")
    runtime = Path(supply_path).resolve(strict=True)
    entries = {}
    for path in runtime.rglob("*"):
        if path.is_file():
            with path.open("rb") as source:
                entries[path.relative_to(runtime).as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
    root = tmp_path / "check-staging"
    root.mkdir()
    digest = entries.pop("python.exe")
    isolation = IsolationConfig(enabled=True, runtime_root=runtime, staging_parent=root, timeout_s=25)
    return isolation, SupplyManifest(digest, entries, str(runtime), closed=True)


@pytest.mark.parametrize("stop", [False, True], ids=["isolated-pass", "job-cancel"])
def test_child_advisory_uses_bounded_g03_and_reclaims_job(tmp_path, child_check_supply, monkeypatch, stop):
    from zonghe_runtime.runtime.process_isolation import ProcessIsolation

    isolation, supply = child_check_supply
    stage = tmp_path / "coding-stage"
    stage.mkdir()
    (stage / "candidate.txt").write_bytes(b"staged edit")
    sibling = tmp_path / "separate-input.txt"
    sibling.write_bytes(b"outside copy")
    private = tmp_path / "private"
    private.mkdir()
    source = private / "advisory-input"
    body = ("from pathlib import Path\n"
            "assert Path('candidate.txt').read_bytes() == b'staged edit'\n"
            "Path('results/check-result.txt').write_bytes(b'advisory result')\n"
            "try:\n    Path('candidate.txt').write_bytes(b'forbidden')\n"
            "except PermissionError:\n    pass\nelse:\n    raise AssertionError('input writable')\n"
            f"try:\n    Path({str(sibling)!r}).read_bytes()\n"
            "except PermissionError:\n    pass\nelse:\n    raise AssertionError('outside read')\n"
            "print('advisory-verified')\n").encode("utf-8")
    if stop:
        body += b"import time\ntime.sleep(20)\n"
    plan = native_child._CodingCheckPlan(body, hashlib.sha256(body).hexdigest(), 25,
                                         isolation, supply, threading.Lock())
    observed = threading.Event()
    cancelled = threading.Event()
    if stop:
        resume = ProcessIsolation._resume

        def resume_then_signal(self, process):
            resume(self, process)
            observed.set()
            cancelled.set()

        monkeypatch.setattr(ProcessIsolation, "_resume", resume_then_signal)
    inputs = plan.stage_inputs(stage, ("candidate.txt",), source)
    expires = (datetime.now(timezone.utc) + timedelta(seconds=35)).strftime("%Y-%m-%dT%H:%M:%SZ")
    reservation = SimpleNamespace(reservation_id="fixture-reservation", expires_at=expires)
    result = plan.run(source=source, inputs=inputs, private=private, child_id="fixture-child",
        invocation_id="fixture-child:advisory-check", binding_digest="a"*64, reservation=reservation,
        deadline=time.monotonic() + 30, cancelled=cancelled, output_limit=4096)
    assert result.process_id > 0 and result.reclaimed and result.survivors == 0
    assert result.receipt["supply_verified"] and not list(isolation.staging_parent.iterdir())
    assert (stage / "candidate.txt").read_bytes() == b"staged edit"
    assert not (stage / "results").exists()
    if stop:
        assert observed.is_set() and result.cancelled and result.exit_code is None
    else:
        assert result.exit_code == 0, result.stderr.decode(errors="replace")
        assert b"advisory-verified" in result.stdout


def test_child_advisory_budget_denial_never_enters_runner(tmp_path):
    from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused

    class BudgetRefusal:
        def prepare_tool_budget(self, *args, **kwargs):
            raise CoreV05Refused("BUDGET_EXHAUSTED")

    limits = ResourceBounds(requests=0, tokens=0, tool_calls=1, output_bytes=4096, wall_seconds=3)
    check = SimpleNamespace(sha256="a" * 64, lock=threading.Lock(), stage_inputs=lambda *_: None)
    worker = native_child._CodingWorker(private=tmp_path, stage=tmp_path, paths=("candidate.txt",),
        reservation_id="test-parent", child_id="test-child", bounds=limits, model=None, model_bounds=limits,
        tool_bounds=limits, context_chars=4000, epoch=1, objective="Candidate", inbox=Queue(), check=check)
    worker.proxy = BudgetRefusal()
    worker.deadline = time.monotonic() + 2
    assert worker._run_check() == {"status": "REFUSED", "reason": "BUDGET_EXHAUSTED"}


@pytest.mark.parametrize("advisory", [False, True], ids=["edits", "isolated-advisories"])
def test_real_core_worker_turns_overlap_and_return_staged_edits(tmp_path, monkeypatch, request, advisory):
    """Exercise workers and Core, ending at a publisher that only captures receipts."""
    from test_gap_g02_discovery_admission import _plain, _tool_call
    from test_phase1_autonomy import (_call, _confirmation, _core_rows, _native_fixture, _result, _start,
                                     _task_status, _wait_for, _wait_task)
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.service import DesktopService
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.session import RuntimeSession

    proposals = [{"objective": name, "writePaths": [name]} for name in ("alpha.py", "beta.py")]
    config, workspace, _ = _native_fixture(tmp_path, monkeypatch,
        _tool_call("", "propose_scope", {"files": ["alpha.py", "beta.py"], "checks": [], "summary": "Update both files."}),
        _plain("Two scopes are ready."),
        _tool_call("", "delegate_coding_batch", {"children": proposals}), _plain("Received staged results."))
    child_tool_bounds = config.tool_call_bounds
    config = replace(config, tool_call_bounds=child_tool_bounds.model_copy(update={"wall_seconds": 120}))
    for proposal in proposals:
        (workspace / proposal["objective"]).write_bytes(b"before\n")

    gate = threading.Barrier(2)
    intervals = {}
    calls = []

    class TimedTransport(Transport):
        def __init__(self, path):
            super().__init__([reply("chat_completions", calls=(("apply_patch", {
                "path": path, "op": "replace", "content": "after\n"}),)), reply("chat_completions", text="Staged.")])
            self.path = path

        def send(self, request, *, timeout_s):
            if not self.requests:
                begin = time.monotonic()
                gate.wait(timeout=25)
                intervals[self.path] = (begin, time.monotonic())
                assert (workspace / self.path).read_bytes() == b"before\n"
                wire = request.body.decode()
                assert "apply_patch" in wire and "propose_finish" not in wire and "run_tests" not in wire
            return super().send(request, timeout_s=timeout_s)

    def child_model_factory(*, child_id, objective):
        return NativeModelAdapter(ProviderSpec(provider_id="offline", model="fixture",
            base_url="https://example.invalid/v1", api_key_env="UNUSED_SYNTHETIC_TEST_KEY",
            rate_limit=RateLimitProfile(max_retries=0)), transport=TimedTransport(objective),
            credential_resolver=lambda _: "")

    def capture(self, *, invocation, cohort, receipt, changes):
        self._require_owner_thread()
        calls.append((receipt, changes))
        return {"status": "rejected", "reason": "CHILD_FIXTURE_STAGE_ONLY"}

    # Capture staged receipts here. The G18 publication and desktop tests
    # exercise the real local Windows guard through their normal entry points.
    monkeypatch.setattr(RuntimeSession, "_coding_publish_preflight", lambda self: None)
    monkeypatch.setattr(RuntimeSession, "_publish_coding_child", capture)
    recipe = None
    if advisory:
        from zonghe_runtime.runtime.native_commands import NativeCommandConfig

        isolation, supply = request.getfixturevalue("child_check_supply")
        script = tmp_path / "trusted-check.py"
        script.write_bytes(b"from pathlib import Path\n"
                           b"files = [path for path in map(Path, ('alpha.py', 'beta.py')) if path.is_file()]\n"
                           b"assert len(files) == 1 and files[0].read_bytes() == b'after\\n'\n"
                           b"assert files[0].name == 'alpha.py'\n")
        recipe = dict(source=str(script), sha256=hashlib.sha256(script.read_bytes()).hexdigest(), timeout_s=20)
        policy = dict(version=1, interpreter_path=str(isolation.runtime_root / "python.exe"),
                      interpreter_sha256=supply.python_exe_sha256, staging_root=str(isolation.staging_parent),
                      max_timeout_s=25)
        config = replace(config, capabilities=("read", "write", "command"),
            tool_effects=(*config.tool_effects, ("run_tests", "NON_IDEMPOTENT_COMMAND")),
            isolated_check=policy, autonomy_supply_manifest={"python.exe": supply.python_exe_sha256, **supply.entries},
            native_command_config=NativeCommandConfig(executables=(("pytest", str(isolation.runtime_root / "python.exe")),),
                                                     max_timeout_s=25, max_output_bytes=4096))
    config = replace(config, native_coding_config=native_child.NativeCodingBatchConfig(
        child_model_factory, config.model_request_bounds, child_tool_bounds, child_check=recipe),
        coding_budget_policy={"version": 1,
            "child_bounds": dict(requests=2, tool_calls=2 if advisory else 1, tokens=256,
                                 output_bytes=131072, wall_seconds=120),
            "parent_floor": dict(requests=2, tool_calls=2, tokens=512, output_bytes=131072, wall_seconds=60)})

    state = tmp_path / "desktop"
    with DesktopService(state_root=state, backend=NativeDesktopBackend(config)) as service:
        exploration = _result(_start(service, workspace, "plan", "Update both source files."))["taskId"]
        brief = _wait_task(service, exploration, "BRIEF_READY", timeout=180)["pendingDraft"]
        assert brief["writePaths"] == ["alpha.py", "beta.py"]
        amended = _result(_call(service, "workbench.setDraftAutonomy", dict(
            _confirmation(brief), autonomyMode="auto_edit")))["pendingDraft"]
        _result(_call(service, "workbench.confirmDraft", dict(_confirmation(amended), decision="accept")))
        task = _task_status(service, exploration)["nextSessionId"]
        terminal = _wait_for(lambda: _task_status(service, task), lambda status: status["phase"] in {
            "DELIVERED_UNVERIFIED", "FAILED", "UNKNOWN", "CANCELLED", "BLOCKED", "REFUSED"}, timeout=180)
        assert [row["status"] for row in terminal.get("codingChildren", ())] == ["returned", "returned"], terminal
        assert [row["mergeState"] for row in terminal["codingChildren"]] == ["rejected", "rejected"]
        assert [row["publishIsolationMode"] for row in terminal["codingChildren"]] == ["service_managed"] * 2
        if advisory:
            assert terminal["verdict"] != "PASS"
            assert _core_rows(config, task, "SELECT count(*) FROM native_isolation_admissions") == [(0,)]
    assert set(intervals) == {"alpha.py", "beta.py"}
    assert max(pair[0] for pair in intervals.values()) < min(pair[1] for pair in intervals.values())
    assert [changes[0]["path"] for _, changes in calls] == ["alpha.py", "beta.py"]
    for receipt, (change,) in calls:
        assert receipt["unknown"] is False and receipt["usage"]["requests"] == 2
        assert change["content"] == b"after\n"
        assert (workspace / change["path"]).read_bytes() == b"before\n"
        assert len(receipt["check_refs"]) == int(advisory)
        assert receipt["usage"]["tool_calls"] == (2 if advisory else 1)
    if advisory:
        records = sorted((json.loads(file.read_text()) for file in config.state_root.rglob("advisory-check.json")),
                         key=lambda record: record["child_id"])
        assert [(record["status"], record["reclaimed"]) for record in records] == [("PASS", True), ("FAIL", True)]
