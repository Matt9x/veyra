"""OV02 consumer boundary controls, with explicit synthetic-cache/Core separation.

All state is a fresh pytest fixture. No original USER-UAT state is opened, no live
provider is contacted, and synthetic captured output is never a file-write effect.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import pytest

from test_ov02_runtime_truth import configuration, call, wait
from zonghe_runtime.desktop.backend import NativeDesktopBackend
from zonghe_runtime.desktop.contracts import project_outcome
from zonghe_runtime.desktop.service import DesktopService, ServiceError, empty_snapshot
from zonghe_runtime.runtime.artifacts import ArtifactStore
from zonghe_runtime.runtime.provider_transport import HttpResponse


EVIDENCE = Path(__file__).resolve().parents[2] / "work/ov02-runtime-truth-20261023/projection/consumer-edges"


def record(name, value):
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    # Preserve every run, including RED, instead of overwriting earlier evidence.
    with (EVIDENCE / (name + "-" + uuid4().hex[:12] + ".json")).open("x", encoding="utf-8") as output:
        json.dump(value, output, ensure_ascii=False, indent=2)


def start_path(config, request_id):
    return next(p for p in (config.state_root / "start-queue").glob("*.json")
                if json.loads(p.read_text(encoding="utf-8"))["request_id"] == request_id)


def task_hashes(config):
    root = config.state_root / "tasks"
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file() and p.suffix != ".lock" and not p.name.endswith(("-shm", "-wal"))}


def synthetic_cache(backend, workspace, tmp_path):
    """Real persisted safe outputs, synthetic presentation identity, zero Core runs."""
    root = tmp_path / "safe-captured-outputs"
    store = ArtifactStore(root=root)
    for index in range(205):
        assert store.store(artifact_id=f"synthetic-output-{index:03d}", stream="stdout",
                           content=f"safe fixture output {index}\n") is not None
    restored = ArtifactStore(root=root)
    outputs = []
    for index in range(205):
        artifact = restored.get(f"synthetic-output-{index:03d}")
        chunk, refusal = restored.read(artifact_id=artifact.artifact_id, limit=128)
        assert refusal is None and chunk.content == f"safe fixture output {index}\n"
        outputs.append(dict(artifactId=artifact.artifact_id, stream=artifact.stream, sizeBytes=artifact.size_bytes,
            totalBytes=artifact.total_bytes, sha256=artifact.digest(), partial=artifact.partial, readable=artifact.readable))
    snapshots = []
    for task in ("synthetic-cache-a", "synthetic-cache-b"):
        value = empty_snapshot("SYNTHETIC_CACHE_ONLY")
        value.update(revision="20", activeSessionId=task, workspace=dict(path=str(workspace)),
            sessions=[dict(sessionId=t, taskId=t, runId=None, state="UNKNOWN", title=t, updatedAt=None)
                      for t in ("synthetic-cache-a", "synthetic-cache-b")])
        value["header"].update(taskId=task, execution="UNKNOWN", verdict="UNKNOWN")
        value["outcome"] = project_outcome(value, facts=dict(capturedOutputs=outputs,
            criteria=[], criteriaComplete=True, toolActionsComplete=True, historical=True), view_id="view-" + task)
        snapshots.append(value)
    with backend._lock:
        backend._snapshot = snapshots[0]
        backend._tasks = {t: dict(task_id=t) for t in ("synthetic-cache-a", "synthetic-cache-b")}
        backend._atomic_json(backend._history_root / "synthetic-cache-b.json", dict(snapshot=snapshots[1], rows=[]))
    return outputs


def test_service_snapshot_cursor_pages_real_captured_outputs_without_file_claims(tmp_path):
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        outputs = synthetic_cache(backend, workspace, tmp_path)
        pages = []
        cursor = None
        while True:
            response = call(service, "workbench.snapshot", {"outcomeCursor": cursor} if cursor else {})
            assert response["ok"], response
            outcome = response["result"]["outcome"]
            pages.append(outcome)
            assert outcome["delivery"]["changes"] == []
            assert outcome["delivery"]["state"] == "NO_PROVEN_FILES"
            assert outcome["page"]["truncated"] is False
            assert outcome["page"]["totalOutputs"] == 205
            cursor = outcome["page"]["nextCursor"]
            if cursor is None:
                break
        assert [len(p["delivery"]["capturedOutputs"]) for p in pages] == [100, 100, 5]
        assert len({p["page"]["viewId"] for p in pages}) == 1
        identifiers = [o["artifactId"] for p in pages for o in p["delivery"]["capturedOutputs"]]
        assert identifiers == [o["artifactId"] for o in outputs]
        assert transport.calls == 0
        assert not (config.state_root / "tasks").exists()
        record("synthetic-cache-pagination", dict(evidenceClass="REAL_DESKTOPSERVICE_SYNTHETIC_CACHE_NO_CORE",
            pages=pages, transportCalls=transport.calls, fileEffectCount=0))


def test_service_cursor_is_rejected_after_selected_session_changes(tmp_path):
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        synthetic_cache(backend, workspace, tmp_path)
        first = call(service, "workbench.snapshot")["result"]
        cursor = first["outcome"]["page"]["nextCursor"]
        assert cursor
        selected = call(service, "workbench.select", dict(sessionId="synthetic-cache-b"), "select-other-cache")
        assert selected["ok"], selected
        response = call(service, "workbench.snapshot", dict(outcomeCursor=cursor))
        assert response.get("error", {}).get("code") == "OUTCOME_CURSOR_STALE", response
        assert transport.calls == 0
        record("synthetic-cache-stale-cursor", dict(evidenceClass="REAL_DESKTOPSERVICE_SYNTHETIC_CACHE_NO_CORE",
            originalViewId=first["outcome"]["page"]["viewId"], selected=selected, stale=response))


def test_real_core_selection_availability_does_not_erase_task_termination(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        first = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the workspace"), "first-unknown")
        assert first["ok"], first
        first_snapshot = wait(service, backend)
        first_task = first_snapshot["activeSessionId"]
        reasons = first_snapshot["outcome"]["execution"]["reasonCodes"]
        first_bytes = start_path(config, "first-unknown").read_bytes()
        second = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the project"), "second-unknown")
        assert second["ok"], second
        second_snapshot = wait(service, backend)
        assert second_snapshot["header"]["execution"] == "UNKNOWN"
        assert call(service, "workbench.select", dict(sessionId=first_task), "select-first")["ok"]
        selected = call(service, "workbench.snapshot")["result"]
        assert selected["availability"]["state"] == "available"
        assert selected["header"]["execution"] == "UNKNOWN"
        assert selected["header"]["terminationReason"] == "MODEL_REQUEST_FAILED_OR_UNKNOWN"
        assert selected["outcome"]["execution"]["reasonCodes"] == reasons
        assert start_path(config, "first-unknown").read_bytes() == first_bytes
        assert transport.calls == 2
        record("real-core-select-preserves-unknown", dict(evidenceClass="REAL_CORE_LOCAL_SYNTHETIC_TRANSPORT",
            first=first_snapshot, second=second_snapshot, selected=selected, transportCalls=transport.calls))


def test_new_bind_refusal_cannot_rewrite_previous_successful_start(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)

    def completed_reply(request, *, timeout_s):
        transport.calls += 1
        return HttpResponse(200, {}, json.dumps(dict(choices=[dict(message=dict(role="assistant", content="Fixture explanation."),
            finish_reason="stop")], usage=dict(prompt_tokens=7, completion_tokens=3, total_tokens=10))).encode())

    monkeypatch.setattr(transport, "send", completed_reply)
    backend = NativeDesktopBackend(config)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        first = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the workspace"), "old-normal")
        assert first["ok"], first
        original = wait(service, backend)
        assert original["header"]["responseEnded"] is True
        assert original["header"]["execution"] == "FINISHED"
        previous_file = start_path(config, "old-normal")
        previous_bytes = previous_file.read_bytes()

        def refuse_new_binding(record, *, verification_only=False):
            assert record["request_id"] == "new-bind-refusal"
            raise ServiceError("OV02_BIND_REFUSED")

        monkeypatch.setattr(backend, "_bind_facade", refuse_new_binding)
        second = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the project"), "new-bind-refusal")
        assert second["ok"], second
        failed = wait(service, backend)
        assert failed["activeSessionId"] == second["result"]["taskId"]
        assert failed["header"]["execution"] == "UNKNOWN"
        assert failed["header"]["terminationReason"] == "OV02_BIND_REFUSED"
        assert previous_file.read_bytes() == previous_bytes, "New task failure contaminated the previous start record"
        new_record = json.loads(start_path(config, "new-bind-refusal").read_text(encoding="utf-8"))
        assert new_record["termination"]["reason"] == "OV02_BIND_REFUSED"
        old_summary = next(s for s in failed["sessions"] if s["taskId"] == first["result"]["taskId"])
        assert old_summary["state"] == "FINISHED"
        assert transport.calls == 1
        record("real-core-new-bind-refusal", dict(evidenceClass="REAL_CORE_OLD_RUN_SYNTHETIC_NEW_BIND_REFUSAL",
            original=original, failed=failed, oldStartUnchanged=True, newTermination=new_record["termination"], transportCalls=transport.calls))


@pytest.mark.parametrize("reopen", [False, True], ids=["live-owner", "reopened-history"])
def test_unknown_resume_is_explicitly_refused_without_model_replay(tmp_path, monkeypatch, reopen):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    config, workspace, transport = configuration(tmp_path)
    backend = NativeDesktopBackend(config)
    service = DesktopService(state_root=tmp_path / "service", backend=backend)
    try:
        start = call(service, "workbench.start", dict(workspacePath=str(workspace), prompt="Explain the workspace"), "unknown-no-replay")
        assert start["ok"], start
        unknown = wait(service, backend)
        assert unknown["header"]["execution"] == "UNKNOWN"
        if reopen:
            service.close()
            backend = NativeDesktopBackend(config)
            service = DesktopService(state_root=tmp_path / "service", backend=backend)
        before = task_hashes(config)
        response = call(service, "workbench.control", dict(verb="resume"), "refuse-unknown-resume")
        after_snapshot = wait(service, backend)
        after = task_hashes(config)
        record("real-core-unknown-resume-" + str(reopen), dict(evidenceClass="REAL_CORE_LOCAL_SYNTHETIC_TRANSPORT",
            reopened=reopen, response=response, after=after_snapshot, transportCalls=transport.calls,
            taskFilesUnchanged=before == after))
        assert response.get("error", {}).get("code") == "MODEL_OUTCOME_UNKNOWN_NO_REPLAY", response
        assert transport.calls == 1
        assert before == after
        assert after_snapshot["outcome"]["execution"]["state"] == "UNKNOWN"
    finally:
        service.close()
