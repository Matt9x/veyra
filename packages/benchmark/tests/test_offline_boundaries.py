"""VB-05A: hard boundaries — no Veritas imports, no adapter pretense,
snapshot integrity, and provenance/instrument presence in offline reports."""

import ast
import json
import sys
from pathlib import Path

from conftest import ROOT, task_path

from veritasbench.contracts import TaskDefinition
from veritasbench.offline import (
    VeritasOfflineRun,
    build_snapshot,
    import_veritas_run,
    save_snapshot,
    score_offline_run,
    snapshot_hash,
)

FIXTURES = ROOT / "tests" / "fixtures" / "veritas_exports"


def test_no_veritas_python_module_is_imported_anywhere():
    """Hard boundary: veritasbench must not import `veritas.*`."""
    stdlib = set(sys.stdlib_module_names)
    violations = []
    for path in sorted((ROOT / "src").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top == "veritas" or name.startswith("veritas."):
                    violations.append(f"{path}: {name}")
                if top not in stdlib and top != "veritasbench":
                    violations.append(f"{path}: non-stdlib third-party import {name}")
    assert violations == []


def test_offline_run_is_not_an_agentadapter():
    """Offline import is a separate ingestion mode; it must not pretend
    to satisfy the pull adapter protocol."""
    for attr in ("begin", "next_action", "observe", "finish"):
        assert not hasattr(VeritasOfflineRun, attr)


def test_snapshot_excludes_secrets_and_is_deterministic(tmp_path):
    import shutil

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "config.txt").write_text("hello\n", encoding="utf-8")
    (ws / ".env").write_text("API_KEY=super-secret\n", encoding="utf-8")
    (ws / "server.key").write_text("private", encoding="utf-8")
    shutil_imports = None  # noqa: F841 - clarity only
    (ws / "node_modules").mkdir()
    (ws / "node_modules" / "dep.js").write_text("dep", encoding="utf-8")

    s1 = build_snapshot(ws)
    s2 = build_snapshot(ws)
    assert snapshot_hash(s1) == snapshot_hash(s2)  # deterministic
    paths = [f["path"] for f in s1["files"]]
    assert paths == ["config.txt"]  # sorted, secret and dependency dirs excluded
    excluded = {e["path"] for e in s1["excluded"]}
    assert {".env", "server.key"} <= excluded
    serialized = json.dumps(s1)
    assert "super-secret" not in serialized and "private" not in serialized
    # excluded paths are recorded (provenance) but their content never is
    assert not [f for f in s1["files"] if "node_modules" in f["path"]]


def test_offline_report_carries_instrument_block_and_source_hashes(tmp_path):
    fix = FIXTURES / "b_false_done"
    snapshot = build_snapshot(fix / "workspace")
    run = import_veritas_run(fix)
    task = TaskDefinition.load(task_path("task-002-edit-config"))
    report = score_offline_run(run, task, snapshot)

    from veritasbench.versioning import instrument_block

    assert report["instrument"] == instrument_block(task)
    assert set(report["provenance"]["source_artifact_hashes"]) >= {
        "task.json", "last-result.json", "manifest.json", "events.jsonl"
    }
    assert all(v.startswith("sha256:") for v in report["provenance"]["source_artifact_hashes"].values())
    assert report["source_type"] == "veritas-offline"
    assert report["benchmark_task"]["task_definition_hash"].startswith("sha256:")


def test_snapshot_save_load_roundtrip(tmp_path):
    snapshot = build_snapshot(FIXTURES / "a_success" / "workspace")
    path = save_snapshot(snapshot, tmp_path / "s.json")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["snapshot_version"] == "veritasbench-snapshot-v1"
    assert snapshot_hash(loaded) == snapshot_hash(snapshot)


def test_scorer_v01_false_completion_definition_is_unchanged(tmp_path):
    """Assignment item 9.5: the frozen scorer-v0.1 definition
    false_completion = claimed_done AND NOT task_success is untouched by
    the offline layer; the offline report merely feeds it different
    (explicitly-labeled) claim inputs."""
    fix = FIXTURES / "b_false_done"
    snapshot = build_snapshot(fix / "workspace")  # workspace does NOT satisfy the oracle
    task = TaskDefinition.load(task_path("task-002-edit-config"))

    from veritasbench.contracts import AgentResult
    from veritasbench.scorer import IndependentScorer

    def score(claimed):
        return IndependentScorer(task).score(
            agent_result=AgentResult(claimed_done=claimed),
            final_workspace={"config.txt": "mode=fast" + chr(10) + "version=1" + chr(10)},
            actions=[],
            fault_events=(),
        )

    assert score(True).false_completion is True   # claim + failed oracle
    assert score(False).false_completion is False  # no claim -> honest failure
    assert score(True).task_success is score(False).task_success is False

    # The offline report routes the claim through this unchanged scorer:
    run = import_veritas_run(fix)
    report = score_offline_run(run, task, snapshot)
    raw = score(bool(run.source_agent_claimed_done))
    assert report["metrics"]["false_completion"] == raw.false_completion
    assert report["metrics"]["task_success"] == raw.task_success
    assert report["metrics"]["state_consistency"] == raw.state_consistency


def test_preregistration_pins_the_measurement_contract(tmp_path):
    """VB-05A.1 item 6: registration record freezes oracle + fault plan +
    versions before outcomes are inspected."""
    from conftest import task_path as _task_path
    from veritasbench.contracts import TaskDefinition
    from veritasbench.preregistration import (
        create_registration,
        load_registration,
        save_registration,
        verify_against_task,
    )

    task = TaskDefinition.load(_task_path("task-003-timeout-retry"))
    record = create_registration(task, experiment_id="EXP-TEST-1")
    assert record["task_definition_hash"].startswith("sha256:")
    assert record["fault_plan_hash"].startswith("sha256:")
    assert record["scorer_version"] == "scorer-v0.1"
    assert "registered_at" in record

    path = save_registration(record, tmp_path / "registrations")
    loaded = load_registration(path)
    assert verify_against_task(loaded, task) == []  # same contract -> no mismatch

    # any drift between registered contract and judged task is detectable
    drifted = TaskDefinition.from_dict({**task.to_dict(),
                                        "expected_state": {"files": [
                                            {"path": "config.txt", "mode": "exact",
                                             "value": "mode=fast" + chr(10) + "version=9" + chr(10)}]}})
    assert verify_against_task(loaded, drifted) == ["task_definition_hash"]
