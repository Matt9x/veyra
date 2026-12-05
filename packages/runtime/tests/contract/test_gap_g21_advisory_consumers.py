import hashlib
import itertools
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import sysconfig
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import pytest

from test_phase2a_cache import enqueue, peer, response, text_item
from zonghe_runtime.desktop.native_config import AdvisoryConfig, AdvisorySnapshot
from zonghe_runtime.desktop.native_settings import SettingsError, parse_settings_intent
from zonghe_runtime.runtime.native_paths import open_advisory_snapshot
from zonghe_runtime.runtime.skill_routing import (
    AdvisoryConsumer, AdvisoryRefused, _MEMORY_TABLES, _forge_advice, _memory_candidates,
    _policy_advice, _visible_claims,
)


RUNTIME = Path(__file__).resolve().parents[2]
SIBLINGS = (
    ("memory_graph", "veritas_memory_graph", "memory-graph"),
    ("retrieval_policy", "veritas_retrieval_policy", "retrieval-policy"),
    ("skillforge", "veritas_skillforge", "skillforge"),
)
AT = "2026-01-02T00:00:00Z"


def test_advisory_settings_accept_only_named_booleans():
    controls = {"memory_graph": True, "retrieval_policy": False, "skillforge": True}
    assert parse_settings_intent({"advisory_controls": controls}).model_dump(
        exclude_unset=True
    ) == {"advisory_controls": controls}
    for key in ("db_path", "root", "module", "raw_skill", "exam", "promote"):
        with pytest.raises(SettingsError):
            parse_settings_intent({"advisory_controls": {key: True}})
    for value in ({}, None, {"memory_graph": "on"}, {"memory_graph": None}):
        with pytest.raises(SettingsError):
            parse_settings_intent({"advisory_controls": value})


def test_all_disabled_never_import_optional_packages_or_open_databases(monkeypatch, tmp_path):
    import builtins

    original_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        assert not name.startswith(tuple(module for _, module, _ in SIBLINGS))
        return original_import(name, *args, **kwargs)

    def reject(*args, **kwargs):
        pytest.fail("SQLite opened with all advisory sources OFF")

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(sqlite3, "connect", reject)
    config = AdvisoryConfig(snapshots=[registration(tmp_path, tmp_path / "absent.sqlite")])
    consumer = AdvisoryConsumer(config, tmp_path / "workspace", (), "plain text")
    value = consumer.collect(turn=0, at=AT, correction="", inputs=(), previous=None, persist=lambda _: True)
    assert value == ("", ())
    assert all(row == (False, None) for row in consumer.last_outcome[0].values())


@pytest.mark.parametrize("present", list(itertools.product((False, True), repeat=3)))
def test_each_optional_package_combination_in_a_clean_process(present, tmp_path, peer):
    if any(present):
        for (_, module, _), enabled in zip(SIBLINGS, present):
            if enabled:
                pytest.importorskip(module)
    roots = [str(RUNTIME / "src")]
    roots.extend(str(RUNTIME.parent / directory / "src")
                 for (_, _, directory), enabled in zip(SIBLINGS, present) if enabled)
    # Explicit dependency paths retain Pydantic while -S disables editable .pth files.
    roots.extend(dict.fromkeys(sysconfig.get_path(kind) for kind in ("purelib", "platlib")))
    snippet = """
import json,sys,time
from pathlib import Path
from importlib.util import find_spec
from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
from zonghe_runtime.desktop.local_channel import LocalChannelServer
from zonghe_runtime.desktop.native_config import AdvisoryConfig, NativeProviderConfig, NativeProviderService
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_cli import main
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
names = ("veritas_memory_graph","veritas_retrieval_policy","veritas_skillforge")
present = [find_spec(name) is not None for name in names]
print(json.dumps(present))
root, runtime = Path.cwd(), Path(sys.argv[1])
workspace = root / "workspace"
workspace.mkdir()
provider = NativeProviderConfig(provider_id="advisory-test", name="Fixture", model="fixture",
    protocol="openai_responses", base_url=sys.argv[2], credential_mode="none", streaming=False)
backend = NativeDesktopBackend(NativeBackendConfig(
    core_root=runtime.parent / "core", runtime_root=runtime, state_root=root / "native",
    workspace_allowlist=(workspace,), provider_service=NativeProviderService(provider,test_profile=True,max_output_bytes=65536),
    task_budget=ResourceBounds(requests=7,tool_calls=10,tokens=10000,output_bytes=1000000,wall_seconds=300),
    model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=2000,output_bytes=4096,wall_seconds=30),
    tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=65536,wall_seconds=30),
    advisory=AdvisoryConfig(memory_graph=True,retrieval_policy=True,skillforge=True)))
def request(method,payload,request_id):
    reply=service.handle(dict(requestId=request_id,method=method,payload=payload))
    assert reply["ok"],reply.get("error")
    return reply["result"]
with DesktopService(state_root=root/"state",backend=backend) as service, LocalChannelServer(service):
    task=request("workbench.start",{"workspacePath":str(workspace),"prompt":"plain input"},"start")
    deadline=time.monotonic()+25
    while not request("workbench.snapshot",{},"poll")["header"]["responseEnded"]:
        assert time.monotonic()<deadline,"plain text turn did not complete"
        time.sleep(.05)
    assert main(["--state-root",str(root/"state"),"status","--session",task["taskId"]]) == 0
"""
    enqueue(peer, response([text_item("Plain text remains available")]))
    result = subprocess.run([sys.executable, "-B", "-S", "-c", snippet, str(RUNTIME), peer[0]], cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(roots), "PYTHONNOUSERSITE": "1"},
        capture_output=True, encoding="utf-8", timeout=40)
    assert result.returncode == 0, result.stderr
    discovered, status = map(json.loads, result.stdout.splitlines())
    assert discovered == list(present)
    assert status["ok"]
    statuses = status["result"]["advisoryState"]["components"]
    for (key, _, _), enabled in zip(SIBLINGS, present):
        expect = None if key == "retrieval_policy" else "SOURCE_NOT_REGISTERED"
        assert statuses[key]["enabled"]
        assert statuses[key]["subcode"] == (expect if enabled else "PACKAGE_MISSING")
    assert len(peer[2]) == 1
    assert "UNTRUSTED_ADVISORY_DATA" not in json.dumps(peer[2][0][1])


def test_incompatible_package_is_reported_without_body(tmp_path):
    package = tmp_path / "veritas_memory_graph"
    package.mkdir()
    (package / "__init__.py").write_text("raise ImportError('PRIVATE_PACKAGE_TRACE')", encoding="utf-8")
    script = "from zonghe_runtime.desktop.native_config import AdvisoryConfig; " \
             "from zonghe_runtime.runtime.skill_routing import advisory_components; " \
             "print(advisory_components(AdvisoryConfig(memory_graph=True)))"
    result = subprocess.run([sys.executable, "-B", "-c", script], cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(RUNTIME / "src")}, capture_output=True,
        encoding="utf-8", timeout=20, check=True)
    assert "PACKAGE_INCOMPATIBLE" in result.stdout
    assert "PRIVATE_PACKAGE_TRACE" not in result.stdout + result.stderr


def registration(tmp_path, path, **kwargs):
    data = dict(kind="memory_graph", workspace=str(tmp_path / "workspace"), root=str(tmp_path),
                path=str(path), sha256=hashlib.sha256(path.read_bytes() if path.exists() else b"").hexdigest(),
                project="demo", disclosure="PUBLIC")
    return AdvisorySnapshot(**{**data, **kwargs})


def memory_snapshot(tmp_path):
    mg = pytest.importorskip("veritas_memory_graph")
    path = tmp_path / "memory.sqlite"
    with mg.MemoryGraph(str(path), clock=lambda: "2026-01-01T00:00:00Z") as graph:
        one = graph.remember("边界 cache_key MEMORY_WITNESS_ALPHA", "project:demo", "file", "notes/a")
        two = graph.remember("边界 cache_key MEMORY_WITNESS_BETA", "project:demo", "file", "notes/b")
        three = graph.remember("边界 cache_key PRIVATE_WITNESS", "project:demo", "file", "notes/c",
                               metadata={"access_classification": "RESTRICTED"})
        graph.remember("边界 cache_key OUTSIDE_WITNESS", "global", "file", "notes/world")
        graph.remember("边界 cache_key EXPIRED_WITNESS", "project:demo", "file", "notes/old",
                       valid_until=AT)
        for rival in (two, three):
            graph.relate(one.id, "CONTRADICTS", rival.id,
                         provenance={"source": "file", "source_ref": "notes/evidence"})
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    if os.name != "nt":
        path.chmod(0o444)
    return path


def test_memory_mixed_queries_conflicts_and_bytes(tmp_path):
    path = memory_snapshot(tmp_path)
    reg = registration(tmp_path, path)
    before = path.read_bytes()
    names = set(tmp_path.iterdir())
    for query in ("边界", "cache_key", "边界 cache_key"):
        candidates = _memory_candidates(reg, query, AT, ())
        visible = _visible_claims(candidates)
        raw = json.dumps(visible)
        assert "MEMORY_WITNESS_ALPHA" in raw and "MEMORY_WITNESS_BETA" in raw
        assert "CONFLICT" in raw and "UNCERTAIN" in raw
        assert all(value not in raw for value in ("PRIVATE_WITNESS", "OUTSIDE_WITNESS", "EXPIRED_WITNESS"))
    assert path.read_bytes() == before and set(tmp_path.iterdir()) == names


def test_readonly_snapshot_rejects_writes_attach_and_wal(tmp_path):
    path = memory_snapshot(tmp_path)
    reg = registration(tmp_path, path)
    with open_advisory_snapshot(reg, tables=_MEMORY_TABLES, fts=True) as db:
        for sql in ("UPDATE claims SET content='other'", "ATTACH DATABASE ':memory:' AS second",
                    "PRAGMA query_only=OFF", "SELECT sql FROM sqlite_master"):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(sql).fetchall()
    wal = Path(str(path) + "-wal")
    wal.touch()
    with pytest.raises(ValueError, match="SOURCE_REFUSED"):
        with open_advisory_snapshot(reg, tables=_MEMORY_TABLES, fts=True):
            pytest.fail("WAL sidecar was admitted")
    wal.unlink()
    with pytest.raises(ValueError, match="SOURCE_REFUSED"):
        with open_advisory_snapshot(reg.model_copy(update={"sha256": "0" * 64}), tables=_MEMORY_TABLES):
            pytest.fail("changed snapshot was admitted")
    with pytest.raises(ValueError, match="SOURCE_REFUSED"):
        with open_advisory_snapshot(reg, forbidden_roots=[tmp_path], tables=_MEMORY_TABLES):
            pytest.fail("workspace/state root was admitted")


def test_readonly_snapshot_refuses_oversize_and_link(tmp_path):
    path = memory_snapshot(tmp_path)
    huge = tmp_path / "huge.sqlite"
    with huge.open("wb") as handle:
        handle.truncate((32 << 20) + 1)
    with pytest.raises(ValueError, match="SOURCE_REFUSED"):
        with open_advisory_snapshot(registration(tmp_path, huge), tables=_MEMORY_TABLES):
            pytest.fail("oversized file was admitted")
    link = tmp_path / "hardlink"
    os.link(path, link)
    with pytest.raises(ValueError):
        with open_advisory_snapshot(registration(tmp_path, link), tables=_MEMORY_TABLES):
            pytest.fail("linked file was admitted")
    link.unlink()
    if os.name == "nt":
        alias = tmp_path / "directory-alias"
        command = "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:PHASE2C_LINK -Target $env:PHASE2C_TARGET | Out-Null"
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", command], check=True,
                       env={**os.environ, "PHASE2C_LINK": str(alias), "PHASE2C_TARGET": str(tmp_path)})
        try:
            with pytest.raises(ValueError):
                with open_advisory_snapshot(registration(tmp_path, alias / path.name), tables=_MEMORY_TABLES):
                    pytest.fail("reparse segment was admitted")
        finally:
            alias.rmdir()


def test_policy_order_clocks_withheld_and_content_free_record(tmp_path):
    rp = pytest.importorskip("veritas_retrieval_policy")
    path = memory_snapshot(tmp_path)
    for disclose in (False, True):
        rows = _memory_candidates(registration(tmp_path, path, disclose_ref_safe=disclose),
                                  "边界", AT, ())
        restricted = next(row for row in rows if row["access"] == "RESTRICTED")
        redacted = {**restricted, "id": "redacted-other", "access": "REDACTED"}
        rows.append(redacted)
        first = _policy_advice(rp, rows, ("边界",), 3, (), (0, 0, 0), "demo")
        assert _policy_advice(rp, rows[::-1], ("边界",), 3, (), (0, 0, 0), "demo") == first
        record, selected, ledger, limits = first
        assert selected and restricted["id"] not in selected and redacted["id"] not in selected
        assert all(item["provenance"]["retrieved_at"] == 3 for item in record["selected_items"])
        withheld = next(conflict["withheld"] for conflict in record["attached_conflicts"] if conflict["availability"] == "WITHHELD")
        assert withheld["source_ref"] == ("notes/c" if disclose else None)
        assert "PRIVATE_WITNESS" not in json.dumps(record) and "MEMORY_WITNESS" not in json.dumps(record)
        without = [row for row in rows if row["access"] == "PUBLIC"]
        absent = _policy_advice(rp, without, ("边界",), 3, (), (0, 0, 0), "demo")[0]
        assert any(link["availability"] == "UNAVAILABLE" for link in absent["attached_conflicts"])
        assert not _policy_advice(rp, without, ("边界",), 4, ledger, limits, "demo")[1]
    with pytest.raises(AdvisoryRefused, match="POLICY_STOP"):
        _policy_advice(rp, [], ("边界",), 8, (), (8, 0, 0), "demo")
    with pytest.raises(AdvisoryRefused, match="POLICY_STOP"):
        _policy_advice(rp, [], ("边界",), 1, tuple(map(str, range(64))), (0, 0, 0), "demo")


def test_reviewed_inputs_and_restart_do_not_revive_source_bytes(tmp_path):
    pytest.importorskip("veritas_retrieval_policy")
    path = tmp_path / "review.json"
    path.write_text(json.dumps([dict(content="cache_key APPROVED_REVIEW_WITNESS", source_ref="docs/cache"),
        dict(content="cache_key SECRET_PATH_WITNESS", source_ref=".env")]), encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o444)
    reg = registration(tmp_path, path, kind="reviewed_input")
    config = AdvisoryConfig(retrieval_policy=True, snapshots=[reg])
    workspace = tmp_path / "workspace"
    audits = []

    def collect(consumer, turn, previous=None):
        return consumer.collect(turn=turn, at=AT, correction="", inputs=(), previous=previous,
                                persist=lambda record: not audits.append(record))[0]

    assert "APPROVED_REVIEW_WITNESS" in collect(AdvisoryConsumer(config, workspace, (), "cache_key"), 0)
    assert "SECRET_PATH_WITNESS" not in json.dumps(audits)
    assert "APPROVED_REVIEW_WITNESS" not in json.dumps(audits)
    replay = AdvisoryConsumer(config, workspace, (), "cache_key")
    assert collect(replay, 1, audits[-1]["state"]) == ""
    path.unlink()
    assert collect(AdvisoryConsumer(config, workspace, (), "cache_key"), 2, audits[-1]["state"]) == ""


def forge_snapshot(tmp_path, mutation):
    pytest.importorskip("veritas_skillforge")
    from veritas_skillforge import contracts as c
    from veritas_skillforge.promotion import derive_decision_id
    from veritas_skillforge.store import SQLiteStore
    from veritas_skillforge.validation import derive_run_id

    path = tmp_path / "forge.sqlite"
    store = SQLiteStore(str(path), now_fn=lambda: AT)
    try:
        proposer = c.Actor(c.ActorRole.PROPOSER_AGENT, "fixture-proposer")
        curator = c.Actor(c.ActorRole.HUMAN_CURATOR, "fixture-curator")
        spec = c.CandidateSpec("layout", "FORGE_ADVISORY_WITNESS avoid duplicate labels",
            c.TriggerSpec(("coding",)), c.ScopeSpec(c.ScopeLevel.PROJECT, "demo"), (),
            c.SkillProcedure((c.ProcedureStep(0, "PROCEDURE_WITNESS must stay in SQLite"),)))
        digest = spec.content_hash()
        ref = store.insert_skill_row(skill_id=spec.name, version=1, spec=spec, proposer=proposer,
                                     status=c.SkillStatus.CANDIDATE, created_at=AT)
        assignment = c.ValidationAssignment("assigned", spec.name, 1, "policy-v1", "registry-v1",
                                            {"REPLAY": ("exam",), "REGRESSION": ("regress",)})
        store.put_assignment(assignment, AT)

        def record(fixture, kind, tier, result):
            return c.ValidationRecord(run_id=derive_run_id("assigned", fixture, digest),
                skill_id=spec.name, version=1, validation_type=kind, fixture_id=fixture, task_ref=fixture,
                assignment_id="assigned", promotion_policy_version="policy-v1", evidence_tier=tier,
                result=result, failure_category=None, precondition_status={}, side_effects=(),
                authority_violation=False, authority_reason=None, user_work_damage=False,
                reason_codes=(), validator_id=c.VALIDATION_ENGINE_ACTOR.id, evidence_refs=("reviewed-proof",),
                created_at=AT)

        tier = c.EvidenceTier.FIXTURE_ONLY if mutation in ("fixture", "forged-tier") else c.EvidenceTier.LIVE_VALIDATED
        credited = record("exam", c.ValidationType.REPLAY, tier, c.ValidationOutcome.PASS)
        store.insert_validation_record(credited)
        if mutation == "regression":
            store.insert_validation_record(record("regress", c.ValidationType.REGRESSION,
                                                  c.EvidenceTier.LIVE_VALIDATED, c.ValidationOutcome.FAIL))
        decision = c.PromotionDecision(spec.name, 1, c.Verdict.PASS, (c.CheckResult("fixture-oracle", True, "pass"),),
            (), (credited.run_id,), ("assigned",), digest, "policy-v1", "safety-v1",
            tier if mutation == "fixture" else c.EvidenceTier.LIVE_VALIDATED, committed_by=curator, committed_at=AT)
        store.insert_promotion_decision(replace(decision, decision_id=derive_decision_id(decision)))
        store.append_status_event(ref, to_status=c.SkillStatus.VALIDATED, reason_codes=(),
                                  actor=c.VALIDATION_ENGINE_ACTOR)
        store.append_status_event(ref, to_status=c.SkillStatus.PROMOTED, reason_codes=("PROMOTION_PASS",), actor=curator)
    finally:
        store.close()
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA journal_mode=DELETE")
        if mutation in ("CANDIDATE", "VALIDATED", "REJECTED", "DISABLED", "SUPERSEDED", "EVALUATED",
                        "DEPRECATED", "REVOKED", "UNKNOWN"):
            db.execute("UPDATE skills SET status=?", (mutation,))
        elif mutation == "hash":
            db.execute("UPDATE skills SET content_hash=?", ("0" * 64,))
        elif mutation == "payload":
            db.execute("UPDATE skills SET payload_json=replace(payload_json,'FORGE_ADVISORY_WITNESS','FORGED')")
        elif mutation == "event":
            db.execute("DELETE FROM status_events WHERE to_status='VALIDATED'")
        elif mutation == "actor":
            db.execute("UPDATE status_events SET actor_json=? WHERE to_status='PROMOTED'",
                       (json.dumps(proposer.to_dict()),))
    if os.name != "nt":
        path.chmod(0o444)
    return path


@pytest.mark.parametrize("mutation", ["valid", "fixture", "forged-tier", "regression", "hash", "payload",
    "event", "actor", "CANDIDATE", "VALIDATED", "REJECTED", "DISABLED", "SUPERSEDED", "EVALUATED",
    "DEPRECATED", "REVOKED", "UNKNOWN"])
def test_forge_licensed_event_hash_and_evidence_rows(tmp_path, mutation):
    path = forge_snapshot(tmp_path, mutation)
    notes = _forge_advice(registration(tmp_path, path, kind="skillforge"), ())
    if mutation == "valid":
        assert len(notes) == 1 and "FORGE_ADVISORY_WITNESS" in notes[0]["text"]
        assert "PROCEDURE_WITNESS" not in json.dumps(notes)
    else:
        assert not notes


@pytest.mark.parametrize("protocol", ("chat_completions", "openai_responses"))
def test_g20_protected_wire_prefix_identical_with_advice(protocol):
    from test_phase2a_cache import provider_spec
    from zonghe_runtime.runtime.cache_marker import CacheMarkerConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.model_turns import ModelTurnResult, ModelUsage, TurnTermination

    model = NativeModelAdapter(provider_spec("https://api.openai.com/v1"), protocol=protocol,
        openai_prompt_cache=True, cache_marker_config=CacheMarkerConfig(True, "openai_prompt_cache_key_v1", "gpt-fixture"),
        credential_resolver=lambda _: "")
    model._history.append(("assistant", ModelTurnResult("one", protocol, TurnTermination.RESPONSE_ENDED,
                                                           "same history", (), ModelUsage())))
    manifest = SimpleNamespace(model_schema=lambda: [dict(name="one", description="lookup",
        parameters={"type": "object", "properties": {}})])
    first = model._request("current tail", manifest, protected="Z0 protected\nZ1 protected").body
    digest = model._cache_prefix_report["prefix_sha256"]
    second = model._request("current tail", manifest, protected="Z0 protected\nZ1 protected",
                            advisory='UNTRUSTED_ADVISORY_DATA\n{"text":"witness"}').body
    assert first.split(b"current tail")[0] == second.split(b"current tail")[0]
    assert model._cache_prefix_report["prefix_sha256"] == digest
    docs = [json.loads(raw) for raw in (first, second)]
    items = "input" if protocol == "openai_responses" else "messages"
    assert docs[0][items][-1]["content"] == "current tail"
    assert docs[1][items][-1]["content"].startswith("current tail\nUNTRUSTED_ADVISORY_DATA")
    docs[1][items][-1] = docs[0][items][-1]
    assert docs[0] == docs[1]
    assert docs[0]["prompt_cache_key"]
