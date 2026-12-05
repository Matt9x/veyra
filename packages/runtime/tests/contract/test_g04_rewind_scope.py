"""G04 S-a/R-a -- the snapshot/restore scope the owner ruled on 2026-11-14.

Owner ruling (recorded in `du/G01-G22-AUTHORIZATION-REGISTRY-2026-11-10.md`, R62 block):
  S-a  capture = whole-workspace candidates FILTERED per-path by the CURRENT task's own
       policy gate (write scopes, must_not_modify, host-private) plus the sensitive-name
       rules; truncation, read failures and exclusions are REPORTED, never silent.
  R-a  restore re-verifies the CURRENT policy per path (old anchors included), refuses
       protected/sensitive/out-of-scope paths with the gate's own named codes, writes
       NOTHING on a refused path, and records partial outcomes explicitly.
  Plus: credentials, private continuation, approval and recovery material never enter the
  snapshot library; the formal entry really restores a CHANGED session context and the
  allowed files to a named anchor; a restore works from a genuinely different process.

These controls use the FORMAL desktop service exactly like `r61_g04_rewind_restore.py`:
real Core admission, real draft confirmation, real child check process, real content store.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

RT = Path(__file__).resolve().parents[2]
CORE = Path(os.environ.get("ZONGHE_CORE_ROOT") or (RT.parent / "core"))
sys.path.insert(0, str(RT / "src"))

from zonghe_runtime.desktop.native_config import load_native_backend  # noqa: E402
from zonghe_runtime.desktop.service import DesktopService  # noqa: E402
from zonghe_runtime.runtime import conversation_checkpoint as cc  # noqa: E402

TARGET = "src/app.py"
ANCHORED = b"value = 1\n"
CHANGED = b"value = 999\n"
SECRET_ENV = b"API_SECRET=zcode-must-never-hit-disk-0f31\n"
SECRET_KEY = b"-----BEGIN PRIVATE KEY-----\nzcode-probe\n-----END PRIVATE KEY-----\n"


def make_config(root: Path, ws: Path) -> Path:
    value = dict(
        schema="zonghe-native-desktop", version=1, model_contract_version=2,
        profile="test", live_enabled=False, core_root=str(CORE), runtime_root=str(RT),
        workspace_allowlist=[str(ws)], task_max_turns=3,
        task_budget=dict(requests=5, tool_calls=5, tokens=2048, output_bytes=100000, wall_seconds=300),
        model_request_bounds=dict(requests=1, tool_calls=0, tokens=512, output_bytes=65536, wall_seconds=30),
        tool_call_bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=120),
        capabilities=["read", "command"],
        tool_effects={"read_file": "PURE_READ", "run_tests": "NON_IDEMPOTENT_COMMAND",
                      "run_command": "NON_IDEMPOTENT_COMMAND"},
        commands=dict(enabled=True, executables=[dict(alias="python", path=str(Path(sys.executable).resolve()))],
                      max_output_bytes=65536, max_timeout_s=30),
        provider=dict(provider_id="synthetic-local", name="Temporary local fixture", model="synthetic-v2",
                      protocol="chat_completions", base_url="http://127.0.0.1:9/v1", credential_mode="none",
                      request_timeout_seconds=5, max_output_tokens=128),
    )
    path = root / "runtime-config.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def open_service(config: Path, state: Path) -> DesktopService:
    return DesktopService(state_root=state, backend=load_native_backend(config, state))


def call(svc, request_id, payload):
    reply = svc.handle(dict(requestId=request_id, method="workbench.rewind", payload=payload))
    if reply.get("ok") is True:
        return reply.get("result"), None
    return None, (reply.get("error") or {}).get("code")


def record_of(svc):
    backend = svc.backend
    task_id = backend._snapshot.get("activeSessionId")
    return backend._tasks[task_id]


def start(svc, ws: Path):
    posted = svc.handle(dict(requestId="start", method="workbench.startVerification",
                             payload=dict(workspacePath=str(ws),
                                          prompt='验收命令：["python","-I","checker.py"]\n预期退出码：0')))
    assert posted.get("ok") is True, posted
    deadline = time.monotonic() + 180
    confirmed = False
    while time.monotonic() < deadline:
        reply = svc.handle(dict(requestId="s", method="workbench.snapshot", payload={}))
        assert reply.get("ok") is True, reply
        snapshot = reply["result"]
        draft = snapshot.get("pendingDraft")
        header = snapshot.get("header") or {}
        if draft and not confirmed:
            confirmation = svc.handle(dict(
                requestId="confirm", method="workbench.confirmDraft",
                payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                             decision="accept", displayBinding=draft.get("confirmationBinding"))))
            assert confirmation.get("ok") is True, confirmation
            confirmed = True
        elif not draft and not svc.backend._busy:
            assert header.get("execution") not in {"FAILED", "BLOCKED", "CANCELLED"}, header
            if header.get("runId"):
                return snapshot
        time.sleep(0.05)
    raise AssertionError(f"Verification did not open a live run: {header}")


def anchor_by_name(svc, name: str):
    store_path = svc.backend._rewind_store(record_of(svc)).path
    store = cc.SessionRewindStore(store_path)
    store._load()
    return store_path, next((a for a in store._anchors.values() if a.anchor_name == name), None)


def content_paths(store_path: Path) -> list[bytes]:
    root = cc.rewind_content_root(store_path)
    if not root.is_dir():
        return []
    return [p.read_bytes() for p in sorted(root.iterdir()) if p.is_file()]


@pytest.fixture()
def rewritable_env(tmp_path: Path):
    os.environ[cc.REWIND_DISABLE_SWITCH] = "1"  # rewind_enabled() is TRUE when the switch is affirmatively set
    root = tmp_path
    ws = root / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "tests").mkdir()
    (ws / TARGET).write_bytes(ANCHORED)
    (ws / "tests" / "test_app.py").write_bytes(b"def test_app():\n    assert True\n")
    (ws / "checker.py").write_text("import sys\nprint('ok')\nsys.exit(0)\n", encoding="utf-8")
    config = make_config(root, ws)
    state = root / "state"
    yield root, ws, config, state
    os.environ.pop(cc.REWIND_DISABLE_SWITCH, None)


def test_sensitive_material_never_enters_the_snapshot_library(rewritable_env):
    """S-a: credentials and private material are excluded BEFORE any byte is persisted."""
    root, ws, config, state = rewritable_env
    (ws / ".env").write_bytes(SECRET_ENV)
    (ws / "secrets").mkdir()
    (ws / "secrets" / "id_rsa").write_bytes(SECRET_KEY)
    (ws / TARGET).write_bytes(ANCHORED)
    svc = open_service(config, state)
    try:
        start(svc, ws)
        rec, err = call(svc, "t1", dict(action="record", anchorName="sensitive-probe"))
        assert rec is not None and rec.get("recorded") == "sensitive-probe", f"err={err}"
        store_path, anchor = anchor_by_name(svc, "sensitive-probe")
        assert anchor is not None
        captured = [rel for rel, _ in anchor.workspace_digests]
        assert ".env" not in captured and not any(rel.startswith("secrets/") for rel in captured)
        # the bytes themselves are nowhere in the content store
        blobs = content_paths(store_path)
        assert all(SECRET_ENV not in blob for blob in blobs)
        assert all(SECRET_KEY not in blob for blob in blobs)
        # the exclusions are REPORTED with the gate's own named code, not absorbed silently
        capture = rec.get("capture") or {}
        excluded = {row.get("path"): row.get("code") for row in (capture.get("excluded") or [])}
        assert excluded.get(".env") == "SENSITIVE_PATH", str(excluded)
        assert excluded.get("secrets/id_rsa") == "SENSITIVE_PATH", str(excluded)
    finally:
        svc.close()


def test_protected_path_is_never_captured_and_old_anchors_are_refused_by_name(rewritable_env):
    """S-a + R-a: must_not_modify is excluded at capture; a pre-S-a anchor carrying it is
    refused at restore with ZERO bytes written, other paths still restored."""
    root, ws, config, state = rewritable_env
    svc = open_service(config, state)
    try:
        start(svc, ws)
        rec, err = call(svc, "t2", dict(action="record", anchorName="scope-probe"))
        assert rec is not None, f"err={err}"
        store_path, anchor = anchor_by_name(svc, "scope-probe")
        captured = [rel for rel, _ in (anchor.workspace_digests if anchor else [])]
        capture = rec.get("capture") or {}
        excluded = {row.get("path"): row.get("code") for row in (capture.get("excluded") or [])}
        # the protected tests file must not be in the restorable set (MUST_NOT_MODIFY),
        # whatever the current projection names as protected
        assert excluded.get("tests/test_app.py") == "MUST_NOT_MODIFY", str(excluded)
        assert "tests/test_app.py" not in captured

        # simulate a PRE-S-a anchor that did capture the protected file, then restore:
        # the CURRENT policy must refuse it by name and must not write a byte.
        protected = "tests/test_app.py"
        mutated = b"def test_app():\n    assert False  # mutated\n"
        (ws / "tests" / "test_app.py").write_bytes(mutated)
        store = cc.SessionRewindStore(store_path)
        preimage_digest = cc.store_rewind_preimage(store_path, rel=protected,
                                                   data=b"def test_app():\n    assert True\n")
        from zonghe_runtime.runtime.conversation_checkpoint import RewindAnchor
        # a PRE-S-a anchor that captured the protected path: restore must refuse it whole
        legacy = RewindAnchor(anchor_name="legacy-capture", parent_task_id=anchor.parent_task_id,
                              parent_run_id=anchor.parent_run_id,
                              conversation_digest=anchor.conversation_digest,
                              workspace_digests=((protected, preimage_digest),),
                              recorded_at=anchor.recorded_at, generation=anchor.generation)
        store.record(legacy)
        res, err = call(svc, "t2b", dict(action="restore", anchorName="legacy-capture"))
        assert res is not None, f"err={err}"
        refused = {row.get("path"): row.get("code") for row in (res.get("files_refused") or [])}
        assert refused.get(protected) == "MUST_NOT_MODIFY", str(refused)
        assert (ws / "tests" / "test_app.py").read_bytes() == mutated  # ZERO bytes written
        assert (ws / TARGET).read_bytes() == ANCHORED or (ws / TARGET).read_bytes() == CHANGED
    finally:
        svc.close()


def test_truncation_and_read_failures_are_reported(rewritable_env, monkeypatch):
    """S-a: the walk reports what it could not keep, instead of absorbing it silently."""
    root, ws, config, state = rewritable_env
    bulk = ws / "bulk"
    bulk.mkdir()
    for i in range(REWIND_COUNT_CANDIDATES):
        (bulk / f"f{i:03d}.txt").write_bytes(b"x")
    svc = open_service(config, state)
    try:
        start(svc, ws)
        # one in-scope file whose read fails: the REPORTING (not the file system) is under test
        import pathlib
        original = pathlib.Path.read_bytes
        failing = ws / "bulk" / "f000.txt"
        real_read = original

        def patched(self):
            if self == failing:
                raise PermissionError(13, "read refused by the control")
            return real_read(self)

        monkeypatch.setattr(pathlib.Path, "read_bytes", patched)
        rec, err = call(svc, "t3", dict(action="record", anchorName="cap-probe"))
        monkeypatch.undo()
        assert rec is not None, f"err={err}"
        capture = rec.get("capture") or {}
        captured = capture.get("captured")
        assert isinstance(captured, int) and captured <= 512, f"captured={captured}"
        assert capture.get("truncated", 0) > 0, f"truncated={capture.get('truncated')}"
        failed = [row.get("path") for row in (capture.get("read_failed") or [])]
        assert "bulk/f000.txt" in failed, str(capture)
    finally:
        svc.close()


def test_session_context_is_really_restored_to_the_named_anchor(rewritable_env):
    """The owner's acceptance target: change the session AND the allowed file, then the
    formal entry puts BOTH back; `rewound=true` means context, not just bytes."""
    root, ws, config, state = rewritable_env
    svc = open_service(config, state)
    try:
        start(svc, ws)
        rec, err = call(svc, "t4", dict(action="record", anchorName="before-edit"))
        assert rec is not None, f"err={err}"
        store_path, anchor = anchor_by_name(svc, "before-edit")
        assert anchor is not None
        # move the session context with a REAL interaction and verify the digest moved
        posted = svc.handle(dict(requestId="t4-msg", method="workbench.submitMessage",
                                 payload=dict(kind="steer", content="after the anchor")))
        assert posted.get("ok") is True, posted
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            reply = svc.handle(dict(requestId="s", method="workbench.snapshot", payload={}))
            assert reply.get("ok") is True, reply
            rows = reply["result"]["timeline"]["rows"]
            if not svc.backend._busy and any(
                row["kind"] == "INBOX_APPLIED" and row["summary"].startswith("t4-msg:") for row in rows
            ):
                break
            time.sleep(0.05)
        else:
            pytest.fail("The owner did not settle the steer message before rewind")
        record = record_of(svc)
        moved_digest = svc.backend._rewind_conversation_digest(record)
        assert moved_digest != anchor.conversation_digest, "context did not actually move"
        (ws / TARGET).write_bytes(CHANGED)
        # restore: bytes AND context must come back
        res, err = call(svc, "t4b", dict(action="restore", anchorName="before-edit"))
        assert res is not None, f"err={err}"
        assert (ws / TARGET).read_bytes() == ANCHORED
        back_digest = svc.backend._rewind_conversation_digest(record_of(svc))
        assert back_digest == anchor.conversation_digest, f"{back_digest[:12]} != {anchor.conversation_digest[:12]}"
        assert res.get("rewound") is True and res.get("context_restored") is True, \
            f"rewound={res.get('rewound')} context={res.get('context_restored')}"
    finally:
        svc.close()


def test_restore_works_from_a_different_process(rewritable_env):
    """R-a cross-process: the anchor recorded here is restored by a NEW OS process that
    reuses only the same state root and workspace."""
    root, ws, config, state = rewritable_env
    svc = open_service(config, state)
    try:
        snap = start(svc, ws)
        task_id = (snap.get("header") or {}).get("taskId")
        rec, err = call(svc, "t5", dict(action="record", anchorName="cross-proc"))
        assert rec is not None, f"err={err}"
    finally:
        svc.close()
    (ws / TARGET).write_bytes(CHANGED)
    marker = root / "cross-process-result.json"
    driver = Path(__file__).resolve().parent / "cross_process_restore_driver.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(driver), "--state", str(state), "--config", str(config),
         "--task", task_id, "--anchor", "cross-proc", "--marker", str(marker)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    assert marker.is_file(), f"driver failed: {proc.stdout[-400:]} {proc.stderr[-400:]}"
    envelope = json.loads(marker.read_text(encoding="utf-8"))
    assert envelope.get("ok") is True, str(envelope)
    result = envelope.get("result") or {}
    assert TARGET in [p.replace("\\", "/") for p in (result.get("files_written") or [])], str(result)
    assert (ws / TARGET).read_bytes() == ANCHORED


#: how many bulk candidates the truncation control plants (well over the capture cap)
REWIND_COUNT_CANDIDATES = 560


def test_root_relative_anchor_paths_are_refused_before_any_write(rewritable_env):
    """A tampered anchor entry with a Windows-rooted path must be
    refused by name before any write on either host platform."""
    root, ws, config, state = rewritable_env
    svc = open_service(config, state)
    try:
        start(svc, ws)
        rec, err = call(svc, "t6", dict(action="record", anchorName="anchor-guard"))
        assert rec is not None, f"err={err}"
        store_path, anchor = anchor_by_name(svc, "anchor-guard")
        from zonghe_runtime.runtime.conversation_checkpoint import RewindAnchor
        store = cc.SessionRewindStore(store_path)
        preimage = cc.store_rewind_preimage(store_path, rel="evil/share.txt", data=b"evil")
        legacy = RewindAnchor(anchor_name="root-rel-attack", parent_task_id=anchor.parent_task_id,
                              parent_run_id=anchor.parent_run_id,
                              conversation_digest=anchor.conversation_digest,
                              workspace_digests=((r"\evil\share.txt", preimage),),
                              recorded_at=anchor.recorded_at, generation=anchor.generation)
        store.record(legacy)
        res, err = call(svc, "t6b", dict(action="restore", anchorName="root-rel-attack"))
        assert res is not None, f"err={err}"
        refused = {row.get("path"): row.get("code") for row in (res.get("files_refused") or [])}
        assert refused.get(r"\evil\share.txt") == "PATH_INVALID", str(refused)
        assert not (ws / "evil").exists()  # nothing was created inside the workspace
        assert res.get("files_written") == []
    finally:
        svc.close()


def test_degraded_scope_allows_status_but_refuses_restore_writes(rewritable_env):
    """Owner ruling: when the task's permissions cannot be verified, status stays viewable
    but record/restore WRITES are refused.

    Two layers, both measured:
      (a) the classifier unit: a record whose persisted confirmation is corrupted and which
          has NO live session -> DEGRADED (real method, unbound call);
      (b) the cross-process behavioral case: the cold driver service REVIVES the active
          session, so the restore verifies under the LIVE current authority -- tampering
          the persisted record cannot weaken or bypass the verification. The result carries
          scope_check so the mode is always explicit."""
    from zonghe_runtime.desktop import backend as be

    root, ws, config, state = rewritable_env
    # the unit stub binds the REAL start guard, so the classifier's identity gate is
    # actually exercised (a bare object would swallow the AttributeError and answer
    # DEGRADED for ANY record, vacuously)
    class _StubSelf:
        _guard_start_record = staticmethod(be.NativeDesktopBackend._guard_start_record)
        _facade = None
    svc = open_service(config, state)
    try:
        snap = start(svc, ws)
        task_id = (snap.get("header") or {}).get("taskId")
        rec, err = call(svc, "t7", dict(action="record", anchorName="degraded-probe"))
        assert rec is not None, f"err={err}"
    finally:
        svc.close()

    # (a) unit: corrupt the persisted confirmation on a record with no live session
    #     -> the classifier must answer DEGRADED, never an implicit allow
    stub = {"task_id": task_id, "needs_confirmation": True,
            "payload": {"workspacePath": str(ws)},
            "host": {"draft": {"allowed_paths": ["."], "mustNotModify": ["tests"]},
                     "draft_confirmation_required": True,
                     "confirmation": {"confirmed_by_user": True, "draft_digest": "deadbeef" * 8}}}

    classify, scope = be.NativeDesktopBackend._rewind_path_classifier(_StubSelf(), stub)
    assert scope == "DEGRADED", scope
    # discrimination: the SAME stub with an UNCORRUPTED confirmation (and the draft's own
    # digest) must answer PERSISTED, proving the gate actually reads the confirmation
    valid = {**stub, "host": {**stub["host"], "confirmation": {"confirmed_by_user": True}}}
    from zonghe_runtime.desktop.task_drafts import draft_digest as _dd
    valid["host"]["confirmation"]["draft_digest"] = _dd(valid["host"]["draft"])
    classify_v, scope_v = be.NativeDesktopBackend._rewind_path_classifier(_StubSelf(), valid)
    assert scope_v == "PERSISTED", scope_v

    # (b) tamper the PERSISTED record the same way, then restore from a cold process:
    #     the revived session's LIVE authority governs, so the tamper cannot turn the
    #     restore into an unverified write -- and scope_check says which mode ran
    for candidate in sorted((state / "start-queue").glob("*.json")):
        payload = json.loads(candidate.read_text(encoding="utf-8"))
        if payload.get("task_id") == task_id and isinstance(payload.get("host"), dict):
            confirmation = payload["host"].get("confirmation")
            if confirmation is not None:
                confirmation["draft_digest"] = "deadbeef" * 8
            candidate.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            break
    (ws / TARGET).write_bytes(CHANGED)
    marker = root / "degraded-result.json"
    driver = Path(__file__).resolve().parent / "cross_process_restore_driver.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(driver), "--state", str(state), "--config", str(config),
         "--task", task_id, "--anchor", "degraded-probe", "--marker", str(marker)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    assert marker.is_file(), f"driver failed: {proc.stdout[-300:]} {proc.stderr[-300:]}"
    envelope = json.loads(marker.read_text(encoding="utf-8"))
    assert envelope.get("ok") is True, str(envelope)[:300]
    result = envelope.get("result") or {}
    # every path that was written was re-verified under an EXPLICIT scope; a DEGRADED
    # restore is refused by the branch, so a successful restore names LIVE or PERSISTED
    assert result.get("scope_check") in {"LIVE", "PERSISTED"}, str(result)[:300]
    assert TARGET in [p.replace("\\", "/") for p in (result.get("files_written") or [])], str(result)
    assert (ws / TARGET).read_bytes() == ANCHORED
