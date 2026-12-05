"""G05.3 running-task authorization preservation test (zero model, local loopback only).

Proves that a `settings.save` submitted while a task is actively in-flight updates the
pending config revision (`currentRevision == R2`, `restartRequired == True`) WITHOUT hot-swapping
the running service's `effectiveRevision == R1`, model selection (`model-r1` across all turns
including post-save turn 2), or effective capability projection; after service restart
(`api.create_service`), R2 takes effect cleanly (`effectiveRevision == R2`, `restartRequired == False`)
and a new task uses `model-r2`.
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time

import pytest

from zonghe_runtime.desktop import api
from zonghe_runtime.desktop.native_settings import NativeSettingsStore


CORE_ROOT = Path(__file__).resolve().parents[3] / "core"
RT_ROOT = Path(__file__).resolve().parents[2]


def _chat(text=None, tool_calls=None):
    message = {"role": "assistant", "content": text or ""}
    finish = "stop"
    if tool_calls:
        message["tool_calls"] = [
            {
                "id": f"call_{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
            }
            for i, (name, args) in enumerate(tool_calls)
        ]
        finish = "tool_calls"
    return {
        "choices": [{"message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 8, "completion_tokens": 3, "total_tokens": 11},
    }


def _req(request_id: str, method: str, payload: dict | None = None) -> dict:
    return {"requestId": request_id, "method": method, "payload": payload or {}}


def _wait_snapshot(service, predicate, *, timeout_s: float = 45.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last = {}
    i = 0
    while time.monotonic() < deadline:
        i += 1
        reply = service.handle(_req(f"snap-{i}", "workbench.snapshot"))
        if reply.get("ok"):
            last = reply["result"]
            if predicate(last):
                return last
        time.sleep(0.1)
    raise AssertionError(f"snapshot predicate timed out; last={last.get('header')}")


def test_running_task_keeps_r1_model_and_capabilities_across_midflight_settings_save(tmp_path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.md").write_text("hello\n", encoding="utf-8")

    in_flight = threading.Event()
    release = threading.Event()
    seen_models: list[str] = []
    call_index = 0
    lock = threading.Lock()

    class _LoopbackModel(BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal call_index
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            with lock:
                call_index += 1
                idx = call_index
                seen_models.append(str(body.get("model")))
            if idx == 1:
                in_flight.set()
                assert release.wait(timeout=30), "mid-flight gate was never released"
                resp = _chat(
                    tool_calls=[
                        (
                            "propose_scope",
                            {
                                "files": ["notes.md"],
                                "checks": [],
                                "summary": "r1 scope proposal",
                            },
                        )
                    ]
                )
            elif idx == 2:
                resp = _chat(text="done-r1-turn-2")
            else:
                resp = _chat(text="done-r2-after-restart")
            raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackModel)
    port = server.server_port
    assert port != 3425
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}/v1"

    try:
        py_exe = str(Path(sys.executable).resolve())
        py_sha = hashlib.sha256(Path(py_exe).read_bytes()).hexdigest()
        config_path = tmp_path / "native-config.json"
        state_root = tmp_path / "state"
        config_path.write_text(
            json.dumps(
                {
                    "schema": "zonghe-native-desktop",
                    "version": 1,
                    "model_contract_version": 2,
                    "profile": "test",
                    "live_enabled": False,
                    "core_root": str(CORE_ROOT),
                    "runtime_root": str(RT_ROOT),
                    "workspace_allowlist": [str(ws)],
                    "task_max_turns": 4,
                    "capabilities": ["read", "command"],
                    "tool_effects": {
                        "read_file": "PURE_READ",
                        "run_command": "NON_IDEMPOTENT_COMMAND",
                        "run_tests": "NON_IDEMPOTENT_COMMAND",
                    },
                    "task_budget": {
                        "requests": 10,
                        "tool_calls": 10,
                        "tokens": 4096,
                        "output_bytes": 1_000_000,
                        "wall_seconds": 300,
                    },
                    "model_request_bounds": {
                        "requests": 1,
                        "tool_calls": 0,
                        "tokens": 512,
                        "output_bytes": 65536,
                        "wall_seconds": 30,
                    },
                    "tool_call_bounds": {
                        "requests": 0,
                        "tool_calls": 1,
                        "tokens": 0,
                        "output_bytes": 65536,
                        "wall_seconds": 30,
                    },
                    "commands": {
                        "enabled": True,
                        "executables": [{"alias": "py", "path": py_exe, "sha256": py_sha}],
                    },
                    "provider": {
                        "provider_id": "synthetic-local",
                        "name": "Revision One",
                        "model": "model-r1",
                        "protocol": "chat_completions",
                        "base_url": base_url,
                        "credential_mode": "none",
                        "request_timeout_seconds": 15,
                        "streaming": False,
                        "max_output_tokens": 128,
                    },
                },
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )

        # Service 1 under R1
        store1 = NativeSettingsStore(config_path, state_root, CORE_ROOT, RT_ROOT)
        with api.create_service(state_root, config_path, settings_store=store1) as svc1:
            read1 = svc1.handle(_req("r1-read", "settings.read"))["result"]
            assert read1["status"] == "VALID"
            r1_rev = read1["effectiveRevision"]
            assert r1_rev and read1["currentRevision"] == r1_rev
            assert read1["restartRequired"] is False
            caps1 = {c["id"]: c["available"] for c in svc1.handle(_req("r1-caps", "settings.capabilities"))["result"]["items"]}
            assert caps1["command"] is True

            start1 = svc1.handle(
                _req(
                    "r1-start",
                    "workbench.startDiscovery",
                    {"workspacePath": str(ws), "prompt": "只读检查 notes.md 并整理方案。"},
                )
            )
            assert start1["ok"], start1
            deadline = time.monotonic() + 20.0
            last_snap = {}
            while time.monotonic() < deadline and not in_flight.is_set():
                snap_reply = svc1.handle(_req("wait-dbg", "workbench.snapshot"))
                last_snap = snap_reply.get("result") or snap_reply
                hdr = last_snap.get("header") or {}
                if hdr.get("execution") in {"BLOCKED", "FAILED", "FINISHED", "CANCELLED", "STOPPED"}:
                    tl = svc1.handle(_req("wait-tl", "workbench.timeline"))
                    raise AssertionError(f"task terminated before hitting loopback HTTP: header={hdr} availability={last_snap.get('availability')} timeline={tl}")
                time.sleep(0.1)
            assert in_flight.wait(timeout=1), f"model request 1 never reached loopback server; snapshot={last_snap}"

            # Save R2 while turn 1 of R1 task is blocked mid-flight
            r2_intent = {
                "provider": {"model": "model-r2"},
                "commands_enabled": False,
                "commands_executables": [],
            }
            preview = svc1.handle(_req("r2-val", "settings.validate", {"intent": r2_intent}))["result"]
            assert preview["restartRequired"] is True
            saved = svc1.handle(
                _req(
                    "r2-save",
                    "settings.save",
                    {
                        "intent": r2_intent,
                        "expectedRevision": preview["currentRevision"],
                        "confirmedScopeDigest": preview["scopeDigest"],
                    },
                )
            )
            assert saved["ok"], saved
            r2_rev = saved["result"]["currentRevision"]
            assert r2_rev != r1_rev

            mid_read = svc1.handle(_req("mid-read", "settings.read"))["result"]
            assert mid_read["effectiveRevision"] == r1_rev
            assert mid_read["currentRevision"] == r2_rev
            assert mid_read["restartRequired"] is True
            caps_mid = {c["id"]: c["available"] for c in svc1.handle(_req("mid-caps", "settings.capabilities"))["result"]["items"]}
            assert caps_mid["command"] is True

            # Release turn 1 -> turn 2 also executes inside Service 1 AFTER settings.save
            release.set()
            done1 = _wait_snapshot(
                svc1,
                lambda s: bool(s["header"].get("responseEnded"))
                and s.get("activeSessionId") == start1["result"]["taskId"],
                timeout_s=45.0,
            )
            assert done1["header"]["execution"] in {"FINISHED", "WAITING_FOR_INPUT", "BLOCKED", "STOPPED"}
            assert seen_models == ["model-r1", "model-r1"], (
                f"running task hot-swapped models across mid-flight save: {seen_models}"
            )

        # Cold-start Service 2 -> R2 becomes effective
        store2 = NativeSettingsStore(config_path, state_root, CORE_ROOT, RT_ROOT)
        with api.create_service(state_root, config_path, settings_store=store2) as svc2:
            read2 = svc2.handle(_req("r2-read", "settings.read"))["result"]
            assert read2["effectiveRevision"] == r2_rev
            assert read2["currentRevision"] == r2_rev
            assert read2["restartRequired"] is False
            caps2 = {c["id"]: c["available"] for c in svc2.handle(_req("r2-caps", "settings.capabilities"))["result"]["items"]}
            assert caps2["command"] is False

            start2 = svc2.handle(
                _req(
                    "r2-start",
                    "workbench.startDiscovery",
                    {"workspacePath": str(ws), "prompt": "重启后查看 notes.md。"},
                )
            )
            assert start2["ok"], start2
            _wait_snapshot(
                svc2,
                lambda s: bool(s["header"].get("responseEnded"))
                and s.get("activeSessionId") == start2["result"]["taskId"],
                timeout_s=45.0,
            )
            assert seen_models == ["model-r1", "model-r1", "model-r2"], seen_models
    finally:
        release.set()
        server.shutdown()
        server.server_close()
