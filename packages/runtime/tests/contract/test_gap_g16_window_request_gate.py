"""G16: Persistent cross-process window request gate wired into product egress.

All tests are strictly offline (zero real-model calls, zero network egress,
zero Core peer subprocesses). A socket guard blocks any connect/resolve call.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.budgeted_model import BudgetedTransport
from zonghe_runtime.runtime.loop import model_termination_fact
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.provider_transport import HttpRequest, HttpResponse, StreamResponse
from zonghe_runtime.runtime.providers import (
    ProviderFailure,
    ProviderSpec,
    RETRYABLE_KINDS,
    RateLimitProfile,
)
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.tool_contracts import ToolManifest
from zonghe_runtime.runtime.tools import ToolRegistry

GATE_ENV_KEYS = (
    "ZONGHE_WINDOW_GATE_LEDGER",
    "ZONGHE_WINDOW_GATE_ID",
    "ZONGHE_WINDOW_GATE_CAP",
    "ZONGHE_WINDOW_GATE_LABEL",
)

def install_socket_guard(patch=setattr) -> None:
    """Block all network connect/resolve operations inside tests and workers."""
    def deny(*args, **kwargs):
        raise ConnectionError("G16 test socket guard blocked network access")

    patch(socket.socket, "connect", deny)
    patch(socket.socket, "connect_ex", deny)
    patch(socket, "getaddrinfo", deny)


@pytest.fixture(autouse=True)
def _clean_gate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    install_socket_guard(monkeypatch.setattr)
    for key in GATE_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


class MockCore:
    """In-memory Core stub matching BudgetedTransport's Core interface (no peer)."""

    def __init__(self) -> None:
        self.reservations: list[dict[str, object]] = []
        self.dispatches: list[str] = []
        self.settlements: list[dict[str, object]] = []

    def reserve_budget(self, *, idempotency_key: str, action_class: str, bounds: ResourceBounds, **binding):
        reservation_id = f"res-{len(self.reservations) + 1}"
        self.reservations.append(
            {
                "reservation_id": reservation_id,
                "idempotency_key": idempotency_key,
                "action_class": action_class,
                "bounds": bounds,
                "binding": dict(binding),
            }
        )
        return SimpleNamespace(reservation_id=reservation_id)

    def dispatch_started(self, reservation_id: str) -> None:
        self.dispatches.append(reservation_id)

    def settle_usage(self, reservation_id: str, *, actual: ResourceBounds | None, outcome_certainty: str) -> None:
        self.settlements.append(
            {
                "reservation_id": reservation_id,
                "actual": actual,
                "outcome_certainty": outcome_certainty,
            }
        )

    def reset_counts(self) -> None:
        self.reservations.clear()
        self.dispatches.clear()
        self.settlements.clear()


class FakeTransport:
    """In-memory transport stub recording every send/stream egress attempt."""

    def __init__(self, *, statuses: list[int] | None = None, provider_id: str = "synthetic") -> None:
        self.provider_id = provider_id
        self.statuses = list(statuses or [])
        self.send_calls = 0
        self.stream_calls = 0
        self.requests: list[HttpRequest] = []

    @property
    def egress_calls(self) -> int:
        return self.send_calls + self.stream_calls

    def _next_status(self) -> int:
        if self.statuses:
            return self.statuses.pop(0)
        return 200

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        self.send_calls += 1
        self.requests.append(request)
        status = self._next_status()
        if status != 200:
            return HttpResponse(status=status, headers={}, body=b"{}")
        payload = {
            "choices": [
                {
                    "message": {"role": "assistant", "content": f"ok-{self.send_calls}"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
        }
        return HttpResponse(status=200, headers={}, body=json.dumps(payload).encode("utf-8"))

    def stream(self, request: HttpRequest, *, timeout_s: float) -> StreamResponse:
        self.stream_calls += 1
        self.requests.append(request)
        status = self._next_status()
        if status != 200:
            return StreamResponse(status=status, headers={}, lines=iter([]))
        chunk = {
            "choices": [
                {
                    "delta": {"role": "assistant", "content": f"ok-stream-{self.stream_calls}"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
        }
        lines = iter(
            [
                b"data: " + json.dumps(chunk).encode("utf-8") + b"\n",
                b"\n",
                b"data: [DONE]\n",
                b"\n",
            ]
        )
        return StreamResponse(status=200, headers={}, lines=lines)


def _bounds() -> ResourceBounds:
    return ResourceBounds(requests=1, tool_calls=0, tokens=100, output_bytes=4096, wall_seconds=30)


def _make_adapter(
    *,
    use_budgeted: bool = True,
    streaming: bool = False,
    max_retries: int = 2,
    statuses: list[int] | None = None,
    provider_id: str = "synthetic",
) -> tuple[NativeModelAdapter, FakeTransport, MockCore | None]:
    transport = FakeTransport(statuses=statuses, provider_id=provider_id)
    core: MockCore | None = None
    wired_transport: object = transport
    if use_budgeted:
        core = MockCore()
        wired_transport = BudgetedTransport(transport=transport, core=core, bounds=_bounds())
    spec = ProviderSpec(
        provider_id=provider_id,
        model="fixture",
        base_url="https://example.invalid/v1",
        api_key_env="UNUSED",
        streaming=streaming,
        rate_limit=RateLimitProfile(max_retries=max_retries),
    )
    adapter = NativeModelAdapter(
        spec,
        transport=wired_transport,
        credential_resolver=lambda _: "",
    )
    adapter.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
    return adapter, transport, core


def _turn_input(text: str = "hello") -> SimpleNamespace:
    return SimpleNamespace(context=SimpleNamespace(text=text))


def _gate_api():
    from zonghe_runtime.runtime import budgeted_model

    return (
        budgeted_model.PersistentWindowRequestGate,
        budgeted_model.WindowRequestCapExceeded,
        budgeted_model.WindowRequestGateError,
        budgeted_model.reserve_active_window_gate,
    )


def _worker_env(
    *,
    ledger_path: Path,
    window_id: str,
    cap: str | int,
    label: str,
) -> dict[str, str]:
    env = dict(os.environ)
    for key in GATE_ENV_KEYS:
        env.pop(key, None)
    env["ZONGHE_WINDOW_GATE_LEDGER"] = str(ledger_path)
    env["ZONGHE_WINDOW_GATE_ID"] = window_id
    env["ZONGHE_WINDOW_GATE_CAP"] = str(cap)
    env["ZONGHE_WINDOW_GATE_LABEL"] = label
    src_root = str(Path(__file__).resolve().parents[2] / "src")
    existing_pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = src_root if not existing_pp else f"{src_root}{os.pathsep}{existing_pp}"
    return env


def _spawn_worker(
    *,
    env: dict[str, str],
    turns: int,
    mode: str = "budgeted",
    streaming: bool = False,
    max_retries: int = 2,
    ready_file: Path | None = None,
    go_file: Path | None = None,
) -> subprocess.Popen[str]:
    argv = [
        sys.executable,
        "-B",
        str(Path(__file__).resolve()),
        "--worker",
        "--turns",
        str(turns),
        "--mode",
        mode,
        "--max-retries",
        str(max_retries),
    ]
    if streaming:
        argv.append("--streaming")
    if ready_file is not None:
        argv.extend(["--ready-file", str(ready_file)])
    if go_file is not None:
        argv.extend(["--go-file", str(go_file)])
    return subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Case 1: Unset env -> 100% no-op on BudgetedTransport and NativeModelAdapter
# ---------------------------------------------------------------------------

def test_case1_unset_env_is_noop_on_budgeted_and_direct_adapter(tmp_path: Path) -> None:
    _, _, _, reserve_active_window_gate = _gate_api()
    assert reserve_active_window_gate(provider_id="synthetic", action_class="model_request") is None

    # Direct BudgetedTransport send + stream
    core = MockCore()
    fake = FakeTransport()
    budgeted = BudgetedTransport(transport=fake, core=core, bounds=_bounds())
    req = HttpRequest(url="https://example.invalid/v1/chat/completions", headers={}, body=b"{}")
    resp1 = budgeted.send(req, timeout_s=1.0)
    budgeted.finish_request(resp1, usage=None)
    resp2 = budgeted.stream(req, timeout_s=1.0)
    list(resp2.lines)
    budgeted.finish_request(resp2, usage=None)
    assert fake.send_calls == 1
    assert fake.stream_calls == 1
    assert len(core.reservations) == 2

    # Integrated NativeModelAdapter + BudgetedTransport
    adapter_budgeted, t_budgeted, c_budgeted = _make_adapter(use_budgeted=True)
    res_b = adapter_budgeted.next_turn(_turn_input())
    assert res_b.termination.value == "RESPONSE_ENDED"
    assert t_budgeted.egress_calls == 1
    assert c_budgeted is not None and len(c_budgeted.reservations) == 1

    # Direct NativeModelAdapter (without BudgetedTransport)
    adapter_direct, t_direct, c_direct = _make_adapter(use_budgeted=False)
    res_d = adapter_direct.next_turn(_turn_input())
    assert res_d.termination.value == "RESPONSE_ENDED"
    assert t_direct.egress_calls == 1
    assert c_direct is None

    # Nothing written to tmp_path
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# Case 2: Cross-process sequential (A fills 6/6, B cold-starts and is blocked)
# ---------------------------------------------------------------------------

def test_case2_cross_process_sequential_persistence(tmp_path: Path) -> None:
    _gate_api()
    ledger_path = tmp_path / "ledger-seq.json"
    window_id = "win-seq-6"

    proc_a = _spawn_worker(
        env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label="proc-A"),
        turns=6,
        mode="budgeted",
    )
    out_a, err_a = proc_a.communicate(timeout=30)
    assert proc_a.returncode == 0, f"proc-A failed: {err_a}\n{out_a}"
    res_a = json.loads(out_a)
    assert res_a["admitted"] == 6
    assert res_a["rejected"] == 0
    assert res_a["egress_calls"] == 6
    assert res_a["core_reservations"] == 6

    proc_b = _spawn_worker(
        env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label="proc-B"),
        turns=1,
        mode="budgeted",
        max_retries=2,
    )
    out_b, err_b = proc_b.communicate(timeout=30)
    assert proc_b.returncode == 0, f"proc-B failed: {err_b}\n{out_b}"
    res_b = json.loads(out_b)
    assert res_b["admitted"] == 0
    assert res_b["rejected"] == 1
    assert res_b["egress_calls"] == 0
    assert res_b["core_reservations"] == 0
    assert res_b["retries"] == 0
    assert res_b["error_type"] == "WindowRequestCapExceeded"
    assert res_b["error_code"] == "WINDOW_REQUEST_CAP_EXCEEDED"
    assert res_b["retryable"] is False

    # Also verify direct NativeModelAdapter (without BudgetedTransport) cold-start blocks
    proc_c = _spawn_worker(
        env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label="proc-C-direct"),
        turns=1,
        mode="direct",
        max_retries=2,
    )
    out_c, err_c = proc_c.communicate(timeout=30)
    assert proc_c.returncode == 0, f"proc-C failed: {err_c}\n{out_c}"
    res_c = json.loads(out_c)
    assert res_c["rejected"] == 1
    assert res_c["egress_calls"] == 0
    assert res_c["retries"] == 0
    assert res_c["error_code"] == "WINDOW_REQUEST_CAP_EXCEEDED"

    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert ledger["window_id"] == window_id
    assert ledger["cap"] == 6
    assert ledger["requests_used"] == 6
    attempts = ledger["attempts"]
    assert len(attempts) == 8
    assert [a["seq"] for a in attempts] == list(range(1, 9))
    for attempt in attempts[:6]:
        assert attempt["decision"] == "ADMITTED"
        assert attempt["egress"] is True
        assert attempt["error_code"] is None
        assert attempt["pid"] == res_a["pid"]
        assert attempt["label"] == "proc-A"
        assert attempt["provider_id"] == "synthetic"
        assert attempt["action_class"] == "model_request"
        datetime.fromisoformat(attempt["ts"])
    for attempt, expected_res in zip(attempts[6:], (res_b, res_c)):
        assert attempt["decision"] == "REJECTED"
        assert attempt["egress"] is False
        assert attempt["error_code"] == "WINDOW_REQUEST_CAP_EXCEEDED"
        assert attempt["pid"] == expected_res["pid"]
        assert attempt["provider_id"] == "synthetic"
        assert attempt["action_class"] == "model_request"
        datetime.fromisoformat(attempt["ts"])


# ---------------------------------------------------------------------------
# Case 3: True OS concurrency (5 rounds x 2 Popen workers racing for slot 6/6)
# ---------------------------------------------------------------------------

def test_case3_true_os_concurrency_five_rounds_single_emit(tmp_path: Path) -> None:
    _gate_api()
    rounds = 5
    for round_idx in range(1, rounds + 1):
        round_dir = tmp_path / f"round-{round_idx}"
        round_dir.mkdir()
        ledger_path = round_dir / "ledger.json"
        window_id = f"win-race-{round_idx}"

        # Fill slots 1..5 in a separate worker process first
        fill_proc = _spawn_worker(
            env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label=f"r{round_idx}-fill"),
            turns=5,
            mode="budgeted",
        )
        out_fill, err_fill = fill_proc.communicate(timeout=30)
        assert fill_proc.returncode == 0, f"round {round_idx} fill failed: {err_fill}\n{out_fill}"
        assert json.loads(out_fill)["egress_calls"] == 5

        ready_a = round_dir / "ready-a"
        ready_b = round_dir / "ready-b"
        go_file = round_dir / "go"

        proc_a = _spawn_worker(
            env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label=f"r{round_idx}-A"),
            turns=1,
            mode="budgeted",
            ready_file=ready_a,
            go_file=go_file,
        )
        proc_b = _spawn_worker(
            env=_worker_env(ledger_path=ledger_path, window_id=window_id, cap=6, label=f"r{round_idx}-B"),
            turns=1,
            mode="budgeted",
            ready_file=ready_b,
            go_file=go_file,
        )

        # Wait until both independent OS processes are warmed and parked at the barrier
        import time

        deadline = time.monotonic() + 20.0
        while not (ready_a.exists() and ready_b.exists()):
            if time.monotonic() >= deadline:
                proc_a.kill()
                proc_b.kill()
                pytest.fail(f"round {round_idx}: racers did not reach ready barrier")
            time.sleep(0.005)
        go_file.write_text("go", encoding="utf-8")

        out_a, err_a = proc_a.communicate(timeout=30)
        out_b, err_b = proc_b.communicate(timeout=30)
        assert proc_a.returncode == 0, f"round {round_idx} A crashed: {err_a}\n{out_a}"
        assert proc_b.returncode == 0, f"round {round_idx} B crashed: {err_b}\n{out_b}"

        res_a = json.loads(out_a)
        res_b = json.loads(out_b)
        assert res_a["pid"] != res_b["pid"]

        total_admitted = res_a["admitted"] + res_b["admitted"]
        total_rejected = res_a["rejected"] + res_b["rejected"]
        total_egress = res_a["egress_calls"] + res_b["egress_calls"]
        assert total_admitted == 1, f"round {round_idx} double/zero admit: {res_a}, {res_b}"
        assert total_rejected == 1, f"round {round_idx} unexpected rejected: {res_a}, {res_b}"
        assert total_egress == 1, f"round {round_idx} double/zero emit: {res_a}, {res_b}"

        loser = res_b if res_a["admitted"] == 1 else res_a
        assert loser["core_reservations"] == 0
        assert loser["error_code"] == "WINDOW_REQUEST_CAP_EXCEEDED"

        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        assert ledger["requests_used"] == 6
        assert len(ledger["attempts"]) == 7


# ---------------------------------------------------------------------------
# Case 4: Integrated NativeModelAdapter + BudgetedTransport (no double count, 0 retry)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("streaming", [False, True])
def test_case4_integrated_no_double_count_and_zero_retry_before_core(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, streaming: bool
) -> None:
    _, WindowRequestCapExceeded, _, _ = _gate_api()
    ledger_path = tmp_path / f"ledger-integrated-{streaming}.json"
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger_path))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", f"win-int-{streaming}")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "1")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LABEL", "integrated")

    adapter, transport, core = _make_adapter(use_budgeted=True, streaming=streaming, max_retries=2)
    assert core is not None

    # Turn 1: admitted -> ledger increments by EXACTLY 1 (no double count)
    result = adapter.next_turn(_turn_input("first turn"))
    assert result.termination.value == "RESPONSE_ENDED"
    assert transport.egress_calls == 1
    assert len(core.reservations) == 1
    assert len(core.dispatches) == 1
    assert len(core.settlements) == 1

    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert ledger["requests_used"] == 1
    assert len(ledger["attempts"]) == 1
    assert ledger["attempts"][0]["decision"] == "ADMITTED"

    # Reset mock counters so we strictly assert ZERO calls on the capped turn
    core.reset_counts()
    prior_egress = transport.egress_calls
    prior_retries = adapter.facts.retries

    with pytest.raises(WindowRequestCapExceeded) as exc_info:
        adapter.next_turn(_turn_input("second capped turn"))

    exc = exc_info.value
    assert isinstance(exc, ProviderFailure)
    assert exc.error_code == "WINDOW_REQUEST_CAP_EXCEEDED"
    assert "WINDOW_REQUEST_CAP_EXCEEDED" in str(exc)
    assert exc.retryable is False
    assert exc.kind not in RETRYABLE_KINDS

    # BEFORE core.reserve_budget: 0 core reservations, 0 transport sends, 0 retries
    assert len(core.reservations) == 0
    assert len(core.dispatches) == 0
    assert len(core.settlements) == 0
    assert transport.egress_calls == prior_egress
    assert adapter.facts.retries == prior_retries == 0

    # Verify TerminationFact compatibility in loop.py
    tf = model_termination_fact(exc)
    assert tf.failure_kind == exc.kind.value
    assert tf.status_code is None

    ledger_after = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert ledger_after["requests_used"] == 1
    assert len(ledger_after["attempts"]) == 2
    assert ledger_after["attempts"][1]["decision"] == "REJECTED"
    assert ledger_after["attempts"][1]["egress"] is False
    assert ledger_after["attempts"][1]["error_code"] == "WINDOW_REQUEST_CAP_EXCEEDED"


def test_case4b_retry_respects_cap_before_second_egress_and_direct_adapter_single_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, WindowRequestCapExceeded, _, _ = _gate_api()
    ledger_path = tmp_path / "ledger-retry.json"
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger_path))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-retry")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "1")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LABEL", "retry-cap")

    # Attempt 1 returns HTTP 503 (retryable), max_retries=2 -> retry 1 MUST be blocked by cap=1
    adapter, transport, core = _make_adapter(
        use_budgeted=True, streaming=False, max_retries=2, statuses=[503, 200]
    )
    assert core is not None
    with pytest.raises(WindowRequestCapExceeded):
        adapter.next_turn(_turn_input("retry hits cap"))
    assert transport.egress_calls == 1
    assert len(core.reservations) == 1
    assert adapter.facts.retries == 1

    # Direct NativeModelAdapter (without BudgetedTransport) increments by exactly 1 and blocks when capped
    direct_ledger = tmp_path / "ledger-direct.json"
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(direct_ledger))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-direct")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "1")
    direct_adapter, direct_transport, _ = _make_adapter(use_budgeted=False, max_retries=2)
    direct_adapter.next_turn(_turn_input("direct ok"))
    assert direct_transport.egress_calls == 1
    assert json.loads(direct_ledger.read_text(encoding="utf-8"))["requests_used"] == 1
    with pytest.raises(WindowRequestCapExceeded) as exc_info:
        direct_adapter.next_turn(_turn_input("direct capped"))
    assert exc_info.value.retryable is False
    assert direct_transport.egress_calls == 1
    assert direct_adapter.facts.retries == 0


# ---------------------------------------------------------------------------
# Case 5: Fail-closed negatives (0 egress, never resets requests_used)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "corrupt_payload",
    [
        "{not valid json",
        "",
        "[]",
        "null",
        json.dumps({"window_id": "win-corrupt", "cap": 6, "requests_used": "bad"}),
        json.dumps({"window_id": "win-corrupt", "cap": 6, "requests_used": True}),
        json.dumps({"window_id": "win-corrupt", "cap": 6, "requests_used": -1}),
        json.dumps({"window_id": "win-corrupt", "cap": 6}),
    ],
)
@pytest.mark.parametrize("use_budgeted", [True, False])
def test_case5_corrupted_ledger_fails_closed_without_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    corrupt_payload: str,
    use_budgeted: bool,
) -> None:
    _, _, WindowRequestGateError, _ = _gate_api()
    ledger_path = tmp_path / "corrupt-ledger.json"
    ledger_path.write_text(corrupt_payload, encoding="utf-8")

    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger_path))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-corrupt")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "6")

    adapter, transport, core = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError) as exc_info:
        adapter.next_turn(_turn_input("should fail closed"))
    assert exc_info.value.retryable is False
    assert transport.egress_calls == 0
    assert adapter.facts.retries == 0
    if core is not None:
        assert len(core.reservations) == 0
    # Corrupted file must NOT be reset or overwritten
    assert ledger_path.read_text(encoding="utf-8") == corrupt_payload


@pytest.mark.parametrize("use_budgeted", [True, False])
def test_case5_wrong_window_id_and_wrong_cap_refuse_and_preserve_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_budgeted: bool
) -> None:
    _, _, WindowRequestGateError, _ = _gate_api()
    ledger_path = tmp_path / "existing-ledger.json"
    initial_ledger = {
        "schema": "veritas.r130-window-gate-ledger/v1",
        "window_id": "win-actual",
        "cap": 6,
        "requests_used": 4,
        "created_ts": "2026-11-24T00:00:00.000+00:00",
        "updated_ts": "2026-11-24T00:00:00.000+00:00",
        "attempts": [],
    }
    raw_initial = json.dumps(initial_ledger, indent=2) + "\n"
    ledger_path.write_text(raw_initial, encoding="utf-8")

    # Wrong window_id
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger_path))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-other")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "6")
    adapter, transport, core = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError):
        adapter.next_turn(_turn_input("wrong window"))
    assert transport.egress_calls == 0
    assert adapter.facts.retries == 0
    if core is not None:
        assert len(core.reservations) == 0
    assert json.loads(ledger_path.read_text(encoding="utf-8"))["requests_used"] == 4

    # Wrong cap vs ledger
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-actual")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "10")
    adapter2, transport2, core2 = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError):
        adapter2.next_turn(_turn_input("wrong cap"))
    assert transport2.egress_calls == 0
    assert adapter2.facts.retries == 0
    if core2 is not None:
        assert len(core2.reservations) == 0
    assert json.loads(ledger_path.read_text(encoding="utf-8"))["requests_used"] == 4


@pytest.mark.parametrize("rel_path", ["relative.json", "sub/ledger.json", "./ledger.json"])
@pytest.mark.parametrize("use_budgeted", [True, False])
def test_case5_relative_ledger_path_refuses_with_zero_egress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel_path: str, use_budgeted: bool
) -> None:
    _, _, WindowRequestGateError, _ = _gate_api()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", rel_path)
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-rel")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "6")

    adapter, transport, core = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError):
        adapter.next_turn(_turn_input("relative path"))
    assert transport.egress_calls == 0
    assert adapter.facts.retries == 0
    if core is not None:
        assert len(core.reservations) == 0
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "env_patch",
    [
        {"ZONGHE_WINDOW_GATE_LEDGER": "__LEDGER__"},  # missing ID and CAP
        {"ZONGHE_WINDOW_GATE_LEDGER": "__LEDGER__", "ZONGHE_WINDOW_GATE_ID": "win-1"},  # missing CAP
        {"ZONGHE_WINDOW_GATE_LEDGER": "__LEDGER__", "ZONGHE_WINDOW_GATE_CAP": "6"},  # missing ID
        {"ZONGHE_WINDOW_GATE_ID": "win-1", "ZONGHE_WINDOW_GATE_CAP": "6"},  # missing LEDGER
        {"ZONGHE_WINDOW_GATE_LEDGER": "__LEDGER__", "ZONGHE_WINDOW_GATE_ID": "", "ZONGHE_WINDOW_GATE_CAP": "6"},
        {"ZONGHE_WINDOW_GATE_LEDGER": "__LEDGER__", "ZONGHE_WINDOW_GATE_ID": "win-1", "ZONGHE_WINDOW_GATE_CAP": ""},
    ],
)
@pytest.mark.parametrize("use_budgeted", [True, False])
def test_case5_missing_required_env_vars_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    env_patch: dict[str, str],
    use_budgeted: bool,
) -> None:
    _, _, WindowRequestGateError, _ = _gate_api()
    ledger_path = tmp_path / "env-check.json"
    ledger_path.write_text(
        json.dumps({"window_id": "win-1", "cap": 6, "requests_used": 3}),
        encoding="utf-8",
    )
    for k, v in env_patch.items():
        monkeypatch.setenv(k, str(ledger_path) if v == "__LEDGER__" else v)

    adapter, transport, core = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError):
        adapter.next_turn(_turn_input("missing env"))
    assert transport.egress_calls == 0
    assert adapter.facts.retries == 0
    if core is not None:
        assert len(core.reservations) == 0
    assert json.loads(ledger_path.read_text(encoding="utf-8"))["requests_used"] == 3


@pytest.mark.parametrize("bad_cap", ["0", "-1", "abc", "true", "True", "1.5", " 6 "])
@pytest.mark.parametrize("use_budgeted", [True, False])
def test_case5_invalid_cap_values_refuse_and_preserve_used(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_cap: str,
    use_budgeted: bool,
) -> None:
    _, _, WindowRequestGateError, _ = _gate_api()
    ledger_path = tmp_path / "bad-cap.json"
    ledger_path.write_text(
        json.dumps({"window_id": "win-bad-cap", "cap": 6, "requests_used": 5}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger_path))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "win-bad-cap")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", bad_cap)

    adapter, transport, core = _make_adapter(use_budgeted=use_budgeted, max_retries=2)
    with pytest.raises(WindowRequestGateError):
        adapter.next_turn(_turn_input("bad cap"))
    assert transport.egress_calls == 0
    assert adapter.facts.retries == 0
    if core is not None:
        assert len(core.reservations) == 0
    assert json.loads(ledger_path.read_text(encoding="utf-8"))["requests_used"] == 5


# ---------------------------------------------------------------------------
# Subprocess worker entrypoint for Case 2 and Case 3
# ---------------------------------------------------------------------------

def _worker_main() -> int:
    install_socket_guard()
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--turns", type=int, required=True)
    parser.add_argument("--mode", choices=("budgeted", "direct"), default="budgeted")
    parser.add_argument("--streaming", action="store_true")
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--ready-file", type=Path, default=None)
    parser.add_argument("--go-file", type=Path, default=None)
    args = parser.parse_args()

    _, WindowRequestCapExceeded, _, _ = _gate_api()
    adapter, transport, core = _make_adapter(
        use_budgeted=(args.mode == "budgeted"),
        streaming=args.streaming,
        max_retries=args.max_retries,
    )

    if args.ready_file is not None:
        args.ready_file.write_text(str(os.getpid()), encoding="utf-8")
    if args.go_file is not None:
        import time

        deadline = time.monotonic() + 20.0
        while not args.go_file.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("go_file barrier timed out")
            time.sleep(0.002)

    admitted = 0
    rejected = 0
    error_type: str | None = None
    error_code: str | None = None
    retryable: bool | None = None

    for idx in range(args.turns):
        try:
            adapter.next_turn(_turn_input(f"turn-{idx + 1}"))
            admitted += 1
        except WindowRequestCapExceeded as exc:
            rejected += 1
            error_type = type(exc).__name__
            error_code = exc.error_code
            retryable = exc.retryable
            break

    payload = {
        "pid": os.getpid(),
        "mode": args.mode,
        "admitted": admitted,
        "rejected": rejected,
        "egress_calls": transport.egress_calls,
        "core_reservations": len(core.reservations) if core is not None else 0,
        "retries": adapter.facts.retries,
        "error_type": error_type,
        "error_code": error_code,
        "retryable": retryable,
    }
    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main())
