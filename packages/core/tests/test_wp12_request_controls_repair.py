"""WP12 repair regressions: real controls with fake HTTP only, no Git writes.

These catch dropped explicit constraints, timeout widening, a successful body
accepted after cancellation/deadline, partial-response replay, stale provider
controls, missing attempt/usage evidence and absent application wiring.
"""

from __future__ import annotations

import io
import json
import socket
import subprocess
import threading
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest

from veritas.context import ContextBuilder
from veritas.contracts import Criterion, TaskSpec
from veritas.dailydriver import VeritasApp
from veritas.longtask import LongTaskController
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import OpenAICompatibleProvider, ProviderError
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def payload():
    return {
        "choices": [{"finish_reason": "stop", "message": {
            "role": "assistant",
            "content": json.dumps({"kind": "request_input", "question": "fixture question"}),
        }}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
        "id": "request-fixture",
    }


class Response(io.BytesIO):
    headers = {"x-request-id": "request-fixture"}

    def __init__(self, *, on_read=None, data=None):
        super().__init__(json.dumps(payload()).encode() if data is None else data)
        self.on_read = on_read

    def read(self, size=-1):
        if self.on_read is not None:
            action, self.on_read = self.on_read, None
            action()
        return super().read(size)

    def read1(self, size=-1):
        return self.read(size)


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network and subprocesses are forbidden in WP12 fixtures")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    # Synthetic workspaces have no Git baseline. These are read-only host
    # observations, not Actor/Exact/source or authorization guards.
    monkeypatch.setattr("veritas.runner.require_git_executable", lambda: "fixture-git")
    monkeypatch.setattr("veritas.dailydriver.git_preexisting_paths", lambda root: set())
    monkeypatch.setattr("veritas.repomap.RepoMap._git_info", lambda self: None)
    monkeypatch.setenv("WP12_FIXTURE_KEY", "synthetic-fixture-value")


@pytest.fixture
def clock(monkeypatch):
    value = Clock()
    monkeypatch.setattr("veritas.provider.time.monotonic", value.monotonic)
    monkeypatch.setattr("veritas.retry_policy.time.sleep", value.sleep)
    return value


def provider():
    return OpenAICompatibleProvider(
        model="fixture", base_url="https://unit.invalid/v1",
        api_key_env="WP12_FIXTURE_KEY", timeout_s=90, max_retries=3,
    )


def spec(root):
    return TaskSpec(
        task_id="task-wp12-repair", repo_root=str(root), request="fixture question",
        success_conditions=[Criterion(criterion_id="C1", description="fixture", evidence_method="read_file")],
        budget={"max_elapsed_s": 10},
    )


@pytest.mark.parametrize("run_cancel", [False, True])
def test_explicit_cancel_or_run_cancel_sends_nothing(monkeypatch, run_cancel):
    p = provider()
    p.set_run_controls(cancel_check=lambda: run_cancel)
    event = threading.Event()
    if not run_cancel:
        event.set()
    sent = []
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(lambda: None, cancel_event=event)
    assert caught.value.error_class == "cancelled"
    assert caught.value.retryable is False
    assert sent == []


def test_explicit_expired_deadline_sends_nothing(monkeypatch, clock):
    p = provider()
    p.set_run_controls(deadline_s=60)
    sent = []
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(lambda: None, deadline=999.0)
    assert caught.value.error_class == "deadline_exceeded"
    assert sent == []


def test_cancel_arriving_during_request_assembly_sends_nothing(monkeypatch, clock):
    p = provider()
    event = threading.Event()
    sent = []

    def assemble():
        event.set()
        return None

    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(assemble, cancel_event=event)
    assert caught.value.error_class == "cancelled"
    assert caught.value.safe_retry_metadata["request_sent"] is False
    assert sent == []


@pytest.mark.parametrize("explicit,run_window,want", [(1001.0, 60, 1.0), (1060.0, 2, 2.0)])
def test_timeout_uses_the_stricter_remaining_deadline(monkeypatch, clock, explicit, run_window, want):
    p = provider()
    p.set_run_controls(deadline_s=run_window)
    timeouts = []
    monkeypatch.setattr("veritas.provider.urlopen", lambda req, timeout: timeouts.append(timeout) or Response())
    p._send_with_retry(lambda: None, deadline=explicit)
    assert timeouts == [want]


@pytest.mark.parametrize("reason", ["deadline_exceeded", "cancelled"])
def test_complete_body_after_stop_is_not_accepted_or_retried(monkeypatch, clock, reason):
    p = provider()
    event = threading.Event()
    p.set_run_controls(cancel_check=event.is_set, deadline_s=1)
    sent = []

    def stop_during_read():
        if reason == "deadline_exceeded":
            clock.now += 2
        else:
            event.set()

    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response(on_read=stop_during_read))
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.error_class == reason
    assert caught.value.retryable is False
    assert sent == [1]
    assert caught.value.safe_retry_metadata["usage"]["total_tokens"] == 7
    assert caught.value.safe_retry_metadata["request_sent"] is True


def test_partial_body_read_failure_is_unknown_and_never_replayed(monkeypatch, clock):
    p = provider()
    sent = []

    class Broken(Response):
        def read(self, size=-1):
            if self.tell() == 0:
                return super().read(size)
            raise TimeoutError("synthetic partial read")

    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Broken(data=b'{"choices":'))
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.retryable is False
    assert caught.value.safe_retry_metadata["usage_state"] == "UNKNOWN"
    assert caught.value.safe_retry_metadata["request_sent"] is True
    assert sent == [1]


def test_unknown_transport_outcome_is_not_transparently_retried(monkeypatch, clock):
    p = provider()
    sent = []

    def timed_out(*args, **kwargs):
        sent.append(1)
        raise TimeoutError("synthetic response unavailable")

    monkeypatch.setattr("veritas.provider.urlopen", timed_out)
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.retryable is False
    assert caught.value.safe_retry_metadata["usage_state"] == "UNKNOWN"
    assert sent == [1]


def test_success_exposes_real_attempt_ledger(monkeypatch, clock):
    p = provider()
    responses = [HTTPError("https://unit.invalid", 429, "fixture", {"retry-after": "8"}, None), Response()]

    def transport(*args, **kwargs):
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr("veritas.provider.urlopen", transport)
    result = p.decide_response("fixture")
    attempts = result.safe_retry_metadata["retry_ledger"]
    assert attempts["count"] == 2
    assert attempts["attempts"][0]["outcome"] == "HTTP_429"
    assert attempts["attempts"][0]["delay_s"] == 8.0
    assert attempts["attempts"][1]["outcome"] == "ok"


def test_deadline_expiring_between_precheck_and_send_sends_nothing(monkeypatch):
    p = provider()
    ticks = iter([1000.0, 1002.0])
    monkeypatch.setattr("veritas.provider.time.monotonic", lambda: next(ticks))
    sent = []

    def transport(request, timeout):
        sent.append(timeout)
        if timeout <= 0:
            raise ValueError("non-positive socket timeout")
        return Response()

    monkeypatch.setattr("veritas.provider.urlopen", transport)
    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(lambda: None, deadline=1001.0)
    assert caught.value.error_class == "deadline_exceeded"
    assert sent == []


@pytest.mark.parametrize("window", [float("nan"), float("inf")])
def test_nonfinite_request_window_is_rejected(window):
    with pytest.raises(ProviderError):
        provider().set_run_controls(deadline_s=window)


@pytest.mark.parametrize("absolute", [float("nan"), float("inf")])
def test_nonfinite_explicit_deadline_cannot_bypass_run_window(monkeypatch, clock, absolute):
    p = provider()
    p.set_run_controls(deadline_s=1)
    sent = []
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(lambda: None, deadline=absolute)
    assert caught.value.retryable is False
    assert sent == []


@pytest.mark.parametrize("boundary", ["cancel_at_loop_top", "deadline_at_loop_top", "deadline_at_read_timeout"])
def test_stop_between_read_checks_preserves_complete_body_usage(monkeypatch, clock, boundary):
    p = provider()
    response = Response()
    checks_after_read = {"count": 0}
    response.fp = SimpleNamespace(raw=SimpleNamespace(_sock=SimpleNamespace(settimeout=lambda seconds: None)))

    if boundary == "cancel_at_loop_top":
        def check():
            if response.tell():
                checks_after_read["count"] += 1
                return checks_after_read["count"] >= 2
            return False

        p.set_run_controls(cancel_check=check)
    else:
        def monotonic():
            if response.tell():
                checks_after_read["count"] += 1
                threshold = 2 if boundary == "deadline_at_loop_top" else 3
                if checks_after_read["count"] >= threshold:
                    return 1002.0
            return 1000.0

        monkeypatch.setattr("veritas.provider.time.monotonic", monotonic)
        p.set_run_controls(deadline_s=1)
    sent = []
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or response)
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.error_class == ("cancelled" if boundary.startswith("cancel") else "deadline_exceeded")
    assert caught.value.safe_retry_metadata["usage"]["total_tokens"] == 7
    assert caught.value.safe_retry_metadata["usage_state"] == "REPORTED"
    assert sent == [1]


def test_stop_after_incomplete_json_does_not_guess_usage(monkeypatch, clock):
    p = provider()
    response = Response(data=b'{"usage":{"total_tokens":7}')
    checks_after_read = {"count": 0}

    def check():
        if response.tell():
            checks_after_read["count"] += 1
            return checks_after_read["count"] >= 2
        return False

    p.set_run_controls(cancel_check=check)
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: response)
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.safe_retry_metadata["usage_state"] == "UNKNOWN"
    assert caught.value.safe_retry_metadata["usage"] == {}


def test_each_socket_read_is_capped_to_new_remaining_time(monkeypatch, clock):
    p = provider()
    p.set_run_controls(deadline_s=1)
    socket_timeouts = []
    response = Response(on_read=lambda: setattr(clock, "now", 1000.75))
    response.fp = SimpleNamespace(raw=SimpleNamespace(_sock=SimpleNamespace(settimeout=socket_timeouts.append)))
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: response)
    assert p.decide_response("fixture").decision.kind.value == "request_input"
    assert socket_timeouts == [1.0, 0.25]


def test_cancel_during_backoff_stops_before_next_attempt(monkeypatch, clock):
    p = provider()
    p.set_run_controls(cancel_check=lambda: clock.now >= 1000.2, deadline_s=10)
    sent = []

    def reject(*args, **kwargs):
        sent.append(1)
        raise HTTPError("https://unit.invalid", 429, "fixture", {}, None)

    monkeypatch.setattr("veritas.provider.urlopen", reject)
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.error_class == "cancelled"
    assert sent == [1]
    assert clock.now <= 1000.31


def test_cancel_before_retry_keeps_prior_sent_request_unknown(monkeypatch, clock):
    p = provider()
    event = threading.Event()
    p.set_run_controls(cancel_check=event.is_set)
    sent = []

    def rejected(*args, **kwargs):
        sent.append(1)
        raise HTTPError("https://unit.invalid", 429, "fixture", {}, None)

    monkeypatch.setattr("veritas.provider.urlopen", rejected)
    # The wait's own slicing is covered separately. Exercise the boundary
    # after it returns and before another request is admitted.
    monkeypatch.setattr("veritas.retry_policy.cancellable_wait", lambda *a, **k: event.set())
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.error_class == "cancelled"
    assert caught.value.safe_retry_metadata["request_sent"] is True
    assert caught.value.safe_retry_metadata["usage_state"] == "UNKNOWN"
    assert sent == [1]


@pytest.mark.parametrize("status,retry", [(401, False), (403, False), (429, True), (503, True)])
def test_explicit_http_status_retry_policy_is_preserved(monkeypatch, clock, status, retry):
    p = provider()
    sent = []

    def transport(*args, **kwargs):
        sent.append(1)
        if len(sent) == 1:
            raise HTTPError("https://unit.invalid", status, "fixture", {}, None)
        return Response()

    monkeypatch.setattr("veritas.provider.urlopen", transport)
    if retry:
        assert p.decide_response("fixture").decision.kind.value == "request_input"
        assert sent == [1, 1]
    else:
        with pytest.raises(ProviderError) as caught:
            p.decide_response("fixture")
        assert caught.value.error_class == f"HTTP_{status}"
        assert caught.value.retryable is False
        assert sent == [1]


def test_complete_invalid_decision_keeps_usage_and_attempt_receipt(monkeypatch, clock):
    p = provider()
    wire = payload()
    wire["choices"][0]["message"]["content"] = '{"kind":"invented"}'
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: Response(data=json.dumps(wire).encode()))
    with pytest.raises(ProviderError) as caught:
        p.decide_response("fixture")
    assert caught.value.error_class == "response_contract"
    assert caught.value.safe_retry_metadata["usage"]["total_tokens"] == 7
    assert caught.value.safe_retry_metadata["retry_ledger"]["count"] == 1


def test_runner_reuse_clears_previous_task_controls(monkeypatch, clock):
    p = provider()
    p.set_run_controls(cancel_check=lambda: True, deadline_s=1)
    with DisposableFixtureScope() as scope:
        store = StateStore(scope.root / "state.sqlite3")
        try:
            AgentRunner(provider=p, runtime=ToolRuntime(scope.root), store=store, fixture_scope=scope)
            monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: Response())
            assert p.decide_response("fixture").decision.kind.value == "request_input"
        finally:
            store.close()


class SpendingBuilder(ContextBuilder):
    def __init__(self, clock):
        super().__init__()
        self.clock = clock

    def build(self, *args, **kwargs):
        text = super().build(*args, **kwargs)
        self.clock.now += 3
        return text


@pytest.mark.parametrize("protocol", ["v1", "v2"])
def test_runner_supplies_task_remaining_time_and_records_attempts(monkeypatch, clock, protocol):
    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        store = StateStore(scope.root / "state.sqlite3")
        timeouts = []
        monkeypatch.setattr("veritas.provider.urlopen", lambda req, timeout: timeouts.append(timeout) or Response())
        try:
            runner = AgentRunner(
                provider=p, runtime=ToolRuntime(scope.root), store=store,
                context_builder=SpendingBuilder(clock), preexisting_paths=set(), baseline_snapshot={}, fixture_scope=scope,
                provider_protocol=protocol,
            )
            result = runner.run(spec(scope.root))
            assert result.terminal_status == "WAITING_FOR_INPUT"
            assert timeouts == [7.0]
            record = next(e["payload"] for e in store.events(result.run_id) if e["event_type"] == "PROVIDER_RESPONSE")
            assert record["safe_retry_metadata"]["retry_ledger"]["count"] == 1
        finally:
            store.close()


def test_runner_preserves_measured_usage_for_cancelled_response(monkeypatch, clock):
    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        store = StateStore(scope.root / "state.sqlite3")
        event = threading.Event()
        monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: Response(on_read=event.set))
        try:
            runner = AgentRunner(
                provider=p, runtime=ToolRuntime(scope.root), store=store,
                context_builder=ContextBuilder(), preexisting_paths=set(), baseline_snapshot={}, fixture_scope=scope,
                provider_cancel_check=event.is_set,
            )
            result = runner.run(spec(scope.root))
            assert result.terminal_status == "STOPPED"
            assert result.metrics["provider_usage"]["total_tokens"] == 7
            assert result.metrics["model_requests"] == 1
            assert store.load_state(result.run_id).model_requests == 1
            event_record = next(e["payload"] for e in store.events(result.run_id) if e["event_type"] == "PROVIDER_ERROR")
            assert event_record["safe_retry_metadata"]["usage"]["total_tokens"] == 7
        finally:
            store.close()


def test_runner_persists_unknown_usage_after_missing_response(monkeypatch, clock):
    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        store = StateStore(scope.root / "state.sqlite3")
        sent = []

        def unavailable(*args, **kwargs):
            sent.append(1)
            raise TimeoutError("synthetic missing response")

        monkeypatch.setattr("veritas.provider.urlopen", unavailable)
        try:
            result = AgentRunner(
                provider=p, runtime=ToolRuntime(scope.root), store=store,
                context_builder=ContextBuilder(), preexisting_paths=set(), baseline_snapshot={}, fixture_scope=scope,
            ).run(spec(scope.root))
            assert result.terminal_status == "BLOCKED"
            assert result.metrics["provider_usage"]["provider_usage_unknown"] is True
            assert "total_tokens" not in result.metrics["provider_usage"]
            assert result.metrics["model_requests"] == 1
            event_record = next(e["payload"] for e in store.events(result.run_id) if e["event_type"] == "PROVIDER_ERROR")
            assert event_record["safe_retry_metadata"]["usage_state"] == "UNKNOWN"
            assert event_record["safe_retry_metadata"]["retry_ledger"]["count"] == 1
            assert sent == [1]
        finally:
            store.close()


def test_runner_does_not_recount_previous_receipt_when_next_context_exhausts_budget(monkeypatch, clock):
    class TwoBuilds(ContextBuilder):
        calls = 0

        def build(self, *args, **kwargs):
            text = super().build(*args, **kwargs)
            self.calls += 1
            clock.now += 1 if self.calls == 1 else 10
            return text

    with DisposableFixtureScope() as scope:
        (scope.root / "README.md").write_text("fixture", encoding="utf-8")
        p = scope.bind_provider(provider())
        wire = payload()
        wire["choices"][0]["message"]["content"] = json.dumps({
            "kind": "tool_call", "name": "read_file", "args": {"path": "README.md"},
        })
        sent = []
        monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response(data=json.dumps(wire).encode()))
        store = StateStore(scope.root / "state.sqlite3")
        try:
            result = AgentRunner(
                provider=p, runtime=ToolRuntime(scope.root), store=store,
                context_builder=TwoBuilds(), preexisting_paths=set(), baseline_snapshot={}, fixture_scope=scope,
            ).run(spec(scope.root))
            assert result.terminal_status == "BLOCKED"
            assert result.metrics["provider_usage"]["total_tokens"] == 7
            error = next(e["payload"] for e in store.events(result.run_id) if e["event_type"] == "PROVIDER_ERROR")
            assert not error["safe_retry_metadata"].get("usage")
            assert sent == [1]
        finally:
            store.close()


def test_new_runner_cannot_inherit_usage_before_any_provider_call(monkeypatch, clock):
    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        sent = []
        monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
        p.decide_response("previous task fixture")
        sent.clear()
        store = StateStore(scope.root / "state.sqlite3")
        try:
            task = spec(scope.root).model_copy(update={"budget": spec(scope.root).budget.model_copy(update={"max_elapsed_s": 2})})
            result = AgentRunner(
                provider=p, runtime=ToolRuntime(scope.root), store=store,
                context_builder=SpendingBuilder(clock), preexisting_paths=set(), baseline_snapshot={}, fixture_scope=scope,
            ).run(task)
            assert result.terminal_status == "BLOCKED"
            assert "total_tokens" not in result.metrics["provider_usage"]
            assert sent == []
        finally:
            store.close()


def test_missing_credential_clears_previous_receipt(monkeypatch, clock):
    p = provider()
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: Response())
    p.decide_response("previous fixture")
    monkeypatch.delenv("WP12_FIXTURE_KEY")
    with pytest.raises(ProviderError) as caught:
        p.decide_response_payload("fixture")
    assert caught.value.error_class == "missing_credential"
    assert not caught.value.safe_retry_metadata.get("usage")
    assert p.last_retry_metadata == {}


def test_request_assembly_failure_clears_previous_receipt(monkeypatch, clock):
    p = provider()
    monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: Response())
    p.decide_response("previous fixture")

    def invalid_request():
        raise ProviderError("synthetic assembly refusal", error_class="request_config")

    with pytest.raises(ProviderError) as caught:
        p._send_with_retry(invalid_request)
    assert not caught.value.safe_retry_metadata.get("usage")
    assert p.last_retry_metadata == {}


def test_daily_driver_cancel_probe_reaches_provider_without_consuming_request(monkeypatch, clock):
    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        app = VeritasApp(scope.root, meta_root=scope.root / "meta", fixture_scope=scope)
        task_dir = app._task_dir("task-wp12-repair")
        (task_dir / "task.json").write_text(json.dumps({"start_snapshot": {}}), encoding="utf-8")
        controller = LongTaskController(task_dir, task_id="task-wp12-repair", project_scope="fixture")
        runner = app._runner("task-wp12-repair", p, spec(scope.root), controller)
        marker = task_dir / "cancel-request"
        marker.write_text("fixture cancel", encoding="utf-8")
        sent = []
        monkeypatch.setattr("veritas.provider.urlopen", lambda *a, **k: sent.append(1) or Response())
        try:
            with pytest.raises(ProviderError) as caught:
                p.decide_response_payload("fixture")
            assert caught.value.error_class == "cancelled"
            assert sent == []
            assert marker.exists()
        finally:
            runner.store.close()
            app.close()


def test_cli_real_runner_uses_task_remaining_deadline(monkeypatch, clock, capsys):
    from veritas import cli

    with DisposableFixtureScope() as scope:
        p = scope.bind_provider(provider())
        task = spec(scope.root)
        task_path = scope.root / "task.json"
        task_path.write_text(task.model_dump_json(), encoding="utf-8")
        args = SimpleNamespace(
            task_spec=task_path, permission_profile=None, provider="openai-compatible", decisions=None,
            system_prompt=None, provider_profile="fixture", model="fixture", base_url="https://unit.invalid/v1",
            api_key_env="WP12_FIXTURE_KEY", jsonl=False, json=False, repo=scope.root,
            state_db=scope.root / "state.sqlite3", trace=scope.root / "trace.jsonl",
            allow_store_inside_repo=True, read_only=True, allow_commands=False, provider_protocol="v1",
        )
        real_runner = AgentRunner

        def offline_runner(**kwargs):
            return real_runner(
                **kwargs, fixture_scope=scope, context_builder=SpendingBuilder(clock),
                baseline_snapshot={}, preexisting_paths=set(),
            )

        monkeypatch.setattr("veritas.provider.build_provider", lambda *a, **k: p)
        monkeypatch.setattr(cli, "AgentRunner", offline_runner)
        timeouts = []
        monkeypatch.setattr("veritas.provider.urlopen", lambda req, timeout: timeouts.append(timeout) or Response())
        assert cli._run(args) == 3
        assert timeouts == [7.0]
