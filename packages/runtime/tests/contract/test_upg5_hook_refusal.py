"""Hook refusal projection and durable replay; no Core authority/transport claims."""
import json
import threading
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.extensions import HookOutcome
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tools import ToolRegistry


def forbidden(*args, **kwargs):
    raise AssertionError("refused Hook must not execute, settle, or accept")


def hook_owner(ticket=None, *, actual_broker=False):
    calls = []
    binding = SimpleNamespace(
        tool_id="hidden_hook", descriptor=SimpleNamespace(digest=lambda: "reviewed-descriptor")
    )
    family = SimpleNamespace(
        registry=object(), internal_hook_bindings={("extension", "resource"): binding},
        internal_hook_adapters={}, internal_hook_ids=lambda: ("hidden_hook",),
        evaluate_hook=lambda point, current, runner: (
            runner("extension", SimpleNamespace(value=point), "resource"), []
        ),
    )
    if actual_broker:
        broker = Broker(
            registry=ToolRegistry(),
            authorizer=SimpleNamespace(request_authorization=forbidden),
            adapter=SimpleNamespace(invoke=forbidden),
        )
        original_dispatch = broker.dispatch

        def dispatch(**kwargs):
            result = original_dispatch(**kwargs)
            calls.append(result)
            return result

        broker.dispatch = dispatch
    else:
        def dispatch(**kwargs):
            calls.append(kwargs)
            return SimpleNamespace(refused_before_start=True)

        broker = SimpleNamespace(dispatch=dispatch, tool_call_bounds=None)
    owner = SimpleNamespace(
        extension_tools=family, broker=broker,
        core=SimpleNamespace(pending_approval_for=lambda _: ticket, acceptance_status=forbidden),
        run_id="original-run", authority_epoch=1,
        log=ExecutionLog(run_id="original-run", start_wall_time=0),
        execution_control="running", _stop_requested=threading.Event(),
        _require_owner_thread=lambda: None,
    )
    owner.dispatch_lifecycle_hooks = lambda point, **kwargs: RuntimeSession._dispatch_lifecycle_hooks(
        owner, point, settle_capture=forbidden, **kwargs
    )
    return owner, calls


def invoke(owner, checkpoint, events):
    return owner.dispatch_lifecycle_hooks(
        "session", checkpoint=checkpoint, cycle_id="original-cycle",
        persist_event=lambda event, **entry: events.append((event, dict(entry))),
    )


def test_no_ticket_broker_refusal_is_deny_before_and_after_durable_restart(tmp_path):
    owner, calls = hook_owner(actual_broker=True)
    checkpoint, events = {}, []
    first = invoke(owner, checkpoint, events)
    assert len(calls) == 1 and calls[0].refused_before_start
    assert "not registered" in calls[0].refusal_reason
    entry = next(iter(checkpoint["entries"].values()))
    assert entry["state"] == "REFUSED" and entry["started"] is False
    assert entry["approval_request_id"] is None
    assert first is HookOutcome.DENY
    assert events[-1][1]["decision"] == "DENY"

    dispatcher = NativeVerificationDispatcher.__new__(NativeVerificationDispatcher)
    dispatcher.session, dispatcher.root = owner, tmp_path
    dispatcher.persist("original-cycle", checkpoint)
    restored = json.loads(dispatcher._path("original-cycle").read_text(encoding="utf-8"))
    later, later_calls = hook_owner(actual_broker=True)
    assert invoke(later, restored, []) is HookOutcome.DENY
    assert later_calls == [] and len(calls) == 1


@pytest.mark.parametrize("status", ["DENIED", "EXPIRED", "STALE"])
def test_terminal_ticket_is_never_presented_as_a_resumable_ask(status):
    ticket = SimpleNamespace(status=status, request_id="original-ticket")
    owner, calls = hook_owner(ticket)
    checkpoint, events = {}, []
    assert invoke(owner, checkpoint, events) is HookOutcome.DENY
    entry = next(iter(checkpoint["entries"].values()))
    assert entry["state"] == "REFUSED" and entry["decision"] == "DENY"
    assert invoke(owner, json.loads(json.dumps(checkpoint)), []) is HookOutcome.DENY
    assert len(calls) == 1


@pytest.mark.parametrize("status", ["PENDING", "ALLOWED"])
def test_original_pending_or_allowed_ticket_keeps_ask_without_execution(status):
    ticket = SimpleNamespace(status=status, request_id="original-ticket")
    owner, calls = hook_owner(ticket)
    checkpoint, events = {}, []
    assert invoke(owner, checkpoint, events) is HookOutcome.ASK
    entry = next(iter(checkpoint["entries"].values()))
    assert entry["state"] == "WAITING_FOR_APPROVAL"
    assert entry["approval_request_id"] == "original-ticket"
    assert entry["started"] is False and len(calls) == 1


def test_verification_reports_no_ticket_refusal_without_starting_the_check(tmp_path):
    owner, calls = hook_owner(actual_broker=True)
    state = dict(state="PREPARED", checks=[dict(state="PREPARED", invocation_id="original-check")])
    dispatcher = NativeVerificationDispatcher.__new__(NativeVerificationDispatcher)
    dispatcher.session, dispatcher.root = owner, tmp_path
    dispatcher.prepare = lambda _: state
    result = dispatcher.run("original-cycle")
    assert result["reason"] == "EXTENSION_HOOK_DENY:session"
    assert result["checks"][0]["state"] == "PREPARED"
    assert len(calls) == 1 and calls[0].refused_before_start
    persisted = json.loads(dispatcher._path("original-cycle").read_text(encoding="utf-8"))
    dispatcher.prepare = lambda _: persisted
    assert dispatcher.run("original-cycle")["reason"] == "EXTENSION_HOOK_DENY:session"
    assert len(calls) == 1
