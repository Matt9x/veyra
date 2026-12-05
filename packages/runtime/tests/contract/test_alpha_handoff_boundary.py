"""Pure orchestration controls, complementing real Core/SQLite tests."""
from types import SimpleNamespace
import threading

import pytest

from zonghe_runtime.desktop.backend import NativeDesktopBackend


def host():
    value = NativeDesktopBackend.__new__(NativeDesktopBackend)
    value._closed = False
    value._lock = threading.RLock()
    value._facade_task = "task"
    value._snapshot = dict(activeSessionId="task")
    value._tasks = {"task": dict(task_id="task", run_id="task:run", host=dict(draft=dict(verification_plan=[{}])))}
    value._facade = SimpleNamespace(running=True, execution_control="running", drain_inbox=lambda: ())
    value.config = SimpleNamespace(native_command_config=object())
    writes, calls = [], []
    value._write_start_locked = lambda record: writes.append(dict(record))
    value._verify = lambda request: calls.append(request)
    value._published = []
    value._publish = lambda execution: value._published.append(execution)
    run = SimpleNamespace(outcome="CORE_DECIDED", termination_reason="CORE_FINISH_PROPOSAL", core_verdict="UNKNOWN",
                          acceptance_kind="MECHANICAL_CHECKED", run_id="task:run")
    return value, run, writes, calls


@pytest.mark.parametrize("outcome", ["RESPONSE_ENDED", "STOPPED_FOR_SAFETY", "ASKED_HUMAN", "CANCEL", "PAUSE"])
def test_only_explicit_model_finish_proposal_starts_automatic_formal_work(outcome):
    value, run, writes, calls = host()
    run.outcome = outcome
    value._verify_completed_work(run)
    assert writes == calls == []


def test_durable_completion_request_is_reused_after_completion_and_repeat():
    value, run, writes, calls = host()
    value._verify_completed_work(run)
    value._tasks["task"]["verification_request_id"] = None  # existing verifier closed it
    value._verify_completed_work(run)
    assert len(calls) == len(writes) == 1
    assert writes[0]["completion_verification_request_id"] == calls[0].request_id


@pytest.mark.parametrize("control", ["pause", "cancel"])
def test_acknowledged_pause_is_consumed_before_handoff_is_persisted(control):
    value, run, writes, calls = host()
    value._facade.drain_inbox = lambda: setattr(value._facade, "execution_control", control)
    value._verify_completed_work(run)
    assert writes == calls == []
    assert value._published == [control.upper()]


def test_foreign_run_cannot_receive_this_completion_check():
    value, run, writes, calls = host()
    run.run_id = "other:run"
    value._verify_completed_work(run)
    assert writes == calls == []


def test_core_refusal_with_no_native_finish_result_does_not_handoff():
    value, run, writes, calls = host()
    run.core_verdict = None
    run.acceptance_kind = None
    value._verify_completed_work(run)
    assert writes == calls == []
