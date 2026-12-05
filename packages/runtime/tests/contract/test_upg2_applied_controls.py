from types import SimpleNamespace
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.service import ApplyOutcome
from zonghe_runtime.runtime.inbox import InboxState


def shell():
    s = RuntimeSession.__new__(RuntimeSession)
    s._log = ExecutionLog(run_id="r", start_wall_time=0)
    s._epoch = 1
    s.run_id = "r"
    s.service = None
    s._last_run_snapshot = None
    return s


def test_pause_cancel_resume_change_session_state():
    s = shell(); svc = s.attach_inbox()
    svc.submit(request_id="p", kind="control", content="pause", payload={"verb":"pause"})
    assert svc.drain_once().outcome is ApplyOutcome.APPLIED
    assert s.execution_control == "pause"
    svc.submit(request_id="r", kind="control", content="resume", payload={"verb":"resume"})
    assert svc.drain_once().outcome is ApplyOutcome.APPLIED
    assert s.execution_control == "running"
    svc.submit(request_id="c", kind="control", content="cancel", payload={"verb":"cancel"})
    svc.drain_once()
    assert s.execution_control == "cancel"


def test_steer_is_durable_material_and_does_not_change_epoch():
    s = shell(); svc = s.attach_inbox()
    svc.submit(request_id="s", kind="steer", content="inspect the second file")
    svc.drain_once()
    assert any("inspect the second file" in str(x.entry.detail) for x in s._log.entries)
    assert s._epoch == 1


def test_answer_requires_actual_pending_question():
    s = shell(); svc = s.attach_inbox()
    svc.submit(request_id="a", kind="answer", content="yes", payload={"question_id":"invented"})
    assert svc.drain_once().outcome is ApplyOutcome.REFUSED
    s._last_run_snapshot = SimpleNamespace(user_question="which file?", run_id="r", question_id="r:q1")
    svc.submit(request_id="b", kind="answer", content="notes.txt", payload={"question_id":"r:q1"})
    assert svc.drain_once().outcome is ApplyOutcome.APPLIED
    svc.submit(request_id="d", kind="answer", content="again", payload={"question_id":"r:q1"})
    assert svc.drain_once().outcome is ApplyOutcome.REFUSED


def test_fork_does_not_claim_to_have_forked():
    svc = shell().attach_inbox()
    svc.submit(request_id="f", kind="control", content="fork", payload={"verb":"fork"})
    assert svc.drain_once().outcome is ApplyOutcome.DEFERRED


def test_claim_is_persisted_before_apply_and_not_replayed():
    s = shell(); svc = s.attach_inbox()
    svc.submit(request_id="s", kind="steer", content="must not replay")
    svc.inbox.claim_next()
    restart = shell(); restart._log = s._log
    restored = restart.attach_inbox()
    assert restored.inbox.get("s").state is InboxState.CLAIMED
    assert restored.drain_once() is None


def test_pause_stops_real_loop_before_any_model_request():
    from fakecore import FakeCore
    from zonghe_runtime.runtime.loop import RuntimeLoop
    from zonghe_runtime.runtime.adapter import ScriptedModelAdapter
    s=shell(); svc=s.attach_inbox()
    svc.submit(request_id="p", kind="control", content="pause", payload={"verb":"pause"})
    model=ScriptedModelAdapter([])
    loop=RuntimeLoop(core=FakeCore.accepting_after(set(), permit_every_binding=True), adapter=model, broker=None,
                     drain_inbox=svc.drain_all, control_state=lambda:s.execution_control)
    result=loop.run(spec_ref="spec", run_id="r")
    assert result.termination_reason == "USER_PAUSE"
    assert model._index == 0


def test_pending_inbox_text_is_not_model_material_before_application():
    from fakecore import FakeCore
    from zonghe_runtime.runtime.adapter import ScriptedModelAdapter
    from zonghe_runtime.runtime.loop import RuntimeLoop
    s=shell(); svc=s.attach_inbox()
    svc.submit(request_id="s",kind="steer",content="secret pending steer")
    loop = RuntimeLoop(
        core=FakeCore.accepting_after(set(), permit_every_binding=True),
        adapter=ScriptedModelAdapter([]), broker=None,
    )
    assert not any("secret pending steer" in x.text for x in loop._working_material(s._log))
    svc.drain_once()
    assert any("secret pending steer" in x.text for x in loop._working_material(s._log))


def test_production_inbox_cross_thread_submit_and_restart(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    s=shell(); s.run_home=tmp_path
    svc=s.attach_inbox()
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda i:svc.submit(request_id=str(i),kind="steer",content="message "+str(i)),range(12)))
    assert len(svc.inbox.messages()) == 12
    assert sorted(m.seq for m in svc.inbox.messages()) == list(range(1,13))
    svc.inbox.claim_next()
    restarted=shell(); restarted.run_home=tmp_path
    restored=restarted.attach_inbox()
    assert len(restored.inbox.messages()) == 12
    assert restored.inbox.get("0").state is InboxState.CLAIMED
    assert len(restored.inbox.pending()) == 12


def test_corrupt_inbox_refuses_recovery(tmp_path):
    import pytest
    s=shell();s.run_home=tmp_path;s.attach_inbox().submit(request_id="x",kind="steer",content="x")
    path=next((tmp_path/"inbox").glob("*.json"));path.write_text("{",encoding="utf-8")
    restarted=shell();restarted.run_home=tmp_path
    with pytest.raises(RuntimeError,match="corrupt inbox"):
        restarted.attach_inbox()


def test_cancel_signals_thread_safe_stop_hook_after_durable_acceptance():
    from threading import Event
    s=shell();s._stop_requested=Event()
    s.model=SimpleNamespace(cancel=lambda:s._stop_requested.set())
    svc=s.attach_inbox()
    svc.submit(request_id="c",kind="control",content="cancel",payload={"verb":"cancel"})
    assert s._stop_requested.is_set()


def test_applied_steer_reaches_the_next_real_model_frame():
    from fakecore import FakeCore
    from zonghe_runtime.runtime.loop import RuntimeLoop
    from zonghe_runtime.runtime.adapter import Proposal, ProposalKind
    s=shell();svc=s.attach_inbox()
    svc.submit(request_id="s",kind="steer",content="inspect second file")
    frames=[]
    class Model:
        name="capture"
        def propose(self,turn):
            frames.append(turn.context)
            return Proposal(kind=ProposalKind.REQUEST_INPUT,rationale="which file?")
    def drain():
        s._log=loop.last_log
        svc.drain_all()
    core=FakeCore.accepting_after({("crit-1","ev-1")},permit_every_binding=True)
    loop=RuntimeLoop(core=core,adapter=Model(),broker=None,drain_inbox=drain)
    loop.run(spec_ref="spec",run_id="r")
    assert frames
    assert "inspect second file" in str(frames[0])
    assert s._epoch == 1


def test_new_question_in_same_run_accepts_new_id_but_rejects_old_id():
    from zonghe_runtime.runtime.loop import RunResult, RunOutcome
    from zonghe_runtime.runtime.log import Actor, RuntimeEventKind
    s=shell();s.model=object();svc=s.attach_inbox()
    def ask(text):
        s._log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.RUNTIME_STOPPED,authority_epoch=1,wall_time=0,detail="ASK_HUMAN: "+text)
        result=RunResult(outcome=RunOutcome.ASKED_HUMAN,turns=1,finish_attempts=0,termination_reason=text)
        s._last_run_snapshot=s._snapshot_run(result,elapsed_ms=0)
        return s._last_run_snapshot.question_id
    first=ask("first?")
    svc.submit(request_id="a1",kind="answer",content="first answer",payload={"question_id":first})
    assert svc.drain_once().outcome is ApplyOutcome.APPLIED
    second=ask("second?")
    assert first != second
    svc.submit(request_id="old",kind="answer",content="old answer",payload={"question_id":first})
    assert svc.drain_once().outcome is ApplyOutcome.REFUSED
    svc.submit(request_id="a2",kind="answer",content="second answer",payload={"question_id":second})
    assert svc.drain_once().outcome is ApplyOutcome.APPLIED


def test_submit_rejects_invalid_identity_before_ack_and_preserves_recovery(tmp_path):
    from zonghe_runtime.runtime.inbox import Inbox
    s=shell();s.run_home=tmp_path;svc=s.attach_inbox()
    for rid in ("", " leading", "trailing ", 17, None):
        receipt,refusal=svc.submit(request_id=rid,kind="steer",content="must reject")
        assert receipt is None and refusal is not None
    svc.submit(request_id="valid",kind="steer",content="survives")
    restarted=shell();restarted.run_home=tmp_path
    assert restarted.attach_inbox().inbox.get("valid") is not None


def test_facade_projects_question_instance_identity_and_hides_answered():
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    s=shell();s._last_run_snapshot=SimpleNamespace(user_question="which file?",run_id="r",question_id="r:question:8")
    facade=IntegratedDesktopFacade.__new__(IntegratedDesktopFacade);facade._session=s
    assert facade.questions()[0].question_id == "r:question:8"
    s._answered_questions={"r:question:8"}
    assert facade.questions() == ()
