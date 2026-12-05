"""Four-stage persisted execution of a Core-declared verification command.

VC_* injection is a dedicated disposable host fixture, not an environment switch
or model argument, and does not alter the twelve historical C_* boundaries.
"""
from dataclasses import dataclass
from pathlib import Path
import json
import os
import tempfile
import uuid

from .contracts import Observation,ObservationStatus
from .events import EventKind
from .settlement import ToolSettlement,EffectClass
from .subprocess_util import observe_started_process


@dataclass(frozen=True)
class VerificationCrashFixture:
    phase:str
    receipt_path:Path
    workspace:Path

    def __post_init__(self):
        if self.phase not in ('VC_BEFORE_DISPATCH','VC_EXECUTING','VC_AFTER_EFFECT'):raise ValueError('Unknown VC fixture phase')
        if not Path(self.workspace).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()):
            raise ValueError('VC kill fixtures require a disposable temporary workspace')

    def fire(self,phase,*,run_id,invocation_id,pid=None,child_alive=False,job_owned=False):
        if phase!=self.phase:return
        payload=dict(phase=phase,run_id=run_id,invocation_id=invocation_id,pid=pid,
                     child_alive=child_alive,job_owned=job_owned)
        with Path(self.receipt_path).open('w',encoding='utf-8') as stream:
            json.dump(payload,stream);stream.flush();os.fsync(stream.fileno())
        os._exit(93)


def execute_declared_check(runtime,store,state,check,*,fixture=None,replay_guard=None,max_tool_calls=None,record_typed_event=None):
    from .runner import _args_digest,_now_iso
    from .result_match_binding import resolve_bound_matcher,MatcherBindingError
    def emit(kind,payload):
        if record_typed_event is not None:record_typed_event(kind,payload)
    def settled_event(invocation,settlement,observation):
        emit(EventKind.TOOL_SETTLED,dict(invocation_id=invocation,tool='run_tests',
            outcome=settlement.outcome,effect_class=settlement.effect_class.value,
            evidence_refs=list(observation.evidence_refs)))
    def refused(observation):
        store.record_observation(state.run_id,observation)
        state.test_results.append(observation.invocation_id);store.save_state(state)
        return observation
    try:resolve_bound_matcher(check.result_match)
    except ValueError as exc:
        return refused(Observation(invocation_id='blocked-'+uuid.uuid4().hex,tool='run_tests',status=ObservationStatus.DENIED,
            error_class=getattr(exc,'code','RESULT_MATCH_INVALID'),data=dict(argv=check.argv)))
    args=dict(commands=[check.argv],cwd=check.cwd,timeout_s=check.timeout_s)
    digest=_args_digest('run_tests',args)
    if digest in (replay_guard or set()):
        return refused(Observation(invocation_id='blocked-'+uuid.uuid4().hex,tool='run_tests',status=ObservationStatus.OUTCOME_UNKNOWN,
            error_class='RECOVERY_PENDING_HUMAN',data=dict(argv=check.argv,message='Prior declared invocation is UNKNOWN; no replay')))
    if max_tool_calls is not None and state.tool_calls>=max_tool_calls:
        return refused(Observation(invocation_id='blocked-'+uuid.uuid4().hex,tool='run_tests',status=ObservationStatus.DENIED,error_class='BUDGET_EXHAUSTED'))
    invocation='inv-check-'+uuid.uuid4().hex
    settlement=ToolSettlement(invocation_id=invocation,tool='run_tests',effect_class=EffectClass.IDEMPOTENT_COMMAND,args_digest=digest)
    store.record_tool_invocation(state.run_id,settlement,correlation_id='declared:'+check.check_id)
    emit(EventKind.TOOL_INTENT_RECORDED,dict(invocation_id=invocation,tool='run_tests',args_digest=digest,
        effect_class=settlement.effect_class.value))
    refusal=runtime.authorize('run_tests',args,invocation_id=invocation)
    decision='ALLOW' if refusal is None else f"DENIED:{refusal.error_class or 'AUTHORITY'}"
    settlement.record_authorization(decision)
    store.record_tool_invocation(state.run_id,settlement,correlation_id='declared:'+check.check_id)
    emit(EventKind.AUTHORIZATION_DECIDED,dict(invocation_id=invocation,tool='run_tests',decision=decision,
        reason=(refusal.error_class if refusal is not None else 'authority preflight returned no refusal') or ''))
    if refusal is not None:
        store.record_observation(state.run_id,refusal)
        state.test_results.append(refusal.invocation_id);store.save_state(state)
        settled_event(invocation,settlement,refusal)
        return refusal
    if fixture:fixture.fire('VC_BEFORE_DISPATCH',run_id=state.run_id,invocation_id=invocation)
    settlement.record_execution_started()
    store.record_tool_invocation(state.run_id,settlement,correlation_id='declared:'+check.check_id)
    state.tool_calls+=1;store.save_state(state)
    process_fact={}
    def started(process,job):
        started_at=_now_iso()
        process_fact.update(pid=process.pid,child_alive=process.poll() is None,job_owned=job is not None)
        with store.connection:
            store._append_event(state.run_id,'DECLARED_PROCESS_STARTED',dict(check_id=check.check_id,invocation_id=invocation,**process_fact))
        emit(EventKind.TOOL_EXECUTION_STARTED,dict(invocation_id=invocation,tool='run_tests',
            effect_class=settlement.effect_class.value,started_at=started_at))
        if fixture:fixture.fire('VC_EXECUTING',run_id=state.run_id,invocation_id=invocation,**process_fact)
    active=getattr(runtime,'_active_profile',None)
    if active is not None:runtime._receipts[invocation]='run_tests'
    try:
        with observe_started_process(started):
            observation=runtime._handlers['run_tests'](invocation,args)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        observation=Observation(invocation_id=invocation,tool='run_tests',status=ObservationStatus.OUTCOME_UNKNOWN,
                                error_class='DECLARED_EXECUTION_UNKNOWN',data=dict(message=type(exc).__name__))
    finally:
        if active is not None:runtime._receipts.pop(invocation,None)
    if fixture:fixture.fire('VC_AFTER_EFFECT',run_id=state.run_id,invocation_id=invocation,**process_fact)
    # Process exit is a raw fact, independent of whether the declared check passed.
    rows=observation.data.get('results',[])
    complete=bool(rows) and all(type(row.get('exit_code')) is int and row.get('error_class') not in ('TIMEOUT','CANCELLED') for row in rows)
    complete=complete and observation.status not in (ObservationStatus.OUTCOME_UNKNOWN,ObservationStatus.DENIED)
    settlement.record_settlement('applied' if complete else 'OUTCOME_UNKNOWN',reason='Complete declared execution fact' if complete else 'Unobserved declared execution outcome')
    store.record_tool_invocation(state.run_id,settlement,correlation_id='declared:'+check.check_id)
    settled_event(invocation,settlement,observation)
    store.record_observation(state.run_id,observation)
    state.test_results.append(observation.invocation_id);store.save_state(state)
    return observation
