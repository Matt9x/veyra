"""Owner-thread native phase facts. Core alone closes effects and usage."""
from pathlib import Path
from dataclasses import dataclass
import hashlib
import json,time
from ..abi import RuntimeEventKind
from .action import ActionObservation,OutcomeVerdict,LifecycleState
from .log import Actor,AttemptRef
from .raw_artifacts import TypedRawArtifactStorage
from .real_core_client_v05 import PhaseRawFact, ProcessRef, ResourceBounds


def process_ref(capture):
    return ProcessRef(owned_pid=capture.process_id,ownership_mechanism=capture.ownership_mechanism,
        execution_argv=list(capture.execution_argv),execution_cwd=capture.execution_cwd)


def phase_fact(*,raw,invocation_id,phase,capture):
    ids=[]
    for stream,data in (('stdout',capture.stdout),('stderr',capture.stderr)):
        identifier='native:'+invocation_id+':'+phase+':'+stream
        complete=getattr(capture,stream+'_complete',capture.capture_complete)
        pointer=raw.save(artifact_id=identifier,stream=stream,data=data,capture_complete=complete)
        if pointer is None:raise ValueError('RAW_ARTIFACT_SAVE_FAILED')
        ids.append(pointer.artifact_id)
    reason=getattr(capture,'reason',getattr(capture,'stop_reason',''))
    stop={'CANCELLED':'cancelled','TIMEOUT':'timeout','DEADLINE':'timeout'}.get(reason,'lost_handle' if reason else 'normal_exit')
    return PhaseRawFact(phase=phase,stdout_artifact_id=ids[0],stderr_artifact_id=ids[1],
        process_ref=process_ref(capture),exit_code=capture.exit_code,
        status=getattr(capture,'status','OUTCOME_UNKNOWN' if reason else 'SUCCEEDED' if capture.exit_code==0 else 'FAILED'),
        capture_complete=capture.capture_complete,stop_reason=stop,reclaimed=capture.reclaimed)


@dataclass(frozen=True)
class LifecycleSettlement:
    known:bool
    result:object|None
    reason:str=''


class NativeLifecycleBridge:
    def __init__(self,*,core,artifact_root):
        self.core=core
        self.raw=TypedRawArtifactStorage(root=Path(artifact_root)/'raw')
        self.registry=None;self.bindings={};self.completions={};self.settlements={};self._alive={};self.attempts={}

    def bind_job(self,binding,arguments,binding_digest):
        self.bindings[binding.invocation_id]=(binding,dict(arguments),binding_digest)

    def bind_attempt(self,invocation_id,attempt,log,epoch):
        self.attempts[invocation_id]=(attempt,log,epoch)

    def _record_terminal(self,fact,closure):
        bound=self.attempts.get(fact.binding.invocation_id)
        if bound is None:return
        attempt,log,epoch=bound
        if attempt.state is not LifecycleState.STARTED:return
        payload=json.dumps(dict(job_id=self.registry._owned(fact.job_id).core_job_id,state=closure.result.state,scope_state='UNPROVEN'))
        observation=ActionObservation(attempt_id=attempt.attempt_id,
            verdict=OutcomeVerdict.SUCCEEDED if fact.exit_code==0 else OutcomeVerdict.FAILED,
            payload=payload,payload_digest=hashlib.sha256(payload.encode()).hexdigest(),effect_receipt=closure.result.result_id)
        if closure.known:attempt.settle_known(observation)
        else:attempt.settle_unknown(observation)
        phase=attempt.state.value
        attempt.observe()
        log.append(actor=Actor.CORE,kind=RuntimeEventKind.SETTLEMENT_RECORDED,authority_epoch=epoch,wall_time=time.time(),
            detail=json.dumps(dict(event='NATIVE_JOB_TERMINAL',job_id=self.registry._owned(fact.job_id).core_job_id,
                invocation_id=fact.binding.invocation_id,state=closure.result.state,budget_known=closure.known,scope_state='UNPROVEN')),
            attempt=AttemptRef(attempt_id=attempt.attempt_id,invocation_id=fact.binding.invocation_id,
                tool_id=attempt.proposal.tool_id,effect_class=attempt.effect_class.value,args_digest=attempt.proposal.args_digest,
                phase=phase,attempt_number=attempt.attempt_number,payload_digest=observation.payload_digest,effect_receipt=observation.effect_receipt))

    def complete(self,invocation_id,result,*,observed_bytes,wall_seconds):
        cached=self.settlements.get(invocation_id)
        if cached is not None:return cached
        self.completions[invocation_id]=result
        complete=result.state=='KNOWN' and result.effect_closed
        actual=ResourceBounds(requests=0,tool_calls=1,tokens=0,
            output_bytes=max(observed_bytes,result.output_bytes_floor),wall_seconds=wall_seconds) if complete else None
        usage=self.core.settle_tool_usage(invocation_id,actual=actual,source='native_lifecycle_boundary')
        known=complete and usage is not None and usage.outcome_certainty=='known'
        answer=LifecycleSettlement(bool(known),result,'MEASURED_BUDGET_OVERRUN' if known and usage.overrun else '' if known else 'LIFECYCLE_OR_BUDGET_UNKNOWN')
        self.settlements[invocation_id]=answer
        return answer

    def report_job(self,fact):
        # Registry enforces owner thread before producing any event. Reader/timer only signal.
        self.registry._owner()
        binding,arguments,digest=self.bindings[fact.binding.invocation_id]
        invocation=binding.invocation_id;key=hashlib.sha256(invocation.encode()).hexdigest()
        if fact.event=='STARTED':
            receipt=self.core.host_job_started(idempotency_key='job-started:'+key,
                invocation_id=invocation,reservation_id=binding.reservation_id,args_digest=binding.args_digest,
                binding_digest=digest,actual_args=arguments,attempt_id=binding.attempt_id,
                process_ref=process_ref(fact))
            self.registry.bind_core_job(fact.job_id,receipt.job_id)
        else:
            core_id=self.registry._owned(fact.job_id).core_job_id
            if not core_id:raise ValueError('CORE_JOB_ID_REQUIRED')
            if fact.event=='ALIVE':
                if self._alive.get(invocation)==fact.observed_bytes:return
                self.core.host_job_alive(idempotency_key='job-alive:'+key+':'+str(fact.observed_bytes),
                    job_id=core_id,attempt_id=binding.attempt_id,process_ref=process_ref(fact),
                    observed_output_bytes=fact.observed_bytes)
                self._alive[invocation]=fact.observed_bytes
            elif fact.event=='TERMINAL':
                terminal=phase_fact(raw=self.raw,invocation_id=invocation,phase='terminal',capture=fact)
                receipt=self.core.host_job_terminal(idempotency_key='job-terminal:'+key,
                    job_id=core_id,attempt_id=binding.attempt_id,terminal=terminal)
                closure=self.complete(invocation,receipt,observed_bytes=fact.observed_bytes,wall_seconds=fact.wall_seconds)
                self._record_terminal(fact,closure)
