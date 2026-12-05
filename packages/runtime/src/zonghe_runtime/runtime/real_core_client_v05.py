"""Explicit native ABI 0.5 transport. No 0.4 pin, peer or fallback is selected.

The old client supplies only its unchanged CoreClient result projections. This
subclass replaces construction, framing, handshake and budget-bound dispatch.
"""
from datetime import datetime,timedelta,timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import struct
import subprocess
import sys
import threading
from typing import Literal,Annotated,Any

from pydantic import BaseModel,ConfigDict,Field,StrictBool,StrictInt,StrictStr,field_validator,field_serializer,model_validator

from ..abi import ABIRefusal,ABIRefusalReason,OpenRunRequest,OpenRunResult,LeaseOp,LeaseResult,SettleEffectResult,AuthorizeActionResult,AuthorizeActionRequest,AuthorizationOutcome,FinishVerdict
from .real_core_client import RealCoreClient,CoreUnavailable,CoreContractViolation
from ..abi.authority import TaskAuthorityProjection,TaskAuthorityResult
from ..abi import ViewRequest,ViewName

class NativeTaskAuthorityProjection(TaskAuthorityProjection):
    request:StrictStr=Field(min_length=1)

class NativeTaskAuthorityResult(TaskAuthorityResult):
    projection:NativeTaskAuthorityProjection|None=None

PROTOCOL='ZR-ABI/0.5'
SCHEMA_DIGEST='b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756'
MAX_FRAME_BYTES=1<<20 # The 0.5 peer deliberately retains Core's 0.4 framing limit.


class Typed(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True,frozen=True)

class IsolatedCheckAdmissionRequest(Typed):
    run_id:StrictStr
    holder:StrictStr
    owner_epoch:StrictInt
    idempotency_key:StrictStr
    demand_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    check_id:StrictStr
    interpreter_path:StrictStr
    interpreter_sha256:StrictStr
    execution_argv:list[StrictStr]
    execution_cwd:StrictStr
    policy_digest:StrictStr
    host_capability:StrictStr


class IsolatedCheckAdmissionReceipt(Typed):
    admission_id:StrictStr
    demand_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    check_id:StrictStr
    interpreter_path:StrictStr
    interpreter_sha256:StrictStr
    execution_argv:list[StrictStr]
    execution_cwd:StrictStr
    policy_digest:StrictStr
    expires_at:StrictStr
    task_id:StrictStr
    run_id:StrictStr
    workspace_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    holder:StrictStr
    owner_epoch:StrictInt
    authority_digest:StrictStr


class PreparedInvocation(Typed):
    prepared_invocation_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    require_exact_approval:Literal[True]
    args_digest:StrictStr
    binding_digest:StrictStr


class ResourceBounds(Typed):
    requests: StrictInt=Field(ge=0)
    tool_calls: StrictInt=Field(ge=0)
    tokens: StrictInt=Field(ge=0)
    output_bytes: StrictInt=Field(ge=0)
    wall_seconds: StrictInt=Field(ge=0)


class ReadResult(Typed):
    capture_complete: StrictBool
    output_bytes: StrictInt=Field(ge=0)
    output_digest: StrictStr=Field(pattern=r'^[a-f0-9]{64}$')


class ProcessRef(Typed):
    owned_pid:StrictInt=Field(gt=0)
    ownership_mechanism:Literal['windows_job','process_group']
    execution_argv:list[StrictStr]=Field(min_length=1,max_length=256)
    execution_cwd:StrictStr


class GitReadContract(Typed):
    version:Literal[1]
    program_version:Literal['git-read-v1']
    host_executable:StrictStr
    repo_local_config_sha256:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    tool_operations:dict[Literal['git_status','git_diff'],Literal['status','diff']]
    max_output_bytes:StrictInt=Field(gt=0,le=8388608)
    max_timeout_s:StrictInt=Field(gt=0,le=3600)
    max_paths:StrictInt=Field(gt=0,le=256)
    max_metadata_bytes:StrictInt=Field(gt=0,le=8388608)

class JobContract(Typed):
    version:Literal[1]
    executables:dict[StrictStr,StrictStr]
    max_lifetime_s:StrictInt=Field(gt=0,le=3600)
    max_output_bytes:StrictInt=Field(gt=0,le=8388608)
    max_argument_bytes:StrictInt=Field(gt=0,le=65536)
    max_live_jobs:StrictInt=Field(gt=0,le=3)
    max_total_jobs:StrictInt=Field(gt=0,le=128)

class PhaseRawFact(Typed):
    phase:Literal['metadata','final','terminal']
    stdout_artifact_id:StrictStr
    stderr_artifact_id:StrictStr
    process_ref:ProcessRef
    exit_code:StrictInt|None
    status:Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']
    capture_complete:StrictBool
    stop_reason:Literal['normal_exit','cancelled','timeout','lost_handle']
    reclaimed:StrictBool

class ExecutionPlan(Typed):
    execution_argv:list[StrictStr]=Field(min_length=1,max_length=256)
    execution_cwd:StrictStr
    timeout_s:StrictInt=Field(gt=0,le=3600)
    deadline_utc:StrictStr|None=Field(pattern=r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|\+00:00)$')
    @field_validator('deadline_utc')
    @classmethod
    def utc_deadline(cls,value):
        if value is not None:
            parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
            if parsed.utcoffset()!=timedelta(0):raise ValueError('Core deadline must be UTC')
        return value

class GitPlanResult(Typed):
    plan_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    operation:Literal['status','diff']
    program_version:Literal['git-read-v1']
    config_sha:StrictStr
    admitted_scopes:list[StrictStr]
    metadata:ExecutionPlan
    limits:GitReadContract

class GitSelectionResult(Typed):
    selection_id:StrictStr
    plan_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['READY','UNKNOWN']
    validated_paths:list[StrictStr]
    final:ExecutionPlan|None
    total_observed_output_bytes:StrictInt=Field(ge=0)
    @model_validator(mode='after')
    def ready_deadline(self):
        if self.state=='READY' and (self.final is None or self.final.deadline_utc is None):raise ValueError('READY requires Core deadline')
        if self.state=='UNKNOWN' and self.final is not None:raise ValueError('UNKNOWN has no final dispatch')
        return self

class LifecycleCompletion(Typed):
    result_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['KNOWN','UNKNOWN']
    effect_closed:StrictBool
    scope_state:Literal['UNPROVEN']
    verification_source:Literal['HOST_ATTESTED']
    output_bytes_floor:StrictInt=Field(ge=0)

class JobRunningResult(Typed):
    job_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['RUNNING']
    reservation_held:Literal[True]
    observed_output_bytes:StrictInt=Field(ge=0)

class HostProcessResult(Typed):
    process_result_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['KNOWN','UNKNOWN']
    scope_state:Literal['UNPROVEN']
    verification_source:Literal['HOST_ATTESTED']
    output_bytes:StrictInt=Field(ge=0)
    owner_epoch:StrictInt
    engine_generation:StrictInt
    effect_closed:StrictBool


class BudgetReservationResult(Typed):
    reservation_id: StrictStr
    run_id: StrictStr
    idempotency_key: StrictStr
    action_class: Literal['model_request','summary','tool_call','sdk_callback','subagent']
    bounds: ResourceBounds
    expires_at: StrictStr
    parent_reservation_id: StrictStr|None=None
    child_session_id: StrictStr|None=None


class UsageSettlementResult(Typed):
    reservation_id: StrictStr
    actual: ResourceBounds|None
    outcome_certainty: Literal['known','unknown']
    released: StrictBool
    overrun: StrictBool
    measured_wall_seconds: StrictInt=0
    usage_source: dict[StrictStr,StrictStr]={}
    reason: StrictStr=''


class StartedResult(Typed):
    reservation_id: StrictStr
    dispatch_started: StrictBool
    replay_allowed: StrictBool


class ChildAllocationResult(Typed):
    child_session_id: StrictStr
    parent_reservation_id: StrictStr
    bounds: ResourceBounds


class ChildCloseResult(Typed):
    child_session_id: StrictStr
    closed: StrictBool
    actual: ResourceBounds


class OwnerControlResult(Typed):
    valid: StrictBool|None=None
    epoch: StrictInt|None=None
    migration_state: Literal['NATIVE_ACCEPTING','QUIESCING','ROLLBACK_QUIESCING','DRAINED']|None=None


class Handshake(Typed):
    protocol: StrictStr
    schema_digest: StrictStr
    operations: list[StrictStr]
    task_id: StrictStr
    authority_revision: StrictInt
    holder: StrictStr
    owner_epoch: StrictInt
    engine_generation: StrictInt


class StaleReleaseProof(Typed):
    request_id:StrictStr
    prepared_invocation_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    args_digest:StrictStr
    binding_digest:StrictStr
    descriptor_identity:StrictStr
    state:Literal['STALE']
    reason:Literal['CORE_PREPARED_STALE_NO_DISPATCH']
    outcome_certainty:Literal['known']
    released:Literal[True]
    actual:ResourceBounds
    origin:Literal['CORE']
    task_id:StrictStr
    workspace_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    holder:StrictStr
    owner_epoch:StrictInt
    @field_validator('released',mode='before')
    @classmethod
    def literal_release(cls,value):
        if value is not True:raise ValueError('Release proof requires literal true')
        return value
    @model_validator(mode='after')
    def zero_only(self):
        if any(self.actual.model_dump().values()):raise ValueError('Stale release must be zero')
        return self

class ApprovalRecord(Typed):
    request_id: StrictStr
    run_id: StrictStr
    reservation_id: StrictStr
    invocation_id: StrictStr
    action: StrictStr
    args_digest: StrictStr
    binding_digest: StrictStr
    effect_class: StrictStr
    actual_args: dict
    task_id: StrictStr
    workspace_id: StrictStr
    authority_revision: StrictInt
    engine_generation: StrictInt
    holder: StrictStr
    owner_epoch: StrictInt
    descriptor_identity: StrictStr
    descriptor_snapshot: dict
    profile_hash: StrictStr
    expires_at: StrictStr
    status: Literal['PENDING','ALLOWED','DENIED','CONSUMED','EXPIRED','STALE']
    stale_release:StaleReleaseProof|None=None
    decision: Literal['allow','deny']|None
    reservation_bounds: ResourceBounds|None=None
    reservation_expires_at: StrictStr|None=None
    @model_validator(mode='after')
    def stale_proof_required(self):
        if self.status=='STALE':
            if self.stale_release is None:raise ValueError('STALE requires Core no-dispatch proof')
            for key in ('request_id','run_id','invocation_id','reservation_id','args_digest','binding_digest','descriptor_identity','task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch'):
                if getattr(self,key)!=getattr(self.stale_release,key):raise ValueError('Stale proof binding mismatch')
        elif self.stale_release is not None:raise ValueError('Stale proof requires STALE status')
        return self


class ScopeRefusal(Typed):
    code:StrictStr
    reservation_id:StrictStr
    released:Literal[True]


class ApprovalAuthorizationResult(AuthorizeActionResult):
    approval_request_id: StrictStr|None=None
    scope_refusal:ScopeRefusal|None=None


class _ApprovalAuthorizationWire(Typed):
    invocation_id: StrictStr
    outcome: Literal['allow','prompt','denied','forbidden']
    reason: StrictStr
    decided_under_authority_epoch: StrictInt
    binding_digest: StrictStr
    origin: dict
    approval_request_id: StrictStr|None
    scope_refusal:ScopeRefusal|None


class CoreV05Refused(RuntimeError):
    """A typed Core answer, preserved separately from transport failure."""
    def __init__(self,code,detail=''):
        self.code,self.detail=code,detail
        super().__init__(code)


PROFILE_STARTUP_FIELDS = {
    'PERMISSION_PROFILE_MISSING': None,
    'PERMISSION_PROFILE_UNREADABLE': None,
    'PERMISSION_PROFILE_INVALID': None,
    'PERMISSION_PROFILE_JSON_INVALID': 'json',
    'PERMISSION_PROFILE_RULES_INVALID': 'rules',
    'PERMISSION_PROFILE_POLICY_VERSION_INVALID': 'policy_version',
}
_PROFILE_STARTUP_MARKERS = {
    ('ZONGHE_STARTUP_' + code + '\n').encode('ascii'): code for code in PROFILE_STARTUP_FIELDS
}


class RealCoreClientV05(RealCoreClient):
    def task_authority(self, *, authority_epoch:int)->NativeTaskAuthorityResult:
        answer=self.view(ViewRequest(what=ViewName.TASK_AUTHORITY),authority_epoch=authority_epoch)
        if isinstance(answer,ABIRefusal):return NativeTaskAuthorityResult(available=False,unavailable_reason=f'refused: {answer.reason.value}')
        if not answer.available:return NativeTaskAuthorityResult(available=False,unavailable_reason=answer.unavailable_reason)
        try:projection=NativeTaskAuthorityProjection.model_validate(answer.projection)
        except Exception as exc:raise CoreContractViolation('Native TASK_AUTHORITY requires admitted request') from exc
        return NativeTaskAuthorityResult(available=True,projection=projection)

    protocol=PROTOCOL

    def __init__(self,*,core_root:Path,meta_root:Path,host_config:Path,
                 permission_profile:Path|None=None,python_executable=None,timeout_s=15):
        self._core_root=Path(core_root).resolve()
        self._meta_root=Path(meta_root).resolve()
        self._host_config=Path(host_config).resolve()
        self._permission_profile=Path(permission_profile).resolve() if permission_profile else None
        self._python=str(python_executable or sys.executable)
        if type(timeout_s) not in (int,float) or not 0<timeout_s<=60:
            raise ValueError('Core timeout must be finite and at most 60 seconds')
        self._timeout=timeout_s
        self._seq=0;self._proc=None;self._run_id=None
        self._profile_startup_refusal = None
        self._peer_exit_code = None
        self._stderr_thread = None
        self._lock=threading.RLock();self._responses=queue.Queue()
        self._tool_budgets={};self._tool_arguments={};self._effect_results={};self._process_results={};self._mcp_results={};self._mcp_running=set();self._running_jobs=set();self._permission_refused=set();self._authorized_invocations=set()
        #: G01 C2 Task 4: the typed prepared receipts Core answered, mirrored per
        #: invocation. A cache of Core's durable row, never a permission decision.
        self._repair_prepared={}
        if (self._core_root/'src/veritas/zr_abi_v05.py').is_file():
            core_src=self._core_root/'src'
        elif (self._core_root/'veritas/zr_abi_v05.py').is_file():
            core_src=self._core_root
        else:
            raise CoreUnavailable('Named Core has no explicit ABI 0.5 peer')
        peer_path=(core_src/'veritas/zr_abi_v05.py').resolve()
        runtime_environment=('SystemRoot','WINDIR','TEMP','TMP','PATH','PATHEXT','COMSPEC',
                             'USERPROFILE','LOCALAPPDATA','APPDATA')
        self._env={key:os.environ[key] for key in runtime_environment if key in os.environ}
        self._env.update(PYTHONPATH=str(core_src),PYTHONUTF8='1',PYTHONNOUSERSITE='1')
        probe=self._run_process(['-c','import pathlib,veritas.zr_abi_v05 as p;print(pathlib.Path(p.__file__).resolve())'])
        if Path(probe.decode('utf-8').strip()).resolve()!=peer_path:
            raise CoreUnavailable('Imported Core differs from the operator-selected checkout')
        try:
            publication=json.loads(self._run_process(['-m','veritas.zr_abi_v05','--export-schema']).decode('utf-8'))
            digest=hashlib.sha256(json.dumps(dict(operations=publication['operations'],responses=publication['responses']),sort_keys=True,separators=(',',':')).encode()).hexdigest()
        except (KeyError,ValueError,UnicodeDecodeError) as exc:
            raise CoreContractViolation('Invalid 0.5 schema publication') from exc
        if publication.get('protocol')!=PROTOCOL or publication.get('schema_digest')!=SCHEMA_DIGEST or digest!=SCHEMA_DIGEST:
            raise CoreContractViolation('Explicit 0.5 publication does not match this client contract')
        self._operations=frozenset(publication['operations'])
        # Host config is trusted constructor input. It never enters model tool arguments.
        host=json.loads(self._host_config.read_text(encoding='utf-8'))
        self._host_spec_ref=host.get('spec_ref')
        self._host_check_profiles=dict(host.get('check_profiles',{}))
        # G01 slice A: limited scope facts are read once from this already-accepted
        # Host object; the typed accessor composes them with the handshake binding.
        policy=host.get('native_repair_policy')
        self._host_repair_policy=policy if isinstance(policy,dict) else None
        self._host_workspace_id=host.get('workspace_id')
        self._host_capabilities=tuple(host.get('capabilities') or ())
        self._verification_demands={}
        self.verification_phase_version=1 if (host.get('verification_hooks') or {}).get('version')==1 else None
        self._verification_phase=None;self._verification_members={}
        self._verification_owner_thread=threading.get_ident()
        self._verification_handoffs={};self._verification_dispatch_claimed=set()
        self._approval_capability=secrets.token_hex(32)
        argv=[self._python,'-B','-m','veritas.zr_abi_v05','--meta-root',str(self._meta_root),
              '--host-config',str(self._host_config)]
        if self._permission_profile: argv+=['--permission-profile',str(self._permission_profile)]
        try:
            self._proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE,env={**self._env,'ZONGHE_CORE_APPROVAL_CHANNEL':self._approval_capability})
            threading.Thread(target=self._read_loop,daemon=True).start()
            self._stderr_thread = threading.Thread(target=self._drain_stderr,args=(self._proc,),daemon=True)
            self._stderr_thread.start()
            hello=Handshake.model_validate(self._rpc('handshake',{},0))
            if hello.protocol!=PROTOCOL or hello.schema_digest!=SCHEMA_DIGEST or frozenset(hello.operations)!=self._operations:
                raise CoreContractViolation('0.5 handshake identity differs from publication')
            if hello.authority_revision<1 or hello.owner_epoch<1 or hello.engine_generation<1 or not hello.holder or not hello.task_id:
                raise CoreContractViolation('Core did not issue a valid owner/authority binding')
            self.task_id,self.holder=hello.task_id,hello.holder
            self.owner_epoch,self.authority_revision=hello.owner_epoch,hello.authority_revision
            self.engine_generation=hello.engine_generation
        except BaseException as exc:
            self.close()
            if (isinstance(exc, CoreUnavailable) and self._permission_profile is not None
                    and self._peer_exit_code == 3 and self._profile_startup_refusal is not None):
                raise CoreV05Refused(self._profile_startup_refusal) from None
            raise

    def _run_process(self,args):
        try:
            result=subprocess.run([self._python,'-B',*args],env=self._env,stdin=subprocess.DEVNULL,capture_output=True,timeout=self._timeout)
        except (OSError,subprocess.SubprocessError) as exc:
            raise CoreUnavailable('Core identity/publication process unavailable') from exc
        if result.returncode!=0: raise CoreUnavailable('Core identity/publication process failed')
        return result.stdout

    def _drain_stderr(self, proc):
        try:
            # Only an exact, solitary startup tag is data. Keep all other stderr private.
            prefix = proc.stderr.read(128)
            if prefix.endswith(b'\r\n'):
                prefix = prefix[:-2] + b'\n'
            self._profile_startup_refusal = _PROFILE_STARTUP_MARKERS.get(prefix)
            while proc.stderr.read(4096): pass
        except (OSError,ValueError): pass

    def _read_loop(self):
        proc=self._proc
        try:
            while True:
                header=proc.stdout.read(4)
                if len(header)!=4: raise CoreUnavailable('Core stream closed')
                length=struct.unpack('>I',header)[0]
                if not 0<length<=MAX_FRAME_BYTES: raise CoreContractViolation('Core frame length invalid')
                body=proc.stdout.read(length)
                if len(body)!=length: raise CoreUnavailable('Core response truncated')
                self._responses.put(json.loads(body.decode('utf-8')))
        except Exception as exc:
            self._responses.put(exc)

    def close(self):
        proc=self._proc;self._proc=None
        if proc is None:return 0
        try:
            if proc.stdin:proc.stdin.close()
            proc.wait(timeout=min(self._timeout,3))
        except (OSError,subprocess.TimeoutExpired):
            proc.kill();proc.wait(timeout=3)
        finally:
            self._peer_exit_code = proc.returncode
            reader = getattr(self, '_stderr_thread', None)
            if reader is not None:
                reader.join(timeout=1)
            for stream in (proc.stdout,proc.stderr):
                if stream:stream.close()
        return proc.returncode

    def _rpc_document(self,operation,payload,epoch):
        if type(epoch) is not int or epoch<0:raise CoreContractViolation('Authority epoch must be an integer')
        with self._lock:
            proc=self._proc
            if proc is None or proc.poll() is not None:raise CoreUnavailable('Core peer is not running')
            self._seq+=1;request_id=f'v05-{self._seq}'
            request=dict(protocol=PROTOCOL,schema_digest=SCHEMA_DIGEST,direction='request',
                request_id=request_id,operation=operation,authority_epoch=epoch,payload=payload)
            body=json.dumps(request,ensure_ascii=False).encode('utf-8')
            if len(body)>MAX_FRAME_BYTES:raise CoreContractViolation('0.5 request exceeds frame cap')
            try:
                proc.stdin.write(struct.pack('>I',len(body))+body);proc.stdin.flush()
                response=self._responses.get(timeout=self._timeout)
            except (OSError,queue.Empty) as exc:
                self.close();raise CoreUnavailable('Core request could not be acknowledged') from exc
            if isinstance(response,Exception):
                self.close();raise CoreUnavailable('Core response unavailable') from response
            if type(response) is not dict:
                self.close();raise CoreContractViolation('0.5 response must be an object')
            expected={'protocol','schema_digest','direction','request_id','ok', 'result' if response.get('ok') is True else 'refusal'}
            if set(response)!=expected or type(response.get('ok')) is not bool:
                self.close()
                raise CoreContractViolation('Invalid closed 0.5 response envelope')
            if (response['protocol'],response['schema_digest'],response['direction'],response['request_id'])!=(PROTOCOL,SCHEMA_DIGEST,'response',request_id):
                self.close()
                raise CoreContractViolation('0.5 response identity mismatch')
            return response

    def _rpc(self,operation,payload,epoch=None):
        answer=self._rpc_document(operation,payload,self.current_epoch() if epoch is None else epoch)
        if not answer['ok']:
            refusal=answer['refusal']
            if type(refusal) is not dict or set(refusal)!={'code','detail'} or any(type(v) is not str for v in refusal.values()):
                raise CoreContractViolation('Invalid 0.5 refusal')
            raise CoreV05Refused(refusal['code'],refusal['detail'])
        return answer['result']

    def _refusal(self,document,operation):
        refusal=document['refusal']
        if type(refusal) is not dict or set(refusal)!={'code','detail'}:
            raise CoreContractViolation('Invalid 0.5 refusal')
        try:reason=ABIRefusalReason(refusal['code'])
        except ValueError:raise CoreV05Refused(refusal['code'],refusal['detail'])
        return ABIRefusal(reason=reason,detail=refusal['detail'])

    def current_epoch(self):return self.authority_revision

    def _bound(self):
        if self._run_id is None:raise CoreV05Refused('RUN_NOT_OPEN')
        return dict(run_id=self._run_id,holder=self.holder,owner_epoch=self.owner_epoch)

    def open_run(self,req:OpenRunRequest):
        if req.spec_ref not in (self.task_id,self._host_spec_ref):
            raise CoreV05Refused('HOST_BINDING_MISMATCH')
        result=self._rpc('open_run',dict(task_id=self.task_id,idempotency_key=req.idempotency_key,
            holder=self.holder,owner_epoch=self.owner_epoch))
        if set(result)!={'run_id','authority_epoch','admitted','owner_epoch','holder','engine_generation'}:
            raise CoreContractViolation('Invalid open_run receipt fields')
        if (result['owner_epoch'],result['holder'],result['engine_generation'])!=(self.owner_epoch,self.holder,self.engine_generation):
            raise CoreContractViolation('Core open_run changed immutable owner binding')
        answer=OpenRunResult.model_validate({k:result[k] for k in ('run_id','authority_epoch','admitted')})
        if answer.authority_epoch!=self.authority_revision:raise CoreContractViolation('Core open_run changed revision')
        self._run_id=answer.run_id
        return answer

    def _transact(self,operation,payload,authority_epoch):
        bound=dict(self._bound(),**payload)
        if operation=='authorize_action':
            invocation=payload['invocation_id'];reservation=self._tool_budgets.get(invocation)
            if reservation is None:raise CoreV05Refused('INVOCATION_BUDGET_REQUIRED')
            bound['reservation_id']=reservation.reservation_id
            bound['actual_args']=self._tool_arguments.get(invocation)
        result=self._rpc_document(operation,bound,authority_epoch)
        if result['ok'] and operation=='authorize_action' and result['result'].get('outcome','').lower() in ('denied','forbidden'):
            self._permission_refused.add(payload['invocation_id'])
        if result['ok'] and operation=='settle_effect':self._effect_results[payload['invocation_id']]=result['result']
        return result

    def reserve_budget(self,*,idempotency_key,action_class,bounds:ResourceBounds,expires_at=None,
                       parent_reservation_id=None,child_session_id=None):
        if not isinstance(bounds,ResourceBounds):raise TypeError('Typed finite ResourceBounds required')
        expiry=expires_at or (datetime.now(timezone.utc)+timedelta(seconds=max(bounds.wall_seconds,1)+30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        result=self._rpc('reserve_budget',dict(self._bound(),idempotency_key=idempotency_key,
            action_class=action_class,bounds=bounds.model_dump(),expires_at=expiry,
            parent_reservation_id=parent_reservation_id,child_session_id=child_session_id))
        return BudgetReservationResult.model_validate(result)

    def dispatch_started(self,reservation_id):
        return StartedResult.model_validate(self._rpc('dispatch_started',dict(self._bound(),reservation_id=reservation_id)))

    def settle_usage(self,reservation_id,*,actual:ResourceBounds|None,outcome_certainty,release=False):
        if actual is not None and not isinstance(actual,ResourceBounds):raise TypeError('Measured usage must be typed')
        return UsageSettlementResult.model_validate(self._rpc('settle_usage',dict(self._bound(),
            reservation_id=reservation_id,actual=actual.model_dump() if actual else None,
            outcome_certainty=outcome_certainty,release=release)))

    def prepare_tool_budget(self,invocation_id,*,bounds:ResourceBounds,expires_at=None,action_class='tool_call',actual_args=None,parent_reservation_id=None,child_session_id=None):
        phase_member=getattr(self,'_verification_members',{}).get(invocation_id)
        if phase_member is not None:
            deadline=min(datetime.fromisoformat(d.expires_at.replace('Z','+00:00')) for d in self._verification_phase.demands)
            for dependency in self._verification_members.values():
                if dependency.kind=='CHECK' and dependency.rank<=phase_member.rank:
                    deadline=min(deadline,datetime.fromisoformat(self.verification_demand(invocation_id=dependency.invocation_id)['expires_at'].replace('Z','+00:00')))
            if expires_at is not None:deadline=min(deadline,datetime.fromisoformat(expires_at.replace('Z','+00:00')))
            expires_at=deadline.strftime('%Y-%m-%dT%H:%M:%SZ')
        if actual_args is not None:
            # Copy JSON inputs so later mutation cannot silently change a pending action.
            self._tool_arguments[invocation_id]=json.loads(json.dumps(actual_args,allow_nan=False))
        if expires_at is None:
            cached=self._tool_budgets.get(invocation_id)
            if cached is not None:expires_at=cached.expires_at
            else:
                existing=self.pending_approval_for(invocation_id)
                if existing is not None:expires_at=existing.reservation_expires_at
        result=self.reserve_budget(idempotency_key='tool:'+invocation_id,action_class=action_class,bounds=bounds,expires_at=expires_at,parent_reservation_id=parent_reservation_id,child_session_id=child_session_id)
        self._tool_budgets[invocation_id]=result
        return result

    def settle_tool_usage(self,invocation_id,*,actual:ResourceBounds|None,source='runtime_measured'):
        if invocation_id in self._mcp_running:return None # original MCP lifetime stays reserved until Core terminal
        if invocation_id in self._running_jobs:return None # ALIVE is not a completion; its lifetime reservation stays held.
        if invocation_id in self._permission_refused:return None # Core already proved no dispatch and released it.
        if invocation_id not in self._authorized_invocations and invocation_id not in self._effect_results:
            pending=self.pending_approval_for(invocation_id)
            if pending is not None and pending.status in ('PENDING','ALLOWED','DENIED','EXPIRED','STALE'):return None # STALE is accepted only with the typed Core proof.
        reservation=self._tool_budgets.get(invocation_id)
        if reservation is None:raise CoreV05Refused('INVOCATION_BUDGET_REQUIRED')
        effect=self._effect_results.get(invocation_id,{})
        process=self._process_results.get(invocation_id)
        mcp=self._mcp_results.get(invocation_id)
        known=((effect.get('settlement_state')=='SETTLED' and effect.get('outcome') in ('applied','not_applied')) or (process is not None and process.state=='KNOWN' and process.effect_closed) or (mcp is not None and mcp.state=='KNOWN' and mcp.effect_closed)) and actual is not None
        return self.settle_usage(reservation.reservation_id,actual=actual if known else None,
                                 outcome_certainty='known' if known else 'unknown')

    def _approval_result(self,result):
        wire=_ApprovalAuthorizationWire.model_validate(result)
        if wire.origin!={'source':'CORE'}:raise CoreContractViolation('Approval receipt origin is not Core')
        outcomes=dict(allow=AuthorizationOutcome.ALLOW,prompt=AuthorizationOutcome.REQUIRE_HUMAN,
                      denied=AuthorizationOutcome.DENY,forbidden=AuthorizationOutcome.DENY)
        if wire.outcome=='allow':self._authorized_invocations.add(wire.invocation_id)
        if wire.outcome in ('denied','forbidden'):self._permission_refused.add(wire.invocation_id)
        return ApprovalAuthorizationResult(invocation_id=wire.invocation_id,outcome=outcomes[wire.outcome],
            reason=wire.reason,decided_under_authority_epoch=wire.decided_under_authority_epoch,
            binding_digest=wire.binding_digest,approval_request_id=wire.approval_request_id,scope_refusal=wire.scope_refusal)

    def list_approvals(self):
        result=self._rpc('list_approvals',self._bound())
        if type(result) is not dict or set(result)!={'approvals'} or type(result['approvals']) is not list:
            raise CoreContractViolation('Core approval list is not a typed record list')
        return tuple(self._native_approval_record(record) for record in result['approvals'])

    def _native_approval_record(self,value):
        record=ApprovalRecord.model_validate(value)
        if record.status=='STALE':
            for key,expected in dict(run_id=self._run_id,task_id=self.task_id,holder=self.holder,owner_epoch=self.owner_epoch,authority_revision=self.authority_revision,engine_generation=self.engine_generation).items():
                if getattr(record,key)!=expected:raise CoreContractViolation('Stale release differs from the active Core binding')
            reservation=self._tool_budgets.get(record.invocation_id)
            if reservation is not None and reservation.reservation_id!=record.reservation_id:raise CoreContractViolation('Stale release differs from invocation budget')
        return record

    def pending_approval_for(self,invocation_id):
        return next((record for record in self.list_approvals() if record.invocation_id==invocation_id),None)

    def host_decide_approval(self,request_id,*,decision):
        """Restricted host/user-input path. Never expose this as a model tool."""
        return self._native_approval_record(self._rpc('host_decide_approval',dict(self._bound(),request_id=request_id,
            decision=decision,host_capability=self._approval_capability)))

    def resume_approval(self,request_id,req,*,authority_epoch):
        reservation=self._tool_budgets.get(req.invocation_id)
        if reservation is None:raise CoreV05Refused('INVOCATION_BUDGET_REQUIRED')
        payload=dict(self._bound(),**req.model_dump(mode='json'),reservation_id=reservation.reservation_id,
                     actual_args=self._tool_arguments.get(req.invocation_id),request_id=request_id)
        result=self._rpc('resume_approval',payload,authority_epoch)
        self._permission_refused.discard(req.invocation_id)
        answer=self._approval_result(result)
        if answer.outcome==AuthorizationOutcome.ALLOW and req.invocation_id in getattr(self,'_verification_members',{}):
            with self._lock:
                if (answer.invocation_id,answer.approval_request_id,answer.binding_digest,answer.decided_under_authority_epoch)!=(req.invocation_id,request_id,req.binding_digest,authority_epoch):raise CoreContractViolation('PHASE_REFERENCE_MISMATCH')
                if threading.get_ident()!=self._verification_owner_thread or req.invocation_id in self._verification_dispatch_claimed or req.invocation_id in self._verification_handoffs:raise CoreContractViolation('VERIFICATION_CONSUMPTION_HANDOFF_CONFLICT')
                self._verification_handoffs[req.invocation_id]=dict(approval_request_id=request_id,reservation_id=reservation.reservation_id,binding_digest=answer.binding_digest)
        return answer

    def authorize_action(self,req,*,authority_epoch):
        existing=self.pending_approval_for(req.invocation_id)
        if existing is not None and existing.status=='ALLOWED':
            return self.resume_approval(existing.request_id,req,authority_epoch=authority_epoch)
        answer=self._transact('authorize_action',req.model_dump(mode='json'),authority_epoch)
        if not answer['ok']:return self._refusal(answer,'authorize_action')
        return self._approval_result(answer['result'])

    def settle_effect(self,req,*,authority_epoch,read_result:ReadResult|None=None):
        if read_result is None:return super().settle_effect(req,authority_epoch=authority_epoch)
        if not isinstance(read_result,ReadResult):raise TypeError('Read capture metadata must be typed')
        payload=req.model_dump(mode='json')
        payload['read_result']=read_result.model_dump()
        answer=self._transact('settle_effect',payload,authority_epoch)
        if not answer['ok']:return self._refusal(answer,'settle_effect')
        return self._result(answer,'settle_effect',SettleEffectResult)

    def host_migration(self,*,idempotency_key,expected_revision,expected_generation,op,ledger_ref=None,expected_old_qualification_digest=None):
        return WorkspaceMigrationResult.model_validate(self._rpc('host_migration',dict(task_id=self.task_id,
            holder=self.holder,owner_epoch=self.owner_epoch,idempotency_key=idempotency_key,
            expected_revision=expected_revision,expected_generation=expected_generation,op=op,ledger_ref=ledger_ref,expected_old_qualification_digest=expected_old_qualification_digest,
            host_capability=self._approval_capability)))

    def host_register_artifact(self,*,idempotency_key,artifact_id,reservation_id,source_invocation_id,
                               source_kind,producer_kind,stream,capture_complete,execution_exit_code=None,execution_status=None,process_ref:ProcessRef|None=None,
                               isolation_admission_id=None):
        if process_ref is not None and not isinstance(process_ref,ProcessRef):raise TypeError('Process provenance must be typed')
        return NativeArtifact.model_validate(self._rpc('host_register_artifact',dict(self._bound(),
            idempotency_key=idempotency_key,artifact_id=artifact_id,reservation_id=reservation_id,
            source_invocation_id=source_invocation_id,source_kind=source_kind,producer_kind=producer_kind,
            stream=stream,capture_complete=capture_complete,execution_exit_code=execution_exit_code,execution_status=execution_status,process_ref=process_ref.model_dump() if process_ref else None,
            isolation_admission_id=isolation_admission_id,host_capability=self._approval_capability)))

    def host_submit_process_result(self,*,idempotency_key,invocation_id,reservation_id,args_digest,binding_digest,actual_args,
                                   stdout_artifact_id,stderr_artifact_id,process_ref:ProcessRef,exit_code,status,capture_complete,stop_reason,reclaimed,
                                   isolation_admission_id=None):
        if not isinstance(process_ref,ProcessRef):raise TypeError('Process provenance must be typed')
        result=HostProcessResult.model_validate(self._rpc('host_submit_process_result',dict(self._bound(),
            idempotency_key=idempotency_key,invocation_id=invocation_id,reservation_id=reservation_id,args_digest=args_digest,
            binding_digest=binding_digest,actual_args=actual_args,stdout_artifact_id=stdout_artifact_id,stderr_artifact_id=stderr_artifact_id,
            process_ref=process_ref.model_dump(),exit_code=exit_code,status=status,capture_complete=capture_complete,
            stop_reason=stop_reason,reclaimed=reclaimed,isolation_admission_id=isolation_admission_id,
            host_capability=self._approval_capability)))
        self._process_results[invocation_id]=result
        return result

    def host_git_plan(self, *, idempotency_key, action, invocation_id, reservation_id, args_digest, binding_digest, actual_args) -> GitPlanResult:
        return GitPlanResult.model_validate(self._rpc('host_git_plan',dict(self._bound(),idempotency_key=idempotency_key,action=action,invocation_id=invocation_id,reservation_id=reservation_id,args_digest=args_digest,binding_digest=binding_digest,actual_args=actual_args,host_capability=self._approval_capability)))

    def host_git_select_paths(self, *, idempotency_key, plan_id, metadata:PhaseRawFact) -> GitSelectionResult:
        if not isinstance(metadata,PhaseRawFact):raise TypeError('Git phase provenance must be typed')
        return GitSelectionResult.model_validate(self._rpc('host_git_select_paths',dict(self._bound(),idempotency_key=idempotency_key,plan_id=plan_id,metadata=metadata.model_dump(),host_capability=self._approval_capability)))

    def host_submit_git_result(self, *, idempotency_key, selection_id, final:PhaseRawFact) -> LifecycleCompletion:
        if not isinstance(final,PhaseRawFact):raise TypeError('Git phase provenance must be typed')
        result=LifecycleCompletion.model_validate(self._rpc('host_submit_git_result',dict(self._bound(),idempotency_key=idempotency_key,selection_id=selection_id,final=final.model_dump(),host_capability=self._approval_capability)))
        self._process_results[result.invocation_id]=result
        return result

    def host_job_started(self, *, idempotency_key, invocation_id, reservation_id, args_digest, binding_digest, actual_args, attempt_id, process_ref:ProcessRef) -> JobRunningResult:
        if not isinstance(process_ref,ProcessRef):raise TypeError('Job provenance must be typed')
        result=JobRunningResult.model_validate(self._rpc('host_job_started',dict(self._bound(),idempotency_key=idempotency_key,invocation_id=invocation_id,reservation_id=reservation_id,args_digest=args_digest,binding_digest=binding_digest,actual_args=actual_args,attempt_id=attempt_id,process_ref=process_ref.model_dump(),host_capability=self._approval_capability)))
        self._running_jobs.add(result.invocation_id)
        return result

    def host_job_alive(self, *, idempotency_key, job_id, attempt_id, process_ref:ProcessRef, observed_output_bytes) -> JobRunningResult:
        if not isinstance(process_ref,ProcessRef):raise TypeError('Job provenance must be typed')
        return JobRunningResult.model_validate(self._rpc('host_job_alive',dict(self._bound(),idempotency_key=idempotency_key,job_id=job_id,attempt_id=attempt_id,process_ref=process_ref.model_dump(),observed_output_bytes=observed_output_bytes,host_capability=self._approval_capability)))

    def host_job_terminal(self, *, idempotency_key, job_id, attempt_id, terminal:PhaseRawFact) -> LifecycleCompletion:
        if not isinstance(terminal,PhaseRawFact):raise TypeError('Job terminal provenance must be typed')
        result=LifecycleCompletion.model_validate(self._rpc('host_job_terminal',dict(self._bound(),idempotency_key=idempotency_key,job_id=job_id,attempt_id=attempt_id,terminal=terminal.model_dump(),host_capability=self._approval_capability)))
        self._process_results[result.invocation_id]=result
        self._running_jobs.discard(result.invocation_id)
        return result

    def tool_budget_binding(self, invocation_id):
        """Owner-only copy of previously prepared inputs, before any OS dispatch."""
        reservation=self._tool_budgets.get(invocation_id)
        if reservation is None:raise CoreV05Refused('INVOCATION_BUDGET_REQUIRED')
        args=self._tool_arguments.get(invocation_id)
        if args is None:raise CoreV05Refused('INVOCATION_ARGUMENTS_REQUIRED')
        return dict(reservation_id=reservation.reservation_id,actual_args=json.loads(json.dumps(args)))

    def host_job_control_result(self, *, idempotency_key, invocation_id, reservation_id, args_digest, binding_digest, actual_args, job_id, attempt_id, process_ref:ProcessRef) -> LifecycleCompletion:
        if not isinstance(process_ref,ProcessRef):raise TypeError('Job control provenance must be typed')
        result=LifecycleCompletion.model_validate(self._rpc('host_job_control_result',dict(self._bound(),idempotency_key=idempotency_key,invocation_id=invocation_id,reservation_id=reservation_id,args_digest=args_digest,binding_digest=binding_digest,actual_args=actual_args,job_id=job_id,attempt_id=attempt_id,process_ref=process_ref.model_dump(),host_capability=self._approval_capability)))
        self._process_results[result.invocation_id]=result
        return result

    def host_prepare_invocation(self,*,idempotency_key,reservation_id,invocation_id,action,actual_args,args_digest,binding_digest,effect_class,require_exact_approval=True)->PreparedInvocation:
        if require_exact_approval is not True:raise ValueError('Host restriction must be literal true')
        return PreparedInvocation.model_validate(self._rpc('host_prepare_invocation',dict(self._bound(),idempotency_key=idempotency_key,reservation_id=reservation_id,invocation_id=invocation_id,action=action,actual_args=actual_args,args_digest=args_digest,binding_digest=binding_digest,effect_class=effect_class,require_exact_approval=True,host_capability=self._approval_capability)))

    def request_human_review(self,*,idempotency_key,criterion_id,artifact_ids,supersedes_review_id=None):
        return NativeHumanReview.model_validate(self._rpc('request_human_review',dict(self._bound(),
            idempotency_key=idempotency_key,criterion_id=criterion_id,artifact_ids=list(artifact_ids),supersedes_review_id=supersedes_review_id)))

    def list_human_reviews(self):
        result=self._rpc('list_human_reviews',self._bound())
        if set(result)!={'reviews'}:raise CoreContractViolation('Invalid review list')
        return tuple(NativeHumanReview.model_validate(r) for r in result['reviews'])

    def host_decide_human_review(self,*,idempotency_key,review_id,decision):
        return NativeHumanReview.model_validate(self._rpc('host_decide_human_review',dict(self._bound(),
            idempotency_key=idempotency_key,review_id=review_id,decision=decision,host_capability=self._approval_capability)))

    def request_verification(self,*,idempotency_key):
        result=self._rpc('request_verification',dict(self._bound(),idempotency_key=idempotency_key))
        if set(result)!={'demands'}:raise CoreContractViolation('Invalid verification demand list')
        demands=tuple(NativeVerificationDemand.model_validate(d) for d in result['demands'])
        for demand in demands:self._verification_demands[demand.invocation_id]=demand.model_dump(mode='json')
        return demands

    def read_native_check_feedback_v1(self,*,evidence_id):
        """Host-only metadata query: no diagnostic content, execution or settlement."""
        return NativeRepairFeedbackReceiptV1.model_validate(self._rpc('read_native_check_feedback_v1',
            dict(self._bound(),version=1,evidence_id=evidence_id,host_capability=self._approval_capability)))

    def host_prepare_repair_diagnostic_v1(self,*,invocation_id,actual_args,bounds,expires_at=None):
        """G01 C2 Task 4: the durable Core prepare behind the C2-special budget branch.

        The response is strictly mirrored from Core's Task-1 DTOs and the Core
        reservation/args are installed into the SAME typed caches the generic
        reserve feeds, so authorize/resume and restart paths work without any
        memory-expiry reliance: Core's durable row is the only truth re-read.
        """
        from .repair_diagnostics import (RepairDiagnosticArgsV1,RepairDiagnosticPrepareV1,
                                         RepairDiagnosticPreparedV1,repair_reservation)
        if not isinstance(bounds,ResourceBounds):raise TypeError('Typed finite ResourceBounds required')
        request=RepairDiagnosticPrepareV1(run_id=self._run_id,holder=self.holder,owner_epoch=self.owner_epoch,
            version=1,invocation_id=invocation_id,actual_args=RepairDiagnosticArgsV1.model_validate(actual_args),
            bounds=bounds,expires_at=expires_at,host_capability=self._approval_capability)
        answer=RepairDiagnosticPreparedV1.model_validate(
            self._rpc('host_prepare_repair_diagnostic_v1',request.model_dump(mode='json')))
        self._install_repair_prepared(invocation_id,answer)
        return answer

    def host_issue_repair_diagnostic_v1(self,*,invocation_id,reservation_id,diagnostic_page_identity_digest):
        """The first and only body request; Core fences every later one by state."""
        from .repair_diagnostics import RepairDiagnosticIssueV1,RepairDiagnosticIssuedV1
        request=RepairDiagnosticIssueV1(run_id=self._run_id,holder=self.holder,owner_epoch=self.owner_epoch,
            version=1,invocation_id=invocation_id,reservation_id=reservation_id,
            diagnostic_page_identity_digest=diagnostic_page_identity_digest,
            host_capability=self._approval_capability)
        return RepairDiagnosticIssuedV1.model_validate(
            self._rpc('host_issue_repair_diagnostic_v1',request.model_dump(mode='json')))

    def repair_diagnostic_receipt(self,invocation_id):
        """Read-only retrieval of ONE existing SETTLED_KNOWN receipt.

        This calls the distinct Core read operation only: Core never seeds,
        reserves, issues, settles or seals, and a fresh process needs no local
        prepare cache. The Runtime client does not mutate typed caches here.
        """
        from .repair_diagnostics import RepairDiagnosticPreparedV1,RepairDiagnosticReceiptReadV1
        request=RepairDiagnosticReceiptReadV1(run_id=self._run_id,holder=self.holder,
            owner_epoch=self.owner_epoch,version=1,invocation_id=invocation_id,
            host_capability=self._approval_capability)
        return RepairDiagnosticPreparedV1.model_validate(
            self._rpc('read_repair_diagnostic_receipt_v1',request.model_dump(mode='json')))

    def repair_prepared_receipt(self,invocation_id):
        """The typed prepared receipt Core answered for this invocation, or None."""
        return self._repair_prepared.get(invocation_id)

    def _install_repair_prepared(self,invocation_id,answer):
        """Mirror Core's durable prepare row into the existing typed caches."""
        from .repair_diagnostics import repair_reservation
        self._repair_prepared[invocation_id]=answer
        self._tool_budgets[invocation_id]=repair_reservation(answer.reservation)
        self._tool_arguments[invocation_id]=answer.actual_args.model_dump(mode='json')

    def verification_demand(self, *, invocation_id:str)->dict:
        """Exact Core wire record for the owner dispatcher, never checkpoint authority."""
        record=self._verification_demands.get(invocation_id)
        if record is None:raise CoreContractViolation('CORE_DEMAND_NOT_LOADED')
        return json.loads(json.dumps(record))

    def read_original_demand(self,*,cycle_key):
        phase=VerificationPhaseOriginal.model_validate(self._rpc('read_original_demand',dict(self._bound(),cycle_key=cycle_key)))
        self._verification_phase=phase
        self._verification_members={m.invocation_id:m for m in phase.members if m.invocation_id is not None}
        for d in phase.demands:self._verification_demands[d.invocation_id]=d.model_dump(mode='json')
        return phase

    def activate_verification_phase(self,*,original_demand_id):
        result=VerificationPhaseActivated.model_validate(self._rpc('activate_verification_phase',dict(self._bound(),original_demand_id=original_demand_id)))
        if self._verification_phase is None or result.phase_id!=self._verification_phase.phase_id:raise CoreContractViolation('PHASE_REFERENCE_MISMATCH')
        old=next((m for m in self._verification_phase.members if m.member_id==result.member_id and m.original_demand_id==original_demand_id and m.kind=='CHECK'),None)
        if old is None:raise CoreContractViolation('PHASE_REFERENCE_MISMATCH')
        member=old.model_copy(update=dict(demand_id=result.demand.demand_id,invocation_id=result.demand.invocation_id))
        self._verification_members[result.demand.invocation_id]=member
        self._verification_demands[result.demand.invocation_id]=result.demand.model_dump(mode='json')
        return result

    def host_validate_verification_dispatch(self,*,phase_id,member_id,demand_id,invocation_id,reservation_id,approval_request_id):
        request=HostVerificationDispatch.model_validate(dict(self._bound(),phase_version=1,phase_id=phase_id,member_id=member_id,demand_id=demand_id,invocation_id=invocation_id,reservation_id=reservation_id,approval_request_id=approval_request_id,host_capability=self._approval_capability))
        response=VerificationDispatchState.model_validate(self._rpc('host_validate_verification_dispatch',request.model_dump()))
        for key in ('run_id','holder','owner_epoch','phase_id','member_id','demand_id','invocation_id','reservation_id','approval_request_id'):
            if getattr(response,key)!=getattr(request,key):raise CoreContractViolation('PHASE_REFERENCE_MISMATCH')
        if (response.task_id,response.authority_revision,response.engine_generation)!=(self.task_id,self.authority_revision,self.engine_generation) or response.origin!={'source':'CORE'}:raise CoreContractViolation('PHASE_REFERENCE_MISMATCH')
        return response

    def admit_writeback_action(self,*,invocation_id,action,args_digest,actual_args,
                               preimage_sha256,planned_sha256,target,
                               bounds=None,expires_at=None):
        """Ask Core to admit ONE Host merge-back through the EXISTING Native v0.5 chain.

        No wire-format change is needed (owner R58d decision: do not modify the shared DTO).
        The chain already carries both things `authorize_action` requires:

          * `prepare_tool_budget(invocation_id, actual_args=...)` registers the REAL arguments
            and reserves a finite budget for THIS invocation;
          * `_transact('authorize_action', ...)` then injects `reservation_id` and
            `actual_args` into the request from `self._tool_budgets` / `self._tool_arguments`.

        Core re-derives allowed/protected scope from its own workspace
        (`ResourceAdmission.path(write=True)`), binds the args digest, and may answer `prompt`
        (Exact approval) -- all unchanged Core semantics. A `prompt` is NOT a write permit: the
        caller must keep waiting and use the one-shot approval resume.
        """
        import hashlib as _h
        from ..runtime.real_core_client_v05 import ResourceBounds as _Bounds
        # Exactly `ActionIdentity.body_digest`: sha256("tool|args_digest")[:32].
        binding=_h.sha256(f"{action}|{args_digest}".encode("utf-8")).hexdigest()[:32]
        # The reservation must cover the write it authorizes: a slow durable write
        # (journal fsync + target bytes) can exceed a 60s wall. No command output is
        # produced by a merge-back, so output_bytes stays 0 and the written bytes live
        # in the journal record.
        reserve=bounds if bounds is not None else _Bounds(
            requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=300)
        # 1. register the REAL arguments + reserve a finite budget for this invocation
        self.prepare_tool_budget(invocation_id,bounds=reserve,expires_at=expires_at,
                                 action_class='tool_call',actual_args=actual_args)
        # 2. ask Core; _transact adds reservation_id + actual_args from the registrations above
        ack=self.authorize_action(
            AuthorizeActionRequest(invocation_id=invocation_id,action=action,
                args_digest=args_digest,binding_digest=binding,
                effect_class='RECONCILABLE_WRITE'),
            authority_epoch=self.authority_revision)
        outcome=str(getattr(getattr(ack,'outcome',None),'value',getattr(ack,'outcome','')) or '')
        outcome=outcome.lower()
        if outcome=='require_human':
            # The same verdict in AuthorizationOutcome spelling: Core answered `prompt`
            # (the Exact-approval path). The client's typed result carries the enum, so a
            # literal 'prompt' never reaches this spelling check un-mapped.
            outcome='prompt'
        if outcome not in ('allow','prompt'):
            raise CoreV05Refused('WRITEBACK_NOT_ADMITTED:'+(outcome or 'NO_ANSWER'))
        reservation=self._tool_budgets.get(invocation_id)
        return dict(invocation_id=getattr(ack,'invocation_id',invocation_id),outcome=outcome,
                    binding_digest=getattr(ack,'binding_digest',binding),
                    approval_request_id=getattr(ack,'approval_request_id',None),
                    reservation_id=getattr(reservation,'reservation_id',None),
                    decided_under_authority_epoch=getattr(ack,'decided_under_authority_epoch',None),
                    preimage_sha256=preimage_sha256,planned_sha256=planned_sha256,target=target)

    def admit_isolated_check(self,*,demand_id,invocation_id,reservation_id,check_id,
                             interpreter_path,interpreter_sha256,execution_argv,execution_cwd,policy_digest):
        """Ask Core to bind one concrete isolated execution. Returns the Core-issued record."""
        request=IsolatedCheckAdmissionRequest.model_validate(dict(self._bound(),
            idempotency_key='isolation:'+demand_id+':'+invocation_id,
            demand_id=demand_id,invocation_id=invocation_id,reservation_id=reservation_id,
            check_id=check_id,interpreter_path=interpreter_path,
            interpreter_sha256=interpreter_sha256,execution_argv=list(execution_argv),
            execution_cwd=execution_cwd,policy_digest=policy_digest,
            host_capability=self._approval_capability))
        response=IsolatedCheckAdmissionReceipt.model_validate(
            self._rpc('host_admit_isolated_check',request.model_dump()))
        for key in ('demand_id','invocation_id','reservation_id','check_id',
                    'interpreter_path','interpreter_sha256','execution_cwd','policy_digest'):
            if getattr(response,key)!=getattr(request,key):raise CoreContractViolation('ISOLATION_ADMISSION_MISMATCH')
        if (response.task_id,response.authority_revision,response.engine_generation)!=(self.task_id,self.authority_revision,self.engine_generation):
            raise CoreContractViolation('ISOLATION_ADMISSION_STALE')
        return response

    def claim_verification_dispatch(self,member):
        """Local one-shot handoff; the read-only Core result cannot create one."""
        with self._lock:
            invocation=member.invocation_id
            if threading.get_ident()!=self._verification_owner_thread:raise CoreContractViolation('VERIFICATION_OWNER_THREAD_REQUIRED')
            if self._verification_members.get(invocation)!=member or invocation in self._verification_dispatch_claimed:raise CoreContractViolation('VERIFICATION_DISPATCH_ALREADY_ENTERED')
            handoff=self._verification_handoffs.pop(invocation,None)
            if handoff is None:raise CoreContractViolation('VERIFICATION_CONSUMPTION_HANDOFF_REQUIRED')
            self._verification_dispatch_claimed.add(invocation)
            response=self.host_validate_verification_dispatch(phase_id=self._verification_phase.phase_id,member_id=member.member_id,demand_id=member.demand_id,invocation_id=invocation,**{k:handoff[k] for k in ('reservation_id','approval_request_id')})
            if response.binding_digest!=handoff['binding_digest'] or response.identity_digest!=member.identity_digest:raise CoreContractViolation('PHASE_IDENTITY_CHANGED')
            return response

    def submit_checked_evidence(self,*,idempotency_key,demand_id,invocation_id,reservation_id,
                                stdout_artifact_id,stderr_artifact_id,exit_code,status,capture_complete,
                                isolation_admission_id=None):
        return NativeCheckedEvidence.model_validate(self._rpc('submit_checked_evidence',dict(self._bound(),
            idempotency_key=idempotency_key,demand_id=demand_id,invocation_id=invocation_id,reservation_id=reservation_id,
            stdout_artifact_id=stdout_artifact_id,stderr_artifact_id=stderr_artifact_id,exit_code=exit_code,
            status=status,capture_complete=capture_complete,isolation_admission_id=isolation_admission_id)))

    def mcp_admission_binding(self,*,invocation_id:str)->'McpAdmissionBinding':
        # Startup is always exact-ASK. Planning metadata comes from its durable
        # Core approval snapshot; it is not a dispatch token or host UUID guess.
        record=self.pending_approval_for(invocation_id)
        if record is None or record.status not in ('PENDING','ALLOWED','CONSUMED'):raise CoreV05Refused('MCP_ADMISSION_BINDING_UNAVAILABLE')
        admission=record.descriptor_snapshot.get('resource_admission')
        if not isinstance(admission,dict):raise CoreContractViolation('MCP_CORE_ADMISSION_REQUIRED')
        return McpAdmissionBinding(invocation_id=record.invocation_id,reservation_id=record.reservation_id,
            plan_id=admission['mcp_plan_id'],attempt_id=admission['mcp_attempt_id'],descriptor_identity=record.descriptor_identity,
            task_id=record.task_id,run_id=record.run_id,authority_revision=record.authority_revision,
            engine_generation=record.engine_generation,holder=record.holder,owner_epoch=record.owner_epoch)

    def _mcp_host_call(self,operation,request)->'McpResponse':
        if self._approval_capability is None:raise CoreContractViolation('HOST_CHANNEL_REQUIRED')
        reply=self._rpc(operation,dict(self._bound(),**request.model_dump(mode='json',exclude_unset=True),host_capability=self._approval_capability))
        result=McpResponse.model_validate(reply)
        if result.run_id!=self._run_id:raise CoreContractViolation('MCP_RUN_BINDING_MISMATCH')
        if result.invocation_id is not None:
            self._mcp_results[result.invocation_id]=result
            if operation=='host_mcp_claim_dispatch':self._mcp_running.add(result.invocation_id)
            elif operation in ('host_mcp_terminal','host_mcp_recover_completion') and result.state in ('KNOWN','UNKNOWN'):self._mcp_running.discard(result.invocation_id)
        return result

    def host_mcp_plan(self,request:'McpPlanRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_plan',McpPlanRequest.model_validate(request))

    def host_mcp_claim_dispatch(self,request:'McpClaimDispatchRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_claim_dispatch',McpClaimDispatchRequest.model_validate(request))

    def host_mcp_started(self,request:'McpStartedRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_started',McpStartedRequest.model_validate(request))

    def host_mcp_alive(self,request:'McpAliveRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_alive',McpAliveRequest.model_validate(request))

    def host_mcp_exchange_plan(self,request:'McpExchangePlanRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_exchange_plan',McpExchangePlanRequest.model_validate(request))

    def host_mcp_claim_exchange(self,request:'McpClaimExchangeRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_claim_exchange',McpClaimExchangeRequest.model_validate(request))

    def host_mcp_import_raw(self,request:'McpImportRawRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_import_raw',McpImportRawRequest.model_validate(request))

    def host_mcp_exchange_result(self,request:'McpExchangeResultRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_exchange_result',McpExchangeResultRequest.model_validate(request))

    def host_mcp_terminal(self,request:'McpTerminalRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_terminal',McpTerminalRequest.model_validate(request))

    def host_mcp_recover_completion(self,request:'McpRecoverCompletionRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_recover_completion',McpRecoverCompletionRequest.model_validate(request))

    def host_mcp_control(self,request:'McpControlRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_control',McpControlRequest.model_validate(request))

    def host_mcp_revoke(self,request:'McpRevokeRequest')->'McpResponse':
        return self._mcp_host_call('host_mcp_revoke',McpRevokeRequest.model_validate(request))

    @staticmethod
    def mcp_public_receipt(receipt:'McpResponse')->dict:
        # Host/private dispatch material never becomes a tool/model projection.
        private={'headers','request_hex','request_sha256','endpoint','execution_argv','execution_cwd','environment_recipe_ref','environment_digest','server_requests','frames','claim_id'}
        return {key:value for key,value in receipt.model_dump(mode='json').items() if key not in private}

    def host_check_recipe(self, *, profile_name:str, profile_digest:str)->dict:
        """Trusted dispatcher-only environment handoff; never a model tool or wire op."""
        recipe=self._host_check_profiles.get(profile_name)
        if recipe is None:raise ValueError('UNREGISTERED_CHECK_PROFILE')
        expected=hashlib.sha256(json.dumps(dict(name=profile_name,recipe=recipe),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        if profile_digest!=expected:raise ValueError('CHECK_PROFILE_BINDING_CHANGED')
        return json.loads(json.dumps(recipe))

    def acceptance_status(self):
        return NativeFinishResult.model_validate(self._rpc('acceptance_status',self._bound()))

    def host_repair_scope(self):
        """G01 slice A: limited typed scope facts from the already-read, Core-accepted
        Host object, composed with the handshake binding. No RPC, no re-read of
        profile/env/credentials; never presented as a Core NativeBinding."""
        from .native_repair import HostRepairScopeV1
        policy=self._host_repair_policy or {}
        return HostRepairScopeV1(task_id=self.task_id,holder=self.holder,owner_epoch=self.owner_epoch,
            authority_revision=self.authority_revision,engine_generation=self.engine_generation,
            workspace_id=self._host_workspace_id,capabilities=self._host_capabilities,
            verification_phase_version=self.verification_phase_version,
            policy_version=policy.get('version'),policy_mode=policy.get('mode'))

    def propose_finish(self,req,*,authority_epoch):
        if type(authority_epoch) is not int or authority_epoch!=self.authority_revision:raise CoreV05Refused("AUTHORITY_STALE")
        grouped={}
        for criterion,reference in req.criterion_evidence_refs:grouped.setdefault(criterion,[]).append(reference)
        answer=self._transact('propose_finish',dict(criterion_evidence_refs=grouped),authority_epoch)
        if not answer['ok']:return self._refusal(answer,'propose_finish')
        return NativeFinishResult.model_validate(answer['result'])

    def allocate_child_budget(self,*,reservation_id,child_session_id,bounds:ResourceBounds,capabilities,depth=1):
        return ChildAllocationResult.model_validate(self._rpc('allocate_child_budget',dict(self._bound(),
            reservation_id=reservation_id,child_session_id=child_session_id,bounds=bounds.model_dump(),
            capabilities=list(capabilities),depth=depth)))

    def close_child_budget(self,child_session_id):
        return ChildCloseResult.model_validate(self._rpc('close_child_budget',dict(self._bound(),child_session_id=child_session_id)))

    def coding_batch(self, invocation_id):
        return self._rpc('view', dict(self._bound(), what='coding_batch:' + invocation_id))

    def close_parent_budget(self,reservation_id):
        return UsageSettlementResult.model_validate(self._rpc('close_parent_budget',dict(self._bound(),reservation_id=reservation_id)))

    def control_owner(self,op):
        return OwnerControlResult.model_validate(self._rpc('control_execution_owner',dict(self._bound(),op=op)))

    def verify_owner(self):return self.control_owner('verify')

    def budget_view(self):return self._rpc('view',dict(self._bound(),what='budget'))

    def lease(self,req,*,authority_epoch):
        if authority_epoch!=self.current_epoch() or req.holder!=self.holder:
            raise CoreV05Refused('HOST_BINDING_MISMATCH')
        if req.op==LeaseOp.RELEASE:
            return LeaseResult(op=req.op,granted=False,holder=self.holder,reason='Owner lifecycle release requires closing the host peer')
        owner=self.verify_owner()
        return LeaseResult(op=req.op,granted=owner.valid,holder=self.holder,
                           reason='Core owner verified; heartbeat does not extend host-issued expiry')


class NativeBinding(Typed):
    task_id:StrictStr
    run_id:StrictStr
    workspace_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    holder:StrictStr
    owner_epoch:StrictInt
    authority_digest:StrictStr


class NativeArtifact(NativeBinding):
    idempotency_key:StrictStr
    artifact_id:StrictStr
    reservation_id:StrictStr
    source_invocation_id:StrictStr
    source_kind:Literal['model','command','readtext']
    producer_kind:Literal['model_decoder','dispatcher_raw','dispatcher_text']
    stream:Literal['model_response','combined','stdout','stderr','readtext']
    capture_complete:StrictBool
    sha256:StrictStr
    size_bytes:StrictInt
    verification_source:Literal['HOST_ATTESTED']
    execution_exit_code:StrictInt|None
    execution_status:Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']|None
    process_ref:ProcessRef|None=None
    isolation_admission_id:StrictStr|None=None


class NativeHumanReview(NativeBinding):
    idempotency_key:StrictStr
    review_id:StrictStr
    criterion_id:StrictStr
    artifact_ids:list[StrictStr]
    supersedes_review_id:StrictStr|None
    artifacts:list[NativeArtifact]
    state:StrictStr
    expires_at:StrictStr
    workspace_snapshot_digest:StrictStr


class NativeSnapshot(Typed):
    path:StrictStr
    sha256:StrictStr
    size_bytes:StrictInt
    mtime_ns:StrictInt


class CheckEnvironmentRecipe(Typed):
    version:StrictInt=Field(ge=1,le=1)
    name:StrictStr
    environment_kind:Literal['native_sanitized_v1']
    executables:dict[StrictStr,StrictStr]
    environment_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    redacted_environment_names:list[StrictStr]
    digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')


class NativeVerificationDemand(NativeBinding):
    invocation_id:StrictStr
    demand_id:StrictStr
    check:dict
    environment_recipe:CheckEnvironmentRecipe|None
    snapshot:list[NativeSnapshot]
    mutation_frontier:StrictStr
    actual_args:dict
    expires_at:StrictStr

class VerificationPhaseMember(Typed):
    member_id:StrictStr
    rank:StrictInt
    kind:Literal['HOOK','CHECK']
    point:Literal['session','pre_tool','post_tool','turn','stop']|None
    tool_id:StrictStr
    original_demand_id:StrictStr
    demand_id:StrictStr|None
    invocation_id:StrictStr|None
    identity_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    environment_recipe:CheckEnvironmentRecipe
    occurrence:StrictInt
    actual_args:dict
    execution_argv:list[StrictStr]
    execution_cwd:StrictStr
    execution_timeout_s:StrictInt

class VerificationDemandReceipt(NativeBinding):
    invocation_id:StrictStr
    demand_id:StrictStr
    check:dict
    environment_recipe:CheckEnvironmentRecipe|None
    snapshot:list[dict]
    mutation_frontier:StrictStr
    actual_args:dict
    expires_at:StrictStr

class VerificationPhaseOriginal(Typed):
    phase_version:Literal[1]
    phase_id:StrictStr
    policy_digest:StrictStr
    demands:list[VerificationDemandReceipt]
    members:list[VerificationPhaseMember]

class VerificationPhaseActivated(Typed):
    phase_version:Literal[1]
    phase_id:StrictStr
    member_id:StrictStr
    original_demand_id:StrictStr
    demand:VerificationDemandReceipt

class HostVerificationDispatch(Typed):
    run_id:StrictStr
    holder:StrictStr
    owner_epoch:StrictInt
    phase_version:Literal[1]
    phase_id:StrictStr=Field(min_length=1,max_length=512)
    member_id:StrictStr=Field(min_length=1,max_length=512)
    demand_id:StrictStr=Field(min_length=1,max_length=512)
    invocation_id:StrictStr=Field(min_length=1,max_length=512)
    reservation_id:StrictStr=Field(min_length=1,max_length=512)
    approval_request_id:StrictStr=Field(min_length=1,max_length=512)
    host_capability:StrictStr=Field(repr=False)
    @field_validator('phase_version',mode='before')
    @classmethod
    def exact_version(cls,value):
        if type(value) is not int or value!=1:raise ValueError('PHASE_VERSION_REQUIRED')
        return value

class VerificationDispatchState(Typed):
    phase_version:Literal[1]
    state:Literal['CURRENT']
    run_id:StrictStr
    holder:StrictStr
    owner_epoch:StrictInt
    phase_id:StrictStr
    member_id:StrictStr
    demand_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    approval_request_id:StrictStr
    task_id:StrictStr
    workspace_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    binding_digest:StrictStr
    identity_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    checked_at:StrictStr
    expires_at:StrictStr
    origin:dict[Literal['source'],Literal['CORE']]


class NativeCheckedEvidence(NativeBinding):
    evidence_id:StrictStr
    idempotency_key:StrictStr
    demand_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    stdout_artifact_id:StrictStr
    stderr_artifact_id:StrictStr
    exit_code:StrictInt|None
    status:Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']
    capture_complete:StrictBool
    isolation_admission_id:StrictStr|None=None
    satisfied:StrictBool
    reason:StrictStr|None
    verification_source:Literal['HOST_ATTESTED']
    execution_binding:dict
    checker_identity:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    snapshot:list[NativeSnapshot]
    artifacts:list[NativeArtifact]


class NativeRepairFeedbackReceiptV1(Typed):
    version:StrictInt=Field(ge=1,le=1)
    reader_binding:NativeBinding
    recorded_binding:NativeBinding
    admitted_policy_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    current_policy_digest:StrictStr|None=Field(pattern=r'^[a-f0-9]{64}$')
    demand:NativeVerificationDemand
    evidence:NativeCheckedEvidence
    freshness:Literal['CURRENT','STALE']
    finality:Literal['FINAL_KNOWN','PENDING_USAGE','UNKNOWN','CONFLICT']
    reason:StrictStr|None


class NativeCriterionAcceptance(Typed):
    criterion_id:StrictStr
    method:Literal['human_review','run_tests']
    state:Literal['USER_CONFIRMED','MECHANICAL_CHECKED','PENDING']
    core_refs:list[StrictStr]


class NativeObligation(Typed):
    id:StrictStr
    kind:StrictStr
    criterion_ids:list[StrictStr]
    applicable:StrictBool
    state:Literal['PASS','FAIL','NOT_APPLICABLE']
    core_refs:list[StrictStr]


class NativeFinishResult(Typed):
    verdict:FinishVerdict

    @field_validator('verdict',mode='before')
    @classmethod
    def typed_verdict(cls,value):
        if value not in ('PASS','MORE_EVIDENCE_REQUIRED'):raise ValueError('Unknown native acceptance verdict')
        return FinishVerdict.ACCEPTED if value=='PASS' else FinishVerdict.MORE_EVIDENCE_REQUIRED 

    @field_serializer('verdict')
    def wire_verdict(self,value):
        return 'PASS' if value is FinishVerdict.ACCEPTED else value.value

    reason:StrictStr
    decided_under_authority_epoch:StrictInt
    evidence_snapshot_hash:StrictStr
    residual_deficit:list[StrictStr]
    acceptance_kind:Literal['USER_CONFIRMED','MECHANICAL_CHECKED','MIXED']
    criteria:list[NativeCriterionAcceptance]
    obligations:list[NativeObligation]

    @model_validator(mode='after')
    def coherent_acceptance(self):
        methods={c.method for c in self.criteria}
        human=any(c.state=='USER_CONFIRMED' for c in self.criteria)
        mechanical=any(o.applicable for o in self.obligations)
        expected='MIXED' if human and mechanical else ('USER_CONFIRMED' if human else 'MECHANICAL_CHECKED')
        if not self.criteria or self.acceptance_kind!=expected or len({c.criterion_id for c in self.criteria})!=len(self.criteria):
            raise ValueError('Incoherent native acceptance methods')
        for criterion in self.criteria:
            if criterion.state!='PENDING' and criterion.state!=('USER_CONFIRMED' if criterion.method=='human_review' else 'MECHANICAL_CHECKED'):
                raise ValueError('Criterion state does not match its method')
        if any(not o.core_refs or (o.applicable and o.state=='NOT_APPLICABLE') or (not o.applicable and o.state!='NOT_APPLICABLE') for o in self.obligations):raise ValueError('Invalid Core obligation proof')
        if self.verdict is FinishVerdict.ACCEPTED and (any(o.applicable and o.state!='PASS' for o in self.obligations) or self.residual_deficit or any(c.state=='PENDING' or not c.core_refs for c in self.criteria)):
            raise ValueError('Acceptance lacks Core criterion proof')
        return self


class WorkspaceMigrationResult(Typed):
    workspace_id:StrictStr
    canonical_path:StrictStr
    device:StrictStr
    file_id:StrictStr
    migration_state:Literal['LEGACY_ACCEPTING','QUIESCING','DRAINED','NATIVE_ACCEPTING','ROLLBACK_QUIESCING']
    route_revision:StrictInt
    engine_generation:StrictInt
    qualification:dict
    qualification_digest:StrictStr
    evidence:dict
    legacy_import:dict|None



McpOpaque=Annotated[str,Field(min_length=1,max_length=256)]
McpHex64=Annotated[str,Field(pattern="^[0-9a-f]{64}$")]
McpInstanceId=Annotated[str,Field(pattern="^[0-9a-f]{32}$")]


def _validate_request_origin(transport,endpoint_policy,value):
    """Runtime mirror of Core's frozen `veritas/native_mcp.py` origin grammar.

    This is a SHAPE check on a Host-reviewed value, never a network grant and never an
    independent policy: Core re-validates the same value in its own `_http_header_recipe`
    before any header reaches a claim, so a value that slipped past here is still refused
    there. The mirror exists so the typed contract fails closed at construction instead of
    deferring the whole question to the wire.

    The rules, exactly as Core froze them:
      * stdio refuses an origin AND an endpoint policy;
      * a numeric-loopback fixture refuses a caller override -- Core derives the fixture
        Origin itself, so a supplied one is either redundant or an attempt to steer it;
      * `reviewed_https` requires an exact canonical `https://host[:port]` form: no userinfo,
        path, query, fragment, control characters, percent-encoding, non-canonical port, or
        non-canonical host spelling.
    """
    import ipaddress
    from urllib.parse import urlsplit
    if transport=='stdio':
        if value is not None or endpoint_policy is not None:raise ValueError('MCP_STDIO_ORIGIN_REFUSED')
        return
    if endpoint_policy=='numeric_loopback_fixture':
        if value is not None:raise ValueError('MCP_FIXTURE_ORIGIN_OVERRIDE_REFUSED')
        return
    if value is None:return
    if endpoint_policy!='reviewed_https' or type(value) is not str or not value or len(value)>2048 or any(ord(c)<33 or ord(c)>126 for c in value):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
    try:
        url=urlsplit(value);host=url.hostname;port=url.port
        if url.scheme!='https' or not host or '%' in host or url.username is not None or url.password is not None or url.path or url.query or url.fragment or (port is not None and not 1<=port<=65535):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
        try:
            address=ipaddress.ip_address(host)
            canonical_host='['+address.compressed+']' if address.version==6 else str(address)
        except ValueError:
            labels=host.split('.')
            if len(host)>253 or all(c in '0123456789.' for c in host) or any(not label or len(label)>63 or label[0]=='-' or label[-1]=='-' or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in label) for label in labels):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
            canonical_host=host
        canonical='https://'+canonical_host+(':'+str(port) if port is not None and port!=443 else '')
        if value!=canonical:raise ValueError('MCP_REQUEST_ORIGIN_NOT_CANONICAL')
    except ValueError as exc:
        raise ValueError('MCP_REQUEST_ORIGIN_REFUSED') from exc

class McpLimits(Typed):
    max_lifetime_s: int = Field(default=300, ge=1, le=3600)
    max_raw_bytes: int = Field(default=1048576, ge=1, le=8388608)
    max_input_bytes: int = Field(default=65536, ge=1, le=65536)
    max_frame_bytes: int = Field(default=1048576, ge=1, le=1048576)
    max_exchange_s: int = Field(default=60, ge=1, le=300)
    max_exchanges: int = Field(default=64, ge=1, le=128)
    max_live_sessions: int = Field(default=1, ge=1, le=3)
    max_total_sessions: int = Field(default=32, ge=1, le=128)
    max_chunks: int = Field(default=256, ge=1, le=1024)
    max_spool_bytes: int = Field(default=8388608, ge=1, le=16777216)


class McpPackageFile(Typed):
    resource_id: McpOpaque
    kind: Literal['mcp_stdio_server','hook_script','skill_markdown']
    path: McpOpaque
    sha256: McpHex64
    hook_points: list[str] = Field(default_factory=list, max_length=16)


class McpReviewedTool(Typed):
    name: McpOpaque
    action: McpOpaque
    descriptor: dict[str, Any]
    effect_class: Literal['PURE_READ', 'RECONCILABLE_WRITE','IDEMPOTENT_COMMAND', 'NON_IDEMPOTENT_COMMAND']
    operation_scope: Literal['echo_no_workspace', 'unproven_workspace']
    input_schema: dict[str, Any]


class HostMcpContract(Typed):
    version: Literal[1] = 1
    program: Literal['mcp-native-v1'] = 'mcp-native-v1'
    protocol_version: Literal['2025-03-26'] = '2025-03-26'
    extension_id: McpOpaque
    resource_id: McpOpaque
    startup_action: McpOpaque
    startup_descriptor: dict[str, Any]
    package_root: McpOpaque
    manifest_path: McpOpaque
    package_digest: Annotated[str, Field(pattern=r'^sha256:[0-9a-f]{64}$')]
    package_files: list[McpPackageFile] = Field(min_length=1, max_length=128)
    transport: Literal['stdio', 'streamable_http']
    executable: str | None = None
    executable_sha256: McpHex64 | None = None
    argv: list[str] = Field(default_factory=list, max_length=256)
    cwd: str | None = None
    environment_recipe_ref: str | None = None
    environment_digest: McpHex64 | None = None
    endpoint: str | None = None
    endpoint_policy: Literal['numeric_loopback_fixture', 'reviewed_https'] | None = None
    request_origin: Annotated[str, Field(max_length=2048)] | None = None
    reviewed_tools: list[McpReviewedTool] = Field(default_factory=list, max_length=128)
    client_roots: list[str] = Field(default_factory=list, max_length=64)
    enable_roots: bool = False
    enable_optional_resume: Literal[False] = False
    limits: McpLimits = Field(default_factory=McpLimits)

    @field_validator('version',mode='before')
    @classmethod
    def integer_version(cls,value):
        if type(value) is not int or value!=1:raise ValueError('MCP_INTEGER_VERSION_REQUIRED')
        return value

    @model_validator(mode='after')
    def transport_contract(self):
        _validate_request_origin(self.transport,self.endpoint_policy,self.request_origin)
        if self.transport == 'stdio':
            if not self.executable or not self.executable_sha256 or not self.cwd or not self.argv or self.argv[0] != self.executable or self.endpoint is not None:
                raise ValueError('MCP_STDIO_CONTRACT_REQUIRED')
        elif not self.endpoint or not self.endpoint_policy or self.executable is not None or self.argv or self.cwd is not None:
            raise ValueError('MCP_HTTP_CONTRACT_REQUIRED')
        if not self.enable_roots and self.client_roots:raise ValueError('MCP_ROOTS_NOT_NEGOTIATED')
        if bool(self.environment_recipe_ref)!=bool(self.environment_digest):raise ValueError('MCP_ENVIRONMENT_RECIPE_DIGEST_REQUIRED')
        if len({t.action for t in self.reviewed_tools})!=len(self.reviewed_tools):raise ValueError('MCP_DUPLICATE_TOOL')
        return self


class McpAction(Typed):
    invocation_id: McpOpaque
    reservation_id: McpOpaque
    action: McpOpaque
    args_digest: Annotated[str, Field(pattern=r'^[0-9a-f]{32}$')]
    binding_digest: McpOpaque
    effect_class: Literal['PURE_READ','RECONCILABLE_WRITE','IDEMPOTENT_COMMAND','NON_IDEMPOTENT_COMMAND']
    actual_args: dict[str, Any]


class McpRequest(Typed):
    idempotency_key: McpOpaque


class McpPlanRequest(McpRequest):
    action: McpAction
    attempt_id: McpInstanceId


class McpClaimDispatchRequest(McpRequest):
    plan_id: McpOpaque
    attempt_id: McpInstanceId


class McpProcessRef(Typed):
    owned_pid: int = Field(ge=1)
    ownership_mechanism: Literal['windows_job', 'process_group']
    execution_argv: list[str] = Field(min_length=1, max_length=256)
    execution_cwd: McpOpaque


class McpStartedRequest(McpRequest):
    claim_id: McpOpaque
    process_ref: McpProcessRef | None = None


class McpAliveRequest(McpRequest):
    session_id: McpOpaque
    attempt_id: McpInstanceId
    observed_stdout_bytes: int = Field(ge=0)
    observed_stderr_bytes: int = Field(ge=0)


class McpRpcError(Typed):
    code: int
    message: McpOpaque
    data: Any = None


class McpExchangePlanRequest(McpRequest):
    session_id: McpOpaque
    action: McpAction
    operation: Literal['stdio_rpc','post_rpc','get_events','delete_session']
    message_kind: Literal['request','notification','response','none']
    method: str | None = None
    params: dict[str, Any] | None = None
    server_request_ref: str | None = None
    result: Any = None
    error: McpRpcError | None = None
    cancel_exchange_ref: str | None = None

    @model_validator(mode='after')
    def message_shape(self):
        present=self.model_fields_set
        if self.operation in ('get_events','delete_session'):
            if self.message_kind!='none' or present & {'method','params','server_request_ref','result','error','cancel_exchange_ref'}:raise ValueError('MCP_EMPTY_HTTP_OPERATION_REQUIRED')
        elif self.message_kind=='response':
            if not self.server_request_ref or ('result' in present)==('error' in present) or self.method is not None or self.params is not None:raise ValueError('MCP_SERVER_RESPONSE_BINDING_REQUIRED')
        elif self.message_kind in ('request','notification'):
            if not self.method or present & {'server_request_ref','result','error'}:raise ValueError('MCP_RPC_METHOD_REQUIRED')
            if self.method=='notifications/cancelled' and not self.cancel_exchange_ref:raise ValueError('MCP_CANCEL_EXACT_PLAN_REQUIRED')
        else:raise ValueError('MCP_MESSAGE_KIND_REQUIRED')
        return self


class McpClaimExchangeRequest(McpRequest):
    exchange_id: McpOpaque


class McpImportRawRequest(McpRequest):
    session_id: McpOpaque
    source_claim_id: McpOpaque
    stream: Literal['stdout','stderr','stdin','http_request','http_headers','http_body']
    artifact_id: McpOpaque
    start_offset: int = Field(ge=0)
    observed_size: int = Field(ge=0)
    observed_sha256: McpHex64
    capture_complete: bool


class McpExchangeResultRequest(McpRequest):
    exchange_id: McpOpaque
    request_artifact_id: str | None = None
    header_artifact_id: str | None = None
    body_artifact_ids: list[str] = Field(default_factory=list, max_length=1024)
    status: int | None = Field(default=None, ge=100, le=599)
    actual_endpoint: str | None = None
    transfer_eof: bool


class McpTerminalRequest(McpRequest):
    session_id: McpOpaque
    attempt_id: McpInstanceId
    process_ref: McpProcessRef | None = None
    stdout_eof: bool = False
    stderr_eof: bool = False
    exit_code: int | None = None
    stop_reason: Literal['normal_exit','cancelled','timeout','capture_lost','connection_closed']
    reclaimed: bool


class McpRecoverCompletionRequest(McpRequest):
    invocation_id: McpOpaque
    completion_nonce: McpInstanceId


class McpControlRequest(McpRequest):
    extension_id: McpOpaque
    resource_id: McpOpaque
    expected_enabled_generation: int = Field(ge=1)
    enabled: Literal[True]

    @field_validator('enabled',mode='before')
    @classmethod
    def strict_enable(cls,value):
        if type(value) is not bool or value is not True:raise ValueError('MCP_EXPLICIT_ENABLE_REQUIRED')
        return value


class McpRevokeRequest(McpRequest):
    extension_id: McpOpaque
    resource_id: McpOpaque
    expected_enabled_generation: int = Field(ge=1)


class McpResponse(Typed):
    state: McpOpaque
    run_id: McpOpaque
    plan_id: str | None = None
    session_id: str | None = None
    claim_id: str | None = None
    exchange_id: str | None = None
    invocation_id: str | None = None
    reservation_id: str | None = None
    attempt_id: str | None = None
    completion_nonce: str | None = None
    sendable: bool = False
    receipt_only: bool = False
    reservation_held: bool = True
    effect_closed: bool = False
    remote_goal_state: Literal['UNPROVEN'] = 'UNPROVEN'
    output_bytes_floor: int = Field(default=0, ge=0)
    wall_seconds_floor: int = Field(default=0, ge=0)
    overrun: bool = False
    halted: bool = False
    enabled_generation: int | None = None
    transport: str | None = None
    execution_argv: list[str] | None = None
    execution_cwd: str | None = None
    environment_recipe_ref: str | None = None
    environment_digest: str | None = None
    endpoint: str | None = None
    request_hex: str | None = None
    request_sha256: str | None = None
    headers: dict[str,str] | None = None
    deadline: str | None = None
    credit: dict[str,Any] | None = None
    artifact_id: str | None = None
    retained_bytes: int | None = None
    replay_available: bool | None = None
    verification_source: Literal['HOST_ATTESTED'] = 'HOST_ATTESTED'
    protocol_state: str | None = None
    rpc_response: dict[str,Any] | None = None
    server_requests: list[dict[str,Any]] | None = None
    frames: list[dict[str,Any]] | None = None

class McpAdmissionBinding(Typed):
    invocation_id:StrictStr
    reservation_id:StrictStr
    plan_id:StrictStr
    attempt_id:Annotated[str,Field(pattern=r'^[0-9a-f]{32}$')]
    descriptor_identity:StrictStr
    task_id:StrictStr
    run_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    holder:StrictStr
    owner_epoch:StrictInt
