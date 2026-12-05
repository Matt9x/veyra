"""Explicit additive ZR-ABI/0.5 peer; the 0.4 peer remains frozen.

Host configuration is operator-owned. Guest open_run cannot select a spec or mint
human confirmation. Every execution request has a durable run/owner binding.
"""
import argparse
from datetime import datetime,timedelta
import hashlib
import json
import os
import secrets
from pathlib import Path
import sys
import threading
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, ValidationError,field_validator,model_serializer,model_validator,create_model

from .authority import BudgetBounds, TaskDraft, TaskAuthority, HumanConfirmation, admit_task, canonical_digest
from .contracts import TaskSpec
from .durable_authority import AuthorityRefused, DurableAuthorityStore, _json
from . import zr_abi as legacy
from .native_mcp import HostMcpContract,MCP_REQUEST_MODELS,MCP_RESPONSE_MODELS,NativeMcpService,McpAction
from .native_repair_policy import NativeRepairPolicy

PROTOCOL_VERSION = 'ZR-ABI/0.5'


class Wire(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class GitReadContract(Wire):
    version:Literal[1]
    program_version:Literal['git-read-v1']
    host_executable:StrictStr
    repo_local_config_sha256:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    tool_operations:dict[Literal['git_status','git_diff'],Literal['status','diff']]
    max_output_bytes:StrictInt=Field(gt=0,le=8388608)
    max_timeout_s:StrictInt=Field(gt=0,le=3600)
    max_paths:StrictInt=Field(gt=0,le=256)
    max_metadata_bytes:StrictInt=Field(gt=0,le=8388608)

class JobContract(Wire):
    version:Literal[1]
    executables:dict[StrictStr,StrictStr]
    max_lifetime_s:StrictInt=Field(gt=0,le=3600)
    max_output_bytes:StrictInt=Field(gt=0,le=8388608)
    max_argument_bytes:StrictInt=Field(gt=0,le=65536)
    max_live_jobs:StrictInt=Field(gt=0,le=3)
    max_total_jobs:StrictInt=Field(gt=0,le=128)

class CheckProfileRecipe(Wire):
    version:StrictInt=Field(ge=1,le=1)
    environment_kind:Literal['native_sanitized_v1']
    executables:dict[StrictStr,StrictStr]
    private_environment:dict[StrictStr,StrictStr]=Field(repr=False)

class CheckEnvironmentRecipe(Wire):
    version:StrictInt=Field(ge=1,le=1)
    name:StrictStr
    environment_kind:Literal['native_sanitized_v1']
    executables:dict[StrictStr,StrictStr]
    environment_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    redacted_environment_names:list[StrictStr]
    digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')

class VerificationHooksPolicy(Wire):
    version:Literal[1]
    enabled_generation:StrictInt=Field(ge=1)
    enabled_tool_ids:list[StrictStr]=Field(max_length=128)
    environment_profiles:dict[StrictStr,StrictStr]
    @field_validator('version',mode='before')
    @classmethod
    def exact_version(cls,value):
        if type(value) is not int or value!=1:raise ValueError('PHASE_VERSION_REQUIRED')
        return value
    @model_validator(mode='after')
    def exact_members(self):
        if len(set(self.enabled_tool_ids))!=len(self.enabled_tool_ids) or set(self.environment_profiles)!=set(self.enabled_tool_ids):raise ValueError('PHASE_POLICY_INVALID')
        return self

class NativeObligation(Wire):
    id:StrictStr
    kind:StrictStr
    criterion_ids:list[StrictStr]
    applicable:StrictBool
    state:Literal['PASS','FAIL','NOT_APPLICABLE']
    core_refs:list[StrictStr]

class NativeCriterionAcceptance(Wire):
    criterion_id:StrictStr
    method:Literal['human_review','run_tests']
    state:Literal['USER_CONFIRMED','MECHANICAL_CHECKED','PENDING']
    core_refs:list[StrictStr]

class NativeFinishResult(Wire):
    verdict:Literal['PASS','MORE_EVIDENCE_REQUIRED']
    reason:StrictStr
    decided_under_authority_epoch:StrictInt
    evidence_snapshot_hash:StrictStr
    residual_deficit:list[StrictStr]
    acceptance_kind:Literal['USER_CONFIRMED','MECHANICAL_CHECKED','MIXED']
    criteria:list[NativeCriterionAcceptance]
    obligations:list[NativeObligation]

class PackageSkillBinding(Wire):
    """D4a — one approved package-skill binding, exactly the Host's skill-routing map entry.

    `path` is the absolute body path the Runtime extension loader resolved; `package_root` must
    contain it; `digest` is the loader's reviewed content digest (`sha256:<hex>`). Core binds all
    four fields to the read permission: the skill branch admits the body only when this binding
    exists, contains the declared path, and the body still hashes to the declared digest.
    """
    extension_id: StrictStr
    package_root: StrictStr
    path: StrictStr
    digest: StrictStr = Field(pattern=r'^(sha256:)?[0-9a-f]{64}$')


class AutonomousCheckInputs(Wire):
    recipe_id: Literal['pytest_g03_v1']
    input_paths: list[StrictStr] = Field(min_length=1, max_length=64)
    oracle_paths: list[StrictStr] = Field(min_length=1, max_length=64)

    @model_validator(mode='after')
    def check_paths(self):
        from .resource_admission import autonomy_paths
        autonomy_paths(self.input_paths)
        autonomy_paths(self.oracle_paths)
        return self


class AutonomyPolicy(Wire):
    version: StrictInt = Field(ge=1, le=1)
    mode: Literal['plan','auto_edit','full_auto']
    allowed_write_paths: list[StrictStr] = Field(max_length=64)
    acceptance_contract: Literal['brief_v1','declared_checks_v1','artifact_only_v1','strict_v1']
    check_input_paths: dict[StrictStr,AutonomousCheckInputs] = Field(max_length=4)
    max_turns: StrictInt = Field(ge=1, le=256)

    @model_validator(mode='after')
    def mode_contract(self):
        from .resource_admission import autonomy_paths
        autonomy_paths(self.allowed_write_paths)
        if self.mode == 'plan':
            if self.allowed_write_paths or self.check_input_paths or self.acceptance_contract != 'brief_v1':
                raise ValueError('AUTONOMY_PLAN_SCOPE_INVALID')
        elif self.acceptance_contract == 'brief_v1':
            raise ValueError('AUTONOMY_WRITE_CONTRACT_INVALID')
        if self.acceptance_contract == 'declared_checks_v1' and not self.check_input_paths:
            raise ValueError('AUTONOMY_CHECK_REGISTRY_REQUIRED')
        if self.acceptance_contract == 'artifact_only_v1' and self.check_input_paths:
            raise ValueError('AUTONOMY_ARTIFACT_CHECK_CONFLICT')
        return self


class IsolatedCheckPolicy(Wire):
    """What Core will admit as an isolated check. Versioned: only version 1 is understood."""

    version:Literal[1]
    interpreter_path:StrictStr
    interpreter_sha256:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    staging_root:StrictStr
    writable_subdir:StrictStr='results'
    max_timeout_s:StrictInt=Field(default=300,gt=0,le=3600)
    @field_validator('version',mode='before')
    @classmethod
    def exact_version(cls,value):
        if type(value) is not int or value!=1:raise ValueError('ISOLATION_POLICY_VERSION_REQUIRED')
        return value
    @model_validator(mode='after')
    def absolute_paths(self):
        from pathlib import Path as _Path
        for field,value in (('interpreter_path',self.interpreter_path),('staging_root',self.staging_root)):
            if not _Path(value).is_absolute():raise ValueError('ISOLATION_POLICY_PATH_REQUIRED')
        if (self.writable_subdir!=self.writable_subdir.strip() or '/' in self.writable_subdir
                or chr(92) in self.writable_subdir or self.writable_subdir in ('.','..')):
            raise ValueError('ISOLATION_POLICY_SUBDIR_INVALID')
        return self


class HostConfig(Wire):
    task_id: StrictStr
    workspace_id: StrictStr
    spec_ref: StrictStr | None = None
    draft: TaskDraft | None = None
    confirmation: HumanConfirmation | None = None
    authority: TaskAuthority | None = None
    budget: BudgetBounds
    capabilities: list[StrictStr]
    holder: StrictStr
    lease_expires_at: StrictStr
    engine_generation: StrictInt = 1
    authority_revision: StrictInt = 1
    tool_effects: dict[StrictStr,Literal['PURE_READ','RECONCILABLE_WRITE','IDEMPOTENT_COMMAND','NON_IDEMPOTENT_COMMAND']] = {}
    tool_descriptors: dict[StrictStr,dict] = {}
    approval_capability: StrictStr | None = Field(default=None,pattern=r'^[a-f0-9]{64}$',repr=False)
    approval_ttl_seconds: StrictInt = Field(default=300,gt=0,le=3600)
    artifact_root: StrictStr | None = None
    artifact_readback_enabled: StrictBool = False
    review_ttl_seconds: StrictInt = Field(default=300,gt=0,le=3600)
    workspace_registry_path: StrictStr | None = None
    entry_qualification: Literal["native_common_service_v05","offline_disposable_v05"] | None = None
    runtime_source_root: StrictStr | None = None
    draft_confirmation_required:StrictBool=False
    private_roots:list[StrictStr]=[]
    command_executables:dict[StrictStr,StrictStr]={}
    mcp_contracts:list[HostMcpContract]=[]
    runtime_instance_id:StrictStr|None=Field(default=None,pattern=r'^[0-9a-f]{32}$',repr=False)
    check_profiles:dict[StrictStr,CheckProfileRecipe]={}
    git_read_contract:GitReadContract|None=None
    job_contract:JobContract|None=None
    verification_hooks:VerificationHooksPolicy|None=None
    native_repair_policy:NativeRepairPolicy|None=None
    #: G03.4 S3-a. The Host declares a dedicated interpreter copy and the staging root it
    #: will materialize under. Core binds both into every isolated-check admission; the
    #: Runtime's sidecar switch cannot grant this, and an absent policy means the old refusal.
    isolated_check:IsolatedCheckPolicy|None=None
    #: D4a. The Host's approved package-skill map (name -> identity, absolute body source,
    #: reviewed digest). Core binds it to the `skill` read permission; the absent/empty map
    #: keeps every pre-D4a admission byte-identical (workspace roots only, package names
    #: still refuse with SKILL_NAME_UNAVAILABLE).
    package_skills:dict[StrictStr,PackageSkillBinding]={}
    autonomy:AutonomyPolicy|None=None
    autonomy_confirmation_digest:StrictStr|None=Field(default=None,pattern=r'^[0-9a-f]{64}$')
    autonomy_supply_manifest:dict[StrictStr,StrictStr]=Field(default_factory=dict,max_length=8192)

    @model_validator(mode='after')
    def mcp_instance(self):
        if self.mcp_contracts and self.runtime_instance_id is None:raise ValueError('MCP_RUNTIME_INSTANCE_REQUIRED')
        if self.autonomy is None and (
                'autonomy' in self.model_fields_set or self.autonomy_confirmation_digest is not None
                or self.autonomy_supply_manifest):
            raise ValueError('AUTONOMY_POLICY_REQUIRED')
        if self.autonomy_confirmation_digest is None and 'autonomy_confirmation_digest' in self.model_fields_set:
            raise ValueError('AUTONOMY_CONFIRMATION_DIGEST_REQUIRED')
        return self

    @model_serializer(mode='wrap')
    def omit_legacy_autonomy_fields(self,handler):
        data=handler(self)
        if self.autonomy is None:
            data.pop('autonomy',None)
            data.pop('autonomy_supply_manifest',None)
        if self.autonomy_confirmation_digest is None:
            data.pop('autonomy_confirmation_digest',None)
        return data


class Envelope(Wire):
    protocol: StrictStr
    schema_digest: StrictStr
    direction: Literal['request']
    request_id: StrictStr
    operation: StrictStr
    authority_epoch: StrictInt
    payload: dict


class OpenRun(Wire):
    task_id: StrictStr
    idempotency_key: StrictStr
    holder: StrictStr
    owner_epoch: StrictInt


class Bound(Wire):
    run_id: StrictStr
    holder: StrictStr
    owner_epoch: StrictInt

class RepairCheckFeedbackReadV1(Bound):
    version:StrictInt=Field(ge=1,le=1)
    evidence_id:StrictStr=Field(min_length=1,max_length=512)
    host_capability:StrictStr=Field(pattern=r'^[a-f0-9]{64}$',repr=False)

class PhaseRead(Bound):
    cycle_key:StrictStr=Field(min_length=1,max_length=256)

class PhaseActivate(Bound):
    original_demand_id:StrictStr=Field(min_length=1,max_length=512)

class HostVerificationDispatch(Bound):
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

class VerificationDispatchState(Wire):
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


class View(Bound):
    what: StrictStr


class Reserve(Bound):
    idempotency_key: StrictStr
    action_class: Literal['model_request','summary','tool_call','sdk_callback','subagent']
    bounds: BudgetBounds
    expires_at: StrictStr
    parent_reservation_id: StrictStr | None = None
    child_session_id: StrictStr | None = None


class ReservationBound(Bound):
    reservation_id: StrictStr


class Settle(ReservationBound):
    actual: BudgetBounds | None = None
    outcome_certainty: Literal['known','unknown']
    release: StrictBool = False


class Allocate(ReservationBound):
    child_session_id: StrictStr
    bounds: BudgetBounds
    capabilities: list[StrictStr]
    depth: StrictInt = 1


class CloseChild(Bound):
    child_session_id: StrictStr


class Control(Bound):
    op: Literal['verify','quiesce','rollback_quiesce','drain','accept_native']


class Authorize(ReservationBound):
    invocation_id: StrictStr
    action: StrictStr
    args_digest: StrictStr
    binding_digest: StrictStr
    effect_class: StrictStr
    actual_args: dict | None = None


class ApprovalResume(Authorize):
    request_id: StrictStr

class HostPrepare(Authorize):
    idempotency_key:StrictStr=Field(min_length=1)
    require_exact_approval:Literal[True]
    host_capability:StrictStr=Field(repr=False)
    @field_validator('require_exact_approval',mode='before')
    @classmethod
    def only_true(cls,value):
        if value is not True:raise ValueError('Host restriction must be literal true')
        return value


class ApprovalDecision(Bound):
    request_id: StrictStr
    decision: Literal['allow','deny']
    host_capability: StrictStr = Field(repr=False)


class ReadResult(Wire):
    capture_complete: StrictBool
    output_bytes: StrictInt = Field(ge=0)
    output_digest: StrictStr = Field(pattern=r'^[a-f0-9]{64}$')


class Effect(Bound):
    invocation_id: StrictStr
    tool: StrictStr
    effect_class: StrictStr
    args_digest: StrictStr
    binding_digest: StrictStr
    outcome: StrictStr
    affected_paths: list[StrictStr] = []
    error_class: StrictStr | None = None
    read_result: ReadResult | None = None


class Finish(Bound):
    criterion_evidence_refs: dict[StrictStr,list[StrictStr]]


class NativeIdem(Bound):
    idempotency_key: StrictStr


class IsolatedCheckAdmission(NativeIdem):
    """The Runtime asks Core to bind one concrete isolated execution before it starts.

    Every field is a fact Core will re-check: the check identity, the dedicated interpreter
    (path and hash) that will actually run, the argv it will run, the staging cwd it will use,
    and the policy digest those were derived from. Core answers with an admission id that the
    evidence submission must present; a missing, stale, replayed or mismatched admission never
    becomes a start.
    """

    demand_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    check_id:StrictStr
    interpreter_path:StrictStr
    interpreter_sha256:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    execution_argv:list[StrictStr]=Field(min_length=1,max_length=256)
    execution_cwd:StrictStr
    policy_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    host_capability:StrictStr=Field(repr=False)


class ProcessRef(Wire):
    owned_pid:StrictInt=Field(gt=0)
    ownership_mechanism:Literal['windows_job','process_group']
    execution_argv:list[StrictStr]=Field(min_length=1,max_length=256)
    execution_cwd:StrictStr


class HostProcessResult(NativeIdem):
    invocation_id:StrictStr
    reservation_id:StrictStr
    args_digest:StrictStr
    binding_digest:StrictStr
    actual_args:dict
    #: Present when this process was an isolated check. Core then validates the process reference
    #: against the admission it issued, not against the host plan the Runtime never ran.
    isolation_admission_id:StrictStr|None=None
    stdout_artifact_id:StrictStr
    stderr_artifact_id:StrictStr
    process_ref:ProcessRef
    exit_code:StrictInt|None
    status:Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']
    capture_complete:StrictBool
    stop_reason:Literal['normal_exit','cancelled','timeout','lost_handle']
    reclaimed:StrictBool
    host_capability:StrictStr=Field(repr=False)

class PhaseRawFact(Wire):
    phase:Literal['metadata','final','terminal']
    stdout_artifact_id:StrictStr
    stderr_artifact_id:StrictStr
    process_ref:ProcessRef
    exit_code:StrictInt|None
    status:Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']
    capture_complete:StrictBool
    stop_reason:Literal['normal_exit','cancelled','timeout','lost_handle']
    reclaimed:StrictBool

class HostGitPlan(NativeIdem):
    action:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    args_digest:StrictStr
    binding_digest:StrictStr
    actual_args:dict
    host_capability:StrictStr=Field(repr=False)

class HostGitSelect(NativeIdem):
    plan_id:StrictStr
    metadata:PhaseRawFact
    host_capability:StrictStr=Field(repr=False)

class HostGitResult(NativeIdem):
    selection_id:StrictStr
    final:PhaseRawFact
    host_capability:StrictStr=Field(repr=False)

class HostJobStarted(NativeIdem):
    invocation_id:StrictStr
    reservation_id:StrictStr
    args_digest:StrictStr
    binding_digest:StrictStr
    actual_args:dict
    host_capability:StrictStr=Field(repr=False)
    attempt_id:StrictStr
    process_ref:ProcessRef

class HostJobAlive(NativeIdem):
    job_id:StrictStr
    attempt_id:StrictStr
    process_ref:ProcessRef
    observed_output_bytes:StrictInt=Field(ge=0)
    host_capability:StrictStr=Field(repr=False)

class HostJobControl(HostJobStarted):
    job_id:StrictStr

class HostJobTerminal(NativeIdem):
    job_id:StrictStr
    attempt_id:StrictStr
    terminal:PhaseRawFact
    host_capability:StrictStr=Field(repr=False)

class ExecutionPlan(Wire):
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

class GitPlanResult(Wire):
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

class GitSelectionResult(Wire):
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

class LifecycleCompletion(Wire):
    result_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['KNOWN','UNKNOWN']
    effect_closed:StrictBool
    scope_state:Literal['UNPROVEN']
    verification_source:Literal['HOST_ATTESTED']
    output_bytes_floor:StrictInt=Field(ge=0)

class JobRunningResult(Wire):
    job_id:StrictStr
    run_id:StrictStr
    invocation_id:StrictStr
    reservation_id:StrictStr
    state:Literal['RUNNING']
    reservation_held:Literal[True]
    observed_output_bytes:StrictInt=Field(ge=0)


class RegisterArtifact(NativeIdem):
    artifact_id: StrictStr
    reservation_id: StrictStr
    source_invocation_id: StrictStr
    source_kind: Literal['model','command','readtext']
    producer_kind: Literal['model_decoder','dispatcher_raw','dispatcher_text']
    stream: Literal['model_response','combined','stdout','stderr','readtext']
    capture_complete: StrictBool
    execution_exit_code: StrictInt | None = None
    execution_status: Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN'] | None = None
    process_ref:ProcessRef|None=None
    #: Set only for a check Core admitted as isolated. The evidence must name the same admission.
    isolation_admission_id:StrictStr|None=None
    host_capability: StrictStr = Field(repr=False)


class HumanReview(NativeIdem):
    criterion_id: StrictStr
    artifact_ids: list[StrictStr]
    supersedes_review_id: StrictStr | None = None


class HumanDecision(NativeIdem):
    review_id: StrictStr
    decision: Literal['accept','reject']
    host_capability: StrictStr = Field(repr=False)


class CheckedEvidence(NativeIdem):
    demand_id: StrictStr
    invocation_id: StrictStr
    reservation_id: StrictStr
    stdout_artifact_id: StrictStr
    stderr_artifact_id: StrictStr
    exit_code: StrictInt | None
    status: Literal['SUCCEEDED','FAILED','OUTCOME_UNKNOWN']
    capture_complete: StrictBool
    #: Present exactly when Core admitted this check as isolated. A check that has an
    #: admission but submits without it is refused; one without a policy is unchanged.
    isolation_admission_id: StrictStr | None = None


class NativeBindingFields(Wire):
    task_id:StrictStr
    run_id:StrictStr
    workspace_id:StrictStr
    authority_revision:StrictInt
    engine_generation:StrictInt
    holder:StrictStr
    owner_epoch:StrictInt
    authority_digest:StrictStr

class HumanReviewReceipt(NativeBindingFields):
    idempotency_key:StrictStr
    review_id:StrictStr
    criterion_id:StrictStr
    artifact_ids:list[StrictStr]
    supersedes_review_id:StrictStr|None
    artifacts:list[dict]
    state:StrictStr
    expires_at:StrictStr
    workspace_snapshot_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')

class CheckedEvidenceReceipt(CheckedEvidence,NativeBindingFields):
    evidence_id:StrictStr
    satisfied:StrictBool
    reason:StrictStr|None
    verification_source:Literal['HOST_ATTESTED']
    execution_binding:dict
    checker_identity:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    snapshot:list[dict]
    artifacts:list[dict]

class IsolatedCheckAdmissionReceipt(NativeBindingFields):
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


class VerificationDemandReceipt(NativeBindingFields):
    invocation_id:StrictStr
    demand_id:StrictStr
    check:dict
    environment_recipe:CheckEnvironmentRecipe|None
    snapshot:list[dict]
    mutation_frontier:StrictStr
    actual_args:dict
    expires_at:StrictStr

class RepairCheckFeedbackReceiptV1(Wire):
    version:StrictInt=Field(ge=1,le=1)
    reader_binding:NativeBindingFields
    recorded_binding:NativeBindingFields
    admitted_policy_digest:StrictStr=Field(pattern=r'^[a-f0-9]{64}$')
    current_policy_digest:StrictStr|None=Field(pattern=r'^[a-f0-9]{64}$')
    demand:VerificationDemandReceipt
    evidence:CheckedEvidenceReceipt
    freshness:Literal['CURRENT','STALE']
    finality:Literal['FINAL_KNOWN','PENDING_USAGE','UNKNOWN','CONFLICT']
    reason:StrictStr|None

class VerificationPhaseMember(Wire):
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

class VerificationPhaseOriginal(Wire):
    phase_version:Literal[1]
    phase_id:StrictStr
    policy_digest:StrictStr
    demands:list[VerificationDemandReceipt]
    members:list[VerificationPhaseMember]

class VerificationPhaseActivated(Wire):
    phase_version:Literal[1]
    phase_id:StrictStr
    member_id:StrictStr
    original_demand_id:StrictStr
    demand:VerificationDemandReceipt

class HostMigration(Wire):
    task_id:StrictStr
    holder:StrictStr
    owner_epoch:StrictInt
    idempotency_key:StrictStr
    expected_revision:StrictInt
    expected_generation:StrictInt
    op:Literal['verify','import_legacy','quiesce','rollback_quiesce','drain','accept_native','requalify','retire_runs']
    expected_old_qualification_digest:StrictStr|None=None
    ledger_ref:StrictStr|None=None
    host_capability:StrictStr=Field(repr=False)


class StaleReleaseProof(Wire):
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
    actual:BudgetBounds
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
    def no_dispatch_zero(self):
        if any(self.actual.model_dump().values()):raise ValueError('Stale release must be known zero')
        return self

class ApprovalOverlay(Wire):
    status:Literal['PENDING','ALLOWED','DENIED','CONSUMED','EXPIRED','STALE']
    stale_release:StaleReleaseProof|None=None
    @model_validator(mode='after')
    def proof_for_stale(self):
        if (self.status=='STALE')!=(self.stale_release is not None):raise ValueError('STALE requires its release proof')
        return self

MODELS = dict(handshake=Wire,open_run=OpenRun,view=View,reserve_budget=Reserve,
              dispatch_started=ReservationBound,settle_usage=Settle,allocate_child_budget=Allocate,
              close_child_budget=CloseChild,close_parent_budget=ReservationBound,
              control_execution_owner=Control,authorize_action=Authorize,settle_effect=Effect,
              propose_finish=Finish,list_approvals=Bound,host_decide_approval=ApprovalDecision,resume_approval=ApprovalResume,host_register_artifact=RegisterArtifact,request_human_review=HumanReview,
              list_human_reviews=Bound,host_decide_human_review=HumanDecision,request_verification=NativeIdem,
              submit_checked_evidence=CheckedEvidence,acceptance_status=Bound,host_migration=HostMigration,host_submit_process_result=HostProcessResult,host_prepare_invocation=HostPrepare,
              host_admit_isolated_check=IsolatedCheckAdmission)
MODELS.update(host_git_plan=HostGitPlan,host_git_select_paths=HostGitSelect,host_submit_git_result=HostGitResult,
              host_job_started=HostJobStarted,host_job_alive=HostJobAlive,host_job_terminal=HostJobTerminal,host_job_control_result=HostJobControl)
MODELS.update(read_original_demand=PhaseRead,activate_verification_phase=PhaseActivate,host_validate_verification_dispatch=HostVerificationDispatch)
MODELS.update(read_native_check_feedback_v1=RepairCheckFeedbackReadV1)
RESPONSES=dict(human_review=HumanReviewReceipt,checked_evidence=CheckedEvidenceReceipt,verification_demand=VerificationDemandReceipt,
               isolated_check_admission=IsolatedCheckAdmissionReceipt,check_environment_recipe=CheckEnvironmentRecipe,native_finish=NativeFinishResult,obligation=NativeObligation,approval_overlay=ApprovalOverlay,git_plan=GitPlanResult,git_selection=GitSelectionResult,
               lifecycle_completion=LifecycleCompletion,job_running=JobRunningResult)
RESPONSES.update(verification_phase_original=VerificationPhaseOriginal,verification_phase_activated=VerificationPhaseActivated,verification_dispatch_state=VerificationDispatchState)
RESPONSES.update(repair_check_feedback_v1=RepairCheckFeedbackReceiptV1)
MCP_WIRE_MODELS={operation:create_model('Native'+model.__name__,__base__=(model,Bound),
                    host_capability=(StrictStr,Field(...,repr=False))) for operation,model in MCP_REQUEST_MODELS.items()}
MODELS.update(MCP_WIRE_MODELS)
RESPONSES.update({'mcp_'+operation.removeprefix('host_mcp_'):model for operation,model in MCP_RESPONSE_MODELS.items()})
SCHEMA_DIGEST = hashlib.sha256(json.dumps(dict(operations={k:v.model_json_schema() for k,v in MODELS.items()},responses={k:v.model_json_schema() for k,v in RESPONSES.items()}),
                                        sort_keys=True,separators=(',',':')).encode()).hexdigest()


class PeerV05:
    def __init__(self, *, meta_root, host_config, profile=None):
        self._execution_mutex=threading.RLock()
        self._owner_thread=threading.get_ident()
        self._lock=None
        root=Path(meta_root)
        root.mkdir(parents=True,exist_ok=True)
        lock=open(root/'peer-v05.lock','a+b')
        try:
            lock.seek(0,2)
            if lock.tell()==0:
                lock.write(b'0'); lock.flush()
            lock.seek(0)
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            lock.close()
            raise AuthorityRefused('SECOND_ACTOR_REFUSED','Core state root already has a live peer') from exc
        self._lock=lock
        try:
            self._initialize(meta_root=meta_root,host_config=host_config,profile=profile)
        except BaseException:
            self.close()
            raise

    def _initialize(self, *, meta_root, host_config, profile=None):
        host = HostConfig.model_validate(host_config)
        self.config = host.model_dump()
        self.meta_root = Path(meta_root).resolve()
        self.store = DurableAuthorityStore(self.meta_root/'authority-v05.sqlite3')
        from .exact_approval import ExactApprovalService
        self.approvals=ExactApprovalService(self.store)
        if sum(source is not None for source in (host.spec_ref,host.draft,host.authority)) != 1:
            raise AuthorityRefused('HOST_AUTHORITY_SOURCE_REQUIRED')
        if host.draft_confirmation_required:
            if host.draft is None or host.confirmation is None or not host.confirmation.confirmed_by_user or host.confirmation.draft_digest!=host.draft.digest():
                raise AuthorityRefused("DRAFT_CONFIRMATION_REQUIRED")
        authority=host.authority
        if host.draft is not None:
            outcome=admit_task(host.draft,host.confirmation,task_id=host.task_id,
                admission_id='host-'+canonical_digest(dict(draft=host.draft.model_dump(mode='json'),
                    confirmation=host.confirmation.model_dump(mode='json') if host.confirmation else None)),
                engine_generation=host.engine_generation)
            if not outcome.admitted:
                raise AuthorityRefused(str(outcome.refusal),outcome.reason)
            authority=outcome.authority
        if authority is not None:
            if authority.task_id != host.task_id:
                raise AuthorityRefused('HOST_SPEC_IDENTITY_MISMATCH')
            spec=authority.spec
            self.config['authority_revision']=authority.authority_revision
            self.config['engine_generation']=authority.engine_generation
            self.config['spec_ref']=str((self.meta_root/'admitted-spec.json').resolve())
            # Durable register below refuses conflicts before changing the spec file.
            authority_record=authority.model_dump(mode='json')
        else:
            if host.authority_revision != 1 or host.engine_generation < 1 or host.confirmation is not None:
                raise AuthorityRefused('RAW_SPEC_REVISION_MUST_BE_ONE')
            spec=TaskSpec.model_validate_json(Path(host.spec_ref).read_text(encoding='utf-8'))
            authority_record=spec.model_dump(mode='json')
        if spec.task_id != self.config['task_id']:
            raise AuthorityRefused('HOST_SPEC_IDENTITY_MISMATCH')
        if host.artifact_root is not None:
            from .native_acceptance import NativeAcceptanceService
            NativeAcceptanceService.validate_spec(spec)
            root=Path(host.artifact_root)
            if not root.is_absolute() or not root.is_dir():raise AuthorityRefused('ARTIFACT_ROOT_REQUIRED')
            NativeAcceptanceService._safe(root)
        execution_metadata=dict(tool_effects=self.config['tool_effects'])
        if self.config['tool_descriptors']:execution_metadata['tool_descriptors']=self.config['tool_descriptors']
        if host.artifact_root is not None:execution_metadata['artifact_root']=str(Path(host.artifact_root).resolve())
        execution_metadata['command_executables']=self.config['command_executables']
        execution_metadata['private_roots']=self.config['private_roots']
        from .native_obligations import TrustedProfiles
        profiles=TrustedProfiles({k:v.model_dump() for k,v in host.check_profiles.items()})
        if host.check_profiles:execution_metadata['check_profiles']={k:profiles.resolve(k) for k in host.check_profiles}
        if host.git_read_contract is not None:execution_metadata['git_read_contract']=self.config['git_read_contract']
        if host.job_contract is not None:execution_metadata['job_contract']=self.config['job_contract']
        if host.mcp_contracts:execution_metadata['mcp_contracts']=[c.model_dump(mode='json') for c in host.mcp_contracts]
        if host.verification_hooks is not None:execution_metadata['verification_hooks']=host.verification_hooks.model_dump(mode='json')
        if host.artifact_readback_enabled:
            execution_metadata['artifact_readback_enabled']=True
        if profile is None:
            profile=legacy.core_permission.PermissionProfileV2(rules=[
                legacy.core_permission.PermissionRule(capabilities=['read','write'],authorization='allow')])
        registry=self.config['workspace_registry_path']
        private=[self.meta_root,*self.config['private_roots']]
        if host.artifact_root:private.append(Path(host.artifact_root))
        if registry:private.extend((Path(registry),Path(registry+'-wal'),Path(registry+'-shm')))
        if self.config['spec_ref']:private.append(Path(self.config['spec_ref']))
        self.autonomy=self._admit_autonomy(host,spec,profile,private) if host.autonomy is not None else None
        if self.autonomy is not None:
            execution_metadata['autonomy']=self.autonomy
        authority_record=dict(authority_record,execution_metadata=execution_metadata)
        self.migration=None
        if host.workspace_registry_path is not None:
            from .owner_migration import OwnerMigrationService,source_qualification,workspace_identity
            identity=workspace_identity(spec.repo_root)
            if host.workspace_id!=identity['workspace_id']:raise AuthorityRefused('WORKSPACE_IDENTITY_MISMATCH')
            qualification=source_qualification(host.entry_qualification,host.runtime_source_root,SCHEMA_DIGEST)
            self.migration=OwnerMigrationService(host.workspace_registry_path,spec.repo_root,qualification,
                task_id=spec.task_id,task_store=self.store.path,engine_generation=self.config['engine_generation'],runtime_source_root=host.runtime_source_root)
        self.store.register_task(task_id=spec.task_id,workspace_id=self.config['workspace_id'],
            authority_revision=self.config['authority_revision'],engine_generation=self.config['engine_generation'],
            budget=self.config['budget'],capabilities=self.config['capabilities'],authority=authority_record)
        if authority is not None:
            Path(self.config['spec_ref']).write_text(spec.model_dump_json(),encoding='utf-8')
        self.owner = self.store.acquire_owner(spec.task_id,self.config['holder'],
                                               expires_at=self.config['lease_expires_at'])
        self.legacy = legacy.Peer(meta_root=self.meta_root/'effects',profile=profile)
        self.spec = spec
        from .native_acceptance import NativeAcceptanceService
        self.acceptance=NativeAcceptanceService(self.store,spec,host.artifact_root,host.review_ttl_seconds)
        from .native_isolation import NativeIsolationService
        self.isolation=NativeIsolationService(self.store,self.acceptance,
             host.isolated_check.model_dump(mode='json') if host.isolated_check is not None else None,
             autonomy=self.autonomy,supply_manifest=host.autonomy_supply_manifest)
        self.acceptance.autonomy=self.autonomy
        self.acceptance.isolation_service=self.isolation
        self.acceptance.artifact_readback_enabled=host.artifact_readback_enabled
        self.acceptance.private_roots=host.private_roots
        self.acceptance.command_executables=host.command_executables
        self.acceptance.check_profiles={k:v.model_dump() for k,v in host.check_profiles.items()}
        self.acceptance.verification_hooks=self.config['verification_hooks']
        self.acceptance.describe_action=self._tool_descriptor
        self.acceptance.approval_profile_hash=lambda:self.legacy.profile.binding_hash
        from .resource_admission import CoreResourceAdmission
        self.resources=CoreResourceAdmission(spec,private_roots=private,executables=self.config['command_executables'],source_qualification=self.migration.task_qualification if self.migration else None,job_contract=self.config['job_contract'],check_profiles=self.acceptance.check_profiles,package_skills={name:binding.model_dump() for name,binding in host.package_skills.items()})
        if self.autonomy is not None:self.resources.autonomy=self.autonomy
        self.acceptance.resource_admission=self.resources
        self.resources.phase_version=self.acceptance.phase_version
        self.resources.hook_environment_profiles=(self.config['verification_hooks'] or {}).get('environment_profiles',{})
        self.acceptance.private_roots=private
        from .native_repair_feedback import NativeRepairFeedbackService
        self.repair_feedback=NativeRepairFeedbackService(self.store,self.acceptance,host.native_repair_policy)
        # G01 C2 Task 2: the durable prepare service. Core re-derives the live
        # permission profile binding hash itself (I2); the Host never supplies it.
        from .native_repair_diagnostics import NativeRepairDiagnosticsService
        self.repair_diagnostics=NativeRepairDiagnosticsService(self.store,self.acceptance,self.repair_feedback,
            profile_provider=lambda:self.legacy.profile.binding_hash)
        from .native_process import NativeProcessService
        self.processes=NativeProcessService(self.store,self.acceptance);self.acceptance.process_service=self.processes
        from .native_git import NativeGitService
        from .native_jobs import NativeJobService
        self.git=NativeGitService(self.store,self.acceptance,self.resources,self.config['git_read_contract'])
        self.jobs=NativeJobService(self.store,self.acceptance,self.config['job_contract'])
        if host.job_contract:self.resources.executables.update(host.job_contract.executables)
        self.mcp=None
        if host.mcp_contracts:
            if host.artifact_root is None:raise AuthorityRefused('MCP_ARTIFACT_ROOT_REQUIRED')
            self.mcp=NativeMcpService(self.store,self.acceptance,self.resources,contracts=host.mcp_contracts,migration=self.migration,profile_provider=lambda:self.legacy.profile,seam_factory=self._mcp_seam,runtime_instance_id=host.runtime_instance_id,
                formal_required=self.autonomy is not None)
        self.resources.mcp_service=self.mcp
        if host.artifact_root is not None:self.acceptance._matrix()

    def _admit_autonomy(self,host,spec,profile,private):
        from .native_isolation import validate_autonomy_supply,validate_autonomous_check,workspace_check_snapshot
        from .resource_admission import CoreResourceAdmission

        if host.draft is None or host.artifact_root is None:
            raise AuthorityRefused('AUTONOMY_DRAFT_AUTHORITY_REQUIRED')
        policy=host.autonomy.model_dump(mode='json')
        isolation=host.isolated_check.model_dump(mode='json') if host.isolated_check is not None else None
        raw=dict(task_id=host.task_id,workspace_id=host.workspace_id,holder=host.holder,
                 draft_digest=host.draft.digest(),autonomy=policy,budget=host.budget.model_dump(mode='json'),
                 capabilities=host.capabilities,command_executables=host.command_executables,
                 isolated_check=isolation,autonomy_supply_manifest=host.autonomy_supply_manifest)
        if host.confirmation is not None:
            expected=hashlib.sha256(json.dumps(raw,sort_keys=True,separators=(',',':'),
                                               ensure_ascii=False).encode('utf-8')).hexdigest()
            if not secrets.compare_digest(host.autonomy_confirmation_digest or '',expected):
                raise AuthorityRefused('AUTONOMY_CONFIRMATION_STALE')
        elif host.autonomy_confirmation_digest is not None or any(
                str(field.origin)=='model' for field in
                (*host.draft.allowed_paths,*host.draft.verification_plan)):
            raise AuthorityRefused('AUTONOMY_CONFIRMATION_REQUIRED')
        if host.verification_hooks is not None or host.native_repair_policy is not None:
            raise AuthorityRefused('AUTONOMY_EXTERNAL_PHASE_REFUSED')
        mode=policy['mode'];checks=policy['check_input_paths']
        write_paths=policy['allowed_write_paths']
        if mode=='plan' and spec.verification_plan:
            raise AuthorityRefused('AUTONOMY_PLAN_SCOPE_INVALID')
        allowed={'read'}
        if write_paths:
            allowed.add('write')
        coding_descriptor = host.tool_descriptors.get('delegate_coding_batch', {})
        coding_check = coding_descriptor.get('coding_check')
        if coding_check is not None and (mode == 'plan' or not write_paths or host.confirmation is None
                or host.tool_effects.get('run_tests') != 'NON_IDEMPOTENT_COMMAND'):
            raise AuthorityRefused('CHILD_CHECK_RECIPE_REFUSED')
        if checks or coding_check is not None:
            allowed.add('command')
        if mode != 'plan' and isolation and any(
                (descriptor.get('process_contract') or {}).get('profile') == 'advisory_v1'
                for descriptor in host.tool_descriptors.values()):
            allowed.add('command')
        if host.mcp_contracts:
            if mode=='plan':
                raise AuthorityRefused('AUTONOMY_PLAN_SCOPE_INVALID')
            allowed.add('command')
            allowed.update('spawn_process' if contract.transport=='stdio' else 'network'
                           for contract in host.mcp_contracts)
        if not allowed<=set(host.capabilities):
            raise AuthorityRefused('AUTONOMY_CAPABILITY_REQUIRED')
        self.config['capabilities']=[cap for cap in host.capabilities if cap in allowed]
        resources=CoreResourceAdmission(spec,private_roots=private,executables=host.command_executables)
        resources.configure_autonomy(policy)
        if coding_check is not None:
            coding_check = resources.coding_check_recipe(coding_check)
            if isolation is None or coding_check['timeout_s'] > isolation['max_timeout_s']:
                raise AuthorityRefused('CHILD_CHECK_ISOLATION_REQUIRED')
        declared={check.check_id:check for check in spec.verification_plan if check.applicable}
        if set(declared)!=set(checks):
            raise AuthorityRefused('AUTONOMY_CHECK_REGISTRY_MISMATCH')
        if policy['acceptance_contract']=='declared_checks_v1' and not any(
                c.evidence_method=='run_tests' for c in spec.success_conditions):
            raise AuthorityRefused('AUTONOMY_CHECK_CRITERION_REQUIRED')
        supply=None
        if mode=='full_auto' or checks or coding_check is not None:
            supply=validate_autonomy_supply(isolation,host.autonomy_supply_manifest,resources.root)
        for check_id,recipe in checks.items():
            recipe['executable']=validate_autonomous_check(declared[check_id],recipe,resources,isolation)
            recipe['oracle_snapshot']=workspace_check_snapshot(resources,recipe['oracle_paths'])
            workspace_check_snapshot(resources,recipe['input_paths'],permit_missing=True)
        return dict(policy,profile_hash=profile.binding_hash,isolation_policy=isolation,
                    supply_manifest_digest=supply)

    def close(self):
        peer=getattr(self,'legacy',None)
        if peer is not None:
            for run in peer.runs.values():
                run.store.close()
            peer.runs.clear()
        if self._lock is not None:
            self._lock.seek(0)
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(self._lock.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(self._lock.fileno(),fcntl.LOCK_UN)
            self._lock.close()
            self._lock=None

    def dispatch(self,operation,payload,authority_epoch):
        if self.autonomy is not None:
            blocked = ((operation in MCP_WIRE_MODELS and (self.autonomy['mode']=='plan' or self.mcp is None))
                or operation.startswith(('host_job_','host_prepare_repair_','host_issue_repair_'))
                or operation in ('activate_verification_phase',
                                 'host_validate_verification_dispatch','read_original_demand'))
            plan = self.autonomy['mode']=='plan' and operation in (
                'host_admit_isolated_check','host_submit_process_result','request_verification',
                'submit_checked_evidence')
            if blocked or plan:
                raise AuthorityRefused('AUTONOMY_OPERATION_REFUSED')
        if threading.get_ident()!=self._owner_thread:raise AuthorityRefused('CORE_OWNER_THREAD_REQUIRED')
        with self._execution_mutex:return self._serialized_dispatch(operation,payload,authority_epoch)

    def _serialized_dispatch(self,operation,payload,authority_epoch):
        if operation=='read_native_check_feedback_v1':
            return self._dispatch(operation,payload,authority_epoch)
        # G01 C2 Task 5 fix: a distinct READ-ONLY receipt query. It returns only
        # an existing SETTLED_KNOWN receipt; it never seeds, reserves, issues,
        # settles, seals, attaches a legacy run, or writes a row. It is not in
        # MODELS/RESPONSES, so SCHEMA_DIGEST stays unchanged.
        if operation=='read_repair_diagnostic_receipt_v1':
            from .native_repair_diagnostics import RepairDiagnosticPreparedV1,RepairDiagnosticReceiptReadV1
            data=RepairDiagnosticReceiptReadV1.model_validate(payload).model_dump()
            candidate=data['host_capability'];capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not candidate.isascii() \
                    or not secrets.compare_digest(capability,candidate):
                raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            run_id=data['run_id'];holder=data['holder'];epoch=data['owner_epoch']
            bound_task=self.store.check_run(run_id,holder,epoch,authority_epoch)
            if bound_task['task_id']!=self.spec.task_id:raise AuthorityRefused('HOST_BINDING_MISMATCH')
            result=self.repair_diagnostics.receipt_only(run_id,holder,epoch,data,
                authority_epoch=authority_epoch,migration=self.migration)
            return RepairDiagnosticPreparedV1.model_validate(result).model_dump(mode='json')
        if operation=='host_migration':
            data=HostMigration.model_validate(payload).model_dump()
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            if data.pop('task_id')!=self.spec.task_id or data.pop('holder')!=self.config['holder']:raise AuthorityRefused('HOST_BINDING_MISMATCH')
            self.store.verify_owner(self.spec.task_id,self.config['holder'],data.pop('owner_epoch'))
            if authority_epoch!=self.config['authority_revision']:raise AuthorityRefused('AUTHORITY_STALE')
            if self.migration is None:raise AuthorityRefused('ENTRY_NOT_QUALIFIED')
            return self.migration.transition(data)
        # G01 C2 Task 2: the durable prepare operation. Registered on the dispatch
        # surface with its own strict Task-1 DTOs; the MODELS/RESPONSES export and
        # the Runtime pin regenerate together with the issue slice (Design 4).
        if operation=='host_prepare_repair_diagnostic_v1':
            from .native_repair_diagnostics import RepairDiagnosticPreparedV1,RepairDiagnosticPrepareV1
            data=RepairDiagnosticPrepareV1.model_validate(payload).model_dump()
            candidate=data['host_capability'];capability=self.config['approval_capability']
            if capability is None or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            def run_prepare():
                run_id=data['run_id'];holder=data['holder'];epoch=data['owner_epoch']
                bound_task=self.store.check_run(run_id,holder,epoch,authority_epoch)
                if bound_task['task_id']!=self.spec.task_id:raise AuthorityRefused('HOST_BINDING_MISMATCH')
                if run_id not in self.legacy.runs:
                    key=run_id[len(self.spec.task_id)+1:]
                    self.legacy.dispatch('open_run',dict(spec_ref=self.config['spec_ref'],idempotency_key=key),authority_epoch)
                # prepare is a write operation: the original migration and
                # new-execution controls, never the C1 read-only early path.
                self.acceptance.obligations.require_ready(run_id,holder,epoch)
                result=self.repair_diagnostics.prepare(run_id,holder,epoch,data,authority_epoch=authority_epoch)
                return RepairDiagnosticPreparedV1.model_validate(result).model_dump(mode='json')
            if self.migration is None:return run_prepare()
            # Design 4: prepare is a write operation under the ORIGINAL
            # new-execution halt gates (WORKSPACE_DISPATCH_HALTED / RUN_RETIRED),
            # so it borrows the reserve_budget guard operation.
            with self.migration.guard('reserve_budget',data.get('run_id')):return run_prepare()
        if operation=='host_issue_repair_diagnostic_v1':
            from .native_repair_diagnostics import RepairDiagnosticIssueV1,RepairDiagnosticIssuedV1
            data=RepairDiagnosticIssueV1.model_validate(payload).model_dump()
            candidate=data['host_capability'];capability=self.config['approval_capability']
            if capability is None or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            def run_issue():
                run_id=data['run_id'];holder=data['holder'];epoch=data['owner_epoch']
                bound_task=self.store.check_run(run_id,holder,epoch,authority_epoch)
                if bound_task['task_id']!=self.spec.task_id:raise AuthorityRefused('HOST_BINDING_MISMATCH')
                if run_id not in self.legacy.runs:
                    key=run_id[len(self.spec.task_id)+1:]
                    self.legacy.dispatch('open_run',dict(spec_ref=self.config['spec_ref'],idempotency_key=key),authority_epoch)
                # issue is a write operation: the original migration and
                # new-execution controls, never the C1 read-only early path.
                self.acceptance.obligations.require_ready(run_id,holder,epoch)
                result=self.repair_diagnostics.issue(run_id,holder,epoch,data,authority_epoch=authority_epoch)
                return RepairDiagnosticIssuedV1.model_validate(result).model_dump(mode='json')
            if self.migration is None:return run_issue()
            # Design 7.2: the first issue borrows the same reserve_budget halt
            # gate as prepare; it is a write operation, never a C1 RO replay.
            with self.migration.guard('reserve_budget',data.get('run_id')):return run_issue()
        if operation=='handshake':return self._dispatch(operation,payload,authority_epoch)
        if self.migration is None:
            if operation not in ('view',):raise AuthorityRefused('ENTRY_NOT_QUALIFIED')
            return self._dispatch(operation,payload,authority_epoch)
        guarded=('host_validate_verification_dispatch','activate_verification_phase')
        if self.autonomy is not None:guarded+=('host_admit_isolated_check',)
        guard_operation='authorize_action' if operation in guarded else operation
        with self.migration.guard(guard_operation,payload.get('run_id')):return self._dispatch(operation,payload,authority_epoch)

    def _dispatch(self, operation, payload, authority_epoch):
        if operation not in MODELS:
            raise AuthorityRefused('UNKNOWN_HYPERCALL')
        data = MODELS[operation].model_validate(payload).model_dump(exclude_unset=operation in MCP_WIRE_MODELS)
        if operation == 'handshake':
            return dict(protocol=PROTOCOL_VERSION,schema_digest=SCHEMA_DIGEST,operations=list(MODELS),
                        task_id=self.spec.task_id,authority_revision=self.config['authority_revision'],
                        holder=self.owner['holder'],owner_epoch=self.owner['epoch'],
                        engine_generation=self.config['engine_generation'])
        if operation=='read_native_check_feedback_v1':
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            return RepairCheckFeedbackReceiptV1.model_validate(self.repair_feedback.query(
                data['run_id'],data['holder'],data['owner_epoch'],data['evidence_id'],
                authority_epoch=authority_epoch,migration=self.migration)).model_dump(mode='json')
        if operation == 'open_run':
            if data['task_id'] != self.spec.task_id or data['holder'] != self.config['holder']:
                raise AuthorityRefused('HOST_BINDING_MISMATCH')
            self.store.verify_owner(data['task_id'],data['holder'],data['owner_epoch'])
            if type(authority_epoch) is not int or authority_epoch != self.config['authority_revision']:
                raise AuthorityRefused('AUTHORITY_STALE')
            if not data['idempotency_key'] or data['idempotency_key'].strip()!=data['idempotency_key']:
                raise AuthorityRefused('INVALID_IDENTITY')
            run_id=f"{self.spec.task_id}:{data['idempotency_key']}"
            if self.migration is not None:self.migration.register_run(run_id)
            with self.store._tx() as db:fresh_run=db.execute('SELECT 1 FROM runs WHERE run_id=?',(run_id,)).fetchone() is None
            self.store.bind_run(self.spec.task_id,run_id,data['holder'],data['owner_epoch'])
            self.repair_feedback.admit_run(run_id,data['holder'],data['owner_epoch'],fresh_run=fresh_run)
            self.acceptance.obligations.initialize(run_id,data['holder'],data['owner_epoch'],fresh_run=fresh_run)
            result=self.legacy.dispatch('open_run',dict(spec_ref=self.config['spec_ref'],
                idempotency_key=data['idempotency_key']),authority_epoch)
            if self.migration is not None:self.migration.register_owned_legacy_ledger(self.legacy._run(run_id).store.path)
            result['authority_epoch']=self.config['authority_revision']
            return dict(**result,owner_epoch=data['owner_epoch'],holder=data['holder'],
                        engine_generation=self.config['engine_generation'])
        run_id=data.pop('run_id'); holder=data.pop('holder'); epoch=data.pop('owner_epoch')
        if operation=='settle_effect' and data['tool'] in ('git_status','git_diff','job_start','job_kill'):
            raise AuthorityRefused('NAMED_LIFECYCLE_REQUIRED')
        bound_task=self.store.check_run(run_id,holder,epoch,authority_epoch,
                                       settlement=operation in ('settle_usage','settle_effect','host_submit_process_result','host_submit_git_result','host_job_terminal','host_job_control_result','host_mcp_alive','host_mcp_import_raw','host_mcp_exchange_result','host_mcp_terminal','host_mcp_recover_completion','host_mcp_revoke'))
        if bound_task['task_id'] != self.spec.task_id:
            raise AuthorityRefused('HOST_BINDING_MISMATCH')
        if operation=='host_validate_verification_dispatch':
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not candidate.isascii() or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            # Before implicit legacy attach and every mutating admission/expiry seam.
            return VerificationDispatchState.model_validate(self.acceptance.validate_verification_dispatch(run_id,holder,epoch,data)).model_dump(mode='json')
        if operation=='read_original_demand':
            return VerificationPhaseOriginal.model_validate(self.acceptance.read_original_demand(run_id,holder,epoch,data)).model_dump(mode='json')
        if operation=='activate_verification_phase':
            return VerificationPhaseActivated.model_validate(self.acceptance.activate_verification_phase(run_id,holder,epoch,data)).model_dump(mode='json')
        if operation in MCP_WIRE_MODELS:
            if self.mcp is None:raise AuthorityRefused('MCP_NOT_CONFIGURED')
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            if operation in {'host_mcp_plan','host_mcp_claim_dispatch','host_mcp_started','host_mcp_exchange_plan','host_mcp_claim_exchange','host_mcp_control'}:self.acceptance.obligations.require_ready(run_id,holder,epoch)
            method=getattr(self.mcp,operation.removeprefix('host_mcp_'))
            result=method(run_id,holder,epoch,data)
            return MCP_RESPONSE_MODELS[operation].model_validate(result).model_dump(mode='json')
        new_execution={'reserve_budget','dispatch_started','authorize_action','resume_approval','host_prepare_invocation','allocate_child_budget','host_git_plan','host_git_select_paths','host_job_started','host_job_alive'}
        if operation in new_execution:self.acceptance.obligations.require_ready(run_id,holder,epoch)
        lifecycle={'host_git_plan':self.git.plan,'host_git_select_paths':self.git.select,'host_submit_git_result':self.git.submit,'host_job_started':self.jobs.started,'host_job_alive':self.jobs.alive,'host_job_terminal':self.jobs.terminal,'host_job_control_result':self.jobs.control_result}
        if operation in lifecycle:
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            if operation=='host_git_plan':self._validate_action(dict(data,effect_class='PURE_READ'))
            return lifecycle[operation](run_id,holder,epoch,data)
        if run_id not in self.legacy.runs:
            # Explicit attach after peer restart; no replacement generation or spec source.
            key=run_id[len(self.spec.task_id)+1:]
            self.legacy.dispatch('open_run',dict(spec_ref=self.config['spec_ref'],idempotency_key=key),authority_epoch)
        if operation=='propose_finish':self.store.ready_to_finish(run_id,holder,epoch)
        if operation in ('host_register_artifact','host_decide_human_review','request_human_review','list_human_reviews','request_verification','submit_checked_evidence','acceptance_status','propose_finish'):
            admitted=json.loads(bound_task['authority'])
            if admitted.get('schema_version')!=3 or 'admission_id' not in admitted:raise AuthorityRefused('READMIT_REQUIRED')
            if self.config['artifact_root'] is None:raise AuthorityRefused('ARTIFACT_ROOT_REQUIRED')
        if operation in ('host_register_artifact','host_decide_human_review','host_submit_process_result'):
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not candidate.isascii() or not secrets.compare_digest(capability,candidate):
                raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            service=self.processes.submit if operation=='host_submit_process_result' else (self.acceptance.register if operation=='host_register_artifact' else self.acceptance.decide)
            return service(run_id,holder,epoch,data)
        if operation=='acceptance_status':return self.acceptance.status(run_id,holder,epoch)
        if operation=='request_human_review':return self.acceptance.review(run_id,holder,epoch,data)
        if operation=='list_human_reviews':return self.acceptance.list_reviews(run_id,holder,epoch)
        if operation=='host_submit_process_result':return self.processes.submit(run_id,holder,epoch,data)
        if operation=='host_admit_isolated_check':
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not candidate.isascii() or not secrets.compare_digest(capability,candidate):
                raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            return IsolatedCheckAdmissionReceipt.model_validate(
                self.isolation.admit(run_id,holder,epoch,data)).model_dump(mode='json')
        if operation=='request_verification':return self.acceptance.demands(run_id,holder,epoch,data)
        if operation=='submit_checked_evidence':return self.acceptance.evidence(run_id,holder,epoch,data)
        if operation=='reserve_budget':
            if self.autonomy is not None:
                if data['action_class']=='sdk_callback':
                    raise AuthorityRefused('AUTONOMY_OPERATION_REFUSED')
                if data['parent_reservation_id'] is not None or data['child_session_id'] is not None:
                    self._coding_policy()
                    if not data['parent_reservation_id'] or not data['child_session_id']:
                        raise AuthorityRefused('CHILD_COHORT_BINDING_REQUIRED')
                    self.store.require_coding_child(run_id,holder,epoch,data['parent_reservation_id'],data['child_session_id'])
            return self.store.reserve(run_id=run_id,holder=holder,epoch=epoch,**data)
        if operation=='dispatch_started':
            with self.store._tx() as db:
                row=self.store._bound_reservation(db,data['reservation_id'],run_id)
                if json.loads(row['content'])['action_class'] in ('tool_call','sdk_callback'):
                    raise AuthorityRefused('ACTION_AUTHORIZATION_REQUIRED')
            return self.store.dispatch_started(data['reservation_id'],run_id,holder,epoch)
        if operation=='settle_usage':
            reservation_id=data.pop('reservation_id')
            isolated_release=self.isolation.check_usage(run_id,holder,epoch,reservation_id,data)
            if isolated_release is not None:return isolated_release
            c2_invocation=self.repair_diagnostics.c2_invocation(run_id,reservation_id)
            if c2_invocation is not None:
                # Design 7.3.2: the C2 gate BEFORE the original completion fence;
                # a started page is never released through usage.
                self.repair_diagnostics.validate_usage(run_id,holder,epoch,c2_invocation,data)
            if data['outcome_certainty']=='known':
                with self.store._tx() as db:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='native_mcp_bindings'").fetchone():NativeMcpService.known_usage(db,run_id,reservation_id)
                from .completion_finality import known_usage
                with self.store._tx() as db:known_usage(db,run_id,reservation_id)
            floor=max(self.acceptance.output_floor(run_id,reservation_id),self.processes.output_floor(run_id,reservation_id),self.git.output_floor(run_id,reservation_id),self.jobs.output_floor(run_id,reservation_id),self.repair_diagnostics.output_floor(run_id,reservation_id))
            if data['actual'] is not None:
                data['actual']['output_bytes']=max(data['actual']['output_bytes'],floor)
                if self.mcp is not None:
                    for dimension,lower in self.mcp.usage_floor(run_id,reservation_id).items():data['actual'][dimension]=max(data['actual'][dimension],lower)
            result=self.store.settle(reservation_id,run_id,holder,epoch,**data)
            if floor:result['usage_source']['output_bytes']='runtime_report_with_core_checked_artifact_floor'
            if c2_invocation is not None:
                if result['outcome_certainty']=='known':
                    # Design 7.3.3: after the original settle, a NEW short
                    # transaction verifies the persistent facts and seals the
                    # unique receipt from the original settlement.
                    self.repair_diagnostics.seal(run_id,holder,epoch,c2_invocation,authority_epoch=authority_epoch)
                else:
                    # Design 7.3.2: unknown keeps the original reservation and
                    # flips the C2 row to UNKNOWN.
                    self.repair_diagnostics.note_unknown_usage(run_id,c2_invocation)
            return result
        if operation=='allocate_child_budget':
            parent=data.pop('reservation_id')
            if self.autonomy is not None:
                self._coding_policy()
                return self.store.allocate_coding_child(parent,run_id,holder,epoch,**data)
            return self.store.allocate_child(parent,run_id,holder,epoch,**data)
        if operation=='close_child_budget':
            return self.store.close_child(data['child_session_id'],run_id,holder,epoch)
        if operation=='close_parent_budget':
            return self.store.close_parent(data['reservation_id'],run_id,holder,epoch)
        if operation=='control_execution_owner':
            op=data['op']; task_id=self.spec.task_id
            if op=='verify': return self.store.verify_owner(task_id,holder,epoch)
            if op in ('quiesce','rollback_quiesce'):
                return self.store.quiesce(task_id,holder,epoch,rollback=op=='rollback_quiesce')
            if op=='drain': return self.store.mark_drained(task_id,holder,epoch)
            return self.store.accept_native(task_id,holder,epoch)
        if operation=='list_approvals':
            return dict(approvals=self._native_approval_records(run_id,holder,epoch))
        if operation=='host_prepare_invocation':
            candidate=data.pop('host_capability');capability=self.config['approval_capability']
            if capability is None or len(candidate)!=64 or not secrets.compare_digest(capability,candidate):raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            descriptor=self._validate_action(data)
            self._autonomy_action_gate(data)
            from .host_restrictions import validate_binding
            validate_binding(self.store,run_id,data)
            try:admission=self._derive_admission(run_id,holder,epoch,data,descriptor)
            except AuthorityRefused as refused:
                if refused.code in ('APPROVAL_STALE','STALE_NO_DISPATCH_PROOF_REQUIRED'):raise
                content={k:data[k] for k in ('invocation_id','action','actual_args','args_digest','binding_digest','effect_class')}
                self.store.claim_effect(data['reservation_id'],run_id,holder,epoch,content,start_dispatch=False)
                self._scope_denied(data,run_id,holder,epoch,refused.code)
                raise AuthorityRefused('HOST_PREPARATION_SCOPE_REFUSED',refused.code) from refused
            from .host_restrictions import prepare
            return prepare(self.store,run_id,holder,epoch,data,descriptor,admission)
        if operation=='host_decide_approval':
            capability=self.config['approval_capability']
            candidate=data.pop('host_capability')
            if capability is None or len(candidate)!=64 or not candidate.isascii() or not secrets.compare_digest(capability,candidate):
                raise AuthorityRefused('HOST_CHANNEL_REQUIRED')
            records=self._native_approval_records(run_id,holder,epoch)
            request=next((r for r in records if r['request_id']==data['request_id']),None)
            if request is None:raise AuthorityRefused('APPROVAL_UNKNOWN')
            if request['status']=='STALE':return request
            descriptor=self._validate_action(request)
            from .host_restrictions import validate_binding
            validate_binding(self.store,run_id,request)
            try:admission=self._derive_admission(run_id,holder,epoch,request,descriptor)
            except AuthorityRefused as refused:
                if refused.code=='APPROVAL_STALE':return next(record for record in self._native_approval_records(run_id,holder,epoch) if record['request_id']==data['request_id'])
                raise
            from .host_restrictions import restrict
            descriptor,admission=restrict(self.store,run_id,request,descriptor,admission)
            descriptor=dict(descriptor,resource_admission=admission)
            result=self.approvals.decide(data['request_id'],data['decision'],run_id,holder,epoch,descriptor,self.legacy.profile.binding_hash)
            return dict(result,stale_release=None)
        if operation=='resume_approval':
            request_id=data.pop('request_id')
            descriptor=self._validate_action(data)
            from .host_restrictions import validate_binding
            validate_binding(self.store,run_id,data)
            self._preflight_approval_descriptor(request_id,data,run_id,holder,epoch,descriptor)
            try:
                admission=self._derive_admission(run_id,holder,epoch,data,descriptor)
                from .host_restrictions import restrict
                descriptor,admission=restrict(self.store,run_id,data,descriptor,admission)
                descriptor=self.resources.record(self.store,run_id,holder,epoch,data,descriptor,admission)
            except AuthorityRefused as refused:
                if refused.code in ('APPROVAL_STALE','STALE_NO_DISPATCH_PROOF_REQUIRED'):raise
                return self._scope_denied(data,run_id,holder,epoch,refused.code)
            isolated=admission.get('isolation_required',False)
            self.approvals.consume(request_id,data,run_id,holder,epoch,descriptor,self.legacy.profile.binding_hash,
                                   defer_start=isolated)
            if isolated:self.isolation.authorize(run_id,data,admission)
            run=self.legacy._run(run_id)
            try:
                run.settlement.record_authorized_invocation(invocation_id=data['invocation_id'],tool=data['action'],
                    effect_class=data['effect_class'],args_digest=data['args_digest'],binding_digest=data['binding_digest'],decision='allow')
            except legacy.settlement_seam.SettlementRefused as exc:raise AuthorityRefused(exc.code,exc.detail) from exc
            self._bind_coding_cohort(run_id,holder,epoch,data,admission)
            return self._authorization_result(data,'allow','exact_once_core_approval',request_id)
        if operation=='authorize_action':
            descriptor=self._validate_action(data)
            from .host_restrictions import validate_binding
            validate_binding(self.store,run_id,data)
            try:self._autonomy_action_gate(data)
            except AuthorityRefused as refused:
                self.store.settle(data['reservation_id'],run_id,holder,epoch,actual=None,
                                  outcome_certainty='known',release=True)
                result=self._authorization_result(data,'denied',refused.code,None)
                result['scope_refusal']=dict(code=refused.code,reservation_id=data['reservation_id'],released=True)
                return result
            capability=legacy.capability_for_effect_class(data['effect_class'])
            decision=legacy.core_permission.evaluate(self.legacy.profile,capability,data['action'])
            outcome=str(decision.outcome)
            if outcome.lower()=='prompt':
                from .exact_approval import validate_actual_args
                validate_actual_args(data['actual_args'],data['args_digest'])
            content={k:v for k,v in data.items() if k!='reservation_id'}
            try:admission=self._derive_admission(run_id,holder,epoch,data,descriptor)
            except AuthorityRefused as refused:
                if refused.code in ('APPROVAL_STALE','STALE_NO_DISPATCH_PROOF_REQUIRED'):raise
                self.store.claim_effect(data['reservation_id'],run_id,holder,epoch,content,start_dispatch=False)
                return self._scope_denied(data,run_id,holder,epoch,refused.code)
            from .host_restrictions import restrict
            descriptor,admission=restrict(self.store,run_id,data,descriptor,admission)
            self.store.claim_effect(data['reservation_id'],run_id,holder,epoch,content,start_dispatch=False)
            descriptor=self.resources.record(self.store,run_id,holder,epoch,data,descriptor,admission)
            if self.autonomy is not None:
                outcome,reason=self._autonomy_permission(data['action'],capability,admission)
                if admission['requires_exact_approval'] and outcome=='allow':outcome='prompt'
                if outcome=='prompt':
                    request=self.approvals.request(run_id,holder,epoch,data,descriptor,
                        self.legacy.profile.binding_hash,self.config['approval_ttl_seconds'])
                    return self._authorization_result(data,'prompt',reason,request['request_id'])
                if outcome!='allow':
                    self.store.denied_effect(data['invocation_id'],run_id,holder,epoch)
                    return self._authorization_result(data,outcome,reason,None)
                if admission.get('isolation_required'):
                    self.isolation.authorize(run_id,data,admission)
                else:
                    self.store.start_effect(data['invocation_id'],run_id,holder,epoch)
                try:
                    self.legacy._run(run_id).settlement.record_authorized_invocation(
                        invocation_id=data['invocation_id'],tool=data['action'],effect_class=data['effect_class'],
                        args_digest=data['args_digest'],binding_digest=data['binding_digest'],decision='allow')
                except legacy.settlement_seam.SettlementRefused as exc:
                    raise AuthorityRefused(exc.code,exc.detail) from exc
                self._bind_coding_cohort(run_id,holder,epoch,data,admission)
                return self._authorization_result(data,'allow',reason,None)
            if admission['requires_exact_approval'] and outcome.lower()=='allow':outcome='prompt'
            if outcome.lower()=='prompt':
                request=self.approvals.request(run_id,holder,epoch,data,descriptor,self.legacy.profile.binding_hash,self.config['approval_ttl_seconds'])
                return self._authorization_result(data,'prompt','risky_operation_requires_exact_approval' if admission['requires_exact_approval'] else decision.reason,request['request_id'])
            if outcome.lower()=='allow':self.store.start_effect(data['invocation_id'],run_id,holder,epoch)
            result=self._legacy_dispatch('authorize_action',{k:data[k] for k in ('invocation_id','action','args_digest','binding_digest','effect_class')},run_id)
            if outcome.lower()!='allow':self.store.denied_effect(data['invocation_id'],run_id,holder,epoch)
            result['approval_request_id']=None
            result['scope_refusal']=None
            return result
        if operation=='settle_effect':
            with self.store._tx() as db:
                if NativeMcpService.is_named(db,run_id,data['invocation_id']):raise AuthorityRefused('MCP_NAMED_COMPLETION_REQUIRED')
                if self.isolation.requires_named(db,run_id,data['invocation_id']):
                    raise AuthorityRefused('ISOLATION_NAMED_COMPLETION_REQUIRED')
            read_result=data.pop('read_result')
            self.store.validate_effect(run_id,holder,epoch,data)
            advisory = data['tool']=='run_tests' and self._is_coding_check(run_id,data['invocation_id'])
            if advisory and (read_result is not None or data['affected_paths']
                    or data['outcome'] not in ('SUCCEEDED','FAILED','OUTCOME_UNKNOWN')):
                raise AuthorityRefused('CHILD_CHECK_SETTLEMENT_REFUSED')
            # Design 7.3.1: the C2 validate_report gate runs BEFORE generic_prior
            # and the original read-result prevalidation; other tools pass through.
            self.repair_diagnostics.validate_report(run_id,holder,epoch,data,read_result)
            with self.store._tx() as db:
                from .completion_finality import generic_prior
                prior=generic_prior(db,run_id,dict(data,read_result=read_result))
            if prior is not None:return prior
            self._prevalidate_settlement(data,read_result,run_id,holder=holder,epoch=epoch,advisory=advisory)
            with self.store._tx() as db:
                from .completion_finality import generic_begin
                prior,completion_nonce=generic_begin(db,run_id,dict(data,read_result=read_result))
            if prior is not None:return prior
            if advisory:
                result=self._settle_read_result(data,None,run_id,holder,epoch,advisory=True)
                from .completion_finality import generic_record
                with self.store._tx() as db:
                    generic_record(db,run_id,dict(data,read_result=None),result,completion_nonce)
                return result
            if read_result is not None:
                result=self._settle_read_result(data,read_result,run_id,holder,epoch)
                # 0.5 denotes durable dedup capability, not the frozen 0.4 replay bit.
                result=dict(result,idempotent=True)
                from .completion_finality import generic_record
                with self.store._tx() as db:
                    generic_record(db,run_id,dict(data,read_result=read_result),result,completion_nonce)
                    self.acceptance.obligations.record_mutation(db,run_id,data['invocation_id'])
                # Design 7.3.1: OUTCOME_UNKNOWN/incomplete reports record UNKNOWN
                # on the C2 row; never a known seal.
                self.repair_diagnostics.note_effect_result(run_id,data['invocation_id'],result)
                return result
            if self.autonomy is not None or self.approvals.consumed_for(run_id,data):
                seam=self._effect_seam(self.legacy._run(run_id),data)
                try:result=seam.settle(legacy.settlement_seam.SettledEffect.model_validate(data),authority_epoch=self.config['authority_revision']).model_dump()
                except legacy.settlement_seam.SettlementRefused as exc:raise AuthorityRefused(exc.code,exc.detail) from exc
            else:result=self._legacy_dispatch(operation,data,run_id)
            result=dict(result,idempotent=True)
            from .completion_finality import generic_record
            with self.store._tx() as db:
                generic_record(db,run_id,dict(data,read_result=read_result),result,completion_nonce)
                staged = db.execute(
                    'SELECT 1 FROM effect_bindings e JOIN reservations r ON r.reservation_id=e.reservation_id '
                    'JOIN coding_members m ON m.child_id=r.child_id WHERE e.invocation_id=? AND e.run_id=?',
                    (data['invocation_id'],run_id),
                ).fetchone()
                if not staged:
                    self.acceptance.obligations.record_mutation(db,run_id,data['invocation_id'])
            return result
        if operation=='propose_finish':
            self.store.ready_to_finish(run_id,holder,epoch)
            self.acceptance.spec=self.spec
            return self.acceptance.finish(run_id,holder,epoch,data['criterion_evidence_refs'])
        if operation=='view':
            if data['what']=='budget': return self.store.view(self.spec.task_id)
            if data['what'].startswith('coding_batch:'):
                self._coding_policy()
                return self.store.coding_batch(run_id,holder,epoch,data['what'].removeprefix('coding_batch:'))
            return self._legacy_dispatch(operation,data,run_id)
        raise AuthorityRefused('UNKNOWN_HYPERCALL')

    def _preflight_approval_descriptor(self,request_id,action,run,holder,epoch,descriptor):
        """Read-only generic approval fence before resource denial can release usage."""
        with self.store._tx() as db:
            from .completion_finality import exists
            prepared=(db.execute('SELECT 1 FROM native_host_restrictions WHERE invocation_id=? AND run_id=?',
                                 (action['invocation_id'],run)).fetchone()
                      if exists(db,'native_host_restrictions') else None)
            # Both PENDING and ALLOWED native preparations retain the existing
            # terminal STALE overlay and strict Core no-dispatch proof.
            if prepared:return
            row=self.approvals._bound_request(db,request_id,run,holder,epoch,
                                              profile_hash=self.legacy.profile.binding_hash)
            if row['action']!=_json(action):raise AuthorityRefused('APPROVAL_BINDING_CHANGED')
            # Allowed expiry remains owned by consume/expire_due, including its
            # original proven no-dispatch closure; preflight writes nothing.
            if row['status']!='ALLOWED':self.approvals._check_status(row,require_allowed=True)
            bound=json.loads(row['binding']);snapshot=bound['descriptor_snapshot']
            if hashlib.sha256(_json(snapshot).encode()).hexdigest()!=bound['descriptor_identity']:
                raise AuthorityRefused('APPROVAL_BINDING_CHANGED')
            base={key:value for key,value in snapshot.items()
                  if key not in ('resource_admission','host_restriction')}
            if base!=descriptor:raise AuthorityRefused('APPROVAL_DESCRIPTOR_CHANGED')

    def _native_approval_records(self,run,holder,epoch):
        from .stale_preparations import overlay
        return overlay(self.store,run,self.approvals.list_for(run,holder,epoch))

    def _coding_policy(self):
        if (self.autonomy is None or self.autonomy['mode'] not in ('auto_edit','full_auto')
                or not self.autonomy['allowed_write_paths'] or not self.config['artifact_root']
                or not self.config.get('autonomy_confirmation_digest')):
            raise AuthorityRefused('AUTONOMY_OPERATION_REFUSED')
        descriptor = self.config['tool_descriptors'].get('delegate_coding_batch')
        policy = descriptor.get('coding_policy') if isinstance(descriptor, dict) else None
        if (not isinstance(policy, dict) or set(policy) != {'version','child_bounds','parent_floor'}
                or type(policy['version']) is not int or policy['version'] != 1
                or self.config['tool_effects'].get('delegate_coding_batch') != 'PURE_READ'):
            raise AuthorityRefused('AUTONOMY_OPERATION_REFUSED')
        from .durable_authority import _bounds
        return _bounds(policy['child_bounds']), _bounds(policy['parent_floor'])

    def _bind_coding_cohort(self,run,holder,epoch,data,admission):
        if 'coding_batch' in admission:
            self.store.bind_coding_batch(run,holder,epoch,data['invocation_id'],admission['coding_batch'])

    def _is_coding_check(self, run, invocation_id):
        with self.store._tx() as db:
            row = db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',
                             (invocation_id,run)).fetchone()
            return bool(row and json.loads(row[0])['admission'].get('coding_advisory_check'))

    def _autonomy_action_gate(self,data):
        if data['action']=='delegate_coding_batch':
            self._coding_policy()
            if data['effect_class']!='PURE_READ':
                raise AuthorityRefused('TOOL_EFFECT_MISMATCH')
            return
        if self.autonomy is None:
            return
        action=data['action'];effect=data['effect_class']
        if (action=='run_tests' and effect=='NON_IDEMPOTENT_COMMAND'
                and isinstance(data['actual_args'],dict) and 'coding_child_check' in data['actual_args']):
            self._coding_policy()
            return
        if (effect=='PURE_READ' and action in ('read_file','list_files','list_directory',
                'list_tree','search','search_files','git_status','git_diff','skill','read_artifact')
                or effect=='PURE_READ' and action=='propose_scope' and self.autonomy['mode']=='plan'):
            return
        if self.autonomy['mode']!='plan':
            hook = (self.config['tool_descriptors'].get(action) or {}).get('process_contract') or {}
            if (effect == 'NON_IDEMPOTENT_COMMAND' and hook.get('profile') == 'advisory_v1'
                    and self.autonomy.get('isolation_policy')):
                return
            if self.mcp is not None and action in self.mcp.named_actions:
                descriptor=self._tool_descriptor(action,effect)
                if not self.mcp.handles(action,descriptor):
                    raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
                return
            if (effect=='RECONCILABLE_WRITE' and self.autonomy['allowed_write_paths']
                    and action in ('apply_patch','delete_path','move_path')):
                return
            if (effect in ('IDEMPOTENT_COMMAND','NON_IDEMPOTENT_COMMAND') and action=='run_tests'
                    and self.autonomy['check_input_paths']):
                return
        raise AuthorityRefused('AUTONOMY_ACTION_REFUSED')

    def _autonomy_permission(self,action,capability,admission):
        resources=[action]
        resources.extend(fact['physical_path'] for fact in admission['resources'] if 'physical_path' in fact)
        plan=admission.get('process_plan')
        if plan is not None:
            program=plan['execution_argv'][0]
            resources.extend((program,plan['execution_cwd'],'command/'+Path(program).name.casefold()))
        isolated=admission.get('isolation_required',False) or admission.get('coding_advisory_check',False)
        if isolated:
            interpreter=self.autonomy['isolation_policy']['interpreter_path']
            resources.extend((interpreter,'command/pytest','command/'+Path(interpreter).name.casefold(),
                              'command/'+Path(interpreter).stem.casefold()))
        permission=legacy.core_permission
        decisions=[permission.evaluate(self.legacy.profile,capability,resource) for resource in resources]
        explicit={str(decision.outcome).lower() for decision in decisions if decision.matched_rule_id is not None}
        if 'forbidden' in explicit:return 'forbidden','autonomy_profile_forbidden'
        if (plan or {}).get('profile') == 'advisory_v1' and ('prompt' in explicit or 'allow' not in explicit):
            return 'forbidden','advisory_hook_profile_required'
        if 'prompt' in explicit:return 'prompt','autonomy_profile_requires_exact_approval'
        if admission['requires_exact_approval']:return 'prompt','risky_operation_requires_exact_approval'
        if isolated:return 'allow','core_autonomy_declared_check'
        if 'allow' in explicit:return 'allow','core_autonomy_scoped_action'
        return str(decisions[0].outcome).lower(),decisions[0].reason

    def _derive_admission(self,run,holder,epoch,data,descriptor):
        from .stale_preparations import release_if_changed
        self._autonomy_action_gate(data)
        try:
            child = (self.store.coding_child_for_reservation(run,holder,epoch,data['reservation_id'])
                     if self.autonomy is not None else None)
            coding_check = data['action']=='run_tests' and isinstance(data['actual_args'],dict) and 'coding_child_check' in data['actual_args']
            phase_fields = {} if coding_check else self.acceptance.phase_prepare(run,holder,epoch,data,descriptor)
            if coding_check:
                if child is None or child.get('check') is None:
                    raise AuthorityRefused('CHILD_CHECK_BINDING_REQUIRED')
                recipe=self.resources.coding_check_recipe(child['check'])
                if (data['effect_class']!='NON_IDEMPOTENT_COMMAND'
                        or data['actual_args']!={'coding_child_check': {'recipe_sha256': recipe['sha256']}}
                        or not self.autonomy['isolation_policy']):
                    raise AuthorityRefused('CHILD_CHECK_BINDING_REQUIRED')
                with self.store._tx() as db:
                    res = self.store._bound_reservation(db,data['reservation_id'],run)
                    if json.loads(res['bounds'])['wall_seconds'] < recipe['timeout_s']:
                        raise AuthorityRefused('CHILD_CHECK_BUDGET_REQUIRED')
                    previous = db.execute(
                        'SELECT 1 FROM effect_bindings e JOIN reservations r ON r.reservation_id=e.reservation_id '
                        'WHERE r.child_id=? AND e.invocation_id!=? '
                        'AND json_extract(e.content,\'$.actual_args.coding_child_check.recipe_sha256\') IS NOT NULL',
                        (child['child_id'],data['invocation_id']),
                    ).fetchone()
                    if previous:
                        raise AuthorityRefused('CHILD_CHECK_ALREADY_ISSUED')
                self.resources.coding_stage(child,self.config['artifact_root'])
                admission=dict(resources=[],requires_exact_approval=False,process_plan=None,coding_advisory_check=True)
            elif child is not None:
                admission = self.resources.derive_coding_child(
                    data['action'],data['actual_args'],descriptor,child,self.config['artifact_root'])
            elif data['action']=='delegate_coding_batch':
                args=data['actual_args']
                if type(args) is not dict or set(args) != {'children'}:
                    raise AuthorityRefused('CHILD_BATCH_INVALID')
                bounds, floor = self._coding_policy()
                slices = self.resources.coding_batch(args['children'])
                fork_seq = self.store.check_coding_budget_and_scope(
                    run,holder,epoch,data['invocation_id'],slices,bounds,floor)
                check = self.config['tool_descriptors']['delegate_coding_batch'].get('coding_check')
                if check is not None:
                    check = self.resources.coding_check_recipe(check)
                    if bounds['tool_calls'] < 2 or bounds['wall_seconds'] < check['timeout_s']:
                        raise AuthorityRefused('CHILD_CHECK_BUDGET_REQUIRED')
                admission = dict(resources=[], requires_exact_approval=False, process_plan=None,
                                 coding_batch=dict(fork_seq=fork_seq,slices=slices,bounds=bounds,check=check))
            elif (data['action']=='apply_patch' and type(data['actual_args']) is dict
                    and 'coding_merge' in data['actual_args']):
                self._coding_policy()
                args=data['actual_args']
                identity=args['coding_merge']
                if (type(identity) is not dict or set(identity) != {'batch_id','child_id'}
                        or any(type(value) is not str for value in identity.values())):
                    raise AuthorityRefused('CHILD_MERGE_SCOPE_CHANGED')
                member, issuer=self.store.coding_merge_member(run,holder,epoch,**identity)
                admission=self.resources.derive_coding_merge(args,descriptor,member,self.config['artifact_root'])
                self.store.check_coding_conflicts(run,holder,epoch,data['invocation_id'],
                    [fact['path'] for fact in admission['resources']],batch_issuer=issuer)
            elif self.mcp is not None and data['action'] in self.mcp.named_actions:
                action={key:data[key] for key in McpAction.model_fields}
                admission=self.mcp.admission(run,holder,epoch,action,descriptor)
            elif data['action']=='read_artifact':
                if data['effect_class']!='PURE_READ':raise AuthorityRefused('ARTIFACT_READ_DESCRIPTOR_REQUIRED')
                admission=self.acceptance.readback_admission(run,holder,epoch,data['actual_args'])
            elif data['action']=='read_repair_diagnostic':
                # G01 C2 Task 2: the precise repair_diagnostic fact; no generic
                # CoreResourceAdmission fallback into a plugin process.
                if data['effect_class']!='PURE_READ':raise AuthorityRefused('REPAIR_DIAGNOSTIC_DESCRIPTOR_REQUIRED')
                admission=self.repair_diagnostics.admission(run,holder,epoch,data,descriptor)
            elif data['action'] in ('git_status','git_diff'):
                if data['effect_class']!='PURE_READ':raise AuthorityRefused('GIT_READ_DESCRIPTOR_REQUIRED')
                admission=self.git.admission(run,data)
            elif data['action'] in ('job_list','job_output','job_kill'):
                expected='NON_IDEMPOTENT_COMMAND' if data['action']=='job_kill' else 'PURE_READ'
                if data['effect_class']!=expected:raise AuthorityRefused('JOB_CONTROL_DESCRIPTOR_REQUIRED')
                self.jobs.control(run,data['action'],data['actual_args'])
                admission=dict(resources=[],requires_exact_approval=data['action']=='job_kill',process_plan=None)
            else:
                check,demand_id=self.acceptance.bound_check(run,holder,epoch,data['invocation_id'],data['actual_args']) if data['action']=='run_tests' else (None,None)
                if self.autonomy is not None and data['action']=='run_tests':
                    if demand_id is None or check is None or check.check_id not in self.autonomy['check_input_paths']:
                        raise AuthorityRefused('AUTONOMY_CHECK_DEMAND_REQUIRED')
                    self.isolation.validate_registered_executable(check)
                admission=self.resources.derive(data['action'],data['actual_args'],descriptor,verification_check=check)
                if (admission.get('process_plan') or {}).get('profile') == 'advisory_v1':
                    policy = self.autonomy.get('isolation_policy') if self.autonomy else None
                    plan = admission['process_plan']
                    if (child is not None or not policy
                            or str(Path(policy['interpreter_path']).resolve()) != plan['execution_argv'][0]
                            or hashlib.sha256(Path(plan['execution_argv'][0]).read_bytes()).hexdigest() != policy['interpreter_sha256']):
                        raise AuthorityRefused('ADVISORY_HOOK_ISOLATION_REQUIRED')
                    with self.store._tx() as db:
                        reservation = self.store._bound_reservation(db, data['reservation_id'], run)
                        bounds = json.loads(reservation['bounds'])
                        if (bounds['tool_calls'] != 1 or bounds['wall_seconds'] != 8 or bounds['output_bytes'] != 4096
                                or bounds['requests'] or bounds['tokens']):
                            raise AuthorityRefused('ADVISORY_HOOK_BUDGET_REQUIRED')
                        point = data['actual_args']['point']
                        exists = db.execute("SELECT 1 FROM sqlite_master WHERE name='resource_intents'").fetchone()
                        count = db.execute(
                            "SELECT count(*) FROM resource_intents WHERE run_id=? AND invocation_id!=? "
                            "AND json_extract(payload,'$.admission.process_plan.profile')='advisory_v1' "
                            "AND json_extract(payload,'$.action.actual_args.point')=?",
                            (run, data['invocation_id'], point)).fetchone()[0] if exists else 0
                        if count >= (1 if point == 'session' else 4):
                            raise AuthorityRefused('ADVISORY_HOOK_LIMIT')
                if self.autonomy is not None and data['action'] in ('apply_patch','delete_path','move_path'):
                    self.store.check_coding_conflicts(run,holder,epoch,data['invocation_id'],
                        [fact['path'] for fact in admission['resources'] if fact['mode']=='write'])
                if demand_id is not None:admission['verification_demand_id']=demand_id
                if self.autonomy is not None and data['action']=='run_tests':
                    admission.update(isolation_required=True,requires_exact_approval=False)
                if data['action']=='job_start':
                    if data['effect_class']!='NON_IDEMPOTENT_COMMAND':raise AuthorityRefused('JOB_DESCRIPTOR_REQUIRED')
                    with self.store._tx() as db:
                        budget=self.store._bound_reservation(db,data['reservation_id'],run)
                        bounds=json.loads(budget['bounds'])
                        contract=self.config['job_contract']
                        if bounds['wall_seconds']<contract['max_lifetime_s'] or bounds['output_bytes']<contract['max_output_bytes']:raise AuthorityRefused('JOB_BUDGET_REQUIRED')
        except AuthorityRefused:
            release_if_changed(self.store,run,holder,epoch,data,descriptor,None)
            raise
        admission.update(phase_fields)
        release_if_changed(self.store,run,holder,epoch,data,descriptor,admission)
        return admission

    def _tool_descriptor(self,tool,effect_class):
        from dataclasses import asdict
        from .tools import ToolRuntime
        from .settlement import classify_effect,EffectClass
        if tool=='read_repair_diagnostic':
            # G01 C2 Task 2: Core declares exactly registered_repair_diagnostic_v1 /
            # PURE_READ for this one tool; no generic tool definition is consulted.
            if effect_class!='PURE_READ':raise AuthorityRefused('REPAIR_DIAGNOSTIC_DESCRIPTOR_REQUIRED')
            return dict(tool_id=tool,effect_class='PURE_READ',
                        core_declaration=dict(kind='registered_repair_diagnostic_v1',version=1),
                        host_descriptor=None,host_effect_override=None)
        if tool=='read_artifact':
            if not self.config['artifact_readback_enabled']:raise AuthorityRefused('ARTIFACT_READBACK_DISABLED')
            if effect_class!='PURE_READ':raise AuthorityRefused('ARTIFACT_READ_DESCRIPTOR_REQUIRED')
            return dict(tool_id=tool,effect_class='PURE_READ',core_declaration=None,host_descriptor={'kind':'registered_public_output','version':1},host_effect_override=None)
        definition=ToolRuntime.declared_definition(tool)
        expected=self.config['tool_effects'].get(tool)
        if expected is None:
            if definition is None:
                if tool.startswith(('mcp_', 'mcp.', 'mcp:')):
                    raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
                raise AuthorityRefused('TOOL_EFFECT_UNREGISTERED')
            expected=classify_effect(definition.effect_class,command_idempotency=ToolRuntime.declared_idempotency(tool)).value
            if expected==EffectClass.UNKNOWN.value and definition.effect_class=='command':expected=EffectClass.NON_IDEMPOTENT_COMMAND.value
        if expected!=effect_class:raise AuthorityRefused('TOOL_EFFECT_MISMATCH')
        return dict(tool_id=tool,effect_class=expected,core_declaration=asdict(definition) if definition else None,
                    host_descriptor=self.config['tool_descriptors'].get(tool),host_effect_override=self.config['tool_effects'].get(tool))

    def _validate_action(self,data):
        from .settlement_seam import expected_binding_digest
        from .exact_approval import validate_actual_args
        descriptor=self._tool_descriptor(data['action'],data['effect_class'])
        if data['binding_digest']!=expected_binding_digest(data['action'],data['args_digest']):raise AuthorityRefused('BINDING_MISMATCH')
        if data['actual_args'] is not None:validate_actual_args(data['actual_args'],data['args_digest'])
        return descriptor

    def _authorization_result(self,data,outcome,reason,request_id):
        return dict(invocation_id=data['invocation_id'],outcome=outcome,reason=reason,
            decided_under_authority_epoch=self.config['authority_revision'],binding_digest=data['binding_digest'],
            origin=dict(source='CORE'),approval_request_id=request_id,scope_refusal=None)

    def _scope_denied(self,data,run,holder,epoch,code):
        with self.store._tx() as db:
            self.store._run(db,run,holder,epoch,settlement=True)
            effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if effect is None or effect['reservation_id']!=data['reservation_id']:raise AuthorityRefused('SCOPE_REFUSAL_BINDING_MISMATCH')
            reservation=self.store._bound_reservation(db,effect['reservation_id'],run)
            if reservation['owner_epoch']!=epoch or reservation['started'] or reservation['settlement'] or effect['settled']:raise AuthorityRefused('NO_DISPATCH_PROOF_REQUIRED')
            usage=dict(reservation_id=effect['reservation_id'],actual=dict(requests=0,tool_calls=0,tokens=0,output_bytes=0,wall_seconds=0),outcome_certainty='known',released=True,overrun=False,reason=code)
            db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(data['invocation_id'],))
            db.execute('UPDATE reservations SET settlement=? WHERE reservation_id=?',(_json(usage),effect['reservation_id']))
        result=self._authorization_result(data,'denied',code,None)
        result['scope_refusal']=dict(code=code,reservation_id=data['reservation_id'],released=True)
        return result

    def _mcp_seam(self,run_id,action,db):
        # Private Core callback under the already-owned DAS transaction. Do not
        # reopen consumed_for/_tx here: both would self-lock SQLite.
        approval=db.execute("SELECT action FROM exact_approvals WHERE run_id=? AND invocation_id=? AND status='CONSUMED'",(run_id,action['invocation_id'])).fetchone()
        if run_id not in self.legacy.runs:
            key=run_id[len(self.spec.task_id)+1:]
            self.legacy.dispatch('open_run',dict(spec_ref=self.config['spec_ref'],idempotency_key=key),self.config['authority_revision'])
        run=self.legacy._run(run_id);profile=self.legacy.profile
        if approval is not None:
            if approval['action']!=_json(action):raise AuthorityRefused('MCP_APPROVAL_BINDING_CHANGED')
            from .contracts import PermissionProfileV2,PermissionRule,ResourceScope
            capability=legacy.capability_for_effect_class(action['effect_class'])
            profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[capability],authorization='allow',resource_scope=ResourceScope(workspace_roots=[action['action']]))])
        return legacy.settlement_seam.EffectSettlement(store=run.store,spec=run.spec,state=run.state,workspace_root=Path(run.spec.repo_root),profile=profile,correlation_id='core-mcp-original-invocation')

    def _effect_seam(self,run,data):
        approved=self.approvals.consumed_for(run.state.run_id,data)
        if self.autonomy is None and not approved:return run.settlement
        from .contracts import PermissionProfileV2,PermissionRule,ResourceScope
        capability=legacy.capability_for_effect_class(data['effect_class'])
        postimage=None
        if self.autonomy is not None:
            with self.store._tx() as db:
                row=db.execute('SELECT payload FROM resource_intents WHERE run_id=? AND invocation_id=?',
                               (run.state.run_id,data['invocation_id'])).fetchone()
            if row is None:raise AuthorityRefused('AUTONOMY_AUTHORIZATION_REQUIRED')
            intent=json.loads(row[0])
            outcome,_=self._autonomy_permission(data['tool'],capability,intent['admission'])
            if outcome not in ('allow','prompt') or outcome=='prompt' and not approved:
                raise AuthorityRefused('AUTONOMY_PERMISSION_CHANGED')
            if data['effect_class']=='RECONCILABLE_WRITE':
                allowed={fact['path'] for fact in intent['admission']['resources'] if fact['mode']=='write'}
                absent=set(intent['admission'].get('expected_absent',()))
                affected=data['affected_paths']
                if (set(affected)-allowed or len(affected)!=len(set(affected))
                        or data['outcome']=='SUCCEEDED' and set(affected)!=allowed):
                    raise AuthorityRefused('CORE_MUTATION_PATHS_CONFLICT')
                resources=self.resources
                if 'coding_child' in intent['admission']:
                    resources=self.resources.coding_stage(intent['admission']['coding_child'],self.config['artifact_root'])
                expected=intent['admission'].get('coding_merge_postimages')
                def postimage(path):
                    proven,digest=resources.autonomy_postimage(path,path in absent)
                    if expected is not None and (path not in expected or expected[path]!=digest):
                        return False,None
                    return proven,digest
        # A fresh Core seam limited to this already-consumed exact invocation.
        # Nothing updates the process-wide permission profile or future actions.
        profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[capability],authorization='allow',
            resource_scope=ResourceScope(workspace_roots=[data['tool']]))])
        return legacy.settlement_seam.EffectSettlement(store=run.store,spec=run.spec,state=run.state,
            workspace_root=Path(run.spec.repo_root),profile=profile,correlation_id='core-exact-approval',
            postimage=postimage)

    def _settle_read_result(self,data,report,run_id,holder,epoch,*,advisory=False):
        """0.5 no-effect lifecycle, deliberately not an evidence producer."""
        from .settlement import SettlementState,SETTLEMENT_NOT_APPLIED
        expected_effect = 'NON_IDEMPOTENT_COMMAND' if advisory else 'PURE_READ'
        if data['effect_class']!=expected_effect or data['affected_paths']:
            raise AuthorityRefused('READ_RESULT_REQUIRES_PURE_READ_NO_WRITES')
        if data['outcome'] not in legacy.settlement_seam.REPORTED_OUTCOMES:
            raise AuthorityRefused('INVALID_READ_OUTCOME')
        run=self.legacy._run(run_id)
        seam=self._effect_seam(run,data)
        request=legacy.settlement_seam.SettledEffect.model_validate(data)
        row=seam._authorization_row(run_id,data['invocation_id'])
        seam._check_identity(row,request)
        seam._re_evaluate_permission(request)
        if not advisory:
            self.acceptance.validate_readback_report(run_id,holder,epoch,data,report)
        known=(advisory or report['capture_complete']) and data['outcome']!='OUTCOME_UNKNOWN'
        # The exact measurement report is persisted as a lifecycle reason, not an
        # Observation/EvidenceRecord. It enables recovery across the two Core DBs.
        prefix='ZR05_CODING_ADVISORY_CHECK:' if advisory else 'ZR05_READ_RESULT:'
        reason=prefix+json.dumps(dict(report=report,outcome=data['outcome']),sort_keys=True,separators=(',',':'))
        if row['state'] in (SettlementState.SETTLED.value,SettlementState.AWAITING_HUMAN.value):
            if row['outcome_reason']!=reason:
                raise AuthorityRefused('SETTLEMENT_CONFLICT')
            idempotent=True
        else:
            if row['state'] not in (SettlementState.INTENT_RECORDED.value,SettlementState.EXECUTING.value):
                raise AuthorityRefused('SETTLEMENT_UNAUTHORIZED')
            lifecycle=seam._lifecycle_from_row(row)
            if lifecycle.state is SettlementState.INTENT_RECORDED:lifecycle.record_execution_started()
            lifecycle.record_settlement(SETTLEMENT_NOT_APPLIED if known else 'OUTCOME_UNKNOWN',reason=reason)
            run.store.record_tool_invocation(run_id,lifecycle,correlation_id='zr05-read-result')
            idempotent=False
        return dict(invocation_id=data['invocation_id'],settlement_state='SETTLED' if known else 'AWAITING_HUMAN',
                    outcome='not_applied' if known else 'OUTCOME_UNKNOWN',locators=[],idempotent=idempotent,
                    decided_under_authority_epoch=self.config['authority_revision'])

    def _prevalidate_settlement(self,data,report,run_id,*,holder=None,epoch=None,advisory=False):
        """Deterministic refusal happens before a cross-database intent exists."""
        from .settlement import SettlementState
        if data['tool']=='read_artifact':
            if holder is None or epoch is None:raise AuthorityRefused("ARTIFACT_READ_BINDING_REQUIRED")
            self.acceptance.validate_readback_report(run_id,holder,epoch,data,report)
        if report is not None:
            if data['effect_class']!='PURE_READ' or data['affected_paths']:raise AuthorityRefused('READ_RESULT_REQUIRES_PURE_READ_NO_WRITES')
            if data['outcome'] not in legacy.settlement_seam.REPORTED_OUTCOMES:raise AuthorityRefused('INVALID_READ_OUTCOME')
        try:
            seam=self._effect_seam(self.legacy._run(run_id),data)
            request=legacy.settlement_seam.SettledEffect.model_validate(data)
            row=seam._authorization_row(run_id,data['invocation_id'])
            seam._check_identity(row,request);seam._re_evaluate_permission(request)
            if report is not None or advisory:
                prefix='ZR05_CODING_ADVISORY_CHECK:' if advisory else 'ZR05_READ_RESULT:'
                reason=prefix+json.dumps(dict(report=report,outcome=data['outcome']),sort_keys=True,separators=(',',':'))
                if row['state'] in (SettlementState.SETTLED.value,SettlementState.AWAITING_HUMAN.value):
                    if row['outcome_reason']!=reason:raise AuthorityRefused('SETTLEMENT_CONFLICT')
                elif row['state'] not in (SettlementState.INTENT_RECORDED.value,SettlementState.EXECUTING.value):raise AuthorityRefused('SETTLEMENT_UNAUTHORIZED')
            elif row['state']==SettlementState.SETTLED.value:seam._replay_verdict(run_id,request,row,self.config['authority_revision'])
            elif row['state']==SettlementState.AWAITING_HUMAN.value:raise AuthorityRefused('SETTLEMENT_CONFLICT')
            elif row['state'] not in (SettlementState.INTENT_RECORDED.value,SettlementState.EXECUTING.value):raise AuthorityRefused('SETTLEMENT_UNAUTHORIZED')
            else:seam._observation_from_reported(request)
        except legacy.settlement_seam.SettlementRefused as refused:raise AuthorityRefused(refused.code,refused.detail) from refused

    def _legacy_dispatch(self,operation,data,run_id):
        # v3 authority starts at revision 1; frozen legacy event-derived epochs start
        # at zero. This explicit adapter never confuses that counter with owner epoch.
        legacy_epoch=self.legacy._current_epoch(self.legacy._run(run_id))
        result=self.legacy.dispatch(operation,data,legacy_epoch,run_id=run_id)
        if 'decided_under_authority_epoch' in result:
            result['decided_under_authority_epoch']=self.config['authority_revision']
        if operation=='view' and data.get('what') in ('AUTHORITY','TASK_AUTHORITY') and result.get('available'):
            result['projection']['authority_revision']=str(self.store.view(self.spec.task_id)['authority_revision'])
            if data.get('what')=='TASK_AUTHORITY':result['projection']['request']=self.spec.request
        return result


def serve(stdin,stdout,*,peer):
    while True:
        request_id=''
        try:
            body=legacy.read_frame(stdin)
            if body is None: return 0
            document=json.loads(body.decode('utf-8'))
            if isinstance(document,dict) and type(document.get('request_id')) is str:
                request_id=document['request_id']
            request=Envelope.model_validate(document)
            if request.protocol != PROTOCOL_VERSION:
                raise AuthorityRefused('VERSION_MISMATCH')
            if request.schema_digest != SCHEMA_DIGEST:
                raise AuthorityRefused('SCHEMA_MISMATCH')
            result=peer.dispatch(request.operation,request.payload,request.authority_epoch)
            response=dict(ok=True,result=result)
        except (AuthorityRefused,legacy.Refusal) as exc:
            response=dict(ok=False,refusal=dict(code=exc.code,detail=getattr(exc,'detail','')))
        except (ValidationError,ValueError,UnicodeDecodeError):
            response=dict(ok=False,refusal=dict(code='UNTYPED_BODY',detail='Invalid typed frame'))
        except Exception:
            response=dict(ok=False,refusal=dict(code='UNKNOWN',detail='Core request failed closed'))
        legacy.write_frame(stdout,dict(protocol=PROTOCOL_VERSION,schema_digest=SCHEMA_DIGEST,
            direction='response',request_id=request_id,**response))


def _permission_profile_validation_code(error: ValidationError) -> str:
    issues = error.errors(include_input=False, include_context=False, include_url=False)
    if issues and issues[0]['type'] == 'json_invalid':
        return 'PERMISSION_PROFILE_JSON_INVALID'
    field = next(iter(issues[0]['loc']), None) if issues else None
    return {
        'rules': 'PERMISSION_PROFILE_RULES_INVALID',
        'policy_version': 'PERMISSION_PROFILE_POLICY_VERSION_INVALID',
    }.get(field, 'PERMISSION_PROFILE_INVALID')


def main(argv=None):
    parser=argparse.ArgumentParser()
    parser.add_argument('--meta-root',type=Path)
    parser.add_argument('--host-config',type=Path)
    parser.add_argument('--export-schema',action='store_true')
    parser.add_argument('--workspace-identity',type=Path)
    parser.add_argument('--workspace-route',type=Path)
    parser.add_argument('--permission-profile',type=Path)
    args=parser.parse_args(argv)
    if args.workspace_identity is not None:
        from .owner_migration import workspace_identity,workspace_route
        result=workspace_route(args.workspace_route,args.workspace_identity) if args.workspace_route else workspace_identity(args.workspace_identity)
        print(json.dumps(result,sort_keys=True));return 0
    if args.export_schema:
        print(json.dumps(dict(protocol=PROTOCOL_VERSION,schema_digest=SCHEMA_DIGEST,
            operations={k:v.model_json_schema() for k,v in MODELS.items()},responses={k:v.model_json_schema() for k,v in RESPONSES.items()}),sort_keys=True))
        return 0
    if args.meta_root is None or args.host_config is None:
        parser.error('--meta-root and --host-config are required')
    profile=None
    if args.permission_profile:
        refusal = None
        try:
            profile = legacy.core_permission.PermissionProfileV2.model_validate_json(
                args.permission_profile.read_text(encoding='utf-8')
            )
        except FileNotFoundError:
            refusal = 'PERMISSION_PROFILE_MISSING'
        except OSError:
            refusal = 'PERMISSION_PROFILE_UNREADABLE'
        except UnicodeError:
            refusal = 'PERMISSION_PROFILE_JSON_INVALID'
        except ValidationError as exc:
            refusal = _permission_profile_validation_code(exc)
        if refusal is not None:
            # Before a peer or ABI frame exists, send one fixed safe startup diagnostic.
            print('ZONGHE_STARTUP_' + refusal, file=sys.stderr, flush=True)
            return 3
    try:
        host_config=json.loads(args.host_config.read_text(encoding='utf-8'))
        host_channel=os.environ.pop('ZONGHE_CORE_APPROVAL_CHANNEL',None)
        if host_channel is not None:host_config['approval_capability']=host_channel
        peer=PeerV05(meta_root=args.meta_root,host_config=host_config,profile=profile)
    except (AuthorityRefused,ValidationError,ValueError,OSError) as exc:
        print(getattr(exc,'code','INVALID_HOST_CONFIG'),file=sys.stderr)
        return 3
    try:
        return serve(sys.stdin.buffer,sys.stdout.buffer,peer=peer)
    finally:
        peer.close()


if __name__=='__main__':
    raise SystemExit(main())

