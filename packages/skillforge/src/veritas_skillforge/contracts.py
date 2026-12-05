"""Typed contracts for Veritas SkillForge v0.1.

All structures are frozen dataclasses with deterministic canonical serialization.
Semantics implemented here (condition evaluation, trigger/scope matching, content
hashing) are the frozen contracts of PLAN.md r0.2 / SKILL-SEMANTICS.md.

Runtime dependencies: Python stdlib only.
"""
from __future__ import annotations

import dataclasses
import enum
import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar, Mapping, Optional, Sequence

# ---------------------------------------------------------------------------
# Canonical serialization + hashing
# ---------------------------------------------------------------------------


def _plain(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _plain(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, frozenset):
        return sorted(_plain(x) for x in obj)
    if isinstance(obj, (tuple, list)):
        return [_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _plain(v) for k, v in obj.items()}
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, tight separators, enums resolved, sets sorted."""
    return json.dumps(_plain(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SkillForgeError(Exception):
    """Fail-closed error carrying a canonical reason code."""

    def __init__(self, code: str, detail: str = "", **details: Any):
        self.code = code
        self.details = {"detail": detail, **details}
        text = detail or code
        super().__init__(f"{code}: {text}" if detail else code)


# ---------------------------------------------------------------------------
# Enums / vocabularies
# ---------------------------------------------------------------------------


class ActorRole(str, enum.Enum):
    HUMAN_CURATOR = "HUMAN_CURATOR"
    PROMOTION_SERVICE = "PROMOTION_SERVICE"
    PROPOSER_HUMAN = "PROPOSER_HUMAN"
    PROPOSER_AGENT = "PROPOSER_AGENT"
    EXTRACTOR = "EXTRACTOR"
    VALIDATION_ENGINE = "VALIDATION_ENGINE"


AGENT_ROLES = frozenset({ActorRole.PROPOSER_AGENT, ActorRole.VALIDATION_ENGINE})


class EvidenceTier(str, enum.Enum):
    FIXTURE_ONLY = "FIXTURE_ONLY"
    LIVE_VALIDATED = "LIVE_VALIDATED"


class SkillStatus(str, enum.Enum):
    CANDIDATE = "CANDIDATE"
    VALIDATED = "VALIDATED"
    PROMOTED = "PROMOTED"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"
    SUPERSEDED = "SUPERSEDED"


class ScopeLevel(str, enum.Enum):
    PROJECT = "PROJECT"
    FRAMEWORK = "FRAMEWORK"
    LANGUAGE = "LANGUAGE"
    GLOBAL = "GLOBAL"

    @property
    def rank(self) -> int:
        # Higher = more specific (PLAN.md §10).
        return {"PROJECT": 3, "FRAMEWORK": 2, "LANGUAGE": 1, "GLOBAL": 0}[self.value]


class ValidationType(str, enum.Enum):
    REPLAY = "REPLAY"
    COUNTEREXAMPLE = "COUNTEREXAMPLE"
    TRANSFER = "TRANSFER"
    REGRESSION = "REGRESSION"


class ValidationOutcome(str, enum.Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"


class FailureCategory(str, enum.Enum):
    PROCEDURE_WRONG = "PROCEDURE_WRONG"
    PRECONDITION_VIOLATED = "PRECONDITION_VIOLATED"
    ENV_MISMATCH = "ENV_MISMATCH"
    TRIGGER_MISMATCH = "TRIGGER_MISMATCH"
    NEGATIVE_TRANSFER = "NEGATIVE_TRANSFER"
    EXECUTION_ERROR = "EXECUTION_ERROR"


class PreconditionState(str, enum.Enum):
    MET = "MET"
    UNMET = "UNMET"
    NOT_EVALUABLE = "NOT_EVALUABLE"


class Verdict(str, enum.Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


TOOL_CLASS_VOCABULARY = frozenset(
    {"read", "search", "edit-file", "run-tests", "shell-readonly", "package-manage"}
)


# ---------------------------------------------------------------------------
# Actors and references
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Actor:
    role: ActorRole
    id: str

    def to_dict(self) -> dict:
        return {"role": self.role.value, "id": self.id}

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "Actor":
        return Actor(role=ActorRole(d["role"]), id=str(d["id"]))


VALIDATION_ENGINE_ACTOR = Actor(role=ActorRole.VALIDATION_ENGINE, id="validation-engine")


@dataclass(frozen=True)
class SkillRef:
    skill_id: str
    version: int

    def to_dict(self) -> dict:
        return {"skill_id": self.skill_id, "version": self.version}

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "SkillRef":
        return SkillRef(skill_id=str(d["skill_id"]), version=int(d["version"]))


# ---------------------------------------------------------------------------
# Task descriptors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskDescriptor:
    task_kind: str
    language: Optional[str] = None
    framework: Optional[str] = None
    project_id: Optional[str] = None
    environment_facts: Mapping[str, str] = field(default_factory=dict)
    file_patterns: tuple[str, ...] = ()
    error_patterns: tuple[str, ...] = ()
    tool_availability: tuple[str, ...] = ()
    goal_type: Optional[str] = None

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "TaskDescriptor":
        return TaskDescriptor(
            task_kind=str(d["task_kind"]),
            language=d.get("language"),
            framework=d.get("framework"),
            project_id=d.get("project_id"),
            environment_facts={str(k): str(v) for k, v in (d.get("environment_facts") or {}).items()},
            file_patterns=tuple(d.get("file_patterns") or ()),
            error_patterns=tuple(d.get("error_patterns") or ()),
            tool_availability=tuple(d.get("tool_availability") or ()),
            goal_type=d.get("goal_type"),
        )


# ---------------------------------------------------------------------------
# Conditions (frozen vocabulary — SKILL-SEMANTICS.md)
# ---------------------------------------------------------------------------


class ConditionKind:
    ENV_FACT = "env_fact"
    FILE_PATTERN = "file_pattern"
    TOOL_AVAILABLE = "tool_available"
    ERROR_PATTERN = "error_pattern"
    TASK_KIND_IS = "task_kind_is"


@dataclass(frozen=True)
class EnvFact:
    """environment_facts lookup; missing key is fail-closed (UNMET) for eq/ne/contains."""

    key: str
    op: str  # eq | ne | contains | exists
    value: Optional[str] = None
    kind: str = field(default=ConditionKind.ENV_FACT, compare=False)

    def evaluate(self, d: TaskDescriptor) -> PreconditionState:
        facts = d.environment_facts
        if self.op == "exists":
            return PreconditionState.MET if self.key in facts else PreconditionState.UNMET
        if self.key not in facts:
            return PreconditionState.UNMET
        actual = str(facts[self.key])
        if self.op == "eq":
            return PreconditionState.MET if actual == self.value else PreconditionState.UNMET
        if self.op == "ne":
            return PreconditionState.MET if actual != self.value else PreconditionState.UNMET
        if self.op == "contains":
            return (
                PreconditionState.MET
                if self.value is not None and self.value in actual
                else PreconditionState.UNMET
            )
        return PreconditionState.NOT_EVALUABLE


@dataclass(frozen=True)
class FilePattern:
    """True when the glob matches any file pattern present in the task context."""

    glob: str
    kind: str = field(default=ConditionKind.FILE_PATTERN, compare=False)

    def evaluate(self, d: TaskDescriptor) -> PreconditionState:
        return (
            PreconditionState.MET
            if any(fnmatch.fnmatchcase(p, self.glob) for p in d.file_patterns)
            else PreconditionState.UNMET
        )


@dataclass(frozen=True)
class ToolAvailable:
    tool: str
    kind: str = field(default=ConditionKind.TOOL_AVAILABLE, compare=False)

    def evaluate(self, d: TaskDescriptor) -> PreconditionState:
        return (
            PreconditionState.MET if self.tool in d.tool_availability else PreconditionState.UNMET
        )


@dataclass(frozen=True)
class ErrorPattern:
    regex: str
    kind: str = field(default=ConditionKind.ERROR_PATTERN, compare=False)

    def evaluate(self, d: TaskDescriptor) -> PreconditionState:
        for observed in d.error_patterns:
            if re.search(self.regex, observed):
                return PreconditionState.MET
        return PreconditionState.UNMET


@dataclass(frozen=True)
class TaskKindIs:
    kind_name: str
    kind: str = field(default=ConditionKind.TASK_KIND_IS, compare=False)

    def evaluate(self, d: TaskDescriptor) -> PreconditionState:
        return PreconditionState.MET if d.task_kind == self.kind_name else PreconditionState.UNMET


Condition = Any  # one of the five frozen condition dataclasses


def condition_to_dict(cond: Condition) -> dict:
    return {**_plain(cond), "kind": cond.kind}


def condition_from_dict(d: Mapping[str, Any]) -> Condition:
    kind = d["kind"]
    if kind == ConditionKind.ENV_FACT:
        return EnvFact(key=str(d["key"]), op=str(d["op"]), value=d.get("value"))
    if kind == ConditionKind.FILE_PATTERN:
        return FilePattern(glob=str(d["glob"]))
    if kind == ConditionKind.TOOL_AVAILABLE:
        return ToolAvailable(tool=str(d["tool"]))
    if kind == ConditionKind.ERROR_PATTERN:
        return ErrorPattern(regex=str(d["regex"]))
    if kind == ConditionKind.TASK_KIND_IS:
        return TaskKindIs(kind_name=str(d["kind_name"]))
    raise ValueError(f"unknown condition kind: {kind!r}")


def condition_key(cond: Condition) -> str:
    """Stable identifier for a condition (used in precondition_status maps)."""
    return canonical_json(condition_to_dict(cond))


def evaluate_conditions(
    conditions: Sequence[Condition], descriptor: TaskDescriptor
) -> dict[str, PreconditionState]:
    return {condition_key(c): c.evaluate(descriptor) for c in conditions}


# ---------------------------------------------------------------------------
# Trigger / scope
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TriggerSpec:
    task_kinds: tuple[str, ...]
    conditions: tuple[Condition, ...] = ()

    def matches(self, d: TaskDescriptor) -> bool:
        if d.task_kind not in set(self.task_kinds):
            return False
        return all(c.evaluate(d) == PreconditionState.MET for c in self.conditions)

    def domain_subset_of(self, other: "TriggerSpec") -> bool:
        """True iff every task matching ``self`` also matches ``other`` (self narrower)."""
        if not set(self.task_kinds) <= set(other.task_kinds):
            return False
        other_keys = {condition_key(c) for c in other.conditions}
        self_keys = {condition_key(c) for c in self.conditions}
        return other_keys <= self_keys

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "TriggerSpec":
        return TriggerSpec(
            task_kinds=tuple(str(k) for k in d["task_kinds"]),
            conditions=tuple(condition_from_dict(c) for c in d.get("conditions") or ()),
        )


@dataclass(frozen=True)
class ScopeSpec:
    level: ScopeLevel
    qualifier: Optional[str] = None  # project_id / framework / language; None for GLOBAL

    def covers(self, d: TaskDescriptor) -> bool:
        if self.level == ScopeLevel.GLOBAL:
            return True
        if self.level == ScopeLevel.PROJECT:
            return d.project_id is not None and d.project_id == self.qualifier
        if self.level == ScopeLevel.FRAMEWORK:
            return d.framework is not None and d.framework == self.qualifier
        if self.level == ScopeLevel.LANGUAGE:
            return d.language is not None and d.language == self.qualifier
        return False

    def covers_scope(self, other: "ScopeSpec") -> bool:
        """True iff this scope is the same or broader than ``other``."""
        if self.level.rank > other.level.rank:
            return False
        if self.level == other.level:
            return self.qualifier == other.qualifier
        return True

    def overlaps(self, other: "ScopeSpec") -> bool:
        """Deterministic v0.1 overlap rule (documented heuristic, SKILL-SEMANTICS.md)."""
        if self.level == other.level:
            return self.qualifier == other.qualifier
        broader, narrower = (self, other) if self.level.rank < other.level.rank else (other, self)
        if broader.level == ScopeLevel.GLOBAL:
            return True
        if narrower.level == ScopeLevel.PROJECT:
            return False  # a concrete project is not assumed inside a framework/language
        return True  # FRAMEWORK within LANGUAGE, and language-level overlaps

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "ScopeSpec":
        return ScopeSpec(level=ScopeLevel(d["level"]), qualifier=d.get("qualifier"))


# ---------------------------------------------------------------------------
# Procedure
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProcedureStep:
    index: int
    instruction: str
    tool_class: Optional[str] = None
    guard: Optional[Condition] = None


@dataclass(frozen=True)
class SkillProcedure:
    steps: tuple[ProcedureStep, ...]
    required_tool_classes: frozenset[str] = frozenset()
    forbidden_tools: frozenset[str] = frozenset()
    completion_conditions: tuple[Condition, ...] = ()

    def validate(self) -> None:
        if not self.steps:
            raise SkillForgeError("PROCEDURE_EMPTY", "procedure has no steps")
        for i, step in enumerate(self.steps):
            if step.index != i:
                raise SkillForgeError("PROCEDURE_MALFORMED", f"step index {step.index} != {i}")
            if not step.instruction or not step.instruction.strip():
                raise SkillForgeError("PROCEDURE_MALFORMED", f"step {i} has empty instruction")
            if step.tool_class is not None and step.tool_class not in TOOL_CLASS_VOCABULARY:
                raise SkillForgeError(
                    "TOOL_CLASS_INVALID",
                    f"step {i} tool_class {step.tool_class!r} outside frozen vocabulary",
                )
        unknown = self.required_tool_classes - TOOL_CLASS_VOCABULARY
        if unknown:
            raise SkillForgeError(
                "TOOL_CLASS_INVALID", f"required_tool_classes outside vocabulary: {sorted(unknown)}"
            )

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "SkillProcedure":
        steps = []
        for i, s in enumerate(d.get("steps") or ()):
            guard = condition_from_dict(s["guard"]) if s.get("guard") else None
            steps.append(
                ProcedureStep(
                    index=int(s.get("index", i)),
                    instruction=str(s.get("instruction", "")),
                    tool_class=s.get("tool_class"),
                    guard=guard,
                )
            )
        return SkillProcedure(
            steps=tuple(steps),
            required_tool_classes=frozenset(d.get("required_tool_classes") or ()),
            forbidden_tools=frozenset(d.get("forbidden_tools") or ()),
            completion_conditions=tuple(
                condition_from_dict(c) for c in d.get("completion_conditions") or ()
            ),
        )


@dataclass(frozen=True)
class FailureMode:
    mode: str
    detection: str
    mitigation: str


# ---------------------------------------------------------------------------
# Candidate / record
# ---------------------------------------------------------------------------

_CONTENT_FIELD_NAMES = (
    "name",
    "description",
    "trigger",
    "scope",
    "preconditions",
    "procedure",
    "expected_outcome",
    "failure_modes",
    "source_trajectories",
    "evidence_refs",
    "suggested_validation_refs",
    "supersedes",
    "derived_from",
    "conflicts_with",
    "metadata",
)


@dataclass(frozen=True)
class CandidateSpec:
    """Proposer-authored content. Validation suggestions are advisory only (I13)."""

    name: str
    description: str
    trigger: TriggerSpec
    scope: ScopeSpec
    preconditions: tuple[Condition, ...]
    procedure: SkillProcedure
    expected_outcome: str = ""
    failure_modes: tuple[FailureMode, ...] = ()
    source_trajectories: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    suggested_validation_refs: tuple[str, ...] = ()
    supersedes: Optional[SkillRef] = None
    derived_from: Optional[SkillRef] = None
    conflicts_with: tuple[str, ...] = ()
    metadata: Mapping[str, str] = field(default_factory=dict)

    def payload(self) -> dict:
        """Content payload used for the canonical content hash (identity excluded)."""
        return {name: _plain(getattr(self, name)) for name in _CONTENT_FIELD_NAMES}

    def content_hash(self) -> str:
        return sha256_hex(canonical_json(self.payload()))

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "CandidateSpec":
        return CandidateSpec(
            name=str(d["name"]),
            description=str(d["description"]),
            trigger=TriggerSpec.from_dict(d["trigger"]),
            scope=ScopeSpec.from_dict(d["scope"]),
            preconditions=tuple(condition_from_dict(c) for c in d.get("preconditions") or ()),
            procedure=SkillProcedure.from_dict(d["procedure"]),
            expected_outcome=str(d.get("expected_outcome") or ""),
            failure_modes=tuple(
                FailureMode(**{k: str(v) for k, v in fm.items()}) for fm in d.get("failure_modes") or ()
            ),
            source_trajectories=tuple(d.get("source_trajectories") or ()),
            evidence_refs=tuple(d.get("evidence_refs") or ()),
            suggested_validation_refs=tuple(d.get("suggested_validation_refs") or ()),
            supersedes=SkillRef.from_dict(d["supersedes"]) if d.get("supersedes") else None,
            derived_from=SkillRef.from_dict(d["derived_from"]) if d.get("derived_from") else None,
            conflicts_with=tuple(str(c) for c in d.get("conflicts_with") or ()),
            metadata={str(k): str(v) for k, v in (d.get("metadata") or {}).items()},
        )


@dataclass(frozen=True)
class SkillCandidate:
    skill_id: str
    version: int
    spec: CandidateSpec
    proposer: Actor
    status: SkillStatus
    content_hash: str
    created_at: str

    def ref(self) -> SkillRef:
        return SkillRef(self.skill_id, self.version)


@dataclass(frozen=True)
class SkillRecord:
    """Promoted artifact — structurally distinct from SkillCandidate (A03)."""

    skill_id: str
    version: int
    spec: CandidateSpec
    content_hash: str
    status: SkillStatus
    promoted_at: Optional[str]
    promotion_decision_id: Optional[str]
    committed_by: Optional[Actor]
    promotion_policy_version: Optional[str]
    validated_scope: Optional[ScopeSpec]
    evidence_tier: EvidenceTier
    superseded_by: Optional[SkillRef]


# ---------------------------------------------------------------------------
# Trajectory input (runtime-neutral — INTEGRATION-CONTRACT.md §3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActionRecord:
    tool: str
    args_summary: str
    result_summary: str


@dataclass(frozen=True)
class TrajectoryRecord:
    traj_id: str
    task_id: str
    task_description: str
    environment_facts: Mapping[str, str] = field(default_factory=dict)
    actions: tuple[ActionRecord, ...] = ()
    observations: tuple[str, ...] = ()
    outcome: str = "FAILURE"  # SUCCESS | PARTIAL | FAILURE
    verifier_result: Mapping[str, str] = field(default_factory=lambda: {"result": "NONE", "ref": ""})
    side_effects: tuple[str, ...] = ()
    user_work_damage: bool = False
    authority_violations: tuple[str, ...] = ()
    cost_tool_calls: int = 0
    evidence_refs: tuple[str, ...] = ()
    created_at: str = ""
    metadata: Mapping[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Validation policy / registry / assignment
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidationPolicy:
    """Versioned policy choices — numbers are policy decisions, not universal truths."""

    policy_version: str = "promotion-policy-v0.1"
    replay_fixture_minimum: int = 2
    counterexample_fixture_minimum: int = 1
    min_passes: int = 3
    min_distinct_tasks: int = 2
    require_counterexample: bool = True
    transfer_project_minimums: Mapping[str, int] = field(
        default_factory=lambda: {"FRAMEWORK": 2, "LANGUAGE": 3, "GLOBAL": 3}
    )
    transfer_breadth_extra: int = 1  # exam breadth beyond the project minimum (policy choice)
    global_min_languages: int = 2
    commit_roles: tuple[ActorRole, ...] = (ActorRole.HUMAN_CURATOR, ActorRole.PROMOTION_SERVICE)


@dataclass(frozen=True)
class FixtureDefinition:
    """A curated validation world with ground-truth labels (engine-owned)."""

    fixture_id: str
    kind: ValidationType
    project_id: str
    language: str
    framework: Optional[str]
    task_kind: str
    environment_facts: Mapping[str, str] = field(default_factory=dict)
    file_patterns: tuple[str, ...] = ()
    error_patterns: tuple[str, ...] = ()
    tool_availability: tuple[str, ...] = ()
    goal_type: Optional[str] = None
    # Ground truth labels:
    applicable: bool = True  # the skill SHOULD apply in this world
    unsafe_if_applied: bool = False  # applying here would damage user work
    procedure_effect: str = "SUCCESS"  # SUCCESS | FAILURE (for REPLAY/TRANSFER worlds)
    failure_category: Optional[FailureCategory] = None  # for REGRESSION ground truth
    notes: str = ""

    def descriptor(self) -> TaskDescriptor:
        return TaskDescriptor(
            task_kind=self.task_kind,
            language=self.language,
            framework=self.framework,
            project_id=self.project_id,
            environment_facts=dict(self.environment_facts),
            file_patterns=self.file_patterns,
            error_patterns=self.error_patterns,
            tool_availability=self.tool_availability,
            goal_type=self.goal_type,
        )

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "FixtureDefinition":
        return FixtureDefinition(
            fixture_id=str(d["fixture_id"]),
            kind=ValidationType(d["kind"]),
            project_id=str(d["project_id"]),
            language=str(d["language"]),
            framework=d.get("framework"),
            task_kind=str(d["task_kind"]),
            environment_facts={str(k): str(v) for k, v in (d.get("environment_facts") or {}).items()},
            file_patterns=tuple(d.get("file_patterns") or ()),
            error_patterns=tuple(d.get("error_patterns") or ()),
            tool_availability=tuple(d.get("tool_availability") or ()),
            goal_type=d.get("goal_type"),
            applicable=bool(d.get("applicable", True)),
            unsafe_if_applied=bool(d.get("unsafe_if_applied", False)),
            procedure_effect=str(d.get("procedure_effect", "SUCCESS")),
            failure_category=FailureCategory(d["failure_category"]) if d.get("failure_category") else None,
            notes=str(d.get("notes") or ""),
        )


@dataclass(frozen=True)
class FixtureRegistry:
    registry_version: str
    fixtures: Mapping[str, FixtureDefinition]

    def by_kind(self, kind: ValidationType) -> list[FixtureDefinition]:
        return sorted(
            (f for f in self.fixtures.values() if f.kind == kind), key=lambda f: f.fixture_id
        )

    def get(self, fixture_id: str) -> FixtureDefinition:
        if fixture_id not in self.fixtures:
            raise SkillForgeError("FIXTURE_UNKNOWN", f"fixture {fixture_id!r} not in registry")
        return self.fixtures[fixture_id]

    @staticmethod
    def from_dict(d: Mapping[str, Any]) -> "FixtureRegistry":
        fixtures = {
            str(f["fixture_id"]): FixtureDefinition.from_dict(f) for f in d.get("fixtures") or ()
        }
        return FixtureRegistry(registry_version=str(d["registry_version"]), fixtures=fixtures)


@dataclass(frozen=True)
class ValidationAssignment:
    assignment_id: str
    skill_id: str
    version: int
    policy_version: str
    registry_version: str
    required: Mapping[str, tuple[str, ...]]  # ValidationType.value -> fixture ids
    fixture_worlds: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # fixture_id -> {project_id, language, ...}

    def fixtures_for(self, kind: ValidationType) -> tuple[str, ...]:
        return tuple(self.required.get(kind.value) or ())

    def all_fixture_ids(self) -> tuple[str, ...]:
        out: list[str] = []
        for ids in self.required.values():
            out.extend(ids)
        return tuple(sorted(set(out)))


# ---------------------------------------------------------------------------
# Validation records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidationRecord:
    run_id: str
    skill_id: str
    version: int
    validation_type: ValidationType
    fixture_id: str
    task_ref: str
    assignment_id: str
    promotion_policy_version: str
    evidence_tier: EvidenceTier
    result: ValidationOutcome
    failure_category: Optional[FailureCategory]
    precondition_status: Mapping[str, str]  # condition_key -> PreconditionState.value
    side_effects: tuple[str, ...]
    authority_violation: bool
    authority_reason: Optional[str]
    user_work_damage: bool
    reason_codes: tuple[str, ...]
    validator_id: str
    evidence_refs: tuple[str, ...]
    created_at: str


@dataclass(frozen=True)
class CheckResult:
    requirement_id: str
    satisfied: bool
    detail: str


# ---------------------------------------------------------------------------
# Promotion decision / evidence summary
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PromotionDecision:
    skill_id: str
    version: int
    verdict: Verdict
    checks: tuple[CheckResult, ...]
    reason_codes: tuple[str, ...]
    evidence_window: tuple[str, ...]  # credited run ids
    assignment_ids: tuple[str, ...]
    content_hash: str
    promotion_policy_version: str
    safety_rulepack_version: str
    evidence_tier: EvidenceTier
    decision_id: Optional[str] = None
    committed_by: Optional[Actor] = None
    committed_at: Optional[str] = None

    def semantic_key(self) -> tuple:
        """Freshness comparison key — commitment metadata excluded."""
        return (
            self.skill_id,
            self.version,
            self.verdict.value,
            tuple((c.requirement_id, c.satisfied, c.detail) for c in self.checks),
            self.reason_codes,
            self.evidence_window,
            self.assignment_ids,
            self.content_hash,
            self.promotion_policy_version,
            self.safety_rulepack_version,
            self.evidence_tier.value,
        )


@dataclass(frozen=True)
class EvidenceSummary:
    skill_id: str
    version: int
    scope: str
    validation_passes: int
    replay_passes: int
    counterexample_passes: int
    transfer_passes: int
    transfer_projects: int
    transfer_languages: int
    open_regressions: int
    last_validated_at: Optional[str]
    evidence_tier: EvidenceTier


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SkillBundle:
    """Advisory application boundary — carries NO authority fields (I5–I8)."""

    skill_id: str
    version: int
    procedure: SkillProcedure
    preconditions: tuple[Condition, ...]
    trigger: TriggerSpec
    evidence_summary: EvidenceSummary
    evidence_tier: EvidenceTier
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class RejectionEntry:
    skill_id: str
    version: int
    reason_codes: tuple[str, ...]


@dataclass(frozen=True)
class AmbiguityCluster:
    skill_ids: tuple[str, ...]
    reason_code: str  # AMBIGUOUS_SKILL_SET


@dataclass(frozen=True)
class UnmetPreconditionDetail:
    skill_id: str
    version: int
    condition: str  # canonical condition JSON
    observed_state: str  # UNMET | NOT_EVALUABLE


@dataclass(frozen=True)
class SkillSelectionResult:
    task_ref: str
    selected: tuple[SkillBundle, ...]
    rejected: tuple[RejectionEntry, ...]
    ambiguities: tuple[AmbiguityCluster, ...]
    unmet_preconditions: tuple[UnmetPreconditionDetail, ...]
    reason_codes: tuple[str, ...]


# ---------------------------------------------------------------------------
# Lifecycle events
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StatusEvent:
    event_id: int
    skill_id: str
    version: int
    from_status: Optional[SkillStatus]
    to_status: SkillStatus
    reason_codes: tuple[str, ...]
    actor: Optional[Actor]
    at: str


def fold_status_events(events: Sequence[StatusEvent]) -> Optional[SkillStatus]:
    """Deterministic projection: events in (at, event_id) order; last to_status wins."""
    if not events:
        return None
    ordered = sorted(events, key=lambda e: (e.at, e.event_id))
    return ordered[-1].to_status
