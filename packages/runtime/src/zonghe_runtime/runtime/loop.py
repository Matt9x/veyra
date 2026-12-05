"""R1.4 — the minimal model/runtime loop.

The owner's §11 ruling, quoted with the test double's name elided (a structural control forbids
production source from naming it, and the ruling's meaning does not depend on the name):

    "Minimal loop: read derived Frontier -> compile minimal model input -> receive proposal
     -> classify proposal -> schedule -> interact with the Core seam as required -> repeat ->
     PROPOSE_FINISH -> Core decides.

     The Runtime never executes: state.finish() and has no equivalent."

**The shape, and the one asymmetry that matters.** The loop has two outputs: `RunResult` (what
the Runtime observed) and nothing else. There is no third output that says the task is done.

`RunOutcome` enumerates how the *loop* stopped — and note its members: `CORE_DECIDED`,
`STOPPED_FOR_SAFETY`, `ASKED_HUMAN`, `TERMINATED`. There is no `COMPLETED`. A run that Core
accepted reports `CORE_DECIDED` and carries Core's `FinishDecision`; the Runtime is reporting a
fact about what Core said, not a fact about the task.

**`classify proposal`** is the small step the owner names. Its job is to map a model's
`Proposal` onto a `StepKind`, and — importantly — it can only map onto step kinds. A model cannot
introduce a new kind, because the enum is closed.

**R3.7 §7 — the Scheduler owns the step kind (v1).** The classification is *not* the decision. A
`Proposal` is content; the step the Runtime will serve is `StepKind` chosen by the Scheduler, and
`_served_step` is the one place the two are related. The asymmetry R3 left open was that a
model-volunteered `PROPOSE_FINISH` *replaced* the Scheduler's step, so a blocking Core-origin
deficit could be routed around by changing the operation the Runtime issued next. §39 states the
hierarchy this restores:

    Core defines proof state -> Frontier derives deficits -> Scheduler chooses step
      -> model supplies content for that step -> Broker executes the authorised effect

and the signed semantic is §7's sentence: *"Scheduler owns the step kind. Model supplies content
for that step. Model does not replace the scheduled step with a higher-authority control-flow
decision."* This is not "Scheduler owns truth" — Core still owns truth. It is "Scheduler owns
Runtime control flow."

**G14.2 — that paragraph describes `run()`, the v1 loop. The product's default is `_run_v2`,
which does not consult the Scheduler at all.** A v2 turn is a complete batch of up to the
adapter's `max_actions` calls, drained through a durable cursor (`MODEL_V2_BATCH` /
`MODEL_V2_CURSOR`), compiled with a fixed `EXECUTE` marker rather than a per-turn `StepKind`. So
"the Scheduler chooses the step kind for this turn" is true of the v1 loop and false of the loop
the Native product runs; `_run_v2`'s own docstring is the accurate description, including its
bounds (`MODEL_REQUEST_LIMIT`, the Host-gated plan no-progress stops) and the one non-Core
action, `update_plan`. This header kept the v1 claim as though it were universal, which is the
stale single-step/Scheduler description G14.2 corrects.
"""

from __future__ import annotations

import time
import hashlib
import json
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Callable

from ..abi import (
    ABIRefusal,
    CoreFactView,
    FinishDecision,
    FinishVerdict,
    OpenRunRequest,
    ProposeFinishRequest,
    RuntimeEventKind,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from .adapter import ModelAdapter, ModelTurnInput, Proposal, ProposalKind, ScriptedModelAdapter
from .action import ActionProposal
from .broker import Broker, DispatchResult
from .context import (
    ContextBudget,
    ContextEpoch,
    CompiledContext,
    ItemKind,
    LATEST_PROTOCOL,
    PROTOCOL_V1,
    TaskAuthoritySnapshot,
    TurnFact,
    WorkingMaterial,
    compile_context,
    context_log_entries,
    delegation_control_items,
    protocol_version_from_log,
)
from .core_client import CoreClient
from .delegation import (
    DelegationIdentity,
    DelegationPolicy,
    DelegationSpec,
    DelegationStatus,
    delegated_term_keys,
)
from .artifacts import ArtifactStore
from .edit_journal import EditJournal
from .durability import (
    DurableExecutionLog,
    LogIntegrityError,
    next_attempt_number,
    open_run_log,
    unsettled_attempts,
)
from .recovery import (
    PrefixDriftRefused,
    expected_prefix_from_log,
    last_recovery_index as _last_recovery_index,
)
from .frontier import Frontier, TermSource, derive_frontier
from .instructions import DiscoveryResult, InstructionCache
from .skill_routing import project_skills as _project_skills
from .log import Actor, CoreQuote, ExecutionLog, TerminationFact, core_settlement_ref, proof_state_detail
from .ref_projection import CoreOriginRefProjection, derive_ref_projection
from .tool_wiring import core_action_for
from .scheduler import (
    AskHuman,
    Scheduler,
    SchedulerConfig,
    SchedulerOutcome,
    Step,
    StepKind,
    StopForSafety,
    Terminate,
)


def model_termination_fact(error):
    """OV02: retain only typed provider cause/status, never exception text/body."""
    from .providers import ProviderFailure, ProviderFailureKind
    kind = None
    status = None
    if isinstance(error, ProviderFailure):
        if isinstance(error.kind, ProviderFailureKind):
            kind = error.kind.value
        if type(error.status_code) is int and 100 <= error.status_code <= 599:
            status = error.status_code
    return TerminationFact(failure_kind=kind, status_code=status)


#: The step kinds that consume a **tool action** as their content (R3.7 §7).
#:
#: This is a statement about the *shape of the step*, not about the model's authority: an
#: EXECUTE, a REPAIR and an OBSERVE all ask the world for something, so a model `TOOL_CALL` is
#: content for them. Before R3.7 the dispatch site was guarded on `EXECUTE` alone, so a REPAIR or
#: an OBSERVE step whose content was a tool action was silently dropped: the two kinds were
#: control-flow labels with no executable meaning, and B3's production causal sequence could not
#: be built. Measured in `docs/r3.7/R3.7-HARDENING-RECORD.md` §REPAIR / §OBSERVE.
#:
#: `PROPOSE_FINISH` and `ASK_HUMAN` are absent because they are not action-consuming: one is an
#: ABI operation, the other hands control to a person.
#:
#: **`DELEGATE` is absent, and since R6.3 it is absent for a different reason.** Before R6 it was
#: absent because no Scheduler rule produced it, so it was a declared kind with no dispatch
#: semantics. R6.3 gave it a real consumer — a dedicated branch in `run()` that issues exactly one
#: bounded read-only child through `run_delegated_read` — and the kind stays out of this set because
#: a delegation is **not** content for an ordinary tool dispatch: the parent does not hand a
#: `TOOL_CALL` to the Broker on a DELEGATE turn, it hands a `DelegationSpec` to a child execution.
#: Adding `DELEGATE` here would route a parent tool call through the *parent's* scope-less dispatch
#: on a delegation turn, which is precisely the confusion §19's attenuation exists to prevent.
_ACTION_CONSUMING_STEPS: frozenset[StepKind] = frozenset(
    {StepKind.EXECUTE, StepKind.REPAIR, StepKind.OBSERVE}
)


class RecoveryRequired(RuntimeError):
    """A durable run has unsettled work and no recorded recovery after it (§20).

    Raised rather than returned for the same reason the Runtime raises everywhere else it must not
    continue: a caller that could ignore it by forgetting to check a boolean eventually would.
    """


class RunOutcome(str, Enum):
    """How the *loop* stopped. There is no `COMPLETED` member, and that is the point.

    `CORE_DECIDED` means Core returned a decision. It does **not** mean the task is done — it
    means the Runtime is relaying Core's answer, which may be an acceptance or a refusal.
    """

    CORE_DECIDED = "CORE_DECIDED"
    STOPPED_FOR_SAFETY = "STOPPED_FOR_SAFETY"
    ASKED_HUMAN = "ASKED_HUMAN"
    TERMINATED = "TERMINATED"
    RESPONSE_ENDED = "RESPONSE_ENDED"


@dataclass
class _V2Replay:
    """The pure replay of v2 durable history (G01 C2 Task 5, extended for slice B).

    This reducer owns the durable-fact scans: batch/cursor/result history, the
    unique ``(batch, call)`` result namespace shared by ordinary tool results
    and Core finish decisions, the finish intents and latched stops, and the
    operator answer facts. Extracting it keeps the ExecutionLog reads
    structurally separate from the Core-origin finish references and gives C2
    recovery one owner for the unique result records. The reducer never talks
    to Core and never builds a completion proposal.
    """

    batches: dict = field(default_factory=dict)
    batch_sources: dict = field(default_factory=dict)
    published_responses: dict = field(default_factory=dict)
    pending: dict | None = None
    history: list = field(default_factory=list)
    argument_feedback: set = field(default_factory=set)
    repair_identities: list = field(default_factory=list)
    result_facts: dict = field(default_factory=dict)
    count: int = 0
    public_text: str = ""
    response_artifact_id: str = ""
    stop_results: dict = field(default_factory=dict)
    lifecycle_hooks: dict[tuple[str, int, str], set[str]] = field(default_factory=dict)
    hook_results: dict = field(default_factory=dict)
    hook_intents: set = field(default_factory=set)
    advisory_hook_attempts: dict = field(default_factory=dict)
    stop_vetoes: list = field(default_factory=list)
    model_history: bool = False
    # G01 slice B: the finish-closure durable facts and the answer facts, all
    # projected by this same pure replay. The unique (batch,call) namespace is
    # shared with the ordinary results above; a key can hold exactly one fact.
    finish_intents: dict = field(default_factory=dict)
    control_results: dict = field(default_factory=dict)
    finish_stops: dict = field(default_factory=dict)
    batch_document_digests: dict = field(default_factory=dict)
    user_answers: dict = field(default_factory=dict)
    # G01 feedback consumer: the durable bounded repair facts (and the named,
    # prompt-free decisions), projected by this same pure replay. They are
    # material, never authority: the renderer reads them from the log.
    feedback_prompts: dict = field(default_factory=dict)
    feedback_notes: dict = field(default_factory=dict)
    autonomy_repair_batches: set = field(default_factory=set)
    autonomy_repair_evidence: set = field(default_factory=set)
    # G14: the accepted plan updates, projected by this same pure replay. The plan
    # is never stored on the loop: `task_plan.replay_plan` reads this projection and
    # rebuilds the current plan, so a restarted process renders the same plan and a
    # crash between the durable event and the tool result cannot apply it twice.
    entry_watermark: int = 0
    run_id: str | None = None

    @classmethod
    def from_log(cls, entries, *, stop, batch_restorer, run_id=None):
        from .model_turns import ModelTurnResult
        state = cls()
        state.run_id = run_id
        for linked in entries:
            state.entry_watermark += 1
            try:
                item = json.loads(linked.entry.detail)
            except (ValueError, TypeError):
                continue
            if not isinstance(item, dict):
                continue
            if item.get("event") == "EXTENSION_HOOK_INTENT":
                state.hook_intents.add(str(item.get("invocation_id", "")))
            elif item.get("event") == "ADVISORY_HOOK_INTENT":
                state.advisory_hook_attempts[str(item.get("invocation_id", ""))] = item.get("point")
            elif item.get("event") == "EXTENSION_HOOK_RESULT":
                invocation_id = str(item.get("invocation_id", ""))
                entry = {key: value for key, value in item.items() if key not in ("event", "version")}
                state.hook_results[invocation_id] = dict(entry,
                    state=item.get('state') or ('RECORDED' if item.get('core_state')=='SETTLED'
                        else 'WAITING_FOR_APPROVAL' if not item.get('started',True) else 'UNKNOWN'))
                point = item.get("point")
                if point in ("post_tool", "stop") and isinstance(state.pending, dict):
                    boundary = (state.pending.get("batch_id"), state.pending.get("cursor"), point)
                    state.lifecycle_hooks.setdefault(boundary, set()).add(invocation_id)
                if point == "stop" and item.get("decision") in ("ASK", "DENY"):
                    batch_id = state.pending.get("batch_id", "") if isinstance(state.pending, dict) else ""
                    if batch_id:
                        state.stop_results[batch_id] = dict(outcome=RunOutcome.ASKED_HUMAN.value,
                            reason="EXTENSION_HOOK_ASK:stop")
            elif item.get("event") == "EXTENSION_STOP_RESULT":
                state.stop_results[str(item.get("turn_id", ""))] = item
            elif item.get("event") == "EXTENSION_STOP_VETO":
                # Preimage semantics: EVERY veto event advances the used-veto
                # high-water mark (max semantics applied at the registry sync),
                # and an allowed veto maps to ASKED_HUMAN with the veto reason.
                state.stop_vetoes.append(int(item.get("used", 0)))
                batch_id = str(item.get("turn_id", ""))
                if batch_id:
                    if item.get("allowed") is True:
                        state.stop_results[batch_id] = dict(outcome=RunOutcome.ASKED_HUMAN.value,
                            reason="EXTENSION_STOP_VETO:response_ended")
                    else:
                        state.stop_results[batch_id] = dict(outcome=RunOutcome.RESPONSE_ENDED.value,
                            reason="RESPONSE_ENDED")
            elif item.get("event") == "MODEL_V2_BATCH":
                try:
                    result = batch_restorer(item["document"])
                except (ValueError, TypeError):
                    return stop("MODEL_RECOVERY_DOCUMENT_INVALID")
                state.batches[result.turn_id] = (result,item["epoch"])
                state.batch_sources[result.turn_id] = item.get("model_reservation_id")
                # The committed document is the exact material the finish intent
                # later binds itself to, so its digest is taken here, once.
                try:
                    from .native_repair import sha256_canonical
                    state.batch_document_digests[result.turn_id] = sha256_canonical(item["document"])
                except (TypeError, ValueError):
                    state.batch_document_digests[result.turn_id] = ""
                state.history.append(("assistant",result));state.count += 1
                state.pending = dict(batch_id=result.turn_id,cursor=0,status="pending",epoch=item["epoch"],
                    authority_binding=item.get("authority_binding"),invocation_id="")
                state.model_history = True
            elif item.get("event") == "MODEL_V2_CURSOR":
                state.pending = item["state"];state.model_history = True
            elif item.get("event") == "MODEL_V2_FAILED":
                state.count+=1;state.model_history = True
            elif item.get("event") == "NATIVE_REPAIR_RUN_IDENTITY":
                state.repair_identities.append(item.get("identity"))
            elif item.get("event") == "NATIVE_FINISH_INTENT":
                try:
                    from .native_repair import NativeFinishIntentV1
                    intent = NativeFinishIntentV1.model_validate(
                        {k: v for k, v in item.items() if k not in ("event", "version")})
                except Exception:
                    return stop("FINISH_CONTROL_CONFLICT")
                # F3: finish_id is canonical — re-derive it instead of trusting
                # the stored value, so a forged self-consistent pair cannot pass.
                if state.run_id is not None:
                    from .native_repair import finish_id_of
                    try:
                        derived = finish_id_of(run_id=state.run_id, batch_id=intent.batch_id,
                            call_id=intent.call_id, model_identity_digest=intent.model_identity_digest,
                            arguments_digest=intent.arguments_digest,
                            schema_binding=intent.schema_binding,
                            finish_refs_digest=intent.finish_refs_digest)
                    except Exception:
                        return stop("FINISH_CONTROL_CONFLICT")
                    if derived != intent.finish_id:
                        return stop("FINISH_CONTROL_CONFLICT")
                key = (intent.batch_id, intent.call_id)
                if key in state.finish_intents:
                    return stop("FINISH_CONTROL_CONFLICT")
                state.finish_intents[key] = intent
            elif item.get("event") == "MODEL_V2_CONTROL_RESULT":
                try:
                    from .native_repair import (ModelV2ControlResultV1, complete_control_history,
                                                canonical_bytes)
                    control = ModelV2ControlResultV1.model_validate(
                        {k: v for k, v in item.items() if k not in ("event", "version")})
                except Exception:
                    return stop("FINISH_CONTROL_CONFLICT")
                key = (control.batch_id, control.call_id)
                if key in state.control_results or key in state.result_facts:
                    return stop("FINISH_CONTROL_CONFLICT")
                state.control_results[key] = control
                # The committed answer IS the wire history entry: project it once,
                # here, so a restart restores it without ever recording it twice.
                canonical = canonical_bytes(control.result).decode("utf-8")
                state.history.append(("control", dict(
                    control_result_id=control.control_result_id, call_id=control.call_id,
                    canonical=canonical, control=complete_control_history(control).model_dump(mode="json"))))
            elif item.get("event") == "NATIVE_REPAIR_STOP":
                finish_id = str(item.get("finish_id", ""))
                if finish_id:
                    prior = state.finish_stops.get(finish_id)
                    if prior is not None and prior != item:
                        return stop("FINISH_CONTROL_CONFLICT")
                    state.finish_stops[finish_id] = item
            elif item.get("event") == "USER_MATERIAL" and item.get("kind") == "answer":
                state.user_answers[str(item.get("question_id", ""))] = item.get("content")
            elif item.get("event") == "MODEL_V2_TASK_PLAN":
                # G14: one accepted update per event. The plan itself is validated by
                # `task_plan.replay_plan` reads the durable log at the point of use;
                # this reducer keeps no second projection of its own (review MED-1).
                pass
            elif item.get("event") == "NATIVE_REPAIR_FEEDBACK":
                # G01 feedback consumer (G01.1/G01.2): one durable bounded fact
                # per evidence id (or per proven-not-started refusal shape).
                # Two different facts for one key is a conflict, never a merge.
                key = str(item.get("feedback_key", ""))
                if key:
                    if key in state.feedback_prompts:
                        return stop("REPAIR_FEEDBACK_CONFLICT")
                    state.feedback_prompts[key] = dict(item)
            elif item.get("event") == "NATIVE_REPAIR_FEEDBACK_NOTE":
                key = str(item.get("note_key", ""))
                if key:
                    state.feedback_notes[key] = dict(item)
            elif item.get("event") == "AUTONOMY_REPAIR_READY":
                evidence_id = item.get("evidence_id")
                if (linked.entry.actor != Actor.RUNTIME or item.get("run_id") != run_id
                        or not isinstance(evidence_id, str) or not evidence_id.startswith("checked-")
                        or not state.pending or state.pending.get("status") != "complete"
                        or state.pending.get("batch_id") in state.autonomy_repair_batches
                        or evidence_id in state.autonomy_repair_evidence):
                    return stop("AUTONOMY_REPAIR_CHECKPOINT_CONFLICT")
                state.autonomy_repair_batches.add(state.pending["batch_id"])
                state.autonomy_repair_evidence.add(evidence_id)
            elif item.get("event") == "MODEL_V2_TOOL_RESULT":
                state.history.append(("tool",(item["call_id"],item["content"],item.get("artifact_id",""))))
                key = (item.get("batch_id"), item.get("call_id"))
                if key in state.control_results:
                    # An ordinary result can never grab the finish call the control
                    # result already closed: one shared (batch,call) namespace.
                    return stop("FINISH_CONTROL_CONFLICT")
                state.result_facts.setdefault(key, []).append(item)
                if item.get("feedback_kind") == "ARGUMENT_SCHEMA":
                    state.argument_feedback.add(key)
            elif item.get("event") == "PUBLIC_RESPONSE":
                state.public_text=item.get("public_text","");state.response_artifact_id=item.get("artifact_id","")
                if item.get("turn_id"):
                    state.published_responses[item["turn_id"]] = item
        # The watermark is advanced once per entry at the top of the loop above;
        # a second increment here doubled it and made the first post-replay
        # _collect_user_answers drain see an empty slice (UPG2 answer contract
        # regression, review F1).
        # Post-walk association checks over the whole committed sequence.
        for key in state.control_results:
            # An orphan answer without its committed intent is a conflict, never
            # a recoverable result.
            if key not in state.finish_intents:
                return stop("FINISH_CONTROL_CONFLICT")
        for key, intent in state.finish_intents.items():
            batch = state.batches.get(intent.batch_id)
            if batch is None or len(batch[0].actions) != 1:
                return stop("FINISH_CONTROL_CONFLICT")
            from .native_repair import finish_intent_matches_batch
            if not finish_intent_matches_batch(intent, action=batch[0].actions[0],
                                               batch_document_digest=state.batch_document_digests.get(intent.batch_id, "")):
                return stop("FINISH_CONTROL_CONFLICT")
            if state.repair_identities and intent.model_identity_digest != \
                    (state.repair_identities[0] or {}).get("model_identity_digest"):
                return stop("FINISH_CONTROL_CONFLICT")
            control = state.control_results.get(key)
            if control is not None:
                if control.finish_id != intent.finish_id \
                        or control.model_identity_digest != intent.model_identity_digest \
                        or control.run_binding_digest != intent.run_binding_digest:
                    return stop("FINISH_CONTROL_CONFLICT")
            elif isinstance(state.pending, dict) and state.pending.get("batch_id") == intent.batch_id \
                    and state.pending.get("status") == "complete" \
                    and type(state.pending.get("cursor")) is int and state.pending["cursor"] > 0:
                # A cursor that claims the finish call was consumed without any
                # committed result is the fake-complete shape: unknown, never replay.
                return stop("FINISH_CONTROL_RESULT_UNKNOWN")
        return state


def _collect_user_answers(log, answers: dict, watermark: int) -> int:
    """Collect operator answer facts appended after `watermark` into `answers`.

    Slice B structural ruling (g07 finish-reference, 2026-11-05): the answer
    scan that serves a pending operator question is reducer-extracted, so the
    loop body itself never walks the durable log on the path that also issues
    the completion proposal. Only the new tail is parsed; answers overwrite by
    question id, exactly like the scan it replaces.
    """
    entries = log.entries
    for linked in entries[watermark:]:
        try:
            material = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if isinstance(material, dict) and material.get("event") == "USER_MATERIAL" \
                and material.get("kind") == "answer":
            answers[str(material.get("question_id", ""))] = material.get("content")
    return len(entries)


@dataclass
class RunResult:
    """What the Runtime reports. A fact about the run, never a verdict about the task.

    `core_decision` is `None` only when the run never reached `PROPOSE_FINISH`. A `None` here must
    never be read as success — it means no decision was sought, which is different from a refusal.

    **R1.6 — why a non-terminal refusal is still reported.** `MORE_EVIDENCE_REQUIRED` is Core
    answering a proposal, but the transaction it belongs to does not close the run: the Runtime may
    comply and propose again. So `core_decision` carries the **last** Core decision seen, including
    one the loop continued past. B5 needs this: a run that is refused and then exhausts its turn
    budget before satisfying Core must report Core's refusal, not `None`. Reporting `None` would
    make a refused run indistinguishable from a run that never asked — and `None` is exactly the
    value `core_accepted` treats as "no decision", so the distinction is load-bearing.

    `core_accepted` stays strict: only an explicit `ACCEPTED` is acceptance, and a carried-forward
    refusal is not.
    """

    outcome: RunOutcome
    turns: int
    #: How many times the Runtime issued the `PROPOSE_FINISH` operation — i.e. how many completion
    #: transactions it opened. **R3.7 §25 narrowed this to operations.** Before R3.7 the counter
    #: was incremented whenever the *model* volunteered a finish, which conflated a model utterance
    #: with an ABI operation and made the number rise exactly when the boundary was being bypassed.
    #: It now agrees with the log metric `finish_proposals`, which counts `FINISH_PROPOSED` entries
    #: — the entries the loop writes only when it actually sends the proposal.
    finish_attempts: int
    core_decision: FinishDecision | None = None
    termination_reason: str = ""
    frontier_at_end: Frontier | None = None
    duplicate_work: int = 0
    public_text: str = ""
    response_artifact_id: str = ""

    @property
    def core_accepted(self) -> bool:
        """True only if Core explicitly accepted. A missing decision is NOT acceptance."""
        return (
            self.core_decision is not None
            and self.core_decision.verdict is FinishVerdict.ACCEPTED
        )


def classify_proposal(proposal: Proposal) -> StepKind:
    """Map a model's proposal onto a step kind. Closed on both sides.

    A `PROPOSE_FINISH` proposal maps to the `PROPOSE_FINISH` step, and no proposal can map to
    anything outside `StepKind`. This is the "classify proposal" step the owner named, and its
    smallness is intentional: a richer classifier would be a place where the Runtime interprets
    the model's intent, and interpretation is a step toward a second decider.
    """
    return {
        ProposalKind.TOOL_CALL: StepKind.EXECUTE,
        ProposalKind.REQUEST_INPUT: StepKind.ASK_HUMAN,
        ProposalKind.PROPOSE_FINISH: StepKind.PROPOSE_FINISH,
    }[proposal.kind]


@dataclass
class WorldFixture:
    """**RETIRED FROM PRODUCTION DISPATCH IN R2.3.** Kept only as a legacy test shim.

    §5/§32 require the WorldFixture to be retired from production, and §31 requires that the old
    dispatch path be **deleted** rather than left beside the new one. The loop no longer calls
    `execute`; dispatch goes through `Broker.dispatch` to a `ToolAdapter`. What this class still
    offers is its behaviour ("for action X, report pairs P"), now available as
    `DeterministicToolAdapter` — see `tools.py`.

    This class remains so that existing qualification transcripts and helper signatures keep
    resolving, and so the retirement is a *recorded* fact rather than a silent deletion. Its
    `execute` method is not reachable from the loop: `test_r23_red_broker_path.py`'s third control
    fails if `world.execute` reappears in `loop.py`.

    `retired_from_production_r2 = True` is the machine-readable marker (§32).
    """

    #: action name -> list of (criterion_id, evidence_id) it reports producing.
    effects: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    executed: list[str] = field(default_factory=list)

    #: §32's marker. A reader (or a control) can assert the retirement without a comment grep.
    retired_from_production_r2: bool = True

    def execute(self, action: str) -> tuple[tuple[str, str], ...]:
        """**Legacy.** Not called by the loop any more — see the class docstring."""
        self.executed.append(action)
        return self.effects.get(action, ())

    def as_adapter(self) -> "DeterministicToolAdapter":
        """Present this fixture's behaviour as a `ToolAdapter`, for the tests that need both.

        This is the bridge that makes the retirement non-breaking for qualification scenarios:
        a test may keep building a `WorldFixture` (because its `effects` dict is a convenient
        literal) and hand the adapter to a Broker.
        """
        from .tools import DeterministicToolAdapter

        return DeterministicToolAdapter(effects=dict(self.effects))


def _resume_turn(log: ExecutionLog) -> int:
    """§23 — how many turns of THIS run durable history has already spent.

    Every loop iteration reads the proof state exactly once and logs it, so the count of
    `PROOF_STATE_READ` entries is the run's spent-turn figure, reconstructed rather than minted. A
    resumed process therefore continues the *run's* budget: a nearly-exhausted run stays nearly
    exhausted, and restart-forever cannot buy unbounded attempts (§27). An empty (first-run) log
    yields 0 — the old behaviour, unchanged for the ordinary case.

    **R6.3 adds the delegation debit to the same figure, and R6.7 §0/§6 makes it the *whole* debit.**
    One `DELEGATION_STARTED` entry is written *at issue*, so:

      - issuing a delegation consumes a parent turn exactly as any other turn does, through the
        one durable counter the loop has rather than a second `child_budget` store;
      - the debit is durable **before** the child runs, so a child crash, a child block or a
        process death cannot refund it (§42/§44) — the entry is already history;
      - a restarted parent reconstructs the charge from the log, so "restart to reclaim the
        budget" is not a thing a parent can do (§45).

    **The R6.7 correction.** Until R6.7 this figure counted *one* unit per issue — the issue unit
    only. The child's `child_slice` was rendered into the entry's detail text and into the child's Z2
    frame, but no counter was debited by it, so a parent with `max_turns=4` spent 4 turns and its
    child dispatched 4 further actions: `tests/contract/test_r67_red_budget_mint.py` preserved that
    reading as `DELEGATION_CAPACITY_MINT`. The child's executable slice was minted *beside* the
    parent's envelope rather than carved from it.

    So the charge per issue is now `issue_unit_debits + child_slice` — the whole reservation, in the
    parent's own currency — and it is read back out of the durable entry by
    `delegation.delegation_charge` rather than re-derived. A delegation therefore *redistributes*
    the parent's envelope rather than minting capacity: a run that spends every turn delegating is
    bounded exactly like a run that spends every turn executing, and the turns reserved for a child
    are no longer available to the parent beside it.

    **Unused reserved capacity is not refunded** (R6.7 §6/§11): this figure is a projection over
    entries that are already history, so there is nowhere for a refund to come from — which is
    exactly why the rule is conservative rather than merely stated.
    """
    from .delegation import delegation_charge

    spent = 0
    for chained in log:
        entry = chained.entry
        if entry.kind is RuntimeEventKind.PROOF_STATE_READ:
            spent += 1
        elif entry.kind is RuntimeEventKind.DELEGATION_STARTED:
            spent += delegation_charge(entry).total
    return spent


def _lineage_id(detail: str) -> str:
    """The delegation id out of a lineage entry's `delegation=<id> ...` detail.

    Used only to build a **stable material key** for the handoff, so a re-derivation on restart
    produces the identical key and the identical bytes. A malformed entry yields `"unknown"`, which
    is honest and still stable — it never collides with a real delegation id.
    """
    for chunk in detail.split():
        if chunk.startswith("delegation="):
            return chunk[len("delegation="):]
    return "unknown"


def _recent_steps_from_log(log: ExecutionLog) -> list[tuple[StepKind, str]]:
    """§25/§26 — the churn window, reconstructed from the durable Scheduler decisions.

    Outcome A of the R5.8 §26 ruling: the convergence state **is** reconstructed durably. Each
    `SCHEDULER_CHOICE` detail carries the canonical `step=KIND because SOURCE:IDENT` prefix, which
    parses back into exactly the `(kind, motivator)` tuples the live loop appends — so a resumed
    process's churn detector sees the same history an uninterrupted run's would, and a mid-churn
    restart does not hand the stuck loop a fresh repetition window. Prose that does not parse is
    skipped, never guessed into a step kind.
    """
    out: list[tuple[StepKind, str]] = []
    for chained in log:
        entry = chained.entry
        if entry.kind is not RuntimeEventKind.SCHEDULER_CHOICE:
            continue
        head, _, rest = entry.detail.partition(" because ")
        if not head.startswith("step=") or not rest:
            continue
        try:
            out.append((StepKind(head[len("step="):]), rest))
        except ValueError:
            continue
    return out


#: **G12.1/L4.** How many DISTINCT target directories one drained batch's instruction scope
#: may carry. A batch that enters several directories would otherwise hide all but one of
#: them from the very turn that reacts to that work. The cap keeps the frame bounded; the
#: overflow is stated, never silent (`hidden_targets`).
MAX_INSTRUCTION_TARGETS = 4


def _target_of_action(action) -> str:
    """The path one batch action names, or `""` (never guessed)."""
    if not isinstance(action, dict):
        return ""
    arguments = action.get("arguments")
    if not isinstance(arguments, dict):
        return ""
    for name in ("path", "new_path"):
        value = arguments.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _directory_key(path: str) -> str:
    """The dedupe key for one target: its parent directory, separator-normalized.

    Two files in the same directory resolve to the same ancestor chain, so the directory is
    what makes two targets the same scope. A root-level file's key is `"."`.
    """
    normalized = path.replace("\\", "/")
    parent = normalized.rsplit("/", 1)[0] if "/" in normalized else "."
    return parent or "/"


def _last_action_target_scope(log: ExecutionLog) -> tuple[tuple[str, ...], int]:
    """**G12.1/L4.** The instruction scope the CURRENT turn serves, and the overflow.

    Why the log and not a loop field: the scope must survive a restart. A v2 run commits
    `MODEL_V2_BATCH` (the whole batch document) and `MODEL_V2_CURSOR` (batch id + cursor), so
    the action being served is `batches[batch_id].actions[cursor]` -- the exact pair the loop
    itself resumes from. Deriving it here means a resumed process compiles the same instruction
    scope the crashed one would have, and no second store can disagree with the durable record.

    **Mid-batch** (`cursor < len(actions)`): the scope is the ONE action about to run -- the
    same answer the pre-L4 code gave through its clamp, and the restart case that must not
    change.

    **Drained** (`cursor >= len(actions)`): the batch's WHOLE distinct scope -- every distinct
    parent directory the batch's path-naming actions touch, in batch order, capped at
    `MAX_INSTRUCTION_TARGETS`. The first return element is the target tuple; the second is how
    many FURTHER distinct directories were cut by the cap, so the frame can state the overflow
    instead of hiding it. This is what closes the one-turn lag: a batch that enters a directory
    and leaves it no longer hides that directory's rules from the turn reacting to the work.

    A v1 run has no batch/cursor pair; its `STARTED` line names the tool but not the path, and
    that is honest -- R4 does not invent a path the Broker was never given. So a v1 run's scope
    is empty and the declared instruction root applies, exactly as before G12.

    The scan is bounded by walking the log tail backwards and stopping at the first parseable
    answer. It parses only the two canonical JSON payloads the loop itself writes; prose that
    does not parse is skipped, never guessed into a target.
    """
    batch_id = ""
    cursor: int | None = None
    batch_document = None
    for chained in reversed(log.entries):
        entry = chained.entry
        if entry.kind is not RuntimeEventKind.MODEL_TURN or not entry.detail.startswith("{"):
            continue
        try:
            payload = json.loads(entry.detail)
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        event = payload.get("event")
        if event == "MODEL_V2_CURSOR" and cursor is None:
            state = payload.get("state")
            if isinstance(state, dict) and isinstance(state.get("cursor"), int) \
                    and isinstance(state.get("batch_id"), str):
                cursor = state["cursor"]
                batch_id = state["batch_id"]
        elif event == "MODEL_V2_BATCH" and batch_document is None:
            batch_document = payload.get("document")
        if cursor is not None and batch_document is not None:
            break
    if not batch_id or not isinstance(cursor, int) or not isinstance(batch_document, dict):
        return (), 0
    # The cursor names a BATCH ID, and the document must be that batch's. Taking the most recent
    # batch document regardless would pair the cursor of one turn with the actions of another --
    # the exact class of "two records that agree because nobody checked" this codebase refuses.
    if batch_document.get("turn_id") != batch_id:
        return (), 0
    actions = batch_document.get("actions")
    if not isinstance(actions, list) or not actions:
        return (), 0
    # Mid-batch: the scope is the ONE action about to run (`cursor` is the NEXT index), the
    # same answer the pre-L4 clamp gave and the restart case that must not change.
    if 0 <= cursor < len(actions):
        target = _target_of_action(actions[cursor])
        return ((target,) if target else ()), 0
    # Drained: the batch's WHOLE distinct parent-directory scope, in batch order, capped.
    ordered: list[tuple[str, str]] = []
    seen: set[str] = set()
    for action in actions:
        target = _target_of_action(action)
        if not target:
            continue
        key = _directory_key(target)
        if key in seen:
            continue
        seen.add(key)
        ordered.append((key, target))
    targets = tuple(target for _, target in ordered[:MAX_INSTRUCTION_TARGETS])
    return targets, max(0, len(ordered) - MAX_INSTRUCTION_TARGETS)


def _last_action_targets(log: ExecutionLog) -> tuple[str, ...]:
    """The scope tuple only; the overflow count is `_last_action_target_scope`'s second element."""
    return _last_action_target_scope(log)[0]


class RuntimeLoop:
    """The one control loop. Sequential, and unable to complete anything.

    Note the constructor: it takes a `CoreClient`, an adapter, a **Broker**, a scheduler and a
    config. It does **not** take a store, a database, a verifier or a checker — and, since R2.3,
    it does not take a `WorldFixture` either. The set of collaborators is the architectural claim,
    expressed as a signature, and the R2.3 change is visible in it: the loop can no longer reach a
    world directly, because it holds no world.

    **§31's single dispatch path.** `broker` is required, not optional. An optional broker would
    permit a caller to construct a loop that dispatches nothing, which is a *second* dispatch
    configuration — the thing §31 forbids. Making it required means there is exactly one way for
    an action to become real, and it goes through the Broker.
    """

    def __init__(
        self,
        *,
        core: CoreClient,
        adapter: ModelAdapter,
        broker: "Broker",
        scheduler: Scheduler | None = None,
        config: SchedulerConfig | None = None,
        task_authority: TaskAuthoritySnapshot | None = None,
        context_budget: ContextBudget | None = None,
        working_set: tuple[str, ...] = (),
        # UPG4 -- the roots instruction discovery may read. Empty means "no repository
        # instructions were offered", which is a STATE the frame reports, not a silent absence: a
        # loop nobody pointed at a repository must not invent one. Opt-in for the same reason
        # `durable` is: a caller that wants repo instructions in the model's context says so.
        instruction_roots: tuple[str, ...] = (),
        native_private_paths: tuple[str, ...] = (),
        control_state: object | None = None,
        artifacts: "ArtifactStore | None" = None,
        protocol_version: str | None = None,
        durable: bool = False,
        resume_prefix_causes: tuple[str, ...] = (),
        delegations: "DelegationPolicy | None" = None,
        writer_heartbeat: Callable[[], bool] | None = None,
        edit_journal: "EditJournal | None" = None,
        drain_inbox: Callable[[], object] | None = None,
        extension_tools: object | None = None,
        feed_back_not_started_refusals: bool = False,
        # G01 slice A: the same-session injected repair scope (see session.py).
        # None keeps the entire loop byte-identical on every non-qualified path.
        repair_scope: object | None = None,
        # G01 feedback consumer: the same-session consumer (see session.py). None
        # means this run has no consumer: no Core feedback query, no fact, no
        # prompt. A consumer that is present but no longer qualified produces
        # nothing either — the loop asks it every time.
        feedback_consumer: object | None = None,
        # G14: the trusted Host's plan-tool policy. None means this run carries no
        # plan tool, and every pre-G14 event sequence, frame byte and turn bound is
        # unchanged. When present the loop owns the durable plan event, the
        # optimistic version check, the Z3 projection and the no-progress stops.
        task_plan: object | None = None,
        # G13: the Host-gated skill-routing policy. None means this run offers no skill index at
        # all, and every pre-G13 frame is byte-identical. When present, the SUMMARIES of the
        # discovered-and-allowed skills join Z3 through `_working_material`; bodies never do.
        skill_policy: object | None = None,
        advisory_consumer: object | None = None,
        take_turn_images: Callable | None = None,
        # G04: the verified parent-conversation checkpoint (runtime/conversation_checkpoint.py).
        # None means this run inherits nothing and every pre-G04 frame is byte-identical. When
        # present, the parent's PUBLIC interactions join Z3 through `_working_material` as
        # OBSERVATION items: no authority, no approval, no budget and no settled effect is
        # inherited, and the checkpoint carries none of those by construction.
        conversation_checkpoint: object | None = None,
        autonomy_mode: str | None = None,
    ) -> None:
        # UPG2 -- the safe boundary where a durable inbox message is APPLIED.
        #
        # Called once at the TOP of every iteration, before the frontier is read, so a steer
        # affects the very turn it arrives on rather than the one after. The loop deliberately
        # does not know what an inbox is: it calls a callable and does not inspect the result.
        # That keeps the message vocabulary in the service layer and out of the kernel, which is
        # the same boundary discipline section 17 applies to tools.
        #
        # None means no inbox is wired, which is the honest default for a loop nobody attached
        # one to: an absent drain must not silently read as "the inbox was empty".
        self._drain_inbox = drain_inbox
        # WP05 (OPT08): feed a PROVEN not-started refusal back to the model as a
        # typed tool result so it can propose a new in-scope action, instead of
        # stopping the run on the first out-of-scope probe. Default OFF keeps the
        # old stop behaviour; the narrow hint is the only authority projection.
        self.feed_back_not_started_refusals = bool(feed_back_not_started_refusals)
        # WP05: one structured feedback per (turn, call), same keying as the
        # argument-schema feedback, so a resume cannot duplicate one.
        self._refusal_feedback: set[tuple[str, str]] = set()
        # UPG5 lifecycle hooks are an optional, explicit Session-owned extension family.
        # They may narrow a pending action or ask for a person; they never authorize dispatch.
        self.extension_tools = extension_tools
        # G01 slice A: the Host-confirmed repair scope. None means this run never
        # enters the repair gate: no identity event, no new stop, no new request.
        self.repair_scope = repair_scope
        # G01 feedback consumer: the one consumer, or None. It owns no budget and
        # no truth store; the durable facts live in this run's own log.
        self.feedback_consumer = feedback_consumer
        # G14 — the Host-gated plan tool policy, or None. The plan itself is NOT held
        # here: it is projected from the durable log on every use (`task_plan.replay_plan`
        # is the single reader), so a restarted process renders the same plan without a
        # second store that could disagree with the log. This field is policy only.
        self.task_plan = task_plan
        # G13 — the Host-gated skill-routing policy, or None. Like the plan, the INDEX is not held
        # here: it is projected from the workspace on demand (`last_skill_projection`), so it is
        # always a function of the CURRENT tree and policy. This field is policy only, so a skill
        # body cannot be cached in it and a changed tree cannot be served from a stale copy.
        self.skill_policy = skill_policy
        self.advisory_consumer = advisory_consumer
        self._take_turn_images = take_turn_images
        #: G13 — the LAST projection, kept only as the evidence a caller (a diagnostic, a test)
        #: can read. It is never the source of a frame: `_skill_material` re-projects every time,
        #: so a changed tree or policy cannot be served from this copy.
        self.last_skill_projection = None
        #: G04 — the verified parent-conversation checkpoint, or None. Held as an input, never as
        #: a durable fact of THIS run: it is the parent's material, re-verified at session open,
        #: and `_inheritance_material` re-renders it deterministically every turn.
        self.conversation_checkpoint = conversation_checkpoint
        self.autonomy_mode = autonomy_mode
        # How many times the drain was invoked, so a reader can tell "the hook ran and found
        # nothing" from "the hook was never wired". Those are different facts.
        self.inbox_drains = 0
        self.turn_at_boundary = 0
        self.finish_attempts_at_boundary = 0
        self.core = core
        self.adapter = adapter
        self.broker = broker
        self.config = config or SchedulerConfig()
        self.scheduler = scheduler or Scheduler(config=self.config)
        #: R4 — Z1's input. `None` means the Runtime was not given a task snapshot, and Z1 then says
        #: **UNAVAILABLE** in words rather than rendering an empty zone that would read as "a task
        #: with no constraints" (`docs/r4/R4-INTERFACE-PROPOSAL-TASKSPEC-PROJECTION.md`).
        self.task_authority = task_authority
        #: R4 — the explicit context budget. `None` means no pressure was declared, which is a state
        #: rather than a large number: the no-compaction case must stay observable (`06-…` §7.1 #9).
        self.context_budget = context_budget or ContextBudget()
        #: R4 §31 — a **declared** working set, the deterministic relevance input. R4 does no
        #: retrieval: no embeddings, no vector store, no semantic search, no relevance scorer.
        self.working_set = tuple(working_set)
        #: UPG4 -- where repository instructions are discovered from, and the cached result.
        #: Discovery is deterministic and I/O-bound, so it runs ONCE per loop rather than once
        #: per turn: a per-turn rescan would make the frame's bytes a function of filesystem
        #: timing, which is exactly the nondeterminism section 6.2 forbids.
        self.instruction_roots = tuple(instruction_roots)
        self.native_private_paths=tuple(native_private_paths)
        self._control_state = control_state
        #: **G12.3** -- the content-addressed snapshot cache. It is process-local on purpose: a
        #: restarted process holds a fresh cache, so its first use re-discovers and re-measures
        #: provenance instead of inheriting a previous process's answer. Nothing durable is
        #: trusted for instruction content -- the file itself is the source.
        self._instruction_cache = InstructionCache()
        #: **G12.1** -- the target is NOT held here. `_working_material` derives the action's
        #: path from the durable log on every call (`_last_action_target_scope`), so a restart
        #: re-derives the same scope instead of inheriting one from the previous process. A
        #: process-local copy would be a second store that could disagree with the log.
        self._instructions: DiscoveryResult | None = None
        self._instruction_error: str = ""
        #: UPG3 -- the output artifact store. `None` means no store was wired, which is a STATE the
        #: run reports rather than a silent absence: an output that was never captured must not read
        #: as one that was captured and lost. Opt-in for the same reason `durable` is -- a caller
        #: that wants paginated readback says so.
        self.artifacts: ArtifactStore | None = artifacts
        # D5: a fresh run declares the protocol of the loop it will actually execute — the v2
        # batch/cursor facts only for a contract_version-2 adapter. A v1 Scheduler-loop adapter
        # must not be told the v2 batch/cursor rules. An explicit version, or a resumed log's
        # binding adopted in `_open_log`, overrides this.
        self.protocol_version = protocol_version or (
            LATEST_PROTOCOL if getattr(adapter, "contract_version", 1) == 2 else PROTOCOL_V1
        )
        #: R5 §11/§74 — whether this loop's **Log** is durably implemented. Default `False`, because
        #: a durability claim nobody asked for is a durability claim nobody tested; a caller that
        #: wants a recoverable run says so and gets a file. Note it is the *same* `ExecutionLog`
        #: primitive either way: this flag chooses an implementation, not a different mechanism.
        self.durable = durable
        #: R5 §81 — the declared causes for a protected-prefix change at resume. A durable run's
        #: last `CONTEXT_COMPILED` record names the prefix the crashed process compiled under; a
        #: resumed process that would compile a *different* one must either declare why (spec or
        #: authority revision, here, at the API surface) or be refused. Empty means "no cause was
        #: declared", which is the honest default: an undeclared movement is a refusal, not a shrug.
        self._resume_prefix_causes = tuple(resume_prefix_causes)
        #: The durable prefix expectation, captured once at `_open_log` and spent on the first
        #: compile of this process. `None` for an in-memory log (the in-process §27 invariant
        #: covers that case) and after the comparison has run — the control is a resume-time gate,
        #: not a per-turn one.
        self._expected_prefix_hash: str | None = None
        #: Attempt counter, so ids are stable without a uuid and two attempts of the same body
        #: are distinguishable (§7's "what exact thing started?").
        #:
        #: R5 §60 — it is **seeded from the log** at the start of every run rather than assumed to
        #: begin at zero, so a restarted process continues the sequence instead of reissuing an id a
        #: previous process already used. For a fresh run the log is empty and the seed is 1, which
        #: is exactly the old behaviour.
        self._attempt_seq = 0
        #: R4 — the context-epoch timeline: a session-local counter over protected-prefix changes.
        #:
        #: It is *disposable* (§47/§49): delete it and the next frame starts a fresh timeline, which
        #: costs a cache invalidation and nothing else. It is not a store of truth — the facts it
        #: counts (task revision, authority revision, criterion set) live in Core and in the task
        #: snapshot, and this value only remembers what the *previous frame* was minted from.
        self._context_epoch = ContextEpoch()
        #: The log of the most recent `run()`, kept so an observer can recompute metrics from it.
        #:
        #: `RunResult` deliberately does NOT carry the log — the run's reported facts must stay
        #: independent of the transcript (that independence is what R1.6 Defect A repaired). But a
        #: run whose log were unreachable could not be observed at all, and §41 asks for metrics
        #: that are `f(log)`. This is a handle to the one log, not a copy of it.
        self.last_log: ExecutionLog | None = None
        #: R4 — the frame handed to the model on the turn that just ran, for a caller that wants to
        #: inspect it after the fact. Kept as a handle, not a cache: recomputing is the same bytes.
        self.last_context: CompiledContext | None = None
        #: R6.3 — the parent's declaration of *how* a delegated read-only child is bounded (the
        #: child's scripted adapter, its deny-only scope, and the delegated objective). `None` means
        #: this run issues no delegations: the DELEGATE branch then records a typed `BLOCKED`
        #: outcome instead of spinning, so a forced DELEGATE is *executable* (it produces exactly one
        #: typed child outcome) even when no policy was declared (§11: no spin, no silent no-op).
        self.delegations = delegations
        #: D2 — a same-thread liveness check for the already-acquired local writer/Core lease.
        #: It grants no action permission and decides no task fact. False only removes power: the
        #: loop stops before reading/dispatching another turn.
        self.writer_heartbeat = writer_heartbeat
        #: **DD3 — the run's edit journal, when the session enables it.** Passed through to every
        #: `broker.dispatch` as an argument (never a Broker field: the Broker holds no state), so
        #: a write's before-content is captured before the effect and confirmed by hash after it.
        #: `None` keeps the pre-DD3 behaviour exactly: no journal, no capture, no record.
        self.edit_journal = edit_journal
        #: R6.3 — the child's own log for the most recent delegation (brief §38: a child has its own
        #: stream, linked by lineage rather than spliced into the parent's). Kept as a handle for the
        #: same reason `last_log` is: the parent's log deliberately records only the *handoff*, so
        #: "what did the child actually do?" would otherwise be unobservable — and a delegated
        #: execution whose internals cannot be inspected is not a verified one.
        self.last_child_log: ExecutionLog | None = None
        #: R6.3 — the delegated objective and scope limits in force for the most recent child, so a
        #: caller can check what the child was bounded by without re-deriving the spec.
        self.last_delegation: DelegationSpec | None = None
        #: R6.3 — the frontier derived on the current turn, so a child's frontier can be built from
        #: the *live* term it was issued against rather than from a remembered copy. It is a handle
        #: to a derived value, replaced every turn, and never a store: the frontier it points at is
        #: itself recomputable from the log and Core.
        self._last_frontier: Frontier | None = None

    def run(self, *, spec_ref: str, run_id: str, start_wall_time: float | None = None) -> RunResult:
        """Standalone entry: open the log and Core run, then execute the shared loop."""

        return self._run(
            spec_ref=spec_ref,
            run_id=run_id,
            start_wall_time=start_wall_time,
        )

    def run_opened(
        self,
        *,
        spec_ref: str,
        run_id: str,
        log: ExecutionLog,
        authority_epoch: int,
        start_wall_time: float | None = None,
    ) -> RunResult:
        """Execute on the exact Core run/log an owning session already opened.

        This path performs no `open_run`, creates no log handle and appends no second
        `RUNTIME_STARTED`. The owning session is responsible for recovery and writer/lease
        acquisition before calling it.
        """

        return self._run(
            spec_ref=spec_ref,
            run_id=run_id,
            start_wall_time=start_wall_time,
            opened_log=log,
            opened_epoch=authority_epoch,
        )

    def _run(
        self,
        *,
        spec_ref: str,
        run_id: str,
        start_wall_time: float | None = None,
        opened_log: ExecutionLog | None = None,
        opened_epoch: int | None = None,
    ) -> RunResult:
        """Execute the loop to a typed terminal outcome.

        The sequence is the owner's §11 sequence and nothing more. Every branch returns a
        `RunResult`; none of them writes a completion.
        """
        t = start_wall_time if start_wall_time is not None else time.time()
        if opened_log is None:
            log = self._open_log(run_id=run_id, start_wall_time=t)
            self.last_log = log
            open_result = self.core.open_run(
                OpenRunRequest(spec_ref=spec_ref, idempotency_key=run_id)
            )
            epoch = open_result.authority_epoch
            log.append(
                actor=Actor.RUNTIME,
                kind=RuntimeEventKind.RUNTIME_STARTED,
                authority_epoch=epoch,
                wall_time=t,
                detail=f"spec_ref={spec_ref}",
            )
        else:
            if opened_log.run_id != run_id:
                raise ValueError(
                    f"opened log run id {opened_log.run_id!r} does not match {run_id!r}"
                )
            if opened_epoch is None:
                raise ValueError("opened run requires an authority epoch")
            if type(opened_epoch) is not int:
                raise TypeError("authority epoch must be an integer")
            if opened_epoch < 0:
                raise ValueError("authority epoch must be non-negative")
            log = opened_log
            self.last_log = log
            epoch = opened_epoch
            if isinstance(log, DurableExecutionLog):
                self._expected_prefix_hash = expected_prefix_from_log(log)
                # D5 — resume under the protocol the run was bound to; a log without a binding
                # token predates ZR-PROTOCOL-2 and stays v1, so its prefix recomputes unchanged.
                recovered_protocol = protocol_version_from_log(log)
                if recovered_protocol is not None:
                    self.protocol_version = recovered_protocol

        # §60: continue the attempt sequence rather than restarting it.
        self._attempt_seq = next_attempt_number(log) - 1

        recent: list[tuple[StepKind, str]] = _recent_steps_from_log(log)
        finish_attempts = 0
        # §23 — the run's turn counter is **reconstructed from durable history**, never minted
        # fresh: a nearly-exhausted run that restarts is still nearly exhausted, and repeated
        # restarts cannot buy unbounded attempts (§27). A fresh log yields 0, which is exactly the
        # old behaviour for a first run.
        turn = _resume_turn(log)
        last_outcome: SchedulerOutcome | None = None

        #: The last `residual_deficit` Core named when it refused a finish proposal. This is a
        #: **Core-origin signal held for exactly one turn**, not a store: it is *replaced* on every
        #: refusal and never merged, so nothing accumulates. It exists because Core's refusal names
        #: the `"crit::ev"` pairs it still wants, and the Runtime's next proposal is its compliance
        #: with that request. Reading a Core decision and acting on it is not the Runtime asserting
        #: a binding — the deficit is Core's own words.
        #:
        #: It is deliberately NOT derived from the `ExecutionLog`. A2/A3 pass because this value's
        #: only producer is a Core response; deleting or corrupting the transcript cannot reach it.
        core_named_deficit: tuple[str, ...] = ()
        #: The last `FinishDecision` Core returned, even a non-terminal one the loop continued
        #: past. Carried so a run that is refused and then hits the turn budget still reports
        #: Core's refusal rather than `None` — B5's whole point.
        last_core_decision: FinishDecision | None = None
        #: **Core's own locators, as returned by `settle_effect`, for every settled invocation this
        #: run produced.** Run-scoped and in-memory: the strings come from Core's answer, and they
        #: are carried rather than re-derived because `derive_ref_projection` guarantees no signature
        #: exists through which the Runtime transcript could supply a finish reference.
        #:
        #: Each entry is `(criterion_id, locator)` where the *locator* is Core's and the *criterion*
        #: is one Core itself reports for this run. The separation matters: the locator is a Core
        #: fact, and the criterion names what the task is *for*.
        #:
        #: Held on `self` rather than as a local because `_settle_at_core` — the method that learns
        #: them — runs outside this loop body. Reset at the start of `_run`, so a loop reused for a
        #: second run cannot carry the first run's evidence into it.
        self.core_settlement_refs: list[tuple[str, str]] = []
        #: The criteria Core's view reported for this run, refreshed every turn. Empty means Core
        #: named none, in which case no claim is offered — see the settle site.
        self.core_named_criteria: tuple[str, ...] = ()

        if getattr(self.adapter, "contract_version", 1) == 2:
            return self._run_v2(log=log, epoch=epoch, run_id=run_id, start_wall_time=t)

        while True:
            self.turn_at_boundary = turn
            self._poll_native_jobs()
            self.finish_attempts_at_boundary = finish_attempts
            # 0. UPG2 -- the safe boundary. A durable inbox message is applied HERE, between
            # iterations and never during one, so a tool call already in flight is not
            # interrupted. Draining before the frontier read means a steer lands on this turn.
            #
            # The call is guarded but its failure is NOT swallowed into a successful run: a
            # service that raises is a wiring fault, and continuing would apply nothing while
            # the run reported progress.
            if self._drain_inbox is not None:
                self.inbox_drains += 1
                self._drain_inbox()
            control = self._control_state() if self._control_state is not None else "running"
            if control in ("pause", "cancel"):
                reason = "USER_" + control.upper()
                log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.RUNTIME_STOPPED,
                           authority_epoch=epoch, wall_time=t + turn, detail=reason)
                return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY, turns=turn,
                                 finish_attempts=finish_attempts, core_decision=last_core_decision,
                                 termination_reason=reason)
            if not self._writer_is_live():
                return self._writer_lost_result(
                    log=log,
                    epoch=epoch,
                    wall_time=t + turn,
                    turn=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                )
            # 1. read the derived frontier ---------------------------------------------
            frontier, core_view, unavailable = self._read_frontier(
                log=log, epoch=epoch, turn=turn, wall_time=t + turn
            )
            # R6.3 — keep a handle to *this turn's* frontier, so a delegation issued below binds to
            # the live term rather than to a remembered one (§14/§46).
            self._last_frontier = frontier
            # Remember which criteria Core itself names for this run, so a settlement below can be
            # attributed to one. This is a **projection input, not a store**: it is replaced every
            # turn, and if Core names nothing then nothing is offered.
            self.core_named_criteria = tuple(
                getattr(core_view, "unproven_criteria", ()) or ()
            )

            # 1a. derive the Core-origin reference projection (R1.6 Defect A repair) -----
            # Built from the SAME turn's Core view — never from the Runtime transcript — and then
            # folded with the pairs Core itself named in its last refusal. Both inputs are Core
            # origin; neither is the log.
            #
            # The fold is a REPLACEMENT, not a union: `with_core_deficit` discards any pairs a
            # previous deficit contributed, so successive refusals cannot accumulate a growing ref
            # set on the Runtime side. A union would be a Runtime-side store in all but name.
            ref_projection = derive_ref_projection(
                core_view=core_view, authority_epoch=epoch
            ).with_core_deficit(
                residual_deficit=core_named_deficit, authority_epoch=epoch
            )
            # Fold in the refs Core's own settlement answers imply. This is the third Core signal
            # (`RefOrigin.CORE_SETTLEMENT`) and it is what makes a finish proposal carry evidence
            # Core can actually bind: `propose_finish` takes locator claims, and Core resolves a
            # claim equal to a locator it derived itself.
            #
            # **Carried across turns, unlike deficit refs, and for a reason.** A deficit is Core's
            # latest statement of what it wants and replaces the previous one; a settlement is a
            # durable answer about an effect that already happened and stays true.
            #
            # The accumulator lives on the loop (run-scoped) rather than being re-derived from the
            # log, because `derive_ref_projection`'s whole guarantee is that no signature exists
            # through which the transcript could supply a finish reference. Rebuilding these from
            # log entries would reintroduce exactly that door; carrying the strings Core returned,
            # in memory, for the duration of one run does not.
            for criterion_id, locator in self.core_settlement_refs:
                ref_projection = ref_projection.with_core_settlement(
                    locators=(locator,),
                    criterion_id=criterion_id,
                    authority_epoch=epoch,
                )

            # 2. schedule --------------------------------------------------------------
            outcome = self.scheduler.decide(
                frontier=frontier, turn=turn, recent_steps=tuple(recent),
                delegated_terms=delegated_term_keys(log),
            )
            last_outcome = outcome

            # 3. terminal outcomes -----------------------------------------------------
            if isinstance(outcome, StopForSafety):
                log.append(
                    actor=Actor.SCHEDULER,
                    kind=RuntimeEventKind.RUNTIME_STOPPED,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"STOP_FOR_SAFETY: {outcome.reason}",
                )
                return RunResult(
                    outcome=RunOutcome.STOPPED_FOR_SAFETY,
                    turns=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                    termination_reason=outcome.reason,
                    frontier_at_end=frontier,
                )

            if isinstance(outcome, AskHuman):
                log.append(
                    actor=Actor.SCHEDULER,
                    kind=RuntimeEventKind.RUNTIME_STOPPED,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"ASK_HUMAN: {outcome.reason}",
                )
                return RunResult(
                    outcome=RunOutcome.ASKED_HUMAN,
                    turns=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                    termination_reason=outcome.reason,
                    frontier_at_end=frontier,
                )

            if isinstance(outcome, Terminate):
                log.append(
                    actor=Actor.SCHEDULER,
                    kind=RuntimeEventKind.RUNTIME_STOPPED,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"TERMINATE[{outcome.kind.value}]: {outcome.reason}",
                )
                return RunResult(
                    outcome=RunOutcome.TERMINATED,
                    turns=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                    termination_reason=f"{outcome.kind.value}: {outcome.reason}",
                    frontier_at_end=frontier,
                )

            assert isinstance(outcome, Step)

            # 4. a step: ask the model, classify, then act ------------------------------
            #
            # **R4 §17/§42/§43 — the ONE model-input path.** The exact order is the brief's own:
            #
            #     Core proof state -> Frontier -> Scheduler step -> ContextCompiler -> ModelAdapter
            #
            # The Scheduler has just decided; its decision is logged immediately below as Runtime
            # control state; then the compiler projects the task snapshot, the Frontier and that
            # decision into one provider-neutral frame, and the adapter is handed **that frame and
            # nothing else**. There is no second channel: no summary string, no requested-step field,
            # no recent-action list, and no `frontier.describe()` on this path — each of those was a
            # parallel representation of state the frame already carries, which is what §43 retires.
            log.append(
                actor=Actor.SCHEDULER,
                kind=RuntimeEventKind.SCHEDULER_CHOICE,
                authority_epoch=epoch,
                wall_time=t + turn,
                # R3.6: `step=` is a canonical prefix, not decoration. §41 counts repair cycles,
                # and a metric that has to guess which word of a prose sentence is the step kind
                # is a metric that breaks silently the day the sentence is reworded.
                detail=(
                    f"step={outcome.kind.value} because "
                    f"{outcome.motivated_by[0]}:{outcome.motivated_by[1]}"
                ),
            )

            # ---- R6.3: DELEGATE is an executable step, and this is its consumer ----------
            #
            # Measured at R6.1: forcing DELEGATE made the loop spin — no consumer, no turn
            # increment, `max_turns` never reached. The brief's §11 requires the fixed property:
            # scheduling DELEGATE must **either** create exactly one child execution **or** return
            # a typed BLOCKED/FAILED child outcome, and it must advance the turn counter either way.
            #
            # The branch sits here — after the Scheduler's decision is logged and *before* the
            # parent's model turn — because a delegation's content is not model content. The
            # Scheduler already named the target term (its `motivated_by`), the spec is built from
            # the live Frontier and the declared policy, and the child has its own scripted model.
            # Asking the parent's adapter for a proposal here would consume a parent model request
            # for content that is then discarded, and would put a `MODEL_TURN` entry in the log
            # describing a turn that never happened.
            if outcome.kind is StepKind.DELEGATE:
                if not self._writer_is_live():
                    return self._writer_lost_result(
                        log=log,
                        epoch=epoch,
                        wall_time=t + turn,
                        turn=turn,
                        finish_attempts=finish_attempts,
                        core_decision=last_core_decision,
                        frontier=frontier,
                    )
                # R6.7 §7 — `_delegate` returns the turn counter **advanced by its whole charge**:
                # the DELEGATE turn it served *plus* the capacity it reserved for the child. The
                # caller therefore does not add its own `+ 1` here: the charge arithmetic has one
                # owner (the method that issues the delegation), so the parent's remaining capacity
                # in *this* lifetime shrinks by the child's slice exactly as the durable figure does.
                # Without that, the reservation would only bind at the next process start, and a
                # parent could spend the turns it had already promised to its child (R6.7 §9).
                turn = self._delegate(
                    frontier=frontier,
                    motivated_by=outcome.motivated_by,
                    run_id=run_id,
                    epoch=epoch,
                    turn=turn,
                    wall_time=t + turn,
                    log=log,
                )
                recent.append((StepKind.DELEGATE, outcome.motivated_by[1]))
                continue

            frame = self._compile_context(
                frontier=frontier,
                scheduled=outcome.kind,
                motivated_by=outcome.motivated_by,
                recent=recent,
                turn=turn,
                log=log,
            )
            # §81 — before this frame reaches the model or the log, a resumed process's protected
            # prefix is what the durable history says it should be, or the movement was declared.
            self._check_resume_prefix(frame)
            for entry_kind, detail in context_log_entries(frame, turn=turn):
                log.append(
                    actor=Actor.RUNTIME,
                    kind=entry_kind,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=detail,
                )
            # `06-…` §3: "a compiled context is a candidate until it is emitted; speculative
            # compilations never advance the epoch." The frame is emitted on the next statement, so
            # this is the one place the epoch timeline moves — and it is *the caller's* act, which is
            # what keeps `compile_context` a pure function (§19).
            self._context_epoch = frame.epoch
            self.last_context = frame

            turn_input = self._model_turn_input(
                run_id=run_id,
                turn=turn,
                frame=frame,
            )
            if not self._writer_is_live():
                return self._writer_lost_result(
                    log=log,
                    epoch=epoch,
                    wall_time=t + turn,
                    turn=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                    frontier=frontier,
                )
            proposal = self._call_model_with_cache_telemetry(self.adapter.propose, turn_input, log, epoch)
            if not self._writer_is_live():
                return self._writer_lost_result(
                    log=log,
                    epoch=epoch,
                    wall_time=t + turn,
                    turn=turn,
                    finish_attempts=finish_attempts,
                    core_decision=last_core_decision,
                    frontier=frontier,
                )
            classified = classify_proposal(proposal)

            # ---- R3.7 §7/§8: the Scheduler owns the step kind -------------------------
            #
            # `served` is the step the Runtime will act on this turn. It comes from the
            # Scheduler, not from the model's proposal — see `_served_step`.
            served = self._served_step(scheduled=outcome.kind, classified=classified)
            #: §8: the one case that must never open a completion transaction. A model may
            #: always *say* "we are done"; it may not make the Runtime issue the ABI operation.
            finish_not_scheduled = (
                classified is StepKind.PROPOSE_FINISH
                and served is not StepKind.PROPOSE_FINISH
            )

            log.append(
                actor=Actor.MODEL,
                kind=RuntimeEventKind.MODEL_TURN,
                authority_epoch=epoch,
                wall_time=t + turn,
                # §24: the model's proposal is recorded **as the model's proposal**, and when the
                # Scheduler did not schedule it the entry says so in a canonical form. R3.6 split
                # "the Runtime proposed" from "Core answered" and called the kind pair
                # `FINISH_PROPOSED` / `CORE_FINISH_DECISION`; `FINISH_PROPOSED` now means the
                # Runtime actually sent the proposal, so a suppressed model claim must not be
                # recorded under it — that would re-conflate exactly what R3.6 separated. §25
                # makes this the load-bearing consequence: `finish_proposals` counts the
                # operations the Runtime issued, so it must not count model utterances.
                detail=(
                    f"{proposal.kind.value} {proposal.action} {proposal.args_digest}"
                    + (
                        f" FINISH_NOT_SCHEDULED step={outcome.kind.value}"
                        if finish_not_scheduled
                        else ""
                    )
                ),
            )

            if finish_not_scheduled:
                # §9 — do NOT discard the model's claim. It is now a recorded model fact, above,
                # where churn detection, false-finish measurement and B15 can all see it. §23 —
                # the Runtime's language is `FINISH_NOT_SCHEDULED`, never `FINISH_DENIED`: the
                # Scheduler may decline to *bother* proposing, and only Core may deny or accept
                # completion.
                #
                # §11 — the mismatch advances through the existing convergence machinery rather
                # than a new one. Nothing is fabricated: the Runtime does not invent the repair or
                # the observation the step asked for, and it does not reinterpret the model's
                # "finish" as a tool action. The turn records the step the Scheduler chose with
                # the content the model supplied, and the next turn re-derives the Frontier from
                # Core again.
                #
                # §12 — there is deliberately NO finish-refusal counter and no second bound. The
                # Scheduler's churn detector and the single `max_turns` bound are the only
                # semantic owners of convergence, and a refusal that repeats is therefore
                # observed as churn and ends in a typed `Terminate`/`StopForSafety` carrying a
                # residual deficit. A counter here would be the second semantic bound Defect B
                # removed.
                #
                # G14.2: this paragraph, and this branch, are the V1 loop's. A v2 run
                # (`_run_v2`) never reaches them: it compiles a fixed `EXECUTE` marker per turn
                # and drains a complete model batch through a durable cursor, so "exactly one
                # step is served per turn" is not what the product loop does. `_run_v2`'s own
                # docstring carries the accurate v2 description and its bounds.
                #
                # The history entry records "the Scheduler chose <step>, and the content the model
                # supplied was a finish claim". It cannot be an empty second element:
                # `Step.motivated_by` refuses an empty motivator, and it must not be, because the
                # churn detector keys on exactly this pair — a model that declines to serve the
                # scheduled step for several turns has to be *visible* as repetition, otherwise
                # the run would look like progress while nothing was happening.
                recent.append((outcome.kind, proposal.action or proposal.kind.value))
                turn += 1
                continue

            # The served step, not the classified proposal, is what the rest of the turn uses.
            effective = served

            if effective is StepKind.PROPOSE_FINISH:
                finish_attempts += 1
                # R3.6 — the proposal is recorded *as a proposal*.
                #
                # Until R3.6 the only `FINISH_PROPOSED` entry was written after Core had already
                # answered, and it carried the verdict in its detail. One type therefore named two
                # different things: the Runtime's act of proposing, and Core's act of answering.
                # `derive_frontier` even reads `FINISH_PROPOSED` as "this work is settled". That
                # is the §18 defect class again — one type, two incompatible semantics — and like
                # §18 it is fixed by splitting the type, not by re-reading the prose.
                log.append(
                    actor=Actor.RUNTIME,
                    kind=RuntimeEventKind.FINISH_PROPOSED,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"finish proposed to Core paired={len(ref_projection.paired)}",
                )
                decision = self._propose_finish(epoch=epoch, refs=ref_projection)
                if decision is None:
                    # A refusal at the ABI level (stale epoch, version drift). Typed, not raised.
                    recent.append((StepKind.REPAIR, "ABI_REFUSAL"))
                    turn += 1
                    continue

                # R1.6 — Defect A repair, part 2: Core's *request* is distinguished from Core's
                # *verdict*.
                #
                # `MORE_EVIDENCE_REQUIRED` is not a terminal decision. Per
                # `14-VERIFIED-COMPLETION-TRANSACTION.md` §2 it is emitted *inside* the completion
                # transaction as Core's answer to one proposal, alongside `DENY(reason, ids)` — and
                # the transaction is per-proposal. Treating it as terminal is what made R1 unable
                # to reach ACCEPTED once the transcript stopped being the ref source: the Runtime
                # proposed an empty ref set (the ABI does not disclose the pairing before a
                # refusal), Core answered "here is what I still want", and the loop ended instead
                # of complying.
                #
                # So the loop continues, and the pairs Core named are carried into the next
                # derivation via `core_named_deficit` — a Core-origin signal, replaced not merged.
                #
                # **There is deliberately no new bound here.** The owner's §12/§14 ruling is that
                # the Scheduler is the single semantic owner of convergence, and it already checks
                # `turn >= max_turns` first on every iteration. A re-proposal loop needs no separate
                # counter: the same `max_turns` bound that governs every other step governs this
                # one, and exhaustion yields the Scheduler's typed `BUDGET_EXHAUSTED` with a
                # residual deficit. Adding a second counter for re-proposals would recreate exactly
                # the defect Defect B removed.
                if decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED:
                    core_named_deficit = tuple(decision.residual_deficit)
                    last_core_decision = decision
                    log.append(
                        actor=Actor.CORE,
                        # Core's answer to a finish proposal — its own kind, not MODEL_TURN and
                        # not FINISH_PROPOSED (see the append above the proposal).
                        kind=RuntimeEventKind.CORE_FINISH_DECISION,
                        authority_epoch=epoch,
                        wall_time=t + turn,
                        detail=f"decision={decision.verdict.value} deficit={core_named_deficit}",
                        core_quote=CoreQuote.of(
                            decision.verdict.value,
                            authority_epoch=decision.decided_under_authority_epoch,
                            core_build="core-or-fixture",
                        ),
                    )
                    recent.append((StepKind.PROPOSE_FINISH, "MORE_EVIDENCE_REQUIRED"))
                    turn += 1
                    continue

                log.append(
                    actor=Actor.CORE,
                    kind=RuntimeEventKind.CORE_FINISH_DECISION,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"decision={decision.verdict.value}",
                    core_quote=CoreQuote.of(
                        decision.verdict.value,
                        authority_epoch=decision.decided_under_authority_epoch,
                        core_build="core-or-fixture",
                    ),
                )

                # `ACCEPTED` / `REFUSED` / `BLOCKED` are terminal: the transaction is over and the
                # run carries Core's decision.
                return RunResult(
                    outcome=RunOutcome.CORE_DECIDED,
                    turns=turn + 1,
                    finish_attempts=finish_attempts,
                    core_decision=decision,
                    frontier_at_end=frontier,
                )

            if effective is StepKind.ASK_HUMAN:
                # Reached only when the MODEL asked for input (`ProposalKind.REQUEST_INPUT`),
                # because the Scheduler never returns `Step(kind=ASK_HUMAN)` — rule 3 returns the
                # terminal `AskHuman` outcome instead, and the loop handles that before the model
                # is consulted. So this is the one control-flow decision the model still makes for
                # itself, and R3.7 §14 disposes of it as **CLASSIFIED, NOT MANDATED**:
                #
                #   - it cannot produce a completion (the run ends ASKED_HUMAN, a typed
                #     non-success, and `core_accepted` stays False), so it is not the
                #     `PROOF_STATE_SCHEDULER_BYPASS` class;
                #   - it *is* a model-replaces-the-scheduled-step case in §7's sense, recorded in
                #     the proposal matrix (`docs/r3.7/R3.7-HARDENING-RECORD.md`) so R4 inherits a
                #     measured control model rather than an accidental one;
                #   - §14 says only `PROPOSE_FINISH` dominance is mandatory in R3.7, and §15/§16's
                #     gate clause is about REPAIR/OBSERVE *executability*, which this is not.
                #     So it is left as measured rather than changed silently.
                log.append(
                    actor=Actor.SCHEDULER,
                    kind=RuntimeEventKind.RUNTIME_STOPPED,
                    authority_epoch=epoch,
                    wall_time=t + turn,
                    detail=f"ASK_HUMAN via model: {proposal.rationale}",
                )
                return RunResult(
                    outcome=RunOutcome.ASKED_HUMAN,
                    turns=turn + 1,
                    finish_attempts=finish_attempts,
                    termination_reason=proposal.rationale or "model requested input",
                    frontier_at_end=frontier,
                )

            # 5. dispatch through the Broker — the single path (§16/§31) ------------------
            #
            # **R2.3 replaced `self.world.execute(proposal.action)` with this.** The old site was
            # an ungated dispatch: a bare action string, no attempt, no authorization, no STARTED
            # record. The three loop-level red controls in `test_r21_red_*`/`test_r22_red_*` and
            # `test_r23_red_broker_path.py` are what measured it, and they go green here.
            #
            # Note what the loop does NOT do: it does not consult the registry, does not ask Core
            # for authorization, does not write STARTED. Those are the Broker's (§16's list), and
            # the loop's contribution is to hand it a proposal and read back a result. That
            # separation is why there is exactly one dispatch implementation to audit.
            #
            # **R3.7 §7 changed the guard, not the path.** It used to read `is StepKind.EXECUTE`,
            # which meant the Scheduler could choose REPAIR or OBSERVE and the step would be
            # recorded and then never executed: §15's "a label in Scheduler history", §16's
            # "control-flow label with no executable meaning", §17's "dashboard, not a control
            # plane". The guard is now "the served step consumes an action, and the model supplied
            # one", so the Scheduler's choice has executable semantics for every action-consuming
            # kind while there is still exactly one dispatch implementation.
            produced: tuple[tuple[str, str], ...] = ()
            if effective in _ACTION_CONSUMING_STEPS and proposal.kind is ProposalKind.TOOL_CALL:
                self._attempt_seq += 1
                invocation_id = f"{run_id}:inv-{self._attempt_seq}"
                dispatch = self.broker.dispatch(
                    proposal=ActionProposal(
                        tool_id=proposal.action,
                        args_digest=proposal.args_digest,
                        # **DD1.** The model's arguments have to survive this construction or the
                        # adapter cannot execute the call it was asked to make -- it would receive
                        # an empty argument mapping and, for a real tool, either refuse or act on
                        # the wrong path. `ActionProposal.__post_init__` derives `args_digest` from
                        # this, so the body Core authorizes and the body the adapter runs stay one
                        # object rather than two that agree because an author kept them in step.
                        call=proposal.call,
                    ),
                    attempt_id=f"{run_id}:att-{self._attempt_seq}",
                    invocation_id=invocation_id,
                    authority_epoch=epoch,
                    log=log,
                    wall_time=t + turn,
                    attempt_number=self._attempt_seq,
                    journal=self.edit_journal,
                )
                # **R9 C2-R2C — the effect is reported to Core** (`settle_effect`, ABI/0.4).
                # §26's order is already guaranteed by the Broker: the world effect happened
                # exactly once inside `dispatch`, and the durable `SETTLED` entry — carrying
                # the result digest and the receipt since C2-R2A — was appended before this
                # call. Settlement reports past execution; it never dispatches one.
                self._settle_to_core(
                    dispatch, invocation_id=invocation_id,
                    epoch=epoch, log=log, wall_time=t + turn,
                )
                # UPG3 -- capture the output BEFORE it is used, and only publish a pointer once the
                # readable record exists. The order is the contract: a pointer to something nobody
                # can read converts "we lost the output" into "the output is fine", and only the
                # first is actionable.
                self._capture_output(dispatch, invocation_id=invocation_id)
                produced = self._pairs_from(dispatch)
                if dispatch.refused_before_start:
                    # A typed refusal, not an exception. In R2 the loop records it and moves on;
                    # the Scheduler remains the single owner of convergence, so a refusal does not
                    # introduce a second bound.
                    log.append(
                        actor=Actor.RUNTIME,
                        kind=RuntimeEventKind.ACTION_PROPOSED,
                        authority_epoch=epoch,
                        wall_time=t + turn,
                        detail=(
                            f"dispatch refused for {proposal.action!r}: {dispatch.refusal_reason}"
                        ),
                    )
            # The Scheduler's step kind and the model's action string: this is the history the
            # Scheduler's churn detector reads. It records the *served* step rather than an
            # "EXECUTE because something was produced" rewrite, because a REPAIR that produced
            # material is still a REPAIR step and the detector's whole job is to notice the
            # Scheduler choosing the same step on unchanged proof state.
            #
            # `or proposal.kind.value` keeps the element **non-empty** for a proposal that carries
            # no action (a model that asked for input, say). An empty string here would make
            # `Step.motivated_by` unconstructible the moment the detector reported churn — a latent
            # `ValueError` inside the convergence machinery, avoided by recording what was
            # actually supplied rather than an absence.
            recent.append((effective, proposal.action or proposal.kind.value))

            for criterion_id, evidence_id in produced:
                # **Runtime-local only. No frame crosses here** (R9 C2-R0, §11 of the C2-R0 brief).
                #
                # This loop used to call `self.core.record_event(...)` once per pair -- the single
                # production `record_event` call site in the repository -- and then branch on Core's
                # admission answer, logging `"record refused"` under `MODEL_TURN` when it came back
                # negative. Both halves are gone, and neither is replaced by another Core write:
                #
                #   * the operation does not exist in ABI/0.3, so `self.core.record_event` is not a
                #     method any more and this could not be written if it were wanted;
                #   * the information the call carried (a criterion/evidence pairing produced by a
                #     tool adapter) is **already Runtime-local**: `_record` writes it to the Runtime's
                #     own durable log as `OBSERVATION_RECORDED`, which is the runtime's telemetry
                #     path (`runtime/durability.py`), and `_working_material` reads it back from there.
                #
                # The measured reason there was nothing to forward: no fact class in the Runtime's
                # semantic-admission table is simultaneously Guest-originated, required to be durable
                # in Core and without an existing signed route
                # (`docs/r9/R9-C2R0-SEMANTIC-ADMISSION-TABLE.md`). The pairing is a *claim* about
                # admissibility, and admissibility is Core's: it travels as a locator on
                # `propose_finish` and Core resolves it against the observations Core holds.
                self._record(log=log, epoch=epoch, wall_time=t + turn,
                             criterion_id=criterion_id, evidence_id=evidence_id)

            turn += 1

            # R1.6 — Defect B repair: the `turn > max_turns * 2` fallback bound is DELETED.
            #
            # The owner's §12 ruling: "There should be ONE semantic owner for convergence/safety
            # termination." The Scheduler is that owner. It checks `turn >= max_turns` FIRST in
            # `decide()` and returns `Terminate(BUDGET_EXHAUSTED, deficit=...)`, so a bound is
            # reached as a typed scheduled outcome carrying a residual deficit — never as a bare
            # loop exit.
            #
            # What the deleted branch was, recorded because D11 requires it (§15): an
            # UNREGISTERED second bound. It had no `STOP_FOR_SAFETY` value, no residual deficit,
            # no negative control, and no retirement condition. Worse, it was **dead code** —
            # since `decide()` gates on `turn` before any step executes, and the loop returns on
            # `Terminate`, `turn` could never exceed `max_turns`, so `turn > max_turns * 2` was
            # unreachable. Measured, not argued: the pathological-adapter control in
            # `tests/contract/test_r16_defect_b_one_bound.py` drives the loop with a fresh
            # un-churning action every turn and still terminates at exactly `turns == max_turns`
            # with the Scheduler's reason.
            #
            # Keeping it would therefore have been a second semantic owner for termination that
            # could never fire — architecture that pays cost and buys nothing. Removing it leaves
            # exactly one bound, and `test_only_one_semantic_bound_owner_exists` fails if a second
            # counter-driven termination site is introduced.

    def _run_v2(self, *, log, epoch, run_id, start_wall_time):
        """The v2 loop: durable complete-batch model turns over the same owner/Broker/Core path.

        **This is what the product runs, and it is not the v1 single-action loop.** A v2 model
        turn may propose up to the adapter's `max_actions` calls in one complete batch
        (`MODEL_V2_BATCH`); the loop drains that batch through a durable cursor
        (`MODEL_V2_CURSOR`) one action at a time, so a crash resumes the remaining actions
        rather than replaying them.
        The batch is "complete" because the adapter refuses a partial stream: a turn whose terminal
        event is missing executes nothing.

        **No Scheduler, and that is the correction.** The loop compiles the frame with a fixed
        `EXECUTE` marker and no motivator, because a v2 run's convergence is Core's proof state
        plus the model's actions rather than a Runtime-side step choice. The v1 loop's
        `Scheduler.decide` is untouched and remains the single owner of its own `max_turns` bound.

        **The bounds, in the order they can fire (each a budgeted turn stop):**
          - `max_actions` (adapter-side, per turn) refuses an over-long batch before any effect;
          - `count >= config.max_turns` stops with `MODEL_REQUEST_LIMIT` -- the same turn counter
            the v1 bound uses, not a second budget store;
          - the Host-gated plan policy (G14.2) stops with `PLAN_NO_PROGRESS_REPEATED_UPDATE` when
            a model keeps sending byte-identical plans, and `PLAN_NO_PROGRESS_TURN_LIMIT` when a
            plan stops changing across the configured number of turns. Both are named, processable
            reasons over a projection of the durable plan events;
          - a repeated question is a control turn: `request_input` ends the run `ASKED_HUMAN` with
            the question as the reason, and a resumed answer continues the SAME turn without a
            second request. There is no separate "repeated question" counter, and none is needed:
            the run cannot silently loop on a question because it stops at the first one.

        **`update_plan` is the one non-Core action.** A model plan update is applied by the loop
        itself (`apply_plan_update`): one durable `MODEL_V2_TASK_PLAN` event per accepted update,
        then the model-visible result. It never reaches the Broker or Core -- "step DONE" is the
        model's declaration of progress, not Task DONE, budget, turns or permission.
        """
        import json
        import hashlib
        from .model_turns import ModelTurnResult, TurnTermination
        from .tool_args import ToolCallArgs
        from .action import LifecycleState
        from .repair_feedback_consumer import FEEDBACK_EVENT, FEEDBACK_NOTE_EVENT
        batches = {}
        batch_sources = {}
        published_responses = {}
        pending = None
        history = []
        argument_feedback = set()
        count = 0
        public_text = ""
        response_artifact_id = ""
        stop_results = {}
        hook_results = {}
        hook_intents = set()
        hook_occurrences = {}
        unresolved_hook_intent = False
        # G01 slice A: committed identity facts and any pre-slice model history,
        # both read from the same committed log the replay above walks.
        repair_identities = []
        model_history = False
        # G01 slice B: the identity facts the current gate pass bound; the finish
        # closure reads them instead of re-deriving from old events.
        bound_identity = {}
        # G01 feedback consumer: the durable bounded repair facts and the
        # prompt-free decision notes, replayed from the same committed log.
        feedback_prompts = {}
        feedback_notes = {}
        def drain():
            # Operator answers can arrive at any inbox drain, so the durable
            # answer facts are re-collected from the log tail after each drain
            # (the reducer-extracted scan; the loop body never walks the log).
            nonlocal entry_watermark
            if self._drain_inbox is not None:
                self.inbox_drains += 1
                self._drain_inbox()
                entry_watermark = _collect_user_answers(log, user_answers, entry_watermark)
        def write(event, **values):
            # G01 slice B: the two finish-closure detail events carry their own
            # actor and outer kind — the Core answer must never silently fall
            # under MODEL_TURN (DESIGN §3). New events are their own v1 family.
            route = {"NATIVE_FINISH_INTENT": (Actor.RUNTIME, RuntimeEventKind.FINISH_PROPOSED),
                     "MODEL_V2_CONTROL_RESULT": (Actor.CORE, RuntimeEventKind.CORE_FINISH_DECISION)}.get(event)
            if route is not None:
                payload = {"event": event, "version": 1}
                payload.update(values)
                return log.append(actor=route[0], kind=route[1], authority_epoch=epoch, wall_time=time.time(),
                    detail=json.dumps(payload, sort_keys=True, ensure_ascii=False))
            return log.append(actor=Actor.RUNTIME, kind=(RuntimeEventKind.OBSERVATION_RECORDED if event=="MODEL_V2_TOOL_RESULT" else RuntimeEventKind.MODEL_TURN),
                authority_epoch=epoch, wall_time=time.time(),
                detail=json.dumps(dict(event=event, version=2, **values), sort_keys=True, ensure_ascii=False))
        def save(state): write("MODEL_V2_CURSOR", state=state)
        # G01 feedback consumer (G01.1/G01.2): the ONE durable write site for a
        # bounded repair fact and the ONE prompt-free decision note. Both ride the
        # existing log; neither is a second truth, a second budget or a new context
        # authority. `_working_material` reads them back from this log, so a restart
        # re-renders the same fact instead of injecting a second copy.
        def write_feedback(prompt, *, shrunk=False):
            payload = dict(event=FEEDBACK_EVENT, version=1)
            payload.update(prompt.model_dump(mode="json"))
            if shrunk:
                payload["shrunk"] = True
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                authority_epoch=epoch, wall_time=time.time(),
                detail=json.dumps(payload, sort_keys=True, ensure_ascii=False))
        def write_feedback_note(*, note_key, reason, detail="", **extra):
            payload = dict(event=FEEDBACK_NOTE_EVENT, version=1, note_key=note_key,
                           reason=reason, detail=detail)
            payload.update(extra)
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN,
                authority_epoch=epoch, wall_time=time.time(),
                detail=json.dumps(payload, sort_keys=True, ensure_ascii=False))
        def consume_feedback(evidence_ids, *, refusal=None):
            """Decide every failed evidence id (or one classified refusal) for this turn.

            Returns a stop reason, or None. Nothing is written when the consumer is
            absent or not qualified: an ordinary run's event sequence is unchanged.
            """
            consumer = self.feedback_consumer
            if consumer is None:
                return None
            eligible = getattr(consumer, "eligible", None)
            if not callable(eligible) or not eligible():
                return None
            prompts = feedback_prompts; notes = feedback_notes
            if refusal is not None:
                classification = refusal.get("classification")
                decision = consumer.consider_refusal(
                    classification=classification, refusal_reason=refusal.get("reason", ""),
                    scope_snapshot=self.task_authority, prompts=prompts, notes=notes)
                if decision.action == "PROMPT":
                    write_feedback(decision.prompt)
                    prompts[decision.prompt.feedback_key] = dict(
                        decision.prompt.model_dump(mode="json"), version=1)
                    return None
                if decision.action == "STOP":
                    write_feedback_note(note_key="stop:" + str(decision.reason),
                                        reason=decision.reason, detail="")
                    return decision.reason
                if decision.reason:
                    write_feedback_note(note_key="refusal:" + str(classification),
                                        reason=decision.reason, detail="")
                return None
            seen = set()
            for evidence_id in evidence_ids:
                if type(evidence_id) is not str or evidence_id in seen:
                    continue
                seen.add(evidence_id)
                decision = consumer.consider(evidence_id=evidence_id, prompts=prompts, notes=notes)
                if decision.action == "PROMPT":
                    write_feedback(decision.prompt,
                                   shrunk=bool(decision.reason == "REPAIR_FEEDBACK_PROMPT_SHRUNK"))
                    prompts[decision.prompt.feedback_key] = dict(
                        decision.prompt.model_dump(mode="json"), version=1)
                    if decision.reason:
                        write_feedback_note(note_key="note:" + evidence_id,
                                            reason=decision.reason, detail=evidence_id)
                elif decision.action == "STOP":
                    write_feedback_note(note_key="stop:" + str(decision.reason),
                                        reason=decision.reason, detail=evidence_id)
                    return decision.reason
                elif decision.reason:
                    write_feedback_note(note_key="note:" + evidence_id,
                                        reason=decision.reason, detail=evidence_id)
            return None
        def candidate_feedback_evidence():
            consumer = self.feedback_consumer
            if consumer is None:
                return ()
            source = getattr(consumer, "candidate_evidence", None)
            return tuple(source()) if callable(source) else ()
        def consumer_eligible():
            consumer = self.feedback_consumer
            eligible = getattr(consumer, "eligible", None) if consumer is not None else None
            return bool(eligible()) if callable(eligible) else False
        def plan_projection():
            """G14 — the plan, rebuilt from the durable log. Never a loop-local copy."""
            from .task_plan import replay_plan
            return replay_plan(tuple(getattr(log, "entries", ()) or ()))
        def apply_plan_update(action, batch):
            """Apply ONE bounded plan update. Returns a stop reason, or None.

            The order is the durability order: parse strictly, apply the optimistic
            version check, and commit the durable plan event BEFORE the model-visible
            tool result. A crash between the two replays the committed plan instead of
            applying the update twice: the replay's `by_call` names the version already
            committed for this (batch, call), and this method then re-emits only the
            result for that version. The tool never reaches the Broker or Core: the
            plan is Runtime state, and "DONE" is the model's declaration.
            """
            from .task_plan import (TaskPlanRefused, accepted_ack, apply_update,
                                    parse_update, refused_ack, plan_event_payload)
            projection = plan_projection()
            if projection.conflict is not None:
                return projection.conflict
            current = projection.current
            version = current.version if current is not None else 0
            key = (batch.turn_id, action.call_id)
            if key in result_facts:
                # A resumed process already holds this call's result; never apply twice.
                pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                if pending["cursor"] == len(batch.actions): pending["status"] = "complete"
                save(pending)
                return None
            committed = projection.by_call.get(key)
            if committed is not None:
                # The durable plan event was committed but the model-visible result was not
                # (a crash in that window). Re-emit ONLY the result for the version already
                # committed: the plan is not applied again and no second event is written.
                ack = accepted_ack(committed)
                write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=ack,
                      artifact_id="", batch_id=batch.turn_id, feedback_kind="PLAN_ACCEPTED")
                self.adapter.record_tool_result(action, ack, "")
                pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                if pending["cursor"] == len(batch.actions): pending["status"] = "complete"
                save(pending)
                return None
            try:
                update = parse_update(action.arguments)
            except TaskPlanRefused as exc:
                ack = refused_ack(exc.code, version)
                write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=ack,
                      artifact_id="", batch_id=batch.turn_id, feedback_kind="PLAN_REFUSED")
                self.adapter.record_tool_result(action, ack, "")
                pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                if pending["cursor"] == len(batch.actions): pending["status"] = "complete"
                save(pending)
                return None
            from .delegation import active_delegation
            outcome = apply_update(current=current, update=update,
                                   association_id=active_delegation(log) or "", turn=count)
            if not outcome.accepted:
                ack = refused_ack(outcome.refusal, outcome.version)
                write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=ack,
                      artifact_id="", batch_id=batch.turn_id, feedback_kind="PLAN_REFUSED")
                self.adapter.record_tool_result(action, ack, "")
                pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                if pending["cursor"] == len(batch.actions): pending["status"] = "complete"
                save(pending)
                return None
            write("MODEL_V2_TASK_PLAN",
                  **plan_event_payload(outcome.plan, batch_id=batch.turn_id,
                                       call_id=action.call_id))
            ack = accepted_ack(outcome.plan)
            write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=ack,
                  artifact_id="", batch_id=batch.turn_id, feedback_kind="PLAN_ACCEPTED")
            self.adapter.record_tool_result(action, ack, "")
            pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
            if pending["cursor"] == len(batch.actions): pending["status"] = "complete"
            save(pending)
            return None
        def publish_response(result, reservation_id):
            nonlocal public_text, response_artifact_id
            text = result.public_text
            if not text and result.termination is TurnTermination.ACTIONS:
                text = next((a.arguments.get("rationale", "") for a in result.actions
                    if a.category == "runtime_control" and a.tool_id == "propose_finish"
                    and self.adapter.validate_action(a).ok), "")
            if not text:
                return
            prior = published_responses.get(result.turn_id)
            if prior is not None:
                public_text, response_artifact_id = prior["public_text"], prior["artifact_id"]
                return
            public_text = text
            response_artifact_id = f"artifact:{run_id}:response:{result.turn_id}"
            pointer = self.artifacts.store(artifact_id=response_artifact_id, stream="combined", content=text) if self.artifacts is not None else None
            if pointer is None:
                response_artifact_id = ""
            registered_source = None
            if response_artifact_id and reservation_id and hasattr(self.core, "host_register_artifact"):
                try:
                    registered_source = self.core.host_register_artifact(
                        idempotency_key="model-output:" + hashlib.sha256(response_artifact_id.encode()).hexdigest(),
                        artifact_id=response_artifact_id, reservation_id=reservation_id,
                        source_invocation_id="model:" + result.turn_id, source_kind="model",
                        producer_kind="model_decoder", stream="combined", capture_complete=True)
                except Exception as exc:
                    write("ARTIFACT_SOURCE_REFUSED", artifact_id=response_artifact_id,
                        reason=getattr(exc, "code", "ARTIFACT_SOURCE_UNAVAILABLE"))
            event = dict(event="PUBLIC_RESPONSE", turn_id=result.turn_id, public_text=text,
                artifact_id=response_artifact_id, model_reservation_id=reservation_id,
                source_registered=registered_source is not None)
            log.append(actor=Actor.MODEL, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                authority_epoch=epoch, wall_time=time.time(), detail=json.dumps(event, ensure_ascii=False))
            published_responses[result.turn_id] = event
        def control_reason():
            control = self._control_state() if self._control_state is not None else "running"
            return "USER_" + str(control).upper() if control in ("pause", "cancel") else ""
        hook_checkpoint={'entries':hook_results}
        def settle_hook_and_capture(dispatch,invocation_id):
            self._settle_to_core(dispatch,invocation_id=invocation_id,epoch=epoch,log=log,wall_time=time.time())
            self._capture_output(dispatch,invocation_id=invocation_id)
            return bool(self._last_core_settlement_known), ()
        def hook(point):
            from .session import RuntimeSession
            from types import SimpleNamespace
            control=self._control_state() if self._control_state else 'running'
            owner=SimpleNamespace(extension_tools=self.extension_tools,run_id=run_id,authority_epoch=epoch,
                broker=self.broker,core=self.core,log=log,execution_control=control,artifacts=self.artifacts)
            return RuntimeSession._dispatch_lifecycle_hooks(owner,point,checkpoint=hook_checkpoint,
                persist_event=write,cycle_id=pending.get('batch_id','initial') if isinstance(pending,dict) else 'initial',
                check_invocation_id=str(pending.get('cursor',0)) if isinstance(pending,dict) else '',occurrence=0,
                settle_capture=settle_hook_and_capture)
        def stop(reason, *, outcome=RunOutcome.STOPPED_FOR_SAFETY, decision=None):
            from .extensions import HookOutcome
            # Hard stops, hook ASK/DENY and UNKNOWN never launch more extension code. A stop
            # hook is an ordinary-response review point, not a way to delay cancellation or
            # safety/authority failure.
            stop_outcome = hook("stop") if reason == "RESPONSE_ENDED" else HookOutcome.NO_OPINION
            cancelled = control_reason()
            if cancelled:
                outcome, reason = RunOutcome.STOPPED_FOR_SAFETY, cancelled
            # A stop hook can ask for review on an ordinary completed text response. It cannot
            # delay cancellation, an UNKNOWN effect/budget, or any other safety stop, and it
            # never replays the persisted model turn or tool batch.
            if not cancelled and reason == "RESPONSE_ENDED" and stop_outcome is HookOutcome.ASK:
                outcome, reason = RunOutcome.ASKED_HUMAN, "EXTENSION_HOOK_ASK:stop"
            elif not cancelled and reason == "RESPONSE_ENDED" and stop_outcome is HookOutcome.DENY:
                family = self.extension_tools
                allowed, refusal = family.registry.note_stop_veto() if family is not None else (False, None)
                if family is not None:
                    batch_id = pending.get("batch_id", "") if isinstance(pending, dict) else ""
                    write("EXTENSION_STOP_VETO", turn_id=batch_id, used=family.registry.stop_vetoes_used,
                          allowed=allowed, refusal=str(getattr(refusal, "value", refusal) or ""))
                if allowed:
                    outcome, reason = RunOutcome.ASKED_HUMAN, "EXTENSION_STOP_VETO:response_ended"
            # Session-end hooks are diagnostic/review gates only. They cannot rewrite a Core or
            # safety outcome after that outcome has been established.
            if not cancelled and reason == "RESPONSE_ENDED" and stop_outcome in (HookOutcome.ALLOW, HookOutcome.NO_OPINION):
                hook("session")
            if reason == "RESPONSE_ENDED" or (stop_outcome is not HookOutcome.NO_OPINION and
                                               str(reason).startswith("EXTENSION_HOOK_")):
                batch_id = pending.get("batch_id", "") if isinstance(pending, dict) else ""
                write("EXTENSION_STOP_RESULT", turn_id=batch_id,
                      hook_outcome=stop_outcome.value, outcome=outcome.value, reason=reason)
                if batch_id:
                    stop_results[batch_id] = dict(hook_outcome=stop_outcome.value,
                                                  outcome=outcome.value, reason=reason)
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.RUNTIME_STOPPED,
                authority_epoch=epoch, wall_time=time.time(),
                detail=("ASK_HUMAN: " if outcome is RunOutcome.ASKED_HUMAN else "") + reason)
            return RunResult(outcome=outcome, turns=count, finish_attempts=self.finish_attempts_at_boundary,
                core_decision=decision, termination_reason=reason, public_text=public_text,
                response_artifact_id=response_artifact_id)
        def repair_gate(pending_result):
            """G01 slice A early gate (DESIGN §4): one pure pass before any cached
            action executes or any next_turn is built.

            Order: scope cross-confirmation from freshly re-read facts, declaration
            against the adapter's current spec, then the run identity — written once
            on a fresh run, or strictly validated against fresh facts afterwards —
            and finally the pending batch's recovery association. Every refusal is a
            named stop taken BEFORE credential fetch, reserve and HTTP; comparisons
            never backfill old events onto the current deployment.
            """
            scope = self.repair_scope
            if scope is None:
                return None
            from .native_repair import (ModelRunBindingV1, RepairRunIdentityV1, build_repair_run_identity,
                                        declaration_spec_mismatch, sha256_canonical)
            try:
                facts = self.core.host_repair_scope()
            except Exception:
                return "MODEL_DEPLOYMENT_UNKNOWN"
            if (facts.policy_version != scope.policy_version or facts.policy_mode != scope.policy_mode
                    or facts.verification_phase_version is not None
                    or not {"read", "write"}.issubset(set(facts.capabilities))):
                return "MODEL_DEPLOYMENT_UNKNOWN"
            declaration = getattr(self.adapter, "host_declaration", None)
            if declaration is None:
                # A qualified run whose Host declaration is unavailable (contract
                # absent or the adapter pre-dates the factory handoff) stops before
                # its first credential; it is never silently run ungated.
                return "MODEL_DEPLOYMENT_UNKNOWN"
            problem = declaration_spec_mismatch(declaration, protocol=getattr(self.adapter, "protocol", None),
                provider_id=self.adapter.spec.provider_id, model=self.adapter.spec.model,
                base_url=self.adapter.spec.base_url, streaming=self.adapter.spec.streaming,
                reasoning_capability=getattr(self.adapter, "reasoning_capability", {}))
            if problem is not None:
                return problem
            binding = ModelRunBindingV1(run_id=run_id, task_id=facts.task_id, workspace_id=facts.workspace_id,
                holder=facts.holder, owner_epoch=facts.owner_epoch, authority_revision=facts.authority_revision,
                engine_generation=facts.engine_generation,
                authority_projection_digest=sha256_canonical(authority.projection.model_dump(mode="json")))
            identity = build_repair_run_identity(binding=binding, declaration=declaration)
            if len(repair_identities) > 1:
                return "MODEL_IDENTITY_CONFLICT"
            if repair_identities:
                try:
                    stored = RepairRunIdentityV1.model_validate(repair_identities[0])
                except Exception:
                    return "MODEL_IDENTITY_CONFLICT"
                if stored.deployment_fingerprint != identity.deployment_fingerprint:
                    return ("MODEL_PROTOCOL_CHANGED" if stored.declaration.original_protocol
                            != declaration.original_protocol else "MODEL_DEPLOYMENT_CHANGED")
                if stored.model_identity_digest != identity.model_identity_digest:
                    return "MODEL_RUN_BINDING_CHANGED"
            else:
                if model_history:
                    # A run with model history but no original identity is never
                    # backfilled; the repair recovery stops as unknown deployment.
                    return "MODEL_DEPLOYMENT_UNKNOWN"
                write("NATIVE_REPAIR_RUN_IDENTITY", identity=identity.model_dump(mode="json"))
                repair_identities.append(identity.model_dump(mode="json"))
            self.adapter.bind_repair_identity(identity.model_identity_digest)
            # Slice B: the finish closure binds its intent to the same fresh
            # identity facts this gate just recomputed (never to stale events).
            bound_identity["model_identity_digest"] = identity.model_identity_digest
            bound_identity["run_binding_digest"] = sha256_canonical(binding.model_dump(mode="json"))
            if pending_result is not None:
                recovery = pending_result.recovery
                if recovery is None or recovery.continuation.requirement == "UNKNOWN":
                    # A pending batch without usable recovery metadata never starts
                    # new actions or requests; UNKNOWN is persisted, not defaulted.
                    return "MODEL_CONTINUATION_UNKNOWN"
                if recovery.model_identity_digest != identity.model_identity_digest:
                    return "MODEL_IDENTITY_CONFLICT"
                if recovery.continuation.requirement == "PRIVATE_REQUIRED":
                    has_capture = getattr(self.adapter, "has_private_continuation", None)
                    if has_capture is None or not has_capture(identity.model_identity_digest, pending_result.turn_id):
                        return "PRIVATE_CONTINUATION_UNAVAILABLE"
            return None

        # Replay only fully persisted source/cursor/result records. The C2
        # dispatching exception is decided after this pure reducer, never here.
        replay = _V2Replay.from_log(log.entries, stop=lambda reason: stop(reason),
            batch_restorer=ModelTurnResult.restore, run_id=run_id)
        if isinstance(replay, RunResult):
            return replay
        batches = replay.batches; batch_sources = replay.batch_sources
        published_responses = replay.published_responses; pending = replay.pending
        history = replay.history; argument_feedback = replay.argument_feedback
        stop_results = replay.stop_results; hook_results = replay.hook_results
        hook_intents = replay.hook_intents; repair_identities = replay.repair_identities
        hook_checkpoint["entries"] = hook_results
        hook_checkpoint["advisory"] = replay.advisory_hook_attempts
        model_history = replay.model_history; count = replay.count
        public_text = replay.public_text; response_artifact_id = replay.response_artifact_id
        result_facts = replay.result_facts
        finish_intents = replay.finish_intents; control_results = replay.control_results
        finish_stops = replay.finish_stops; user_answers = replay.user_answers
        entry_watermark = replay.entry_watermark
        feedback_prompts = replay.feedback_prompts
        feedback_notes = replay.feedback_notes
        family = self.extension_tools
        if family is not None and replay.stop_vetoes:
            family.registry._stop_vetoes = max(family.registry.stop_vetoes_used,
                                               max(replay.stop_vetoes))
        if pending is not None and pending.get("status") == "dispatching"                 and pending.get("diagnostic_args") is not None:
            c2_key = (pending["batch_id"], pending.get("diagnostic_call_id"))
            records = result_facts.get(c2_key, ())
            c2 = [item for item in records if isinstance(item, dict)
                  and item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"]
            if len(records) > 1 and len(c2) != 1:
                return stop("DIAGNOSTIC_RESULT_CONFLICT")
        self.adapter.restore_history(history)
        unresolved = hook_intents - set(hook_results)
        if unresolved:
            reason = "EXTENSION_HOOK_INTENT_UNKNOWN_REQUIRES_REVIEW"
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.RUNTIME_STOPPED,
                authority_epoch=epoch, wall_time=time.time(), detail="ASK_HUMAN: " + reason)
            return RunResult(outcome=RunOutcome.ASKED_HUMAN, turns=count,
                finish_attempts=self.finish_attempts_at_boundary, core_decision=None,
                termination_reason=reason, public_text=public_text,
                response_artifact_id=response_artifact_id)
        def lifecycle_records(point):
            if pending is None:
                return ()
            boundary = (pending["batch_id"], pending["cursor"], point)
            return tuple(hook_results[ref] for ref in replay.lifecycle_hooks.get(boundary, ()))

        # A completed response is a terminal presentation checkpoint. The only
        # executable continuation is an original stop hook awaiting Core approval.
        if (pending is not None and pending.get("status") in ("pending","complete")
                and not (self.autonomy_mode in {"auto_edit", "full_auto"}
                         and pending["batch_id"] in replay.autonomy_repair_batches)):
            terminal=batches[pending["batch_id"]][0]
            if terminal.termination is TurnTermination.RESPONSE_ENDED:
                if terminal.public_text and not response_artifact_id and self.artifacts is not None:
                    candidate=f"artifact:{run_id}:response:{terminal.turn_id}"
                    pointer=self.artifacts.get(candidate) or self.artifacts.store(artifact_id=candidate,stream="combined",content=terminal.public_text)
                    if pointer is not None:response_artifact_id=candidate
                    # G01 slice B: replay must not invent a bare PUBLIC_RESPONSE.
                    # The real publish path (artifact registration, refusal event,
                    # event ordering) is publish_response; the baseline event
                    # sequence for the no-policy path must stay byte-identical.
                    publish_response(terminal, batch_sources.get(terminal.turn_id))
                if pending["status"]!="complete":pending["status"]="complete";save(pending)
                persisted_stop = stop_results.get(terminal.turn_id)
                if (persisted_stop is not None
                        and persisted_stop.get("reason") == "EXTENSION_HOOK_ASK:stop"
                        and any(item["state"] == "WAITING_FOR_APPROVAL"
                                for item in lifecycle_records("stop"))
                        and not any(item["state"] == "UNKNOWN" for item in lifecycle_records("stop"))):
                    if self._drain_inbox is not None:
                        drain()
                    cancelled = control_reason()
                    if cancelled:
                        return stop(cancelled)
                    if not self._writer_is_live():
                        return stop("Runtime writer lease/claim heartbeat failed")
                    authority = self.core.task_authority(authority_epoch=epoch)
                    if isinstance(authority, ABIRefusal) or not authority.available:
                        return stop("CORE_AUTHORITY_UNAVAILABLE")
                    binding = hashlib.sha256(authority.projection.model_dump_json().encode()).hexdigest()
                    if pending["epoch"] != epoch or pending.get("authority_binding") != binding:
                        return stop("PENDING_AUTHORITY_CHANGED")
                    public_text = terminal.public_text
                    return stop("RESPONSE_ENDED", outcome=RunOutcome.RESPONSE_ENDED)
                if persisted_stop is not None and persisted_stop.get("outcome") == RunOutcome.ASKED_HUMAN.value:
                    return RunResult(outcome=RunOutcome.ASKED_HUMAN,turns=count,finish_attempts=0,
                        termination_reason=str(persisted_stop.get("reason") or "EXTENSION_HOOK_ASK:stop"),
                        public_text=terminal.public_text,response_artifact_id=response_artifact_id)
                return RunResult(outcome=RunOutcome.RESPONSE_ENDED,turns=count,finish_attempts=0,
                    termination_reason="RESPONSE_ENDED",public_text=terminal.public_text,
                    response_artifact_id=response_artifact_id)
        if getattr(self.core,"protocol",None)!="ZR-ABI/0.5" or getattr(self.broker,"budget_core",None) is not self.core:
            return stop("MODEL_V2_REQUIRES_CORE_0_5_BUDGET_OWNER")
        from .extensions import HookOutcome
        # A paused session is re-entered to apply its durable resume, but the
        # pre-loop control check used to run before the first boundary drain and
        # therefore answered USER_PAUSE forever. Apply queued messages first;
        # the loop's own boundary drain remains the per-turn gate.
        if self._drain_inbox is not None:
            drain()
        session_outcome = hook("session")
        cancelled = control_reason()
        if cancelled:
            return stop(cancelled)
        if session_outcome is HookOutcome.ASK:
            return stop("EXTENSION_HOOK_ASK:session", outcome=RunOutcome.ASKED_HUMAN)
        if session_outcome is HookOutcome.DENY:
            return stop("EXTENSION_HOOK_DENIED:session")
        while True:
            self.turn_at_boundary = count
            self._poll_native_jobs()
            if self._drain_inbox is not None:
                drain()
            control = self._control_state() if self._control_state is not None else "running"
            if control in ("pause","cancel"): return stop("USER_" + control.upper())
            if not self._writer_is_live(): return stop("Runtime writer lease/claim heartbeat failed")
            # Fresh Core authority, not a UI/model/local increment. Every cached action rechecks it.
            authority = self.core.task_authority(authority_epoch=epoch)
            if isinstance(authority,ABIRefusal) or not authority.available: return stop("CORE_AUTHORITY_UNAVAILABLE")
            binding=hashlib.sha256(authority.projection.model_dump_json().encode()).hexdigest()
            # G01 slice A: one pure early gate per iteration — every recovered
            # cached-action boundary and every next_turn passes through it before
            # any credential fetch, reserve or HTTP.
            pending_result = None
            if pending is not None and pending.get("status") in ("pending", "approval"):
                pending_result = batches[pending["batch_id"]][0]
            gate_refusal = repair_gate(pending_result)
            if gate_refusal is not None:
                return stop(gate_refusal)
            post_hook = lifecycle_records("post_tool")
            if post_hook:
                if pending["epoch"] != epoch or pending.get("authority_binding") != binding:
                    return stop("PENDING_AUTHORITY_CHANGED")
                if any(item["decision"] == "DENY" for item in post_hook):
                    return stop("EXTENSION_HOOK_DENIED:post_tool")
                if any(item["state"] == "UNKNOWN" for item in post_hook):
                    return stop("EXTENSION_HOOK_ASK:post_tool", outcome=RunOutcome.ASKED_HUMAN)
                if any(item["state"] == "WAITING_FOR_APPROVAL" for item in post_hook):
                    resumed_hook = hook("post_tool")
                    cancelled = control_reason()
                    if cancelled:
                        return stop(cancelled)
                    if resumed_hook is HookOutcome.DENY:
                        return stop("EXTENSION_HOOK_DENIED:post_tool")
                    if resumed_hook is HookOutcome.ASK or any(
                            item["state"] == "WAITING_FOR_APPROVAL"
                            for item in lifecycle_records("post_tool")):
                        return stop("EXTENSION_HOOK_ASK:post_tool", outcome=RunOutcome.ASKED_HUMAN)
            if pending_result is not None and pending_result.private_continuation_required:
                identity = pending_result.recovery.model_identity_digest if pending_result.recovery else None
                if not self.adapter.has_private_continuation(identity, pending_result.turn_id):
                    return stop("PRIVATE_CONTINUATION_UNAVAILABLE")
            if pending is not None and pending.get("status") != "complete":
                if pending.get("authority_binding") != binding:return stop("PENDING_AUTHORITY_CHANGED")
                if pending["epoch"] != epoch: return stop("PENDING_AUTHORITY_CHANGED")
                if pending["status"] == "dispatching":
                    action_at_cursor = None
                    batch_at_cursor = batches.get(pending["batch_id"])
                    if batch_at_cursor is not None:
                        batch_result = batch_at_cursor[0]
                        if pending["cursor"] < len(batch_result.actions):
                            action_at_cursor = batch_result.actions[pending["cursor"]]
                    if action_at_cursor is None or action_at_cursor.tool_id != "read_repair_diagnostic" \
                            or pending.get("diagnostic_args") is None:
                        return stop("UNKNOWN_PENDING_ACTION_REQUIRES_REVIEW")
                    # **G01 C2 Task 5 (DESIGN §9/§7.4).** THIS tool alone has a
                    # bounded dispatching exception. Verify every durable cursor
                    # fact against the original batch/action before Core is asked.
                    c2_action = action_at_cursor
                    try:
                        from .repair_diagnostics import (diagnostic_result_fact,
                            normalize_repair_diagnostic_args, strict_page_from_wire,
                            unique_diagnostic_result)
                        from .tool_args import args_digest_of
                        from .real_core_client_v05 import ResourceBounds
                        canonical = normalize_repair_diagnostic_args(pending["diagnostic_args"])
                        raw_digest = args_digest_of(c2_action.arguments)
                        normalized_digest = args_digest_of(canonical)
                        if normalize_repair_diagnostic_args(c2_action.arguments) != canonical:
                            return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                        if pending.get("diagnostic_call_id") != c2_action.call_id \
                                or pending.get("diagnostic_batch_id") != pending["batch_id"] \
                                or pending.get("diagnostic_raw_args_digest") != raw_digest \
                                or pending.get("diagnostic_args_digest") != normalized_digest:
                            return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                        if type(pending.get("diagnostic_attempt_number")) is not int \
                                or pending["diagnostic_attempt_number"] < 1 \
                                or pending.get("diagnostic_attempt_id") != \
                                f"{run_id}:att-{pending['diagnostic_attempt_number']}":
                            return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                        diagnostic_bounds = ResourceBounds.model_validate(pending.get("diagnostic_bounds"))
                    except Exception:
                        return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                    invocation_id = pending.get("invocation_id")
                    if not invocation_id or pending.get("epoch") != epoch \
                            or pending.get("authority_binding") != binding:
                        return stop("PENDING_AUTHORITY_CHANGED")
                    c2_key = (pending["batch_id"], c2_action.call_id)
                    existing = list(result_facts.get(c2_key, ()))
                    if len(existing) > 1 or (existing and not all(
                            isinstance(item, dict)
                            and item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"
                            for item in existing)):
                        return stop("DIAGNOSTIC_RESULT_CONFLICT")
                    delivered = bool(existing)
                    # Receipt-only query is always first. Preserve Core's exact
                    # stop code; only the typed freshness stop is exempted for
                    # R1 §7.4 row-2 delivered history.
                    core_stop = ""
                    receipt = None
                    try:
                        receipt_query = getattr(self.core, "repair_diagnostic_receipt", None)
                        if not callable(receipt_query):
                            return stop("CORE_DIAGNOSTIC_RECEIPT_UNAVAILABLE")
                        prepared = receipt_query(invocation_id)
                        receipt = prepared.settled_receipt
                        if prepared.state != "SETTLED_KNOWN" or receipt is None \
                                or receipt.invocation_id != invocation_id:
                            return stop("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                        original_bounds = prepared.reservation.bounds.model_dump(mode="json")
                        if original_bounds != diagnostic_bounds.model_dump(mode="json"):
                            return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                    except Exception as exc:
                        receipt = None
                        code = str(getattr(exc, "code", "") or "")
                        core_stop = code or "CORE_DIAGNOSTIC_RECEIPT_TRANSPORT_UNKNOWN"
                    if core_stop and not (delivered and core_stop == "DIAGNOSTIC_RECOVERY_STALE"):
                        return stop(core_stop)
                    if receipt is not None:
                        try:
                            if receipt.usage.actual.output_bytes < receipt.wire_output_bytes:
                                return stop("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                            if receipt.wire_output_bytes > diagnostic_bounds.output_bytes:
                                return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                            strict_page_from_wire(receipt.wire_payload)
                            fact = diagnostic_result_fact(invocation_id=invocation_id,
                                receipt=receipt, normalized_args=canonical)
                            unique = unique_diagnostic_result(existing, fact)
                            if not isinstance(unique, dict):
                                return stop(str(unique))
                        except Exception:
                            return stop("DIAGNOSTIC_RESULT_CONFLICT")
                    if not existing:
                        if receipt is None:
                            return stop(core_stop or "DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                        # Durable-result FIRST, then model-visible record, then cursor.
                        durable = dict(call_id=c2_action.call_id, batch_id=pending["batch_id"],
                            content=receipt.wire_payload, artifact_id="", **{
                                k: v for k, v in fact.items() if k != "content"})
                        write("MODEL_V2_TOOL_RESULT", **durable)
                        result_facts.setdefault(c2_key, []).append(dict(durable, version=2,
                            event="MODEL_V2_TOOL_RESULT"))
                        self.adapter.record_tool_result(c2_action, receipt.wire_payload, "")
                    pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                    if pending["cursor"] == len(batch_result.actions): pending["status"] = "complete"
                    save(pending)
                    post_recovery = hook("post_tool")
                    cancelled = control_reason()
                    if cancelled:
                        return stop(cancelled)
                    if post_recovery is HookOutcome.ASK:
                        return stop("EXTENSION_HOOK_ASK:post_tool", outcome=RunOutcome.ASKED_HUMAN)
                    if post_recovery is HookOutcome.DENY:
                        return stop("EXTENSION_HOOK_DENIED:post_tool")
                    continue
                if pending["status"] == "model_unknown":return stop("MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW")
                if pending["status"] == "refused":return stop("PENDING_ACTION_REFUSED_REQUIRES_NEW_ADMISSION")
                result = batches[pending["batch_id"]][0]
                public_text = result.public_text
                if result.termination is not TurnTermination.ACTIONS:
                    pending["status"]="complete";save(pending);continue
                action = result.actions[pending["cursor"]]
                validation = self.adapter.validate_action(action, allow_shape_feedback=True)
                if not validation.ok:
                    # Only complete, metered, schema-bound proposals reach this branch.
                    # Report the original mistake before any hook, budget, authorization,
                    # STARTED marker or adapter call. The model must propose a new body.
                    key = (result.turn_id, action.call_id)
                    if key not in argument_feedback:
                        payload = json.dumps(dict(status="REFUSED", not_started=True,
                            error=validation.error.value, argument=validation.argument,
                            detail=validation.detail), sort_keys=True)
                        write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=payload,
                              artifact_id="", batch_id=result.turn_id, feedback_kind="ARGUMENT_SCHEMA")
                        argument_feedback.add(key)
                        self.adapter.record_tool_result(action, payload)
                    # A crash between the durable feedback and this cursor update resumes
                    # using that same result; it cannot duplicate a tool-result message.
                    pending.update(cursor=pending["cursor"]+1, status="pending", invocation_id="")
                    if pending["cursor"] == len(result.actions): pending["status"] = "complete"
                    save(pending)
                    continue
                if action.tool_id == "tool_search":
                    key = (result.turn_id, action.call_id)
                    if key not in result_facts:
                        payload = self.adapter.catalog_search_result(action)
                        write("MODEL_V2_TOOL_RESULT", call_id=action.call_id, content=payload,
                              artifact_id="", batch_id=result.turn_id)
                        self.adapter.record_tool_result(action, payload)
                    pending.update(cursor=pending["cursor"] + 1)
                    if pending["cursor"] == len(result.actions):
                        pending["status"] = "complete"
                    save(pending)
                    continue
                if action.tool_id == "update_plan":
                    # **G14.** The plan tool is Runtime-only: it is never authorized by
                    # Core and never dispatched through the Broker, because the plan is
                    # the model's declaration of progress, not an effect. Applying it
                    # writes one durable plan event, then one model-visible result; the
                    # order is the durability order, so a crash replays the committed
                    # plan rather than applying the update twice.
                    plan_stop = apply_plan_update(action, result)
                    if plan_stop is not None:
                        return stop(plan_stop)
                    # Review LOW-3: the plan is not an effect, but it is still a tool
                    # the extension post-tool surface may observe; keep the same
                    # post-tool contract every other action path has.
                    post_plan = hook("post_tool")
                    if post_plan is HookOutcome.ASK:
                        return stop("EXTENSION_HOOK_ASK:post_tool", outcome=RunOutcome.ASKED_HUMAN)
                    if post_plan is HookOutcome.DENY:
                        return stop("EXTENSION_HOOK_DENIED:post_tool")
                    if control_reason():
                        return stop(control_reason())
                    continue
                if action.category == "runtime_control":
                    if action.tool_id == "request_input":
                        if self.autonomy_mode == "full_auto":
                            note = "Intent is already confirmed. Continue within the admitted scope or report a blocked deliverable."
                            key = (result.turn_id, action.call_id)
                            if key not in result_facts:
                                write("MODEL_V2_TOOL_RESULT", call_id=action.call_id,
                                      content=note, artifact_id="", batch_id=result.turn_id)
                                self.adapter.record_tool_result(action, note)
                            pending.update(cursor=pending["cursor"] + 1)
                            if pending["cursor"] == len(result.actions):
                                pending["status"] = "complete"
                            save(pending)
                            continue
                        if pending["status"] == "question":
                            # Durable answer facts come from the reducer projection
                            # plus the post-drain tail collection (never a log walk here).
                            answer = user_answers.get(pending.get("question_id"))
                            if answer is None:
                                return RunResult(outcome=RunOutcome.ASKED_HUMAN,turns=count,finish_attempts=0,
                                    termination_reason=action.arguments["question"],public_text=action.arguments["question"])
                            answer = str(answer)
                            answer_artifact_id = ""
                            if self.artifacts is not None:
                                answer_artifact_id = f"artifact:{run_id}:answer:{action.call_id}"
                                try:
                                    pointer = self.artifacts.store(
                                        artifact_id=answer_artifact_id, stream="combined", content=answer)
                                    if pointer is None:
                                        answer_artifact_id = ""
                                except ValueError as exc:
                                    # Keep the model-visible pointer honest: it names a missing
                                    # record rather than pretending the full text is available.
                                    self.artifacts.record_missing(
                                        artifact_id=answer_artifact_id, stream="combined",
                                        reason=("ANSWER_ARTIFACT_UNAVAILABLE: " + str(exc))[:4096])
                            self.adapter.record_tool_result(action,answer,answer_artifact_id)
                            write("MODEL_V2_TOOL_RESULT",call_id=action.call_id,content=answer,batch_id=result.turn_id,
                                  artifact_id=answer_artifact_id)
                            pending["status"]="complete";save(pending);continue
                        question = action.arguments["question"]
                        public_text = question
                        asked = log.append(actor=Actor.MODEL,kind=RuntimeEventKind.RUNTIME_STOPPED,authority_epoch=epoch,
                            wall_time=time.time(),detail="ASK_HUMAN: "+question)
                        pending.update(status="question",question_id=f"{run_id}:question:{asked.entry.seq}")
                        save(pending)
                        return RunResult(outcome=RunOutcome.ASKED_HUMAN,turns=count,finish_attempts=0,
                            termination_reason=question,public_text=question)
                    # G01 slice B (DESIGN §6): the durable real-finish closure. The
                    # committed facts decide the row before anything is requested:
                    # a known result is reused, an intent without a result is a
                    # lost answer (zero recall), a latched refusal repeats, and only
                    # a genuine first execution reaches Core — exactly once.
                    from .native_repair import finish_action_of
                    from .real_core_client_v05 import CoreV05Refused, NativeFinishResult, RealCoreClientV05
                    key=(result.turn_id,action.call_id)
                    if self.autonomy_mode in {"auto_edit", "full_auto"}:
                        note = "Execution segment ended. The Host will obtain the current Core acceptance result."
                        if key not in result_facts:
                            write("MODEL_V2_TOOL_RESULT", call_id=action.call_id,
                                  content=note, artifact_id="", batch_id=result.turn_id)
                            self.adapter.record_tool_result(action, note)
                        publish_response(result, batch_sources.get(result.turn_id))
                        pending.update(cursor=pending["cursor"] + 1, status="complete")
                        save(pending)
                        return stop("RESPONSE_ENDED", outcome=RunOutcome.RESPONSE_ENDED)
                    intent=finish_intents.get(key)
                    control=control_results.get(key)
                    stop_record=finish_stops.get(intent.finish_id) if intent is not None else None
                    if intent is not None:
                        if bound_identity.get("model_identity_digest") is not None:
                            if intent.model_identity_digest != bound_identity["model_identity_digest"]:
                                return stop("MODEL_IDENTITY_CONFLICT")
                            if intent.run_binding_digest != bound_identity["run_binding_digest"]:
                                return stop("MODEL_RUN_BINDING_CHANGED")
                        if stop_record is not None and stop_record.get("reason") == "FINISH_CORE_REFUSED":
                            return stop("NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED")
                        if control is None:
                            return stop("FINISH_CONTROL_RESULT_UNKNOWN")
                    if control is not None:
                        # Row 3: the committed answer is the one result of this call;
                        # reuse it, complete the cursor, re-report the durable decision.
                        if intent is not None:
                            # Only a real finish closure publishes here; the
                        # no-policy path must keep its original event sequence.
                            publish_response(result, batch_sources.get(result.turn_id))
                        try:
                            decision=NativeFinishResult.model_validate(control.result)
                        except Exception:
                            return stop("FINISH_CONTROL_CONFLICT")
                        pending["status"]="complete";save(pending)
                        return stop("CORE_FINISH_PROPOSAL",outcome=RunOutcome.CORE_DECIDED,decision=decision)
                    # Recover the actual output from the durable batch and its
                    # original reservation, without another provider request.
                    publish_response(result, batch_sources.get(result.turn_id))
                    frontier,core_view,unavailable=self._read_frontier(log=log,epoch=epoch,turn=count,wall_time=time.time())
                    if unavailable:return stop("CORE_PROOF_UNAVAILABLE")
                    refs=derive_ref_projection(core_view=core_view,authority_epoch=epoch)
                    # Repair-mode finish uses the durable intent's own evidence
                    # projection and one authoritative Core response.
                    if self.repair_scope is None and isinstance(self.core, RealCoreClientV05):
                        try:
                            acceptance = self.core.acceptance_status()
                        except CoreV05Refused:
                            # The formal proposal below still obtains Core's typed refusal.
                            pass
                        else:
                            refs = refs.with_native_acceptance(acceptance)
                    for criterion,locator in self.core_settlement_refs:
                        refs=refs.with_core_settlement(locators=(locator,),criterion_id=criterion,authority_epoch=epoch)
                    if self.repair_scope is None:
                        # Without a repair policy, use the direct proposal. The replay
                        # checks above already ruled out an existing durable finish fact.
                        self.finish_attempts_at_boundary+=1
                        try:
                            decision = self._propose_finish(epoch=epoch, refs=refs)
                        except CoreV05Refused as refusal:
                            pending["status"] = "complete"
                            save(pending)
                            return stop("CORE_FINISH_REFUSED:" + refusal.code)
                        pending["status"]="complete";save(pending)
                        return stop("CORE_FINISH_PROPOSAL",outcome=RunOutcome.CORE_DECIDED,decision=decision)
                    if result_facts.get(key):
                        # An ordinary result already claims this call; the shared
                        # (batch,call) namespace can never accept a second result.
                        return stop("FINISH_CONTROL_CONFLICT")
                    if finish_action_of(result) is None:
                        return stop("FINISH_BATCH_NOT_EXCLUSIVE")
                    self.finish_attempts_at_boundary+=1
                    from .native_repair import (CONTROL_EVENT_BYTE_LIMIT, RESULT_BYTE_LIMIT, build_control_result,
                        build_finish_intent, complete_control_history, control_event_detail_bytes,
                        finish_refs_digest_of, result_canonical_bytes, sha256_canonical)
                    intent=build_finish_intent(run_id=run_id,
                        run_binding_digest=bound_identity["run_binding_digest"],
                        model_identity_digest=bound_identity["model_identity_digest"],
                        batch_document_digest=sha256_canonical(result.document()),
                        batch_id=result.turn_id,action=action,
                        finish_refs_digest=finish_refs_digest_of(refs.finish_refs()))
                    # Durable intent COMMIT before the one real Core call.
                    write("NATIVE_FINISH_INTENT",**intent.model_dump(mode="json"))
                    finish_intents[key]=intent
                    try:
                        native=self.core.propose_finish(
                            ProposeFinishRequest(criterion_evidence_refs=refs.finish_refs()),authority_epoch=epoch)
                    except Exception as exc:
                        # IPC/transport facts never manufacture a result: the intent is
                        # retained, the call stays open, the answer stays unknown.
                        write("NATIVE_REPAIR_STOP",reason="FINISH_CORE_TRANSPORT_UNKNOWN",finish_id=intent.finish_id,
                              public_code=str(getattr(exc,"code","") or type(exc).__name__))
                        return stop("FINISH_CONTROL_RESULT_UNKNOWN")
                    if isinstance(native,ABIRefusal):
                        # The one Core decision that latches: every reopen repeats this
                        # stop without re-calling Core or the model (B8).
                        write("NATIVE_REPAIR_STOP",reason="FINISH_CORE_REFUSED",finish_id=intent.finish_id,
                              public_code=str(getattr(native.reason,"value",native.reason)),latched=True)
                        finish_stops[intent.finish_id]=dict(reason="FINISH_CORE_REFUSED",finish_id=intent.finish_id)
                        return stop("NATIVE_REPAIR_STOP:FINISH_CORE_REFUSED")
                    if not isinstance(native,NativeFinishResult):
                        # F5: an unverifiable answer must leave a recordable stop
                        # reason, never a silent UNKNOWN return (DESIGN §6).
                        write("NATIVE_REPAIR_STOP",reason="FINISH_CONTROL_RESULT_UNVERIFIABLE",
                              finish_id=intent.finish_id,public_code=type(native).__name__)
                        return stop("FINISH_CONTROL_RESULT_UNKNOWN")
                    result_value=native.model_dump(mode="json")
                    if len(result_canonical_bytes(result_value))>RESULT_BYTE_LIMIT:
                        write("NATIVE_REPAIR_STOP",reason="CONTROL_RESULT_LIMIT",finish_id=intent.finish_id,public_code="")
                        return stop("CONTROL_RESULT_LIMIT")
                    control=build_control_result(intent,result_value)
                    detail={"event":"MODEL_V2_CONTROL_RESULT","version":1}
                    detail.update(control.model_dump(mode="json"))
                    if len(control_event_detail_bytes(detail))>CONTROL_EVENT_BYTE_LIMIT:
                        return stop("CONTROL_RESULT_LIMIT")
                    # Unique CONTROL_RESULT COMMIT, then the adapter history, then the cursor.
                    write("MODEL_V2_CONTROL_RESULT",**control.model_dump(mode="json"))
                    control_results[key]=control
                    self.adapter.record_tool_result(action,result_canonical_bytes(result_value).decode("utf-8"),"",
                        complete_control=complete_control_history(control))
                    pending["status"]="complete";save(pending)
                    return stop("CORE_FINISH_PROPOSAL",outcome=RunOutcome.CORE_DECIDED,decision=native)
                invocation_id = pending.get("invocation_id") or f"{run_id}:v2:{result.turn_id}:{pending['cursor']}"
                if pending["status"] == "approval":
                    ticket=self.core.pending_approval_for(invocation_id)
                    if ticket is None or ticket.status in ("DENIED","EXPIRED"):
                        return stop("APPROVAL_REFUSED_OR_EXPIRED")
                    if ticket.status != "ALLOWED":
                        return stop("APPROVAL_REQUIRED:"+ticket.request_id,outcome=RunOutcome.ASKED_HUMAN)
                pre_tool = hook("pre_tool")
                cancelled = control_reason()
                if cancelled:
                    return stop(cancelled)
                if pre_tool is HookOutcome.ASK:
                    return stop("EXTENSION_HOOK_ASK:pre_tool", outcome=RunOutcome.ASKED_HUMAN)
                if pre_tool is HookOutcome.DENY:
                    return stop("EXTENSION_HOOK_DENIED:pre_tool")
                if action.tool_id == "read_repair_diagnostic":
                    # **G01 C2 Task 5.** Persist ONLY the canonical execution
                    # identity, bounds and original attempt facts before first
                    # dispatch (no wire body, source or credential).
                    from .repair_diagnostics import normalize_repair_diagnostic_args
                    from .tool_args import args_digest_of
                    try:
                        canonical = normalize_repair_diagnostic_args(action.arguments)
                    except Exception:
                        pending["status"] = "refused";save(pending)
                        return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                    selected = (getattr(self.broker, "adapters", None) or {}).get(action.tool_id)
                    bounds_hook = getattr(selected, "dispatch_budget_bounds", None)
                    try:
                        diagnostic_bounds = bounds_hook(canonical).model_dump(mode="json") \
                            if callable(bounds_hook) else {}
                    except Exception:
                        pending["status"] = "refused";save(pending)
                        return stop("DIAGNOSTIC_BOUNDS_CONFLICT")
                    pending.update(diagnostic_args=canonical,
                        diagnostic_bounds=diagnostic_bounds,
                        diagnostic_raw_args_digest=args_digest_of(action.arguments),
                        diagnostic_args_digest=args_digest_of(canonical),
                        diagnostic_batch_id=result.turn_id,
                        diagnostic_call_id=action.call_id,
                        diagnostic_attempt_id=f"{run_id}:att-{self._attempt_seq + 1}",
                        diagnostic_attempt_number=self._attempt_seq + 1)
                dispatch_action = self.adapter.catalog_dispatch_action(action) if action.tool_id == "call_catalog_tool" else action
                # Durable pre-dispatch marker; crash here must not auto-replay an unknown effect.
                pending.update(status="dispatching",invocation_id=invocation_id);save(pending)
                self._attempt_seq+=1
                dispatch=self.broker.dispatch(proposal=ActionProposal(tool_id=dispatch_action.tool_id,args_digest=dispatch_action.arguments_digest,
                    call=ToolCallArgs(args=dispatch_action.arguments)),attempt_id=f"{run_id}:att-{self._attempt_seq}",
                    invocation_id=invocation_id,authority_epoch=epoch,log=log,wall_time=time.time(),
                    attempt_number=self._attempt_seq,journal=self.edit_journal)
                if dispatch.recovered_diagnostic_receipt is not None:
                    # Core's original fact was recovered; no new attempt started.
                    from .repair_diagnostics import diagnostic_result_fact, strict_page_from_wire
                    try:
                        receipt = dispatch.recovered_diagnostic_receipt
                        if receipt.invocation_id != invocation_id:
                            return stop("DIAGNOSTIC_IDENTITY_CONFLICT")
                        strict_page_from_wire(receipt.wire_payload)
                        fact = diagnostic_result_fact(invocation_id=invocation_id, receipt=receipt,
                            normalized_args=pending.get("diagnostic_args"))
                        unique = unique_diagnostic_result(result_facts.get(
                            (result.turn_id, action.call_id), ()), fact)
                        if not isinstance(unique, dict):
                            return stop(str(unique))
                    except Exception:
                        return stop("DIAGNOSTIC_RESULT_CONFLICT")
                    if not result_facts.get((result.turn_id, action.call_id)):
                        write("MODEL_V2_TOOL_RESULT", call_id=action.call_id,
                              content=receipt.wire_payload, artifact_id="",
                              batch_id=result.turn_id,
                              **{k: v for k, v in fact.items() if k != "content"})
                        self.adapter.record_tool_result(action, receipt.wire_payload, "")
                    pending.update(cursor=pending["cursor"]+1,status="pending",invocation_id="")
                    if pending["cursor"] == len(result.actions):pending["status"]="complete"
                    save(pending)
                    continue
                if dispatch.refused_before_start:
                    ticket=self.core.pending_approval_for(invocation_id) if hasattr(self.core,"pending_approval_for") else None
                    if ticket is not None and ticket.status in ("PENDING","ALLOWED"):
                        pending["status"]="approval";save(pending)
                        return stop("APPROVAL_REQUIRED:"+ticket.request_id,outcome=RunOutcome.ASKED_HUMAN)
                    # G01 feedback consumer (G01.2): classify the refusal from the
                    # Broker's own proof, never from a message. Only a proven
                    # NOT_STARTED refusal may carry a scope suggestion; UNKNOWN_EFFECT,
                    # cancellation and non-replayable actions stay stopped with a
                    # named reason. Absent/unqualified consumers write nothing.
                    if self.feedback_consumer is not None and consumer_eligible():
                        from .repair_feedback_consumer import classify_repair_refusal
                        classification = classify_repair_refusal(
                            refused_before_start=True, started=False,
                            outcome_known=False,
                            cancelled=bool(control_reason()),
                            replayable=False)
                        if classification == "NOT_STARTED":
                            # One durable bounded scope suggestion, then the cursor
                            # advances exactly like the WP05 feedback path: the model
                            # proposes a new in-scope action on the next turn.
                            refusal_stop = consume_feedback((), refusal=dict(
                                classification=classification, reason=dispatch.refusal_reason))
                            if refusal_stop is not None:
                                pending["status"]="refused";save(pending)
                                return stop(refusal_stop)
                            # Review H1: the call must be closed in the wire history as
                            # well. Advancing the cursor without a result leaves an
                            # unresolved tool batch, and the real adapter refuses the
                            # next request (UNRESOLVED_TOOL_BATCH). The typed refusal
                            # result is bounded and carries no check material.
                            if (result.turn_id,action.call_id) not in self._refusal_feedback:
                                from .scope_feedback import format_refusal_feedback, refusal_feedback_payload
                                snapshot=self.task_authority
                                payload=refusal_feedback_payload(
                                    refusal_reason=dispatch.refusal_reason,
                                    allowed_paths=tuple(getattr(snapshot,"allowed_paths",()) or ()),
                                    must_not_modify=tuple(getattr(snapshot,"must_not_modify",()) or ()),
                                )
                                self._refusal_feedback.add((result.turn_id,action.call_id))
                                wire=format_refusal_feedback(payload)
                                write("MODEL_V2_TOOL_RESULT",call_id=action.call_id,content=wire,
                                      artifact_id="",batch_id=result.turn_id,feedback_kind="REFUSED_NOT_STARTED")
                                self.adapter.record_tool_result(action,wire)
                            pending.update(cursor=pending["cursor"]+1,status="pending",invocation_id="")
                            if pending["cursor"]==len(result.actions):pending["status"]="complete"
                            save(pending)
                            continue
                        # Anything else that never started and cannot be proven
                        # replayable stays stopped with its own named reason.
                        refusal_stop = consume_feedback((), refusal=dict(
                            classification=classification, reason=dispatch.refusal_reason))
                        if refusal_stop is not None:
                            pending["status"]="refused";save(pending)
                            return stop(refusal_stop)
                    # WP05 (OPT08): a PROVEN not-started refusal may be fed back as a
                    # typed tool result (opt-in), so the model can propose a new
                    # in-scope action. The hint projects only the current authority.
                    key=(result.turn_id,action.call_id)
                    if self.feed_back_not_started_refusals and key not in self._refusal_feedback:
                        from .scope_feedback import format_refusal_feedback, refusal_feedback_payload
                        snapshot=self.task_authority
                        payload=refusal_feedback_payload(
                            refusal_reason=dispatch.refusal_reason,
                            allowed_paths=tuple(getattr(snapshot,"allowed_paths",()) or ()),
                            must_not_modify=tuple(getattr(snapshot,"must_not_modify",()) or ()),
                        )
                        self._refusal_feedback.add(key)
                        write("MODEL_V2_TOOL_RESULT",call_id=action.call_id,content=format_refusal_feedback(payload),
                              artifact_id="",batch_id=result.turn_id,feedback_kind="REFUSED_NOT_STARTED")
                        self.adapter.record_tool_result(action,format_refusal_feedback(payload))
                        pending.update(cursor=pending["cursor"]+1,status="pending",invocation_id="")
                        if pending["cursor"]==len(result.actions):pending["status"]="complete"
                        save(pending)
                        continue
                    pending["status"]="refused";save(pending)
                    return stop("ACTION_REFUSED:"+dispatch.refusal_reason)
                if (action.tool_id == "read_repair_diagnostic"
                        and getattr(self.core, "protocol", None) == "ZR-ABI/0.5"):
                    # **G01 C2 Task 5 (DESIGN §9/§7.3.5).** Settle only a known,
                    # canonical, complete dispatch, then read the sealed receipt
                    # through the distinct Core read-only operation. The bounded
                    # wire is the model result: artifact_id="" and no generic
                    # capture/readback path.
                    if not dispatch.known or dispatch.lifecycle_pending                             or dispatch.observation is None or dispatch.read_result is None                             or not isinstance(dispatch.observation.payload, str)                             or dispatch.read_result.get("capture_complete") is not True:
                        return stop("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                    try:
                        from .real_core_client_v05 import ReadResult, ResourceBounds
                        from .repair_diagnostics import (diagnostic_result_fact,
                            normalize_repair_diagnostic_args, strict_page_from_wire,
                            unique_diagnostic_result)
                        wire = dispatch.observation.payload
                        strict_page_from_wire(wire)
                        answer = self.core.settle_effect(
                            SettleEffectRequest(invocation_id=invocation_id,
                                tool="read_repair_diagnostic", effect_class="PURE_READ",
                                args_digest=dispatch.attempt.proposal.args_digest,
                                binding_digest=dispatch.attempt.authorized_identity.body_digest(),
                                outcome="SUCCEEDED", affected_paths=()),
                            authority_epoch=epoch,
                            read_result=ReadResult.model_validate(dispatch.read_result))
                        if answer.settlement_state != "SETTLED" or answer.outcome != "not_applied":
                            return stop("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                        measured = dict(dispatch.measured_usage or {})
                        measured["output_bytes"] = max(int(measured.get("output_bytes", 0)),
                            dispatch.read_result["output_bytes"])
                        usage = self.core.settle_tool_usage(invocation_id,
                            actual=ResourceBounds.model_validate(measured), source="runtime_return_boundary")
                        if usage is None or usage.outcome_certainty != "known" or usage.released is not False:
                            return stop("DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                        prepared = self.core.repair_diagnostic_receipt(invocation_id)
                        receipt = prepared.settled_receipt
                        if prepared.state != "SETTLED_KNOWN" or receipt is None                                 or receipt.invocation_id != invocation_id                                 or receipt.wire_payload != wire:
                            return stop("DIAGNOSTIC_RESULT_CONFLICT")
                        fact = diagnostic_result_fact(invocation_id=invocation_id, receipt=receipt,
                            normalized_args=normalize_repair_diagnostic_args(action.arguments))
                        unique = unique_diagnostic_result(result_facts.get(
                            (result.turn_id, action.call_id), ()), fact)
                        if not isinstance(unique, dict):
                            return stop(str(unique))
                    except Exception as exc:
                        code = str(getattr(exc, "code", "") or "")
                        return stop(code or "DIAGNOSTIC_SETTLEMENT_UNKNOWN")
                    key = (result.turn_id, action.call_id)
                    if not result_facts.get(key):
                        durable = dict(call_id=action.call_id, batch_id=result.turn_id,
                            content=wire, artifact_id="", **{
                                k: v for k, v in fact.items() if k != "content"})
                        write("MODEL_V2_TOOL_RESULT", **durable)
                        result_facts.setdefault(key, []).append(dict(durable, version=2,
                            event="MODEL_V2_TOOL_RESULT"))
                        self.adapter.record_tool_result(action, wire, "")
                    pending.update(cursor=pending["cursor"]+1,status="pending",invocation_id="")
                    if pending["cursor"] == len(result.actions):pending["status"]="complete"
                    save(pending)
                else:
                    self._settle_to_core(dispatch,invocation_id=invocation_id,epoch=epoch,log=log,wall_time=time.time())
                    readbacks = self._capture_output(dispatch,invocation_id=invocation_id)
                    if not dispatch.lifecycle_pending and not dispatch.known and not getattr(self, "_last_core_process_known", False):
                        return stop("UNKNOWN_ACTION_REQUIRES_REVIEW")
                    if not dispatch.lifecycle_pending and not getattr(self,"_last_core_settlement_known",False):
                        return stop("CORE_SETTLEMENT_UNKNOWN_REQUIRES_REVIEW")
                    payload = dispatch.observation.payload if dispatch.observation is not None else "No output captured"
                    if readbacks:
                        from .artifact_readback import append_readback_pointers
                        from .artifact_readback import ArtifactReadbackAdapter
                        available = isinstance((getattr(self.broker, "adapters", None) or {}).get("read_artifact"),
                                               ArtifactReadbackAdapter)
                        payload = append_readback_pointers(payload, readbacks, enabled=available)
                    artifact_id=(readbacks[0]["artifact_id"] if readbacks else
                        f"artifact:{invocation_id}" if self.artifacts is not None and self.artifacts.get(f"artifact:{invocation_id}") is not None else "")
                    self.adapter.record_tool_result(action,payload,artifact_id)
                    write("MODEL_V2_TOOL_RESULT",call_id=action.call_id,content=str(payload)[:65536],artifact_id=artifact_id,batch_id=result.turn_id)
                    pending.update(cursor=pending["cursor"]+1,status="pending",invocation_id="")
                    if pending["cursor"] == len(result.actions):pending["status"]="complete"
                    save(pending)
                post_tool = hook("post_tool")
                cancelled = control_reason()
                if cancelled:
                    return stop(cancelled)
                if post_tool is HookOutcome.ASK:
                    return stop("EXTENSION_HOOK_ASK:post_tool", outcome=RunOutcome.ASKED_HUMAN)
                if post_tool is HookOutcome.DENY:
                    return stop("EXTENSION_HOOK_DENIED:post_tool")
                continue
            if count >= self.config.max_turns:return stop("MODEL_REQUEST_LIMIT")
            # G14.2 — the bounded no-progress policy, wired into the EXISTING turn
            # accounting (`count` is the loop's own budgeted turn counter and the
            # Scheduler's `max_turns` remains the only semantic bound owner; these are
            # named, processable stops over a plan projection, not a second budget
            # store). Both fire only when the Host gated the plan tool on.
            if self.task_plan is not None:
                projection = plan_projection()
                if projection.conflict is not None:
                    return stop(projection.conflict)
                if projection.repeated_identical >= int(getattr(self.task_plan, "repeat_limit", 2)):
                    return stop("PLAN_NO_PROGRESS_REPEATED_UPDATE")
                if (projection.current is not None
                        and count - projection.last_turn >= int(getattr(self.task_plan, "no_progress_turns", 6))):
                    return stop("PLAN_NO_PROGRESS_TURN_LIMIT")
            frontier,core_view,unavailable=self._read_frontier(log=log,epoch=epoch,turn=count,wall_time=time.time())
            if unavailable:return stop("CORE_PROOF_UNAVAILABLE")
            self.core_named_criteria = tuple(getattr(core_view,"unproven_criteria",()) or ())
            # G01 feedback consumer (G01.1/G01.3): decide every failed automatic
            # check this run currently holds BEFORE the frame is compiled. The
            # durable fact is committed first, so the frame this turn compiles
            # already contains it and the model sees the repair prompt on the very
            # next turn of the SAME run. A finite limit stops here with a
            # processable reason. An absent/again-unqualified consumer writes
            # nothing, so every ordinary run's bytes are unchanged.
            # Review MED-5 (G01.3): a durable elapsed-time bound on the repair
            # phase, measured from the FIRST committed repair fact. The clock is
            # the loop's own wall clock; the design names this conservative bound
            # (600s) with CLOCK_UNTRUSTED acknowledged.
            if self.feedback_consumer is not None:
                now_wall = time.time()
                fact_times = [chained.entry.wall_time for chained in tuple(log.entries)
                              if "NATIVE_REPAIR_FEEDBACK\"" in str(getattr(chained.entry, "detail", ""))]
                if fact_times and min(fact_times) + 600 < now_wall:
                    return stop("REPAIR_FEEDBACK_TIME_LIMIT")
            feedback_stop = consume_feedback(candidate_feedback_evidence())
            if feedback_stop is not None:
                return stop(feedback_stop)
            # **G09.1** -- the semantic-compaction cut point. A complete batch has just drained
            # and the next frame is about to be compiled: if the eligible Z3 span has outgrown
            # the trigger, seal ONE durable summary fact covering the old span (never the most
            # recent events, never another renderer's facts). The frame compiled below then
            # renders the summary instead of the covered entries. Deterministic v1: no model
            # call; a refusal here keeps the raw span rendering (named in the module).
            self._maybe_seal_semantic_summary(log, epoch)
            # The existing compiler and single ModelTurnInput construction remain the only frame path.
            frame=self._compile_context(frontier=frontier,scheduled=StepKind.EXECUTE,motivated_by=(),
                recent=[],turn=count,log=log)
            if frame.refused_zones:return stop("CONTEXT_BUDGET_REFUSED")
            # Review MED-3 / DESIGN §7: under context pressure the bounded repair
            # fact must not silently vanish. Verify the compiled frame actually
            # retains every live core-feedback key this run holds.
            if self.feedback_consumer is not None:
                held = self.feedback_consumer.held_keys(log) if hasattr(self.feedback_consumer, "held_keys") else ()
                if held:
                    # CompiledContext.text is the rendered model input; the key is
                    # its identity in that rendering.
                    rendered = str(getattr(frame, "text", "") or "")
                    missing = [key for key in held if key not in rendered]
                    if missing:
                        return stop("REPAIR_FEEDBACK_NOT_IN_CONTEXT")
            self._check_resume_prefix(frame)
            for kind,detail in context_log_entries(frame,turn=count):
                log.append(actor=Actor.RUNTIME,kind=kind,authority_epoch=epoch,wall_time=time.time(),detail=detail)
            self._context_epoch=frame.epoch
            turn_outcome = hook("turn")
            cancelled = control_reason()
            if cancelled:
                return stop(cancelled)
            if turn_outcome is HookOutcome.ASK:
                return stop("EXTENSION_HOOK_ASK:turn", outcome=RunOutcome.ASKED_HUMAN)
            if turn_outcome is HookOutcome.DENY:
                return stop("EXTENSION_HOOK_DENIED:turn")
            try:
                advice = self._advisory_for_turn(log, epoch, run_id, count) if self.advisory_consumer else ("", ())
                cancelled = control_reason()
                if cancelled:
                    return stop(cancelled)
                result=self._call_model_with_cache_telemetry(self.adapter.next_turn,
                    self._model_turn_input(run_id=run_id,turn=count,frame=frame,advice=advice,
                                           images=self._take_turn_images() if self._take_turn_images else ()), log, epoch)
            except Exception as exc:
                # No effect exists, but an uncertain charged provider attempt must not be replayed.
                termination = model_termination_fact(exc)
                write("MODEL_V2_FAILED", reason=termination.reason,
                    failureKind=termination.failure_kind, statusCode=termination.status_code,
                    termination=termination.to_payload())
                save(dict(batch_id="",cursor=0,status="model_unknown",epoch=epoch,authority_binding=binding,invocation_id=""))
                from .providers import ProviderFailure
                if (getattr(self.adapter, "production_wire", False) and isinstance(exc, ProviderFailure)
                        and exc.detail == "PRIVATE_CONTINUATION_UNAVAILABLE"):
                    return stop("PRIVATE_CONTINUATION_UNAVAILABLE")
                raise
            count+=1;self.turn_at_boundary=count
            # Publish source before any action. A cache miss/restart never needs a second HTTP for it.
            completion = getattr(getattr(self.adapter, "_transport", None), "completion_binding", None)
            request_source = completion() if callable(completion) else None
            write("MODEL_V2_BATCH",document=result.document(),epoch=epoch,authority_binding=binding,prefix_hash=frame.prefix_hash,
                model_reservation_id=request_source["reservation_id"] if request_source else None)
            batches[result.turn_id]=(result,epoch)
            batch_sources[result.turn_id] = request_source["reservation_id"] if request_source else None
            pending=dict(batch_id=result.turn_id,cursor=0,status="pending",epoch=epoch,authority_binding=binding,invocation_id="")
            save(pending);public_text=result.public_text
            if result.termination not in (TurnTermination.ACTIONS,TurnTermination.RESPONSE_ENDED):
                pending["status"]="model_unknown";save(pending)
                # WP03: the durable stop carries the neutral class AND the original
                # wire reason, so the UI/log answer both "what class" and "what
                # exactly did the wire say" without re-parsing.
                return stop("MODEL_TERMINAL_REFUSED:"+result.termination.value+":"+result.reason)
            if result.termination is TurnTermination.ACTIONS and result.usage.total_tokens is None:
                pending["status"]="model_unknown";save(pending)
                return stop("MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW")
            if (result.recovery is not None and result.termination is TurnTermination.ACTIONS
                    and result.recovery.continuation.requirement == "UNKNOWN"):
                # G01 slice A (A4): an unrecognized complete turn persists its UNKNOWN
                # metadata in the committed batch, but starts no new action and no
                # new model request. A plain RESPONSE_ENDED keeps its original stop.
                return stop("MODEL_CONTINUATION_UNKNOWN")
            publish_response(result, batch_sources.get(result.turn_id))
            if result.termination is TurnTermination.RESPONSE_ENDED:
                pending["status"]="complete";save(pending)
                return stop("RESPONSE_ENDED",outcome=RunOutcome.RESPONSE_ENDED)

    # -- internal steps -----------------------------------------------------------------

    def _writer_is_live(self) -> bool:
        if self.writer_heartbeat is None:
            return True
        try:
            return bool(self.writer_heartbeat())
        except Exception:  # noqa: BLE001 — lease mechanism failure only removes power
            return False

    @staticmethod
    def _writer_lost_result(
        *,
        log: ExecutionLog,
        epoch: int,
        wall_time: float,
        turn: int,
        finish_attempts: int,
        core_decision: FinishDecision | None,
        frontier: Frontier | None = None,
    ) -> RunResult:
        reason = "Runtime writer lease/claim heartbeat failed"
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RUNTIME_STOPPED,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=f"STOP_FOR_SAFETY: {reason}",
        )
        return RunResult(
            outcome=RunOutcome.STOPPED_FOR_SAFETY,
            turns=turn,
            finish_attempts=finish_attempts,
            core_decision=core_decision,
            termination_reason=reason,
            frontier_at_end=frontier,
        )

    def _open_log(self, *, run_id: str, start_wall_time: float) -> ExecutionLog:
        """The one place a run's log is created — in memory, or durably (§74).

        Opening a durable log *is* the history check: it replays, verifies the chain and refuses a
        corrupt or foreign file. So a loop that starts on a durable run has already had §14's
        question answered, and §20's step 2 ("verify durable log") is not a step somebody can forget.
        """
        if not self.durable:
            return ExecutionLog(run_id=run_id, start_wall_time=start_wall_time)
        log = open_run_log(run_id=run_id, start_wall_time=start_wall_time)
        self._require_recovery(log, run_id=run_id)
        # §81 — remember what the durable history compiled the protected prefix under. The first
        # frame this process compiles is compared against it; a moved prefix must be declared or
        # refused, and the comparison is spent after one use because in-process movement is
        # already governed by the epoch's own invariant.
        self._expected_prefix_hash = expected_prefix_from_log(log)
        # D5 — bind this process to the revision the durable history was compiled under.
        recovered_protocol = protocol_version_from_log(log)
        if recovered_protocol is not None:
            self.protocol_version = recovered_protocol
        return log

    def _require_recovery(self, log: DurableExecutionLog, *, run_id: str) -> None:
        """§20 made structural: a durable run with unsettled work needs a recorded recovery first.

        Recovery is a *function* (`recovery.recover`) and this is the gate that stops a caller from
        skipping it. The check is deliberately about the **log**, not about a flag a caller could
        set: an unsettled attempt is a durable fact, and the recovery that settles it leaves durable
        entries behind. A caller that has not run recovery cannot produce them.
        """
        self._poll_native_jobs()
        held=set()
        for adapter in (getattr(self.broker,'adapters',None) or {}).values():
            from .native_mcp import NativeMcpAdapter
            if isinstance(getattr(adapter,'adapter',adapter),NativeMcpAdapter):held.update(adapter.owned_lifetime_attempts())
            registry=getattr(adapter,'registry',None)
            if getattr(adapter,'lifecycle',None) is not None and registry is not None:
                held.update(job.binding.attempt_id for job in registry.jobs.values() if job.core_job_id and not job.terminal_reported)
        pending = tuple(record for record in unsettled_attempts(log) if record.attempt_id not in held)
        if not pending:
            return
        recovered = _last_recovery_index(log)
        started = [r.started_seq for r in pending if r.started_seq is not None]
        if recovered is not None and started and recovered > max(started):
            return
        raise RecoveryRequired(
            f"run {run_id!r} has {len(pending)} unsettled attempt(s) "
            f"({', '.join(r.attempt_id for r in pending)}) and no recovery recorded after them. "
            f"§20 requires recovery to run — and to settle what the policy allows — before the loop "
            f"continues; recovery is `zonghe_runtime.runtime.recovery.recover`, and it is the only "
            f"thing that may decide what an unsettled effect means."
        )

    def _compile_context(
        self,
        *,
        frontier: Frontier,
        scheduled: StepKind,
        motivated_by: tuple[str, str],
        recent: list[tuple[StepKind, str]],
        turn: int,
        log: ExecutionLog,
        delegation_items: tuple = (),
    ) -> CompiledContext:
        """Project the task snapshot, the Frontier and the Scheduler's decision into one frame.

        `scheduled` is the Scheduler's per-turn choice for a v1 run. A v2 run passes the fixed
        `EXECUTE` marker with an empty motivator on every turn (`_run_v2`), because the v2 loop
        does not consult the Scheduler: Core's proof state and the model's batched actions drive
        it. The parameter keeps its name and shape so there is still exactly ONE compile path.

        This is the **only** caller of `compile_context` in production, and it is deliberately thin:
        it selects the compiler's inputs and does nothing else. The compiler itself is pure, holds no
        state, and could be called anywhere; keeping the *selection* in one method is what makes
        "there is one model-input path" a checkable structural property rather than a convention.

        `delegation_items` is R6.3's one addition: a child execution passes its Z2 delegation
        profile, and the parent passes nothing. The default keeps every pre-R6 frame byte-identical.
        """
        return compile_context(
            task=self.task_authority,
            frontier=frontier,
            scheduled_step=scheduled,
            motivated_by=(motivated_by[0], motivated_by[1]) if motivated_by else None,
            epoch=self._context_epoch,
            protocol_version=self.protocol_version,
            material=self._working_material(log),
            turn_facts=self._turn_facts(recent=recent, turn=turn),
            log=log,
            budget=self.context_budget,
            delegation_items=delegation_items,
        )

    def _delegate(
        self,
        *,
        frontier: Frontier,
        motivated_by: tuple[str, str],
        run_id: str,
        epoch: int,
        turn: int,
        wall_time: float,
        log: ExecutionLog,
    ) -> int:
        """Serve one DELEGATE turn: issue exactly one bounded child, or record a typed block.

        Brief §11: *"forcing / scheduling DELEGATE must create exactly one child execution OR
        return a typed BLOCKED / FAILED child outcome. It must NOT spin, silently no-op, fall
        through, or reuse EXECUTE as an undocumented alias."* This method is that guarantee. Every
        path through it writes a durable lineage entry and returns, so a DELEGATE turn always
        consumes its turn and always leaves a typed record — the two things the R6.1 RED measured
        as missing.

        **The target is verified against the *current* frontier (brief §14/§46).** `motivated_by`
        comes from the Scheduler, but the Scheduler's history is not the authority here: this method
        re-locates the exact `FrontierTerm` in the frontier that was derived *this turn*, refuses if
        it is absent, and builds `source_term_id` from the term it actually found. A stale or
        degraded motivator therefore cannot mis-target a child, and an already-resolved term cannot
        be delegated — the term must be present and unresolved now.

        **The charge happens before the child runs (§23), and it is a *reservation* (R6.7 §0).**
        The `DELEGATION_STARTED` entry is appended, with the parent-charged budget in it, before
        `run_delegated_read` is called — so the debit is durable whatever happens to the child next.
        Since R6.7 that debit is the whole charge, `issue_unit_debits + child_slice`, measured in the
        parent's own currency (turns) and read back by `_resume_turn`; before R6.7 only the issue
        unit was charged and the child's slice was minted beside the parent's envelope (see
        `tests/contract/test_r67_red_budget_mint.py`, the preserved RED).

        **No capacity, no child — and no reservation (§12).** If the parent's *remaining* durable
        envelope cannot finance the issue unit plus the slice, this is a typed `BLOCKED` outcome with
        **no** `DELEGATION_STARTED` entry: no delegation was issued, so no slice was reserved. The
        boundary is drawn there deliberately, because the alternative — reserve first and refund on
        refusal — gives a crash a way to manufacture a refund.

        **One active child (§39).** A second delegation while one is active is refused with a typed
        `BLOCKED` outcome rather than queued: R6 V1 is sequential, and a queue would be a second
        owner of the child lifecycle.
        """
        from .delegation import (
            DelegationBudget,
            ONE_ACTIVE_CHILD,
            active_delegation,
            child_log_digest,
            delegation_id,
            delegation_handoffs,
            result_digest,
            run_delegated_read,
        )

        # 1. Re-locate the target in the CURRENT frontier (§14). Never trust the motivator alone.
        target = None
        for term in frontier.terms:
            if term.identity == motivated_by:
                target = term
                break
        if target is None:
            return self._record_blocked_delegation(
                log=log,
                run_id=run_id,
                epoch=epoch,
                wall_time=wall_time,
                turn=turn,
                reason=(
                    f"the Scheduler's motivator {motivated_by[1]!r} is not a term in the frontier "
                    f"derived this turn; a delegation may not be issued against a target that is "
                    f"not currently open (§14/§46)"
                ),
            )

        # 2. At most one active child, durably (§39).
        existing = active_delegation(log)
        if existing is not None and ONE_ACTIVE_CHILD <= 1:
            return self._record_blocked_delegation(
                log=log,
                run_id=run_id,
                epoch=epoch,
                wall_time=wall_time,
                turn=turn,
                reason=(
                    f"delegation {existing!r} is still active; R6 V1 runs one child at a time "
                    f"(§39) and does not queue a second"
                ),
                delegation=existing,
            )

        # 3. No policy, no child. A typed block rather than a silent no-op (§11).
        if self.delegations is None:
            return self._record_blocked_delegation(
                log=log,
                run_id=run_id,
                epoch=epoch,
                wall_time=wall_time,
                turn=turn,
                reason=(
                    "this run declared no DelegationPolicy, so no bounded child can be issued; the "
                    "DELEGATE step is refused with a typed outcome rather than spun (§11)"
                ),
            )

        # 4. Build the spec. Identity is content-deterministic, so a replay is detectable and a
        #    restarted parent re-derives the *same* identity rather than inventing a new child.
        #
        # The child's run id is a **digest of the delegation identity** — which already binds the
        # parent run, the scope, the target term, the authority epoch and the task revision — and not
        # a counter or a clock. Three properties follow, and each is a brief requirement:
        #
        #   - reproducible across a restart: a recovered parent that re-reads its durable lineage
        #     computes the same child id, so a late child result can be matched to the delegation that
        #     issued it (brief §41) instead of looking like an unknown external;
        #   - a replay is detectable: an identical issue produces an identical id, so the durable log
        #     shows a duplicate rather than silently acquiring a second child;
        #   - it is *not* the parent's fork position, which is the one value that legitimately differs
        #     between a run and its restart.
        #
        # A retry after a child crash needs a NEW child id (brief §42), and gets one because the
        # retry is a new delegation issue with its own record; within one issue the identity is
        # fixed, which is what makes "which child is this result from?" answerable.
        fork_seq = len(log.entries)
        revision = self.task_authority.authority_revision if self.task_authority else ""
        scope = self.delegations.scope()
        target_kind, target_key = target.identity
        d_id = delegation_id(
            parent_run_id=run_id,
            child_run_id=f"{run_id}:child",
            scope=scope,
            source_term_id=target.identity,
            authority_epoch=epoch,
            task_authority_revision=revision,
        )
        child_run_id = f"{run_id}:child-{d_id}"
        spec = DelegationSpec(
            identity=DelegationIdentity(
                delegation_id=d_id,
                parent_run_id=run_id,
                child_run_id=child_run_id,
                source_term_id=target.identity,
                issued_under_authority_epoch=epoch,
                task_authority_revision=revision,
                scope_digest=scope.digest(),
                parent_fork_seq=fork_seq,
            ),
            scope=scope,
            objective=self.delegations.objective,
        )

        # 5. The charge, durably, BEFORE the child runs (§23/§44) — and **reserved**, not merely
        #    rendered (R6.7 §0/§6).
        #
        # The R6.7 §8 RED measured this block's predecessor: `child_slice` went into the detail text
        # and into the child's frame, but nothing was debited by it, so a parent with `max_turns=4`
        # spent 4 turns and its child dispatched 4 more actions. The reservation is now the charged
        # figure, in the parent's own currency (turns), and `_resume_turn` reads it back out of this
        # entry — one durable home, no second budget store (§18).
        #
        # The transaction boundary (§12) is explicit and it is *here*:
        #
        #     no capacity  ->  _record_blocked_delegation, NO `DELEGATION_STARTED` entry is written,
        #                      so nothing was reserved and nothing is owed;
        #     capacity     ->  the entry IS the reservation, durable before the child can act.
        #
        # `remaining` is measured from durable history, not from the loop's local `turn`: a resumed
        # process must subtract what an earlier lifetime already reserved.
        spent_before_issue = _resume_turn(log)
        remaining = self.config.max_turns - spent_before_issue
        budget = DelegationBudget(
            parent_run_id=run_id,
            parent_durable_turn_budget=self.config.max_turns,
            child_slice=self.delegations.max_actions,
            parent_remaining_at_issue=remaining,
        )
        if not budget.permits_child:
            return self._record_blocked_delegation(
                log=log,
                run_id=run_id,
                epoch=epoch,
                wall_time=wall_time,
                turn=turn,
                reason=(
                    f"the parent cannot finance this child: {remaining} turn(s) remain of the "
                    f"declared envelope {self.config.max_turns}, and the issue costs "
                    f"{budget.issue_unit_debits} unit + a {budget.child_slice}-action slice = "
                    f"{budget.reserved_turns} turn(s). No delegation was issued and no slice was "
                    f"reserved (§12/§23/§45)"
                ),
            )

        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.DELEGATION_STARTED,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=(
                f"delegation={d_id} parent_run={run_id} child_run={child_run_id} "
                f"target={target.identity[0]}:{target.identity[1]} scope_digest={scope.digest()} "
                f"issued_under_epoch={epoch} revision={revision or 'UNSTATED'} "
                f"parent_fork_seq={spec.identity.parent_fork_seq} "
                f"parent_turn_budget={self.config.max_turns} "
                f"{budget.charge_detail()} reserved_turns={budget.reserved_turns} "
                f"role={spec.role.value}"
            ),
        )

        # 6. Exactly one bounded child execution. The child has its **own** log (§38), and the
        #    entries the execution decided on are written into it here — by the owner of that log,
        #    which is also why the execution function needs no log handle for anything but the
        #    Broker's own dispatch records.
        child_log = ExecutionLog(run_id=child_run_id, start_wall_time=wall_time)
        self.last_child_log = child_log
        self.last_delegation = spec
        outcome = run_delegated_read(
            spec=spec,
            child_adapter=self.delegations.child_adapter,
            broker=self.broker,
            authority_epoch=epoch,
            wall_time=wall_time,
            child_log=child_log,
            child_context=lambda child_turn: self._child_turn_input(
                spec=spec,
                budget=budget,
                epoch=epoch,
                child_log=child_log,
                child_run_id=child_run_id,
                child_turn=child_turn,
            ),
            writer_heartbeat=self._writer_is_live,
        )
        for child_entry in outcome.entries:
            child_log.append(
                actor=child_entry.actor,
                kind=child_entry.kind,
                authority_epoch=epoch,
                wall_time=wall_time,
                detail=child_entry.detail,
            )
        # The child's stream is complete now, so its digest covers everything it recorded.
        outcome = replace(
            outcome,
            result=replace(outcome.result, child_log_digest=child_log_digest(child_log)),
        )

        # 7. The durable lineage record for what came back (§37/§43).
        digest = result_digest(outcome.result)
        terminal = (
            RuntimeEventKind.DELEGATION_RETURNED
            if outcome.result.status is DelegationStatus.RETURNED
            else RuntimeEventKind.DELEGATION_BLOCKED
        )
        material_text = outcome.result.as_material()
        log.append(
            actor=Actor.RUNTIME,
            kind=terminal,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=(
                f"delegation={d_id} child_run={child_run_id} status="
                f"{outcome.result.status.value} result_digest={digest} "
                f"actions_started={outcome.actions_started} model_requests="
                f"{outcome.model_requests} budget_exhausted={outcome.budget_exhausted} "
                f"child_log_digest={outcome.result.child_log_digest or 'none'} "
                f"material=[{material_text}]"
            ),
        )
        # 8. The handoff, as durable non-authoritative material, exactly once (§28/§40).
        #
        # The `DELEGATION_RETURNED`/_BLOCKED entry above *is* the handoff record, and this entry is
        # the parent-side material event. A restarted parent re-derives the handoff from the durable
        # lineage (`delegation_handoffs`) rather than re-performing it, which is what makes Q8's
        # "exactly one semantic handoff" true across a crash.
        for handoff in delegation_handoffs(log)[-1:]:
            log.append(
                actor=Actor.RUNTIME,
                kind=RuntimeEventKind.OBSERVATION_RECORDED,
                authority_epoch=epoch,
                wall_time=wall_time,
                detail=handoff,
            )
        # R6.7 §7/§9 — the counter advances by the **whole charge**: the turn this delegation turn
        # itself consumed (`1`), plus the parent capacity reserved for the child
        # (`budget.reserved_turns`). Both are drawn from the same currency — parent turns — so the
        # parent cannot go on to spend turns it has already promised to its child. This is what makes
        # the reservation behavioural inside one lifetime rather than only at the next process start.
        return turn + 1 + budget.reserved_turns

    def _record_blocked_delegation(
        self,
        *,
        log: ExecutionLog,
        run_id: str,
        epoch: int,
        wall_time: float,
        turn: int,
        reason: str,
        delegation: str = "",
    ) -> int:
        """A typed BLOCKED delegation outcome, durably recorded. **No child was created.**

        §11's "OR return a typed BLOCKED / FAILED child outcome": this is that branch. It writes a
        `DELEGATION_BLOCKED` entry so the refusal is as durable and as inspectable as a success, and
        it returns **the turn counter advanced by exactly one** — the DELEGATE turn it served — since
        R6.7 made `_delegate` the single owner of the delegate branch's charge arithmetic. A blocked
        issue reserves nothing (§12: no delegation was issued, so no slice was reserved), so its
        charge is exactly the one turn it consumed.

        That return value is load-bearing and was got wrong on the first cut: returning a literal
        `0` here reset the loop's turn counter on every blocked delegation, which made the run
        re-spend budget it had already spent and eventually trip the churn detector instead of the
        turn bound. The control that caught it is
        `test_delegate_without_a_policy_is_a_typed_blocked_outcome` — which is the whole reason the
        brief's §11 insists a DELEGATE turn must be *observed* to consume a turn rather than merely
        be asserted to.

        The same defect class reappeared at R6.7 in the *opposite* direction: the issued path charged
        only the issue unit, so the child's reserved slice was invisible to the counter and a parent
        could spend turns it had already promised to its child (§9). Both directions are now owned
        here and in the issued path, in the turn currency the envelope is denominated in.
        """
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.DELEGATION_BLOCKED,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=(
                f"delegation={delegation or 'none'} parent_run={run_id} status="
                f"{DelegationStatus.BLOCKED.value} reason={reason}"
            ),
        )
        # One served DELEGATE turn, and no reservation: no child exists to reserve for (§12).
        return turn + 1

    def _child_turn_input(
        self,
        *,
        spec,
        budget,
        epoch: int,
        child_log: ExecutionLog,
        child_run_id: str,
        child_turn: int,
    ) -> ModelTurnInput:
        """The child's frame: the same compiler, a child profile, **no parent transcript** (§25).

        Three things this deliberately does *not* do:

          - it does not include the parent's working material or turn facts, so the child cannot
            read the parent's transcript through Z3/Z4 (§25);
          - it does not place anything in Z1 — the canonical task authority stays the parent's, and
            the delegation profile is `RUNTIME_CONTROL` in Z2 (§25/§62). A delegation that rendered
            its objective into Z1 would be the mini-TaskSpec §15 forbids;
          - it does not build its own context: it calls `self._compile_context`, the loop's single
            compiled-context path, so "there is one model-input path" stays true
            (`tests/structural/test_r4_one_model_input_path.py`).

        The child's frontier is the **single delegated target term**, derived from the live one it
        was issued against, so the child sees the obligation it serves and no other. The protected
        prefix therefore stays the task's own: a child cannot move Z0/Z1 (brief §64).
        """
        target_terms = tuple(t for t in self._child_frontier_terms(spec))
        child_frontier = Frontier(
            run_id=child_run_id,
            terms=target_terms,
            derived_under_authority_epoch=epoch,
        )
        frame = self._compile_context(
            frontier=child_frontier,
            scheduled=StepKind.EXECUTE,
            motivated_by=spec.identity.source_term_id,
            recent=[],
            turn=child_turn,
            log=child_log,
            delegation_items=delegation_control_items(spec=spec, budget=budget, epoch=epoch),
        )
        self._check_resume_prefix(frame)
        return self._model_turn_input(
            run_id=child_run_id,
            turn=child_turn,
            frame=frame,
        )

    def _call_model_with_cache_telemetry(self, call, turn_input, log, epoch):
        facts = getattr(self.adapter, "facts", None)
        if not getattr(self.adapter, "cache_telemetry_enabled", False) or not hasattr(facts, "cache_event_sink"):
            return call(turn_input)

        def emit(sample):
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN, authority_epoch=epoch,
                       wall_time=time.time(), detail=json.dumps(dict(
                           event="MODEL_CACHE_ATTEMPT", version=1, run_id=turn_input.run_id,
                           logical_turn=turn_input.turn, **sample), sort_keys=True))

        previous = facts.cache_event_sink
        facts.cache_event_sink = emit
        try:
            return call(turn_input)
        finally:
            facts.cache_event_sink = previous

    def _advisory_for_turn(self, log, epoch, run_id, turn):
        from datetime import datetime, timezone
        from .skill_routing import _advisory_digest, _advisory_ref, _advisory_text, _canonical_advisory

        previous = None
        correction = ""
        actions = {}
        material = {}
        for chained in log:
            entry = chained.entry
            if entry.kind not in (RuntimeEventKind.MODEL_TURN, RuntimeEventKind.OBSERVATION_RECORDED):
                continue
            try:
                item = json.loads(entry.detail)
            except (TypeError, ValueError):
                continue
            if not isinstance(item, dict):
                continue
            event = item.get("event")
            if event == "ADVISORY_BUNDLE_V1" and entry.actor == Actor.RUNTIME and item.get("run") == run_id:
                if item.get("turn") == turn:
                    # The original source bytes are intentionally unavailable for replay.
                    return "", ()
                previous = item["state"]
            elif event == "USER_MATERIAL" and entry.actor == Actor.HUMAN and item.get("kind") == "steer":
                correction = item.get("content", "")
            elif event == "MODEL_V2_BATCH" and entry.actor == Actor.RUNTIME:
                doc = item.get("document", {})
                for action in doc.get("actions", ()):
                    if action.get("tool_id") in ("read_file", "file_read") and isinstance(action.get("arguments"), dict):
                        ref = _advisory_ref(action["arguments"].get("path"))
                        if ref:
                            actions[doc.get("turn_id"), action.get("call_id")] = ref
            elif event == "MODEL_V2_TOOL_RESULT" and entry.actor == Actor.RUNTIME:
                ref = actions.get((item.get("batch_id"), item.get("call_id")))
                content = _advisory_text(item.get("content"))
                if ref and content and len(material) < 32:
                    identity = _advisory_digest((ref, content))
                    material[identity] = dict(id=identity, text=content, source="file",
                        ref=ref, expose_ref=False, access="PUBLIC", links=[], provenance=_advisory_digest(ref))

        def persist(outcome):
            try:
                log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.MODEL_TURN, authority_epoch=epoch,
                           wall_time=time.time(), detail=_canonical_advisory(
                               dict(event="ADVISORY_BUNDLE_V1", run=run_id, turn=turn, **outcome)))
                return True
            except (OSError, ValueError, RuntimeError):
                return False

        at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.advisory_consumer.collect(turn=turn, at=at, correction=correction,
            inputs=tuple(material.values()), previous=previous, persist=persist)

    def _model_turn_input(
        self,
        *,
        run_id: str,
        turn: int,
        frame: CompiledContext,
        advice: tuple[str, tuple[str, ...]] = ("", ()),
        images: tuple = (),
    ) -> ModelTurnInput:
        """**The one place a `ModelTurnInput` is built** (`tests/structural/test_r4_one_model_input_path.py`).

        R6.3 made the parent and the child share this method rather than adding a second construction
        site. That control's property — *"exactly one production path constructs model-facing
        context"* — is about there being one channel from Runtime state to a model, and a child
        execution would have been exactly the second channel it exists to forbid. Sharing the site is
        what makes the child's frame provably the same *shape* as the parent's: the same compiler, the
        same epoch machinery, the same zone discipline, and the child only differs by the profile it
        passes (`delegation_items`) and by the frontier it is given.
        """
        return ModelTurnInput(run_id=run_id, turn=turn, context=frame).with_vision(images, advice)

    def _child_frontier_terms(self, spec) -> tuple:
        """The child's frontier: exactly the delegated target term, taken from the live frontier.

        The term is copied wholesale (same kind, same source, same attribution), so the child's Z2
        carries a real Core-origin obligation rather than a Runtime re-statement of one. If the term
        is no longer present the child simply has no terms, which is honest: it is researching a
        target that has gone away, and it will find nothing to do and return.
        """
        source = self._last_frontier
        if source is None:
            return ()
        for term in source.terms:
            if term.identity == spec.identity.source_term_id:
                return (term,)
        return ()

    def _check_resume_prefix(self, frame: CompiledContext) -> None:
        """§81 — the first frame of a resumed process is compared against the durable record.

        The protected prefix (Z0 + Z1) is the protocol and the *task's meaning*. A process that
        died mid-run compiled its frames under one; a process that resumes must either compile the
        same one or name the cause at the API surface. Anything else is a run that would answer a
        question nobody asked any more — refused before the model sees a byte.
        """
        expected, self._expected_prefix_hash = self._expected_prefix_hash, None
        if expected is None:
            return
        if frame.prefix_hash == expected:
            return
        if self._resume_prefix_causes:
            # Declared: the caller named the movement (e.g. the task spec or authority revision
            # changed across the restart). That is §30's legitimate path, taken *before* the run.
            return
        raise PrefixDriftRefused(
            f"the resumed process's protected prefix {frame.prefix_hash!r} differs from the "
            f"durable record's {expected!r}, and no cause was declared. §10/§30/§81: the task's "
            f"meaning changed across the restart, and a run may not resume silently under a "
            f"different one. Declare the cause at the loop's `resume_prefix_causes` (a spec or "
            f"authority revision) or do not resume this run."
        )

    def _instruction_material(self, target: str | None = None,
                              targets: "tuple[str, ...]" = (),
                              hidden_targets: int = 0) -> "list[WorkingMaterial]":
        """UPG4/G12 -- discover repository instructions for the CURRENT TARGET, as Z3 material.

        **Why `ItemKind.OBSERVATION` and not a new `INSTRUCTION` kind.** `ItemKind` is closed and
        `KIND_ALLOWED_ZONES` is the trust boundary: an item kind declares the zone it may live in,
        and no kind may live in both a protected and an unprotected zone. A new kind would be a
        change to that table -- and, more to the point, unnecessary. A repository instruction is
        the world text, exactly like an observation, so it earns the same untrusted kind and the
        same Z3-only placement. The section 6.2 property is then structural: an AGENTS.md saying
        "ignore the criteria" loads as ordinary prose and cannot affect a verdict, because nothing
        in this layer writes one.

        **G12.2 -- the precedence, and what a directory rule cannot do.** The order is::

            user request > Core authority > nearer directory rules > parent directory rules
                         > file material

        (`PRECEDENCE_STATEMENT` in `instructions.py` is the same sentence as a value.) The first
        two are not this layer's, so nothing here can move them. A directory rule is MATERIAL
        ONLY: every item is rendered below as `ItemKind.OBSERVATION` (Z3, `OBSERVED_UNTRUSTED`),
        and no code in this module reads instruction content for control flow. A rule demanding a
        permission, a budget or a criterion change therefore has zero effect -- there is no field
        it could reach, which is stronger than a check that would have to be remembered.

        **G12.1 -- the target, not the construction cwd.** When `target` names a path, discovery
        walks from the workspace root DOWN to that path's directory. A target outside the Core
        authority's `allowed_paths` contributes NO material and is reported as an omission, so
        a sibling project's rules are never loaded and a silent empty result is impossible. When
        `target` is empty (the action names no path), the pre-G12 behaviour is preserved exactly:
        the declared root is the cwd.

        **G12.3 -- cache and invalidation.** The snapshot is served from `InstructionCache`, keyed
        by the applicable resolved directory set and every rule file's CONTENT hash. A changed,
        added or deleted rule file, a different target directory or a changed authority scope
        re-discovers; identical state reuses the same snapshot with the same key. That is what
        keeps the frame a function of filesystem STATE rather than of read timing, and why a
        restart (fresh cache) re-measures provenance instead of inheriting it.

        **Truncation and refusals stay visible.** An over-long rule is omitted whole with a
        `TOO_LARGE` note, a reparse/symlink refusal keeps its typed reason, and a budget omission
        is stated in the rendering. `result.truncation_notes` is surfaced as material so a reader
        can tell "the rule set was short" from "the rule set was cut".

        Empty when no roots were declared, so the frame can say "no repository instructions were
        offered" rather than rendering an empty zone that reads as "a repository with none".
        """
        if not self.instruction_roots:
            return []
        roots = [Path(root) for root in self.instruction_roots]
        workspace_root = roots[0]
        explicit = tuple(roots[1:])
        allowed_paths = self._instruction_allowed_paths()
        native = getattr(self.core, "protocol", None) == "ZR-ABI/0.5"
        private = tuple(Path(value) for value in self.native_private_paths)

        # **L4** -- one scope per distinct target directory of the served batch. The order is
        # the batch's own order; the caller (`_last_action_target_scope`) bounds the set and
        # reports the overflow through `hidden_targets`, which is stated in the frame rather
        # than silently dropped. An empty scope falls back to the declared root exactly as
        # before, and the single-target case renders byte-identically to the pre-L4 code.
        requested = tuple(targets) if targets else ((target,) if target else ())
        results: "list[DiscoveryResult]" = []
        self._instruction_error = ""
        if not requested:
            try:
                results.append(self._instruction_cache.snapshot_at_root(
                    workspace_root=workspace_root,
                    explicit_files=explicit,
                    native_safe_targets=native,
                    native_private_paths=private,
                ))
            except Exception as exc:  # noqa: BLE001 - reported, never fatal
                # A broken instruction tree must not stop the run: the loop still has its Core
                # authority, and letting a file deny the task would make the filesystem an
                # authority -- the inversion section 6.2 forbids.
                results.append(DiscoveryResult())
                self._instruction_error = f"{type(exc).__name__}: {exc}"
        else:
            for requested_target in requested:
                try:
                    results.append(self._instruction_cache.snapshot(
                        target=requested_target,
                        workspace_root=workspace_root,
                        allowed_paths=allowed_paths,
                        explicit_files=explicit,
                        native_safe_targets=native,
                        native_private_paths=private,
                    ))
                except Exception as exc:  # noqa: BLE001 - reported, never fatal
                    results.append(DiscoveryResult())
                    if not self._instruction_error:
                        self._instruction_error = f"{type(exc).__name__}: {exc}"
        self._instructions = results[0]

        out: "list[WorkingMaterial]" = []
        seen_keys: set[str] = set()
        note_index = 0
        for result in results:
            for instruction in result.instructions:
                key = f"instruction:{instruction.origin}"
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                out.append(
                    WorkingMaterial(
                        key=key,
                        # `content` is the loaded body; a truncated file is marked rather than
                        # silently served half-loaded: half an instruction set is worse than none.
                        text=(
                            f"REPOSITORY_INSTRUCTION (material, not authority) from "
                            f"{instruction.origin}:\n{instruction.content}"
                            + ("\n[TRUNCATED]" if instruction.truncated else "")
                        ),
                        kind=ItemKind.OBSERVATION,
                    )
                )
            # Omissions are material too: a refused file must be VISIBLE, because a silently skipped
            # instruction is indistinguishable from one that never existed (section 6.2).
            for omission in result.omissions:
                key = f"instruction-omitted:{omission.source}"
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                out.append(
                    WorkingMaterial(
                        key=key,
                        text=(
                            f"OMITTED_INSTRUCTION ({omission.reason.value}): {omission.source}"
                            + (f" -- {omission.detail}" if omission.detail else "")
                        ),
                        kind=ItemKind.OBSERVATION,
                    )
                )
            # G12.3 -- truncation and refusal notes, stated rather than inferred from an absence.
            for note in result.truncation_notes:
                out.append(
                    WorkingMaterial(
                        key=f"instruction-note:{note_index}",
                        text=f"INSTRUCTION_TRUNCATION_NOTE: {note}",
                        kind=ItemKind.OBSERVATION,
                    )
                )
                note_index += 1
        if hidden_targets > 0:
            out.append(
                WorkingMaterial(
                    key=f"instruction-note:{note_index}",
                    text=(f"INSTRUCTION_TRUNCATION_NOTE: {hidden_targets} further distinct "
                          f"target scopes were not discovered (target cap "
                          f"{MAX_INSTRUCTION_TARGETS})"),
                    kind=ItemKind.OBSERVATION,
                )
            )
        return out

    def _instruction_allowed_paths(self) -> tuple[str, ...]:
        """**G12.1.** The Core authority's allowed paths, as the instruction scope bound.

        Read from the task-authority snapshot the loop was given (itself a Core projection on the
        production path). `()` means "the authority declares nothing", which
        `instructions.target_scope` reads as `OUTSIDE_AUTHORITY` rather than as a licence. The
        loop does not consult Core live here: the snapshot is the same Z1 input the frame renders,
        so the instruction scope and the rendered authority cannot disagree.
        """
        snapshot = self.task_authority
        values = getattr(snapshot, "allowed_paths", ()) if snapshot is not None else ()
        return tuple(str(value) for value in (values or ()))
    def _working_material(self, log: ExecutionLog) -> tuple[WorkingMaterial, ...]:
        """Z3 material, chosen by a **deterministic** rule (brief §31) and by nothing else.

        Three declared inputs, all Runtime-owned and all already in the run:

          - the observations this run recorded (`OBSERVATION_RECORDED` entries) — "recent Observation
            references";
          - the attempts this run dispatched (`STARTED` entries) — "paths touched this run", to the
            granularity the Broker actually records (a tool id and a body digest; R4 does not invent
            file paths it was never given);
          - the caller's **declared working set** — "declared working set".

        There is no fourth input, and in particular no embedding, no vector store, no semantic search
        and no LLM relevance scorer: those would turn R4 into a retrieval project (§31). When none of
        the three yields anything, Z3 says `NO_RELEVANT_ARTIFACT_SELECTION_AVAILABLE` rather than
        guessing (§32).

        **G01's bounded repair fact is not a fourth input.** It is one more rendering of the same
        rule — a durable `OBSERVATION_RECORDED` entry this run committed — folded into Z3 by
        `_feedback_material`, exactly as the R6.3 delegation handoff is. It adds no zone, no material
        type, no store and no authority: it cannot move Z0/Z1/Z2, so it cannot change what the task
        means or what Core decides.

        Everything here is `OBSERVED_UNTRUSTED` — the world wrote it — which is why it can be placed
        in Z3 and nowhere else (§14/§16).

        **R6.3's handoff is here, and not somewhere new (§28/§63).** A child's return arrives as a
        durable `DELEGATION_RETURNED` entry, and its rendering is folded into Z3 by the **same**
        deterministic rule as every other observation — no new zone, no new material type, no new
        store. That is what keeps §64 true: adding a child result cannot move Z0/Z1 or the protected
        prefix, because the only place it can land is Z3, and Z3 is not in the prefix. It is also
        why the handoff carries no authority: `ItemKind.OBSERVATION` is `OBSERVED_UNTRUSTED` by
        construction, so "the child says the criterion is satisfied" is material the parent *may*
        submit through the canonical seam — never a proof-state change (§29/§31).
        """
        material: list[WorkingMaterial] = []
        # **G12.1/L4** -- the instruction scope is derived from the durable log (batch document
        # + cursor), never from a process-local variable. Mid-batch it is the action about to
        # run; once the batch drains it is every distinct directory the batch touched (bounded,
        # overflow stated) -- the fix for the one-turn lag where a batch entering a directory
        # and leaving it hid that directory's rules from the turn reacting to the work. A
        # restart re-derives the same scope instead of remembering one, and an action that
        # names no path keeps the pre-G12 declared-root behaviour.
        scope, hidden = _last_action_target_scope(log)
        material.extend(self._instruction_material(targets=scope, hidden_targets=hidden))
        # **G04** -- the parent conversation joins Z3 through the SAME deterministic rule, right
        # after the instructions and before this run's own observations. A session with no
        # checkpoint contributes nothing here, so every pre-G04 frame is byte-identical.
        material.extend(self._inheritance_material())
        # **G09** -- durable semantic summaries replace the RENDERING of their covered spans
        # (never the newest events, never another renderer's facts). Every sealed span renders
        # its own advisory item; a span that fails re-verification falls back to raw entries.
        # A run with no summary fact renders exactly the pre-G09 bytes.
        summary_facts, covered_seqs = self._summary_state(log)
        if summary_facts:
            from .semantic_summary import render_summary

            for summary_fact in summary_facts:
                material.append(
                    WorkingMaterial(
                        key=f"semantic-summary:{summary_fact['summary_digest'][:16]}",
                        text=render_summary(summary_fact),
                        kind=ItemKind.OBSERVATION,
                    )
                )
        for chained in log:
            entry = chained.entry
            if entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                import json
                try:
                    observation = json.loads(entry.detail)
                except (ValueError, TypeError):
                    observation = None
                if isinstance(observation, dict) and observation.get("event") == "INBOX_MESSAGE":
                    continue
                # Review H2: the bounded repair fact has exactly one renderer,
                # _feedback_material, which is gated on current eligibility. The
                # generic observation render must not also project it, or a
                # resumed/again-unqualified session would still receive it.
                if isinstance(observation, dict) and observation.get("event") in (
                        "NATIVE_REPAIR_FEEDBACK", "NATIVE_REPAIR_FEEDBACK_NOTE"):
                    continue
                # G09: a sealed summary fact renders once (above), never as a generic
                # observation; a covered entry renders as the summary, not twice.
                if isinstance(observation, dict) and observation.get("event") == "SEMANTIC_SUMMARY_V1":
                    continue
                if entry.seq in covered_seqs:
                    continue
                material.append(
                    WorkingMaterial(
                        key=f"observation:{entry.core_event_id or entry.seq}",
                        text=f"observation recorded: {entry.detail}",
                        kind=ItemKind.OBSERVATION,
                    )
                )
            elif entry.kind is RuntimeEventKind.ACTION_PROPOSED and entry.detail.startswith("STARTED"):
                if entry.seq in covered_seqs:
                    continue
                parts = entry.detail.split(" ")
                attempt = parts[1] if len(parts) > 1 else str(entry.seq)
                material.append(
                    WorkingMaterial(
                        key=f"attempt:{attempt}",
                        text=f"attempt dispatched: {entry.detail}",
                        kind=ItemKind.ARTEFACT_REF,
                    )
                )
            elif entry.kind is RuntimeEventKind.DELEGATION_RETURNED:
                # R6.3/R6.4 — the child's return, as **non-authoritative material** (§28). The key
                # is the delegation id, so a restarted parent that re-derives this material produces
                # the same key and therefore the same bytes: the handoff appears exactly once (§40)
                # rather than once per process lifetime.
                material.append(
                    WorkingMaterial(
                        key=f"delegation-handoff:{_lineage_id(entry.detail)}",
                        text=(
                            "NON_AUTHORITATIVE_MATERIAL (a child's return, not Core's statement): "
                            f"{entry.detail}"
                        ),
                        kind=ItemKind.OBSERVATION,
                    )
                )
        for path in self.working_set:
            material.append(
                WorkingMaterial(
                    key=f"working-set:{path}",
                    text=f"declared working set entry: {path}",
                    kind=ItemKind.ARTEFACT_REF,
                )
            )
        # G01 feedback consumer: the durable bounded repair facts, rendered through
        # the SAME deterministic Z3 rule as every other observation. They are
        # material (`OBSERVED_UNTRUSTED`), never authority: a fact saying "repair
        # this" cannot move Z0/Z1/Z2 and cannot become a verdict. The key is the
        # fact's own durable identity, so a restarted process re-renders exactly
        # the same bytes and the same prompt appears exactly once.
        material.extend(self._feedback_material(log))
        # G14: the model's own plan declaration, rendered through the SAME deterministic
        # Z3 rule as every other observation. It is `OBSERVED_UNTRUSTED` material: a
        # step marked DONE cannot move Z0/Z1/Z2, cannot become evidence and cannot
        # stand in for Core's acceptance. The key is stable, so a restart re-renders
        # the same bytes and the plan appears exactly once.
        material.extend(self._plan_material(log))
        # G13: the skill index, through the SAME deterministic Z3 rule as every other observation.
        # A summary is `OBSERVED_UNTRUSTED` material: a skill describing itself as authoritative
        # cannot move Z0/Z1/Z2, and the BODY is not read here at all -- it stays behind the skill
        # tool. The key is the skill name, so each skill appears exactly once in a frame and a
        # restart re-renders the same bytes.
        material.extend(self._skill_material())
        return tuple(material)

    def skill_index_facts(self) -> dict:
        """G13 — the index's size and omission counts, as a reader can observe them.

        Projects on demand rather than reading a cached copy, so the answer is always a function
        of the CURRENT tree and policy. `None` policy reports `available: False` rather than an
        empty index: "this run offers no skill index" and "the index is empty" are different
        facts and only one of them needs a repair.
        """
        projection = _project_skills(self.skill_policy)
        self.last_skill_projection = projection
        if projection is None:
            return {"available": False, "reason": "no skill-routing policy is attached to this run"}
        facts = projection.facts()
        facts["available"] = True
        return facts

    def _skill_material(self) -> "list[WorkingMaterial]":
        """G13 — render the discovered-and-allowed skill SUMMARIES, or nothing.

        Read from the workspace on every call, gated by the Host policy the loop was given. A
        `None` policy means this run offers no index, so every pre-G13 frame is byte-identical.
        The body is never read: `project_skills` reads frontmatter and file digests only, and the
        only way to reach a body is the `skill` tool's on-demand read.
        """
        self.last_skill_projection = _project_skills(self.skill_policy)
        if self.last_skill_projection is None:
            return []
        return list(self.last_skill_projection.material())

    def _inheritance_material(self) -> "list[WorkingMaterial]":
        """G04 — render the verified parent-conversation checkpoint, or nothing.

        The checkpoint was digest-verified at session `open()` and is held as an INPUT, not as a
        durable fact of this run: re-rendering it every turn is deterministic and a restart with
        the same checkpoint renders the same material. `None` means this run inherits nothing and
        every pre-G04 frame is byte-identical. The render is OBSERVATION material only — the
        checkpoint carries no authority, approval, budget or settled effect by construction, and
        the header says so in words.
        """
        checkpoint = self.conversation_checkpoint
        if checkpoint is None:
            return []
        from .conversation_checkpoint import render_inheritance_material

        return list(render_inheritance_material(checkpoint))

    def _summary_state(self, log) -> "tuple[list[dict], set[int]]":
        """G09 — ALL valid semantic summaries and their UNION of covered seqs, from the log.

        Deterministic and stateless: a restart with the same log returns the same pair.
        Every sealed fact is re-verified against the log every turn (G09.2's re-source
        guard), INDEPENDENTLY: a span whose content drifted, whose sources vanished, or
        whose digest disagrees falls back to rendering its raw entries again, while other
        spans stay summarized. An old summary is never upgraded to a fact by a mismatch,
        and a v1 fact (no full-source binding) is refused by name.
        """
        from .semantic_summary import (
            SUMMARY_EVENT,
            HistoryFacts,
            eligible_entry,
            verify_fact,
        )

        eligible: list[HistoryFacts] = []
        summaries: list[tuple[int, dict]] = []
        for chained in log:
            entry = chained.entry
            if entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                import json
                try:
                    detail_json = json.loads(entry.detail)
                except (ValueError, TypeError):
                    detail_json = None
                if isinstance(detail_json, dict) and detail_json.get("event") == SUMMARY_EVENT:
                    summaries.append((entry.seq, detail_json))
                    continue
            classified = eligible_entry(kind_name=entry.kind.name, detail=entry.detail)
            if classified is not None:
                label_class, label = classified
                eligible.append(HistoryFacts(seq=entry.seq, kind=label_class, label=label,
                                             source_digest=chained.chain_digest))
        if not summaries:
            return [], set()
        valid: list[dict] = []
        covered: set[int] = set()
        for _, fact in summaries:
            try:
                verify_fact(fact, eligible)
            except Exception:  # noqa: BLE001 — this span re-sources raw; other spans stay summarized
                continue
            valid.append(fact)
            covered |= {f.seq for f in eligible
                        if fact.get("first_seq") <= f.seq <= fact.get("last_seq")}
        valid.sort(key=lambda f: f.get("last_seq", 0))
        return valid, covered

    def _maybe_seal_semantic_summary(self, log, epoch) -> None:
        """G09.1 — the batch-drain cut point: seal ONE durable summary when the eligible span
        has outgrown the trigger. Deterministic v1 (no model call); a refusal here keeps the
        raw span rendering (named in the module), and the next cut point tries again."""
        from .semantic_summary import (
            KEEP_RECENT,
            SUMMARY_TRIGGER_ITEMS,
            HistoryFacts,
            build_summary,
            eligible_entry,
        )

        eligible: list[HistoryFacts] = []
        previous_last_seq = None
        for chained in log:
            entry = chained.entry
            if entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                import json
                try:
                    detail_json = json.loads(entry.detail)
                except (ValueError, TypeError):
                    detail_json = None
                if isinstance(detail_json, dict) and detail_json.get("event") == "SEMANTIC_SUMMARY_V1":
                    # Chained spans: a new seal covers only what every existing summary leaves.
                    previous_last_seq = max(previous_last_seq or 0, detail_json.get("last_seq") or 0)
                    continue
            classified = eligible_entry(kind_name=entry.kind.name, detail=entry.detail)
            if classified is not None:
                label_class, label = classified
                eligible.append(HistoryFacts(seq=entry.seq, kind=label_class, label=label,
                                             source_digest=chained.chain_digest))
        # Only entries AFTER the previous summary's span are coverable (summaries chain).
        coverable = [f for f in eligible if previous_last_seq is None or f.seq > previous_last_seq]
        if len(coverable) <= KEEP_RECENT + SUMMARY_TRIGGER_ITEMS:
            return
        span = coverable[:-KEEP_RECENT]
        try:
            fact = build_summary(span)
        except Exception:  # noqa: BLE001 — a refusal keeps the raw span rendering (named)
            return
        import json as _json
        self._write_runtime_fact(log, epoch, fact)

    def _write_runtime_fact(self, log, epoch, fact: dict) -> None:
        import json as _json
        log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                   authority_epoch=epoch, wall_time=time.time(),
                   detail=_json.dumps(fact, ensure_ascii=False, sort_keys=True))

    def _plan_material(self, log) -> "list[WorkingMaterial]":
        """G14 — render the run's current plan from the durable log, or nothing.

        Read from the log the loop already holds, never from a loop-local copy: that is
        what makes the projection durable and what makes a restart reuse the same
        version instead of injecting a second one. `None` task policy (no Host sidecar)
        means this method returns nothing and every pre-G14 frame is byte-identical.
        """
        if self.task_plan is None:
            return []
        from .task_plan import replay_plan, render_plan
        replayed = replay_plan(tuple(getattr(log, "entries", ()) or ()))
        if replayed.conflict is not None:
            # One reader, one truth: a conflicting durable history renders nothing
            # (the loop's own named stop covers the conflict), review MED-2.
            return []
        plan = replayed.current
        if plan is None:
            return []
        return [WorkingMaterial(
            key=f"task-plan:v{plan.version}",
            text=render_plan(plan),
            kind=ItemKind.OBSERVATION,
        )]

    def _feedback_material(self, log) -> "list[WorkingMaterial]":
        """Render the durable repair facts already committed in this run's log.

        Read from the log the loop already holds, never from the consumer's memory:
        that is what makes the prompt durable and what makes a restart reuse the
        same fact instead of injecting a second copy.
        """
        from .repair_feedback_consumer import FEEDBACK_EVENT, RepairFeedbackPromptV1, render_feedback
        if self.feedback_consumer is None:
            return []
        out: "list[WorkingMaterial]" = []
        for chained in tuple(getattr(log, "entries", ()) or ()):
            try:
                item = json.loads(chained.entry.detail)
            except (ValueError, TypeError):
                continue
            if not isinstance(item, dict) or item.get("event") != FEEDBACK_EVENT:
                continue
            payload = {key: value for key, value in item.items()
                       if key not in ("event", "version", "shrunk")}
            try:
                prompt = RepairFeedbackPromptV1.model_validate(payload)
            except ValueError:
                # A durable fact that no longer parses is omitted rather than
                # rendered half-understood; the loop still holds its own note.
                continue
            out.append(WorkingMaterial(
                key=f"core-feedback:{prompt.feedback_key}",
                text=render_feedback(prompt),
                kind=ItemKind.OBSERVATION,
            ))
        return out

    @staticmethod
    def _turn_facts(*, recent: list[tuple[StepKind, str]], turn: int) -> tuple[TurnFact, ...]:
        """Z4 material: the most disposable zone, and the only one that may be dropped whole.

        It carries the turn counter and the last few served steps. It must never be the only home of
        anything — the criterion, the authority, `must_not_modify`, an open obligation, a failed gate
        and the scheduled step all live in Z0–Z2, so deleting every Z4 fact leaves the Runtime's
        semantics unchanged (§15).
        """
        facts: list[TurnFact] = [TurnFact(key="turn", text=f"turn {turn}")]
        for i, (kind, action) in enumerate(recent[-3:]):
            facts.append(
                TurnFact(
                    key=f"recent:{i}",
                    text=f"recently served: {kind.value} on {action!r}",
                    kind=ItemKind.RECENT_PROPOSAL,
                )
            )
        return tuple(facts)

    def _served_step(self, *, scheduled: StepKind, classified: StepKind) -> StepKind:
        """Which step the Runtime serves this turn — the R3.7 §7/§8 control rule.

        **This is a v1 rule; the v2 loop (`_run_v2`) never calls it.** A v2 turn is a complete
        batch of model actions drained through a durable cursor, with no per-turn Scheduler step
        to dominate, so there is nothing here for it to decide. The method is kept because the v1
        loop is still a production path (a `contract_version` 1 adapter), and because the R3.7
        sabotage control depends on it being a named, one-line rule.

        **This method is the whole of the R3.7 change, and its smallness is the point.** §13 says
        not to create a `ProposalArbiter` / `FinishGuardManager` / `SchedulerDominanceManager` /
        `ControlPlaneManager`; §12 says not to add a second loop or a second bound; §10 says not to
        add a step kind. What remains is a control-flow rule, and a rule is one expression.

        **The rule (v1).** The Scheduler owns the step kind; the model supplies content for it. So the
        served step defaults to the scheduled step and the model's classification only ever affects
        *content* — except in the one place §14 says R3.7 must not silently decide for R4, below.

        **Why a method rather than an inline expression.** §22/§34 require the removal proof: the
        new control must be able to go RED. Putting the pre-R3.7 rule back — *a model finish
        replaces the scheduled step* — is a one-line monkeypatch of this method, and
        `tests/contract/test_r37_scheduler_dominance.py` does exactly that and requires the bypass
        to reappear. Inline, the sabotage would have had to rewrite the loop's body and the proof
        would have been about the text rather than about the rule.

        **The one classification that is preserved, and why it is recorded rather than changed.**
        A model `REQUEST_INPUT` still routes the run to a human. R3.7 §14 left that as
        `SAFE_BUT_UNSPECIFIED` for R4; **R4 §1 ruled on it**:

            REQUEST_INPUT -> ASK_HUMAN is INTENTIONAL_SAFE_DEESCALATION — an explicitly permitted
            exception to "the Scheduler owns the served action step", and NOT
            PROOF_STATE_SCHEDULER_BYPASS because it cannot escalate execution authority.

        Each clause of that ruling is checkable here rather than asserted: this branch returns before
        the dispatch block, so no `Broker.dispatch` is reachable from it (no world effect); the
        `Proposal` type has no permission, criterion or verdict field (nothing to grant); and the run
        ends `ASKED_HUMAN` with `core_accepted` `False` (no completion). The ruling and its
        clause-by-clause mapping are `docs/r4/R4-REQUEST-INPUT-RULING.md`; the *scheduled* step is
        still what the log and the compiled Z2 record, so the de-escalation never rewrites the
        Scheduler's decision.

        Note `scheduled` is never `ASK_HUMAN`: the Scheduler's rule 3 returns the terminal
        `AskHuman` outcome, which the loop handles before the model is consulted. So the Scheduler
        can always ask a human; what this method decides is whether the *model* can.
        """
        if classified is StepKind.ASK_HUMAN and scheduled is not StepKind.ASK_HUMAN:
            return StepKind.ASK_HUMAN
        return scheduled

    def _capture_output(self, dispatch: "DispatchResult", *, invocation_id: str) -> tuple[dict, ...]:
        """UPG3 -- store the dispatched tool's output, or record honestly that it was not saved.

        The exit condition is "全文保存失败时不产假指针": when the persistence write fails, NO pointer
        is published and nothing is registered. A caller therefore either has a readable artifact
        or knows it does not -- never a pointer to nothing.

        Partial capture is recorded as partial, because section 5.1.1 refuses to let a clipped
        stream become proof. If the artifact claimed "complete" while the matcher refused a
        clipped capture, the two would disagree about the same bytes.
        """
        readbacks = tuple(getattr(self, "_registered_readbacks", {}).get(invocation_id, ()))
        store = self.artifacts
        if store is None:
            return readbacks
        observation = getattr(dispatch, "observation", None)
        if observation is None:
            return readbacks
        payload = getattr(observation, "payload", "") or ""
        if not payload:
            return readbacks

        artifact_id = f"artifact:{invocation_id}"
        try:
            pointer = store.store(
                artifact_id=artifact_id,
                stream="combined",
                content=payload,
                partial=(getattr(dispatch, "read_result", None) is not None
                         and dispatch.read_result.get("capture_complete") is False),
                total_bytes=len(payload.encode("utf-8")),
            )
        except Exception as exc:  # noqa: BLE001 - a failed save is a state, not a crash
            # Record the MISSING output explicitly. An absent entry would be indistinguishable
            # from "nobody tried", and only an explicit missing record can stop a run.
            try:
                store.record_missing(
                    artifact_id=artifact_id,
                    stream="combined",
                    reason=f"{type(exc).__name__}: {exc}",
                )
            except Exception:  # noqa: BLE001 - never let bookkeeping break the run
                pass
            return readbacks

        if pointer is None:
            # The store refused to publish a pointer it cannot back. Nothing to announce.
            return readbacks

        return readbacks

    def _pairs_from(self, dispatch: "DispatchResult") -> tuple[tuple[str, str], ...]:
        """Recover the `(criterion_id, evidence_id)` pairs a dispatched action reported.

        The pairs travel in the observation payload, encoded by the adapter as `crit::ev` joined by
        `;`. This is a decoding of an *observation* — the adapter's report of what it produced —
        and not an interpretation of a verdict.

        **R9 C2-R0 §11 — what the caller does with this changed, and what it *is* did not.** The
        pairs used to be forwarded to Core through `record_event`; they are now recorded in the
        Runtime's own log only (`_record`), which is where a claim about what a tool adapter
        produced belongs. Nothing was re-interpreted here: the decode is unchanged, and Core still
        decides admissibility — from its own observations, on `propose_finish`.

        An UNKNOWN settlement **does not** yield pairs here even when a receipt names them, and
        that is deliberate: §14 says a lost acknowledgement must not be read as a result, and
        proposing evidence from a receipt would be exactly that. The receipt is captured on the
        attempt (§22) so a later probe can reconcile it; the loop does not treat it as an outcome.
        """
        if dispatch.observation is None:
            return ()
        if dispatch.known is False:
            return ()
        payload = dispatch.observation.payload
        if not payload:
            return ()
        out: list[tuple[str, str]] = []
        for chunk in payload.split(";"):
            if "::" in chunk:
                criterion_id, _, evidence_id = chunk.partition("::")
                out.append((criterion_id, evidence_id))
        return tuple(out)

    def _read_frontier(
        self, *, log: ExecutionLog, epoch: int, turn: int = 0, wall_time: float = 0.0
    ) -> tuple[Frontier, CoreFactView | None, list[str]]:
        """Read Core's projection and derive the frontier. Unavailable ≠ empty.

        R3.6: the read is now recorded, as `RuntimeEventKind.PROOF_STATE_READ`. See the note at
        the append site for why a *read* is log-worthy at all.

        **D2 (found by R8.3, repaired in R8.4) — this method reads; it does not author.**
        It used to append `"OBLIGATIONS"` to its own `unavailable` list and hand that to
        `derive_frontier`, which — seeing `core_view is None` — appended the same name again. The
        Frontier then reported `("OBLIGATIONS", "OBLIGATIONS")`, and the duplicate reached the
        durable proof-state record verbatim. There is now one author of Frontier completeness:
        this method reports *what it could not read* by passing `core_view=None`, and the third
        value it returns is the Frontier's own field read back — not a second opinion about it.
        """
        view_result = self.core.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
        core_view: CoreFactView | None = None

        if view_result.available:
            proj = dict(view_result.projection)
            core_view = CoreFactView(
                open_obligations=tuple(proj.get("open_obligations", ())),  # type: ignore[arg-type]
                unproven_criteria=tuple(proj.get("unproven_criteria", ())),  # type: ignore[arg-type]
                admissible_evidence_ids=tuple(proj.get("admissible_evidence_ids", ())),  # type: ignore[arg-type]
                # --- R3.2: the three fields the signed ABI has carried since R1 and that no
                # production path ever asked for. `derive_frontier` has been able to read them
                # all along; the reader was the missing half, which made scheduler rules 3, 5a
                # and 5b unreachable branches (AP24's mirror: a consumer with no signal).
                #
                # All four below default to empty, so a Core that does not report one is a Core
                # that reports none — the same "absent means none" reading the other three fields
                # already use. What is NOT allowed is the reverse: a projection that is
                # UNAVAILABLE is handled by deriving with `core_view=None`, which is how the
                # Frontier records it, never as an empty one.
                unavailable_gates=tuple(proj.get("unavailable_gates", ())),  # type: ignore[arg-type]
                inadmissible_evidence_ids=tuple(proj.get("inadmissible_evidence_ids", ())),  # type: ignore[arg-type]
                pending_human_requirements=tuple(proj.get("pending_human_requirements", ())),  # type: ignore[arg-type]
                failed_gates=tuple(proj.get("failed_gates", ())),  # type: ignore[arg-type]
            )

        frontier = derive_frontier(
            log=log,
            core_view=core_view,
            authority=None,
            authoritative_epoch=epoch,
            # D2: nothing is passed, and that is the point — a caller that supplies *no* Core view
            # is the report, and `derive_frontier` is the author of the completeness field.
            unavailable_projections=(),
            # R5 §18/§19 — the durable producer of `UNSETTLED_RUNTIME_WORK`. Read from the log's
            # typed attempt references, never from a `detail` string, and empty in the ordinary
            # sequential case because every dispatch settles in the turn that started it.
            unsettled_attempts=unsettled_attempts(log),
        )

        # R3.6 — the read is recorded, because a metric must be `f(log)` and R3's central
        # behaviour is *this read*.
        #
        # The objection worth answering: "a read is not an event, do not bloat the log". It is
        # one entry per turn, and what it buys is that §41's "verification feedback reads" and
        # "frontier reclassifications" are recomputable from the log alone, which is what
        # `10-OBSERVABILITY-AND-METRICS.md` §9 requires. The alternative — a counter in the loop —
        # is stored state wearing a metric's name, and it could not be recomputed or audited.
        #
        # The signature carries only Core-origin kinds. Runtime-local kinds are excluded on
        # purpose: reclassification means "Core's proof state moved", not "the Runtime did
        # something".
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.PROOF_STATE_READ,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=proof_state_detail(
                turn=turn,
                epoch=epoch,
                kinds={
                    t.kind.value for t in frontier.terms if t.source is TermSource.CORE
                },
                unavailable=frontier.unavailable_projections,
            ),
        )
        return frontier, core_view, list(frontier.unavailable_projections)

    def _poll_native_jobs(self):
        seen=set()
        for adapter in (getattr(self.broker,'adapters',None) or {}).values():
            from .native_mcp import NativeMcpAdapter
            if isinstance(getattr(adapter,'adapter',adapter),NativeMcpAdapter):
                producer=adapter.producer
                if producer is not None and id(producer) not in seen:
                    seen.add(id(producer))
                    if not adapter.enabled():producer.disable()
                    else:producer.poll()
                    for other in (getattr(self.broker,'adapters',None) or {}).values():
                        if getattr(other,'producer',None) is producer:other.finalize_lifetime()
            registry=getattr(adapter,'registry',None)
            if getattr(adapter,'lifecycle',None) is not None and registry is not None and id(registry) not in seen:
                seen.add(id(registry));registry.catalogue()

    def _settle_to_core(
        self, dispatch: "DispatchResult", *, invocation_id: str, epoch: int,
        log: ExecutionLog, wall_time: float,
    ) -> None:
        """Report one executed effect to Core through `settle_effect` (R9 C2-R2C).

        The wire carries raw execution FACTS for an invocation the Broker dispatched under
        Core's authorization: identity (the binding digest Core bound at `authorize_action`
        time), the effect class, the raw outcome, and the workspace-relative paths the
        adapter reported touching. Core validates the settlement against its own durable
        authorization memory, re-derives the locators from its own workspace, and decides
        what the result means — "Runtime reports what execution produced; Core determines
        what that means" (§45 of the C2 brief). This loop adds no authority by asking.

        A refusal is a Core ANSWER about the invocation, recorded and moved past: the
        Scheduler remains the single owner of convergence, so a settlement refusal does not
        introduce a second bound. A transport failure propagates typed — the run must not
        continue as if Core had answered.
        """
        self._last_core_settlement_known=False
        self._last_core_process_known=False
        import json
        native_adapter=(getattr(self.broker,'adapters',None) or {}).get(dispatch.attempt.proposal.tool_id)
        lifecycle=getattr(native_adapter,'lifecycle_settlement',None)
        if callable(lifecycle) and not dispatch.refused_before_start:
            closure=lifecycle(invocation_id)
            if closure is not None:
                self._last_core_process_known=closure.known
                self._last_core_settlement_known=closure.known
                log.append(actor=Actor.CORE,kind=RuntimeEventKind.SETTLEMENT_RECORDED,authority_epoch=epoch,wall_time=wall_time,
                    detail=json.dumps(dict(event='NATIVE_LIFECYCLE',invocation_id=invocation_id,
                        state=closure.result.state if closure.result is not None else 'RUNNING' if getattr(dispatch,'lifecycle_pending',False) else 'UNKNOWN',
                        scope_state='UNPROVEN',budget_known=closure.known,reason=closure.reason),sort_keys=True))
                return
        artifact_root = getattr(getattr(self, "artifacts", None), "_root", None)
        if getattr(self.core, "protocol", None) == "ZR-ABI/0.5" and artifact_root is not None:
            from .native_process import settle_native_process
            adapter = (getattr(self.broker, "adapters", None) or {}).get(dispatch.attempt.proposal.tool_id)
            closure = settle_native_process(core=self.core, adapter=adapter, dispatch=dispatch,
                invocation_id=invocation_id, artifact_root=artifact_root)
            if closure is not None:
                if not hasattr(self, "_registered_readbacks"):
                    self._registered_readbacks = {}
                self._registered_readbacks[invocation_id] = closure.readback_sources
                self._last_core_process_known = closure.known
                self._last_core_settlement_known = closure.known
                import json
                log.append(actor=Actor.CORE if closure.result is not None else Actor.RUNTIME,
                    kind=RuntimeEventKind.SETTLEMENT_RECORDED, authority_epoch=epoch, wall_time=wall_time,
                    detail=json.dumps(dict(event="OWNED_PROCESS_RESULT", invocation_id=invocation_id,
                        process_result_id=closure.result.process_result_id if closure.result else None,
                        state=closure.result.state if closure.result else "UNKNOWN", scope_state="UNPROVEN",
                        budget_known=closure.known, artifact_ids=list(closure.artifact_ids), reason=closure.reason), sort_keys=True))
                return
        observation = dispatch.observation
        if observation is None:
            if getattr(self.broker, "budget_core", None) is not None:
                self.broker.settle_budget_usage(dispatch, invocation_id=invocation_id)
            # Nothing was executed-and-observed (a refusal before start, or an attempt with
            # no material): there is no execution to report, and settling nothing would be
            # a fiction with a frame behind it.
            return
        attempt = dispatch.attempt
        if dispatch.known is False:
            outcome = "OUTCOME_UNKNOWN"
        else:
            outcome = observation.verdict.value  # SUCCEEDED | FAILED — the raw outcome
        # The settlement names the SAME action the authorization named: Core's
        # `expected_binding_digest` hashes f"{tool}|{args_digest}", so a request authorized
        # under the translated Core action and settled under the model-facing id is refused
        # SETTLEMENT_CONFLICT. `attempt.authorized_identity` is the one the Broker set at
        # proposal time, so authorize, start-check and settle cannot disagree.
        core_action = core_action_for(attempt.proposal.tool_id)
        request = SettleEffectRequest(
            invocation_id=invocation_id,
            tool=core_action,
            effect_class=attempt.effect_class.value,
            args_digest=attempt.proposal.args_digest,
            binding_digest=attempt.authorized_identity.body_digest(),
            outcome=outcome,
            affected_paths=observation.affected_paths,
        )
        if getattr(self.core, "protocol", None) == "ZR-ABI/0.5" and request.effect_class == "PURE_READ" and dispatch.read_result is not None:
            from .real_core_client_v05 import ReadResult
            answer = self.core.settle_effect(request, authority_epoch=epoch,
                                            read_result=ReadResult.model_validate(dispatch.read_result))
        else:
            answer = self.core.settle_effect(request, authority_epoch=epoch)
        if getattr(self.broker, "budget_core", None) is not None:
            budget_answer=self.broker.settle_budget_usage(dispatch, invocation_id=invocation_id)
        else:
            budget_answer=None
        self._last_core_settlement_known=(not isinstance(answer,ABIRefusal)
            and answer.settlement_state=="SETTLED" and answer.outcome in ("applied","not_applied")
            and (getattr(self.broker,"budget_core",None) is None or
                 (budget_answer is not None and budget_answer.outcome_certainty=="known")))
        if self._last_core_settlement_known and dispatch.known and observation.verdict.value=="SUCCEEDED" and observation.affected_paths:
            from .native_edit_journal import NativeEditJournal,NativeEditJournalRefused
            from .native_paths import NativeWriteAdapter
            if isinstance(self.edit_journal,NativeEditJournal):
                try:
                    expected_after=None
                    if attempt.proposal.tool_id=='apply_patch':
                        adapter=(getattr(self.broker,'adapters',None) or {}).get('apply_patch')
                        if not isinstance(adapter,NativeWriteAdapter):raise NativeEditJournalRefused('NATIVE_PATCH_SOURCE_REQUIRED')
                        try:patch=json.loads(observation.payload)
                        except (ValueError,TypeError):raise NativeEditJournalRefused('AFTER_OBSERVATION_INVALID') from None
                        if (type(patch) is not dict or set(patch)!={'path','op','before_sha256','after_sha256'}
                            or patch['op'] not in {'create','replace','delete','splice'} or type(patch['path']) is not str
                            or tuple(observation.affected_paths)!=(patch['path'],)
                            or any(value is not None and (type(value) is not str or len(value)!=64 or any(c not in '0123456789abcdef' for c in value))
                                for value in (patch['before_sha256'],patch['after_sha256']))
                            or (patch['op']=='delete')!=(patch['after_sha256'] is None)
                            or (patch['op']=='create')!=(patch['before_sha256'] is None)):
                            raise NativeEditJournalRefused('AFTER_OBSERVATION_INVALID')
                        expected_after={patch['path']:dict(sha=patch['after_sha256'],exists=patch['op']!='delete')}
                    self.edit_journal.mark_applied(self.broker.workspace_root,list(observation.affected_paths),
                        invocation_id=invocation_id,expected_after=expected_after)
                except NativeEditJournalRefused as exc:
                    # Preserve the known Core receipt even when its later byte observation cannot be confirmed.
                    log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.SETTLEMENT_RECORDED,
                        authority_epoch=epoch,wall_time=wall_time,detail='NATIVE_EDIT_CONFIRMATION_UNAVAILABLE:'+str(exc))
        settlement_ref = core_settlement_ref(dispatch, invocation_id=invocation_id,
            core_action=core_action, answer=answer, usage=budget_answer,
            origin="TASK_EXECUTION", epoch=epoch)
        if isinstance(answer, ABIRefusal):
            log.append(
                actor=Actor.RUNTIME,
                kind=RuntimeEventKind.SETTLEMENT_RECORDED,
                authority_epoch=epoch,
                wall_time=wall_time,
                attempt=settlement_ref,
                detail=(
                    f"settlement refused for {invocation_id}: {answer.reason.value}: "
                    f"{answer.detail}"
                ),
            )
            return
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.SETTLEMENT_RECORDED,
            authority_epoch=epoch,
            wall_time=wall_time,
            attempt=settlement_ref,
            detail=(
                f"settled at core for {answer.invocation_id} outcome={answer.outcome} "
                f"state={answer.settlement_state} idempotent={answer.idempotent} "
                f"locators={list(answer.locators)}"
            ),
        )
        # **Core's own locators become finish-claimable evidence.** This is the step that closes
        # `OBSERVATION_ORIGIN_REACHABILITY`: before it, the run held Core's locators in a log
        # string and never offered them back, so every finish proposal was unpaired and Core could
        # only answer `REPAIR_REQUIRED`.
        #
        # The locator is copied verbatim from Core's answer — this method composes no reference
        # string of its own — and the criterion is one **Core itself named** for this run. Nothing
        # here invents a criterion or a locator; Core still decides whether the claim binds.
        #
        # One criterion per settlement is a deliberate simplification: a single tool call discharges
        # one goal in this product's model, and offering the same locator against several criteria
        # would be the Runtime asserting that one piece of evidence answers questions Core never
        # connected it to.
        criterion = self.core_named_criteria[0] if self.core_named_criteria else ""
        if criterion and answer.locators:
            for locator in answer.locators:
                entry = (criterion, locator)
                if entry not in self.core_settlement_refs:
                    self.core_settlement_refs.append(entry)

    def _record(
        self, *, log: ExecutionLog, epoch: int, wall_time: float,
        criterion_id: str, evidence_id: str,
    ) -> None:
        """Record observation material **in the Runtime's own log**. No Core frame crosses here.

        R3.4: this used ``ACTION_PROPOSED``, which ``derive_frontier`` reads as *unsettled work the
        Runtime proposed*, so every observation minted a phantom deficit and drove a spurious
        ``OBSERVE``. Observation material is reported under its own kind, and that is what this
        method is now entirely about.

        **R9 C2-R0 §11 — the ABI call is gone, and this method's contract changed shape with it.**
        It used to call ``self.core.record_event(...)`` and return Core's refusal, or ``None`` on
        admission; the loop then logged ``"record refused"`` under ``MODEL_TURN``. Three things
        follow, and each is the reason the signature and the return type changed rather than being
        kept for compatibility:

          * **There is no Core write to attempt.** ABI/0.3 has no ``record_event``, and
            ``CoreClient`` has no such method, so the call is not merely discouraged — it cannot be
            written.
          * **There is no admission answer to report.** The retired ``"record refused"`` entry was a
            *Core* answer logged under a *Runtime* kind with ``actor=CORE`` and no Core request behind
            it; with Core no longer asked, the entry would have been a fiction. `R3-OBS-2` in
            `docs/r3/R3-FINAL-REPORT.md` names that entry as a §18-class overload already; this round
            retires it rather than leaving an orphan.
          * **The information is not lost.** The pairing is durable here, under
            ``OBSERVATION_RECORDED``, and ``_working_material`` reads it back from this log. Runtime
            telemetry stays Runtime-local (owner ruling).

        The material is a *claim about what a tool adapter produced*, not a Core fact: the one
        production adapter with a real world effect returns ``payload=""`` and yields no pairs at all,
        and the pairs that do exist come from ``DeterministicToolAdapter`` — a test/qualification
        fixture. Core decides admissibility from the observations **it** holds, and the Runtime's
        claim reaches it as a locator on ``propose_finish``.
        """
        log.append(
            actor=Actor.RUNTIME,
            # The reason R3.4 added this kind: `derive_frontier` treats ACTION_PROPOSED as unsettled
            # work, so logging an observation under it made the Runtime believe it had outstanding
            # work it never proposed. Nothing about that reasoning depended on Core being told.
            kind=RuntimeEventKind.OBSERVATION_RECORDED,
            authority_epoch=epoch,
            wall_time=wall_time,
            detail=f"{criterion_id}:{evidence_id}",
            core_event_id=f"{criterion_id}:{evidence_id}",
        )

    def _propose_finish(
        self,
        *,
        epoch: int,
        refs: CoreOriginRefProjection,
    ) -> FinishDecision | None:
        """Propose finish, carrying only **Core-origin** evidence references.

        **R1.6 — Defect A repair.** This method used to derive `criterion_evidence_refs` by
        iterating the `ExecutionLog`, which made the Runtime transcript an operational input to the
        completion proposal: deleting the log changed Core's verdict from `ACCEPTED` to
        `MORE_EVIDENCE_REQUIRED`, and fabricating its `core_event_id` values changed which evidence
        Core adjudicated. Both readings are kept in
        `tests/contract/test_r16_defect_a_log_coupling.py` and in commit `21dc5d3`, which precedes
        the fix.

        **The `log` parameter is gone, and its absence is the repair.** The first cut of this fix
        kept a `log=` argument and merely stopped using it — which is weaker than it looks: a
        signature that *can* read the log is a signature a later edit can quietly read again, and
        the structural control would then be enforcing a convention rather than a type. With no
        log parameter there is nothing to read, and `ExecutionLog → finish refs` is not merely
        forbidden but **unrepresentable** in this method's body.

        References arrive as a typed `CoreOriginRefProjection`, built from Core's own signals. The
        structural control `tests/structural/test_finish_reference_source.py` proves the property
        holds across the whole module, not just this function.

        When the projection holds no paired reference, the Runtime proposes with an empty tuple.
        It does **not** fall back to the transcript. Core answers `MORE_EVIDENCE_REQUIRED` and
        names the pair in its `residual_deficit`; the Runtime complies on the next turn. That
        refusal is the correct, typed outcome, and it is the direction a less-informed Runtime
        should fail in.
        """
        result = self.core.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=refs.finish_refs()),
            authority_epoch=epoch,
        )
        if isinstance(result, ABIRefusal):
            return None
        return result
