"""R2.3 — the Broker: the one place an action becomes real.

The owner's §16:

    "The Broker is the one place an action becomes real. Every real-world effect passes through it.
     Nothing else may dispatch. Responsibilities: resolve tool; check effect-class declaration;
     ask Core for authorization; write STARTED; dispatch to the adapter; construct Observation;
     record outcome; produce settlement input to Core. It does NOT: decide permission, turn
     Observation into Evidence, decide completion."

The owner's §31:

    "ONE dispatch path. Not two. If the old path exists beside the new one, delete the old one."

The owner's §13:

    "Implement the smallest explicit lifecycle."

---

## Why the Broker is a primitive and not a helper

The target architecture (`02-…` §4) gives the Broker a lifecycle and a terminal state, which is
what makes it a primitive rather than an adapter. Its lifecycle is *borrowed*: each dispatch owns
one `ActionAttempt`, and the Broker's own terminal condition is simply "this attempt reached a
settled state or was denied". Modelling that as a second state machine inside the Broker would be
two owners of one lifecycle — the exact duplication §12 warns about for authorization.

So the Broker holds **no state**. It is a dispatch function with a registry, an authorizer and an
adapter, and every fact it produces is either on the `ActionAttempt` it was handed or on the log.
That is why there is no `ActionManager`, no `DispatchState`, and no `_attempts` dict: each would
be a second place the truth about an attempt lives.

## The order, and why it is not negotiable (§15)

```
  1. resolve       registry.get(tool_id)        -> raises UnknownTool if undeclared  (§20)
  2. propose       ActionAttempt(..., effect_class=<from the registration>)
  3. ask           authorizer.request_authorization(...)                             (§10)
  4. record        attempt.record_authorization(...)   -> AUTHORIZED | DENIED
  5. **START**     attempt.begin(current_epoch=...)    -> STARTED, raises if stale/foreign (§29)
  6. dispatch      adapter.invoke(invocation)          <- the effect happens HERE
  7. settle        settle_known | settle_unknown       -> KNOWN | UNKNOWN      (§14)
  8. observe       attempt.observe() iff material was captured                 (§25)
```

**Step 5 precedes step 6, and that is the whole point of the primitive.** §15 and `07-…` §3:
`ActionStarted` is written *before* the effect "because that is the only boundary that makes a
post-crash decision possible". A dispatch that wrote STARTED afterwards would be a record of a
guess. Because `begin` is a separate call from `invoke`, and because it raises, there is no way to
reach step 6 without having passed step 5 — the ordering is a property of the code's shape, not of
the author's attention.

**Where the effect class comes from, restated because it is the §9 boundary.** Step 2 takes
`effect_class` from the *registration* resolved in step 1. The `ActionProposal` has no such field
(`action.py`), so a model cannot supply one, and the Broker does not read one from anywhere else.

## Why step 8 is conditional, and the lifecycle change it forced

`observe()` is called **only when material was actually captured**. `settle_known` /
`settle_unknown` record *what we know*; `observe` asserts *we hold material describing it*. Those
come apart when a tool returns successfully and produces nothing: the attempt is settled and there
is nothing to observe.

The first cut of this module called `observe()` unconditionally after settling, and the control
`test_timeout_after_the_effect_is_unknown_with_the_receipt_retained` caught the consequence: a
timeout-after-effect attempt settled `SETTLED_UNKNOWN`, observed its receipt, and landed in a
terminal `OBSERVED` — **which had forgotten it was unknown**. §14's distinction, that *"no absence
of a response can prove absence of an effect"*, was being erased at exactly the moment a receipt
existed to reason about.

Two possible repairs: stop observing UNKNOWN attempts, or stop losing the distinction. The first
would be wrong — §22 *requires* the receipt to survive so a probe can reconcile it, and refusing to
capture it would make the effect unprovable. So the second: `OBSERVED` split into
`OBSERVED_KNOWN` / `OBSERVED_UNKNOWN`, and the state count went 6 → 7. See `action.py`'s
`LifecycleState` docstring.

**The order of events here is worth recording**, because it is the R2.1 lesson repeating: the code
was written, its own control failed, and the *control was right*. The failure was not a test that
needed loosening; it was a design defect that had been invisible while nothing ever entered the
state. §37's red-first discipline is what made the defect findable, and §20's "a control that
cannot go red is a defect" is what made this one go red instead of being adjusted away.

## UNKNOWN, and why the timeout path is not an exception path (§14/§21/§22)

An adapter that raises is a *programming* failure and is **not** how a lost acknowledgement is
expressed. Finding 9 (§21/§22) is: *timeout after the effect happened* — the effect is real, the
reply is gone. That is expressed by `ToolOutcome(outcome_unknown=True, effect_receipt=...)`, and
the Broker settles `SETTLED_UNKNOWN` while **retaining** the receipt.

A raised exception, by contrast, still must not be laundered into `FAILED`: the effect may have
happened, because the raise came from *after* the dispatch began. So the Broker catches it and
settles `SETTLED_UNKNOWN` too — not because it is a nice thing to do, but because §14 says the
absence of a reply cannot prove the absence of an effect, and "the adapter blew up" is an absence
of a reply.

**There is no retry here.** §19: no automatic retry by default. The Broker does not call
`invoke` twice under any circumstance. `attempt.require_replay_allowed()` exists so that a *future*
recovery path (R5) must ask; the Broker never gets that far.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from .repair_diagnostics import RepairDiagnosticSettledReceiptV1

from ..abi import RuntimeEventKind
from .action import (
    ActionAttempt,
    ActionAuthorizationRefused,
    ActionIdentity,
    ActionObservation,
    ActionProposal,
    LifecycleState,
    OutcomeVerdict,
)
from .authorizer import ActionAuthorizer, AuthorizationRequest
from .delegation import DelegationScope, effective_authorization
from .effect_class import EffectClass
from .edit_journal import EditJournal
from .tool_wiring import core_action_for
from .write_targets import write_targets as _write_targets
from .log import Actor, AttemptRef, ExecutionLog


class IllegalStateForJournal(RuntimeError):
    """A journal was handed to dispatch without the workspace it resolves paths against."""
from .tools import (
    ToolAdapter,
    ToolInvocation,
    ToolOutcome,
    ToolRegistration,
    ToolRegistry,
    UnknownTool,
)

def _ref(attempt: ActionAttempt, *, phase: str, invocation_id: str = "",
         observation: ActionObservation | None = None) -> AttemptRef:
    """The typed reference the log records beside a lifecycle step (§15/§16).

    One producer, so `phase` can only be a lifecycle word, and the identity fields can only come
    from the attempt the Broker actually created. A caller assembling its own `AttemptRef` would be
    a second producer of the same fact — and the fact is the one recovery depends on.

    **R9 C2-R2A (settlement durability).** A SETTLED entry may carry the attempt's result
    digest and effect receipt on the ref, so a process that dies before Core acknowledges
    the settlement still holds, durably, what a re-issued settlement needs (§14's rule:
    the effect is never repeated, the settlement can be).
    """
    return AttemptRef(
        attempt_id=attempt.attempt_id,
        invocation_id=invocation_id,
        tool_id=attempt.proposal.tool_id,
        effect_class=attempt.effect_class.value,
        args_digest=attempt.proposal.args_digest,
        phase=phase,
        attempt_number=attempt.attempt_number,
        payload_digest=observation.payload_digest if observation is not None else "",
        effect_receipt=observation.effect_receipt if observation is not None else "",
    )


# ======================================================================================
# The result of one dispatch
# ======================================================================================


@dataclass(frozen=True)
class DispatchResult:
    """What the Broker hands back. **Facts about the attempt, never a verdict about the task.**

    Three shapes, and the third is the one worth reading:

      - `attempt` is always present: the lifecycle reached whatever state it reached, and the
        caller can inspect it rather than being told a summary.
      - `refused_before_start` is set when the attempt never became real — an undeclared tool, a
        denial, or a stale permit. **No world effect happened**, and the flag says so explicitly
        rather than leaving the caller to infer it from the state (an unset field would be
        ambiguous between "not refused" and "not recorded").
      - `observation` is present iff material was captured (§25's distinction). A settled attempt
        may legitimately have no observation.

    There is deliberately **no** `succeeded: bool`. Success is `observation.verdict`, and it is
    the *tool's* report — the Broker must not convert it into a Runtime claim.
    """

    attempt: ActionAttempt
    refused_before_start: bool = False
    observation: ActionObservation | None = None
    refusal_reason: str = ""
    measured_usage: dict[str, int] | None = None
    read_result: dict[str, object] | None = None
    lifecycle_pending: bool = False
    # **G01 C2 Task 5.** A recovered Core fact only: the original SETTLED_KNOWN
    # receipt for an invocation whose ACK was lost. It never promotes the
    # PROPOSED attempt on this DispatchResult to STARTED/SETTLED.
    recovered_diagnostic_receipt: "RepairDiagnosticSettledReceiptV1 | None" = None

    @property
    def known(self) -> bool:
        """Whether the Runtime *knows* what happened — §14's distinction, in one place.

        False for both an unsettled attempt and an `*_UNKNOWN` settlement. False for a denial too:
        a denied action has no outcome, so it is not "known" in the sense this property means.
        Exposed so a consumer does not re-derive the state sets and get them subtly wrong.
        """
        return self.attempt.state in {
            LifecycleState.SETTLED_KNOWN,
            LifecycleState.OBSERVED_KNOWN,
        }

    @property
    def settled(self) -> bool:
        """Whether the attempt reached a settled state **or** was denied.

        Note `SETTLED_UNKNOWN` and `SETTLED_KNOWN` are distinct members, so this reads the state
        rather than a flag — which is what keeps the KNOWN/UNKNOWN distinction visible to a
        caller (see the module docstring on why `observe` is conditional).
        """
        return self.attempt.state in {
            LifecycleState.SETTLED_KNOWN,
            LifecycleState.SETTLED_UNKNOWN,
            LifecycleState.OBSERVED_KNOWN,
            LifecycleState.OBSERVED_UNKNOWN,
            LifecycleState.DENIED,
        }

    @property
    def started(self) -> bool:
        """Whether the attempt reached STARTED — i.e. whether the world could have changed.

        The observed states are included: each is reachable only from a settled state, and both
        settled states are reachable only through STARTED. Omitting them would make this property
        false for a successfully-observed action, which is the opposite of what it asks.
        """
        return self.attempt.state in {
            LifecycleState.STARTED,
            LifecycleState.SETTLED_KNOWN,
            LifecycleState.SETTLED_UNKNOWN,
            LifecycleState.OBSERVED_KNOWN,
            LifecycleState.OBSERVED_UNKNOWN,
        }


# ======================================================================================
# The Broker
# ======================================================================================


class Broker:
    """Dispatch through one path: resolve, authorize, START, invoke, settle, observe.

    Holds **no state** — see the module docstring. Everything it knows arrives as an argument and
    everything it learns leaves on the `ActionAttempt` or the log.
    """

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        authorizer: ActionAuthorizer,
        adapter: ToolAdapter,
        adapters: "Mapping[str, ToolAdapter] | None" = None,
        workspace_root: "Path | None" = None,
    ) -> None:
        self.budget_core = None
        self.local_veto = None
        self.tool_call_bounds = None
        self.parent_reservation_id=None;self.child_session_id=None
        #: **PROCESS-SCOPE-01.** A last Runtime-side look at the action before budget and Exact
        #: approval. It returns a typed refusal string, or `None` to continue. It cannot grant
        #: anything: the ordinary Core authorization below still runs. `None` keeps every existing
        #: Broker composition unchanged.
        self.pre_dispatch_guard: "Callable[[ActionProposal], str | None] | None" = None
        self.registry = registry
        self.authorizer = authorizer
        self.adapter = adapter
        #: **DD3.** Where the journal's paths resolve. Construction-time configuration, not run
        #: state — the same standing as the registry — and only read when a caller passes a
        #: journal to `dispatch`. `None` keeps the pre-DD3 constructor shape working unchanged.
        self.workspace_root = workspace_root
        #: **DD1.** An optional per-tool catalogue. When present, dispatch routes to the adapter
        #: named by the tool id the registry already resolved.
        #:
        #: The routing lives in the Broker rather than in a wrapper adapter because §31 requires
        #: exactly *one* module to drive a `ToolAdapter`, and it asserts it by name
        #: (`test_r23_red_broker_path`: `invokers[0] == "runtime/broker.py"`). A `ToolCatalogue`
        #: that sat between the Broker and the adapters would be a second module calling `.invoke(`,
        #: which is a second dispatch layer however it is documented -- and the control was right to
        #: refuse it. Routing here adds no authority: the tool id was already resolved against
        #: `registry` at step 1, and this lookup cannot introduce a tool the registry does not
        #: declare, nor change the effect class it bound.
        self.adapters = dict(adapters) if adapters else {}

    def _adapter_for(self, tool_id: str) -> ToolAdapter:
        """The adapter for a tool the registry has already resolved.

        With no catalogue (the pre-DD1 shape) every tool uses the single `adapter`, so behaviour is
        unchanged. With one, a missing entry is a wiring fault rather than an outcome: the registry
        said this tool exists, so the catalogue disagreeing is not a tool result and must not be
        settled as one. Raising here is caught by `_invoke`'s handler and mapped to UNKNOWN, which
        is the honest reading -- the dispatch had already begun.
        """
        if not self.adapters:
            return self.adapter
        try:
            return self.adapters[tool_id]
        except KeyError:
            raise KeyError(
                f"the catalogue has no adapter for {tool_id!r}; it exposes "
                f"{sorted(self.adapters)}. The registry resolved this tool, so the catalogue and "
                f"the registry disagree -- a wiring fault, not a tool failure."
            ) from None

    # -- the one dispatch path ---------------------------------------------------------

    def dispatch(
        self,
        *,
        proposal: ActionProposal,
        attempt_id: str,
        invocation_id: str,
        authority_epoch: int,
        log: ExecutionLog,
        wall_time: float,
        attempt_number: int = 1,
        delegation_scope: "DelegationScope | None" = None,
        delegation_resource: str = "",
        journal: "EditJournal | None" = None,
        budget_action_class: str = "tool_call",
        budget_bounds: object | None = None,
    ) -> DispatchResult:
        """Take one action from proposal to settlement. **The only dispatch entry point** (§31).

        Every branch returns a `DispatchResult`; none raises for a refusal. An undeclared tool, a
        denial and a stale permit are all *expected* outcomes of asking, and turning them into
        exceptions would push the caller toward a `try/except: proceed` shape — which is the
        failure mode the typed refusal exists to prevent.

        The only exception that can still escape is `IllegalTransition`, which is a Broker bug (it
        tried to settle an attempt that was not STARTED) rather than a proposal outcome.

        **`delegation_scope` is the R6.3 child-side pre-dispatch guard.** When set, the dispatch is
        being done by a bounded child execution, and the scope's attenuation must be applied
        *before* `STARTED` (brief §19): the scope's effect-class, tool-id and path checks run first,
        and only a scope-permitted action is authorised against Core and started. The gate is a
        *parameter of this same dispatch*, not a second path: the audited dispatch stack —
        `ToolRegistration`, `EffectClass`, authorization, `STARTED`, settlement, `Observation` — is
        the one below, unchanged. `None` (the ordinary parent path) leaves the dispatch byte-identical
        to the pre-R6 behaviour.
        """
        # 1. resolve — the §20 gate. An unregistered tool has an undeclared effect class and
        #    must not execute. There is no attempt object exposed for it, so the refusal is a
        #    result carrying a provisional, never-started attempt.
        try:
            registration: ToolRegistration = self.registry.get(proposal.tool_id)
        except UnknownTool as exc:
            log.append(
                actor=Actor.RUNTIME,
                kind=RuntimeEventKind.ACTION_PROPOSED,
                authority_epoch=authority_epoch,
                wall_time=wall_time,
                detail=f"REFUSED undeclared tool {proposal.tool_id!r}: {exc}",
            )
            # A provisional attempt so the caller has a typed object to inspect; it never leaves
            # PROPOSED and no effect happened. `effect_class` is UNKNOWN — the honest reading of
            # "nobody declared this" — and it is never used to execute anything.
            refused = ActionAttempt(
                proposal=proposal,
                effect_class=EffectClass.UNKNOWN,
                attempt_id=attempt_id,
                attempt_number=attempt_number,
            )
            return DispatchResult(
                attempt=refused,
                refused_before_start=True,
                refusal_reason=(
                    f"undeclared effect class: tool {proposal.tool_id!r} is not registered"
                ),
            )

        # 1b. **G01 C2 Task 4 — the normalized execution body (DESIGN §3.2).**
        #
        # For the dedicated failed-check diagnostic tool only, the model's real
        # body is normalized into the one canonical execution body BEFORE the
        # ActionAttempt/core_identity below is built, so `ActionProposal.__post_init__`
        # derives the execution args_digest from the normalized dict and every
        # later consumer (authorize, Core's independent verification, settlement)
        # sees exactly one canonical body. The model-facing action keeps its own
        # real body and digest; nothing here rewrites assistant history.
        if proposal.tool_id == "read_repair_diagnostic" and proposal.call is not None:
            from .repair_diagnostics import normalize_repair_diagnostic_args
            from .tool_args import ToolCallArgs
            # A model manifest admits coarse argument types; the strict execution
            # DTO is the second, exact gate. Its refusal is a typed, never-started
            # proposal outcome (§20), never an escaping ValidationError that would
            # strand the durable dispatching cursor.
            try:
                normalized_args = normalize_repair_diagnostic_args(proposal.call.args)
            except (ValueError, TypeError) as exc:  # pydantic ValidationError / strict DTO refusal
                return DispatchResult(
                    attempt=ActionAttempt(
                        proposal=proposal,
                        effect_class=registration.effect_class,
                        attempt_id=attempt_id,
                        attempt_number=attempt_number,
                    ),
                    refused_before_start=True,
                    refusal_reason=f"diagnostic arguments refused: {type(exc).__name__}",
                )
            proposal = replace(proposal, call=ToolCallArgs(args=normalized_args))

        # 2. propose — the attempt takes its effect class from the REGISTRATION (§9).
        #
        # `core_identity` is set here rather than at the authorize step so that every
        # consumer downstream of the attempt — the section-11 binding check in `begin()`,
        # the settlement, and the durable log — sees ONE identity for the whole attempt.
        # `proposal.tool_id` keeps the model-facing name, which is what the audit trail
        # and the adapter lookup use.
        core_action = core_action_for(proposal.tool_id)
        attempt = ActionAttempt(
            proposal=proposal,
            effect_class=registration.effect_class,
            attempt_id=attempt_id,
            attempt_number=attempt_number,
            core_identity=None if core_action == proposal.tool_id else ActionIdentity(
                attempt_id=attempt_id, tool_id=core_action, args_digest=proposal.args_digest
            ),
        )

        # 2a. **The R6.3 child-side scope gate, before authorization (§19/§20).**
        #
        # The effect class comes from the REGISTRATION (step 2), so by now the one fact the scope
        # refuses on is known. The gate refuses with a typed, never-started result — exactly the
        # shape the §20 refusal above uses — so there is no STARTED, no adapter invocation and no
        # world effect. It is the scope's own words, not the authorizer's: a scope refusal is a
        # Runtime-side denial, and it must be logged as such.
        #
        # The refusal is computed *locally* (the deny-only half of the attenuation, §9) and then
        # reported through the same typed `DispatchResult` every other refusal uses, so a caller
        # cannot tell which of scope / Core / registration refused except by the reason string —
        # the *order* is the load-bearing fact, and this site sits before step 3.
        if delegation_scope is not None:
            scope_allowed, scope_reason = delegation_scope.permits(
                tool_id=proposal.tool_id,
                effect_class=registration.effect_class,
                resource=delegation_resource,
            )
            if not scope_allowed:
                log.append(
                    actor=Actor.RUNTIME,
                    kind=RuntimeEventKind.ACTION_PROPOSED,
                    authority_epoch=authority_epoch,
                    wall_time=wall_time,
                    detail=(
                        f"SCOPE-REFUSED {attempt.attempt_id} ({proposal.tool_id}): "
                        f"{scope_reason}"
                    ),
                    attempt=_ref(attempt, phase="REFUSED"),
                )
                return DispatchResult(
                    attempt=attempt,
                    refused_before_start=True,
                    refusal_reason=f"delegation scope: {scope_reason}",
                )

        if self.local_veto is not None and self.local_veto(proposal):
            log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.ACTION_PROPOSED,
                       authority_epoch=authority_epoch, wall_time=wall_time,
                       detail=f"OPERATOR_VETO {attempt_id}")
            return DispatchResult(attempt=attempt, refused_before_start=True,
                                  refusal_reason="operator denied this action before budget admission")

        # **PROCESS-SCOPE-01.** A process tool with a protected path in the current Core
        # projection has no proved filesystem boundary. Refuse it here, before a reservation is
        # occupied and before Exact approval can be minted. This is a denial only: it does not
        # claim that the process would be file-system isolated, and it does not turn a Core
        # refusal into a pass.
        if self.pre_dispatch_guard is not None:
            refusal = self.pre_dispatch_guard(proposal)
            if refusal:
                log.append(
                    actor=Actor.RUNTIME,
                    kind=RuntimeEventKind.ACTION_PROPOSED,
                    authority_epoch=authority_epoch,
                    wall_time=wall_time,
                    detail=(
                        f"PROCESS-SCOPE-REFUSED {attempt.attempt_id} "
                        f"({proposal.tool_id}): {refusal}"
                    ),
                    attempt=_ref(attempt, phase="REFUSED"),
                )
                return DispatchResult(
                    attempt=attempt,
                    refused_before_start=True,
                    refusal_reason=refusal,
                )

        if self.budget_core is not None:
            from .real_core_client_v05 import CoreV05Refused
            binding={} if self.parent_reservation_id is None else dict(parent_reservation_id=self.parent_reservation_id,child_session_id=self.child_session_id)
            selected_adapter=self.adapters.get(proposal.tool_id) if self.adapters else self.adapter
            select_bounds=getattr(selected_adapter,'dispatch_budget_bounds',None)
            try:
                selected_bounds=select_bounds(dict(proposal.call.args) if proposal.call is not None else {}) if callable(select_bounds) else self.tool_call_bounds
            except (CoreV05Refused, ValueError, TypeError) as exc:
                code=getattr(exc,'code',type(exc).__name__)
                return DispatchResult(attempt=attempt, refused_before_start=True,
                                      refusal_reason=f"dispatch bounds refused: {code}")
            if getattr(selected_adapter,'is_repair_diagnostic',False):
                # **G01 C2 Task 4 — the C2-special prepare branch (DESIGN §7.1).**
                #
                # The durable Core host prepare REPLACES the generic
                # `prepare_tool_budget` for this tool only: the original
                # `tool:`+invocation reservation is created by Core inside its
                # own dedupe-first prepare, so no second reservation may be
                # created here and none may be created after it either. The
                # typed response mirrors Core's row into the client caches; a
                # refusal is Core's own answer (it reconciles its holds
                # internally), so the Runtime releases nothing.
                try:
                    answer = self.budget_core.host_prepare_repair_diagnostic_v1(
                        invocation_id=invocation_id,
                        actual_args=dict(proposal.call.args) if proposal.call is not None else {},
                        bounds=selected_bounds)
                    if answer.state == "SETTLED_KNOWN":
                        # **G01 C2 Task 5 (DESIGN §9).** Core's durable receipt is
                        # the whole answer to an ACK-loss re-entry. Return BEFORE
                        # authorizer, prepare_dispatch/adapter, STARTED or any new
                        # charge; the PROPOSED attempt remains honestly unstarted.
                        return DispatchResult(
                            attempt=attempt,
                            recovered_diagnostic_receipt=answer.settled_receipt)
                except CoreV05Refused as exc:
                    log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.ACTION_PROPOSED,
                               authority_epoch=authority_epoch, wall_time=wall_time,
                               detail=f"BUDGET_REFUSED {attempt_id}: {exc.code}")
                    return DispatchResult(attempt=attempt, refused_before_start=True,
                                          refusal_reason=f"budget admission: {exc.code}")
            else:
                try:
                    self.budget_core.prepare_tool_budget(invocation_id, bounds=budget_bounds if budget_bounds is not None else selected_bounds,
                        action_class=budget_action_class,actual_args=dict(proposal.call.args) if proposal.call is not None else {},**binding)
                except CoreV05Refused as exc:
                    log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.ACTION_PROPOSED,
                               authority_epoch=authority_epoch, wall_time=wall_time,
                               detail=f"BUDGET_REFUSED {attempt_id}: {exc.code}")
                    return DispatchResult(attempt=attempt, refused_before_start=True,
                                          refusal_reason=f"budget admission: {exc.code}")

        # Native phase plans bind the existing reservation and exact invocation before ASK.
        prepared_adapter=self.adapters.get(proposal.tool_id) if self.adapters else self.adapter
        prepare=getattr(prepared_adapter,'prepare_dispatch',None)
        if callable(prepare):
            try:prepare(attempt=attempt,invocation_id=invocation_id,authority_epoch=authority_epoch,core=self.budget_core,log=log)
            except Exception as exc:
                reason=getattr(exc,'code',str(exc))
                if self.budget_core is not None and isinstance(exc,CoreV05Refused):
                    from .real_core_client_v05 import ResourceBounds,UsageSettlementResult
                    try:
                        reservation=self.budget_core.tool_budget_binding(invocation_id)['reservation_id']
                        zero=ResourceBounds(requests=0,tool_calls=0,tokens=0,output_bytes=0,wall_seconds=0)
                        ack=self.budget_core.settle_usage(reservation,actual=zero,outcome_certainty='known',release=True)
                        released=isinstance(ack,UsageSettlementResult) and ack.reservation_id==reservation and ack.actual==zero and ack.outcome_certainty=='known' and ack.released
                        log.append(actor=Actor.CORE,kind=RuntimeEventKind.SETTLEMENT_RECORDED,
                            authority_epoch=authority_epoch,wall_time=wall_time,
                            detail=f'NATIVE_NO_DISPATCH_RELEASE invocation={invocation_id} reservation={reservation} released={released}')
                    except Exception as release_error:
                        log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.SETTLEMENT_RECORDED,
                            authority_epoch=authority_epoch,wall_time=wall_time,
                            detail=f'NATIVE_NO_DISPATCH_RELEASE_UNKNOWN invocation={invocation_id} reason={getattr(release_error,"code",type(release_error).__name__)}')
                log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.ACTION_PROPOSED,
                    authority_epoch=authority_epoch,wall_time=wall_time,detail=f'NATIVE_PLAN_REFUSED {attempt_id}: {reason}')
                return DispatchResult(attempt=attempt,refused_before_start=True,refusal_reason='native plan: '+reason)

        # 3. ask Core. The authorizer never decides, and never returns None.
        #
        # **The identity Core is asked about is the translated one.** Core's
        # `expected_binding_digest` hashes f"{tool}|{args_digest}", so the action name in
        # this request and the tool name in the later settlement must agree or Core refuses
        # the settlement with SETTLEMENT_CONFLICT. `ActionIdentity` is frozen and built from
        # `proposal.tool_id`, so the translation is applied here, once, by rebuilding the
        # identity over the Core action name -- `proposal.tool_id` itself stays untouched for
        # the registry lookup, the adapter selection, the scope gate and the log, all of
        # which are Runtime-side concerns about the tool the model actually named.
        #
        # A tool with no translation yields an identical identity (the mapping maps the id to
        # itself), so this is a no-op for every other tool.
        authorization = self.authorizer.request_authorization(
            AuthorizationRequest(
                identity=attempt.authorized_identity,
                tool_id=core_action,
                effect_class_name=registration.effect_class.value,
                invocation_id=invocation_id,
                core_action=core_action,
            ),
            authority_epoch=authority_epoch,
        )

        # 4. record the decision. A non-ALLOW moves the attempt to DENIED — terminal, and not a
        #    settlement (§12: a denied action never started, so it has no outcome).
        attempt.record_authorization(authorization)
        if attempt.state is LifecycleState.DENIED:
            log.append(
                actor=Actor.CORE,
                kind=RuntimeEventKind.ACTION_PROPOSED,
                authority_epoch=authority_epoch,
                wall_time=wall_time,
                detail=(
                    f"DENIED {attempt.attempt_id} ({proposal.tool_id}): "
                    f"decision={authorization.decision} reason={authorization.reason}"
                ),
                attempt=_ref(attempt, phase="DENIED"),
            )
            return DispatchResult(
                attempt=attempt,
                refused_before_start=True,
                refusal_reason=f"authorization decision: {authorization.decision}",
            )

        # 5. START — **before** the effect. §29's staleness recheck happens here, at the start
        #    site, against the epoch passed in (never a cached one).
        try:
            attempt.begin(current_epoch=authority_epoch)
        except ActionAuthorizationRefused as exc:
            log.append(
                actor=Actor.RUNTIME,
                kind=RuntimeEventKind.ACTION_PROPOSED,
                authority_epoch=authority_epoch,
                wall_time=wall_time,
                detail=f"REFUSED to start {attempt.attempt_id}: {exc}",
            )
            return DispatchResult(
                attempt=attempt,
                refused_before_start=True,
                refusal_reason=f"refused at start: {exc}",
            )

        # **The durability boundary (§75).** `STARTED` carries a typed `AttemptRef`, and when the
        # log is durably implemented this append is committed before `_invoke` is reached — so a
        # process that dies in the next statement leaves a durable record that the effect was
        # dispatched, which is the only thing that makes a post-crash decision possible at all.
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=authority_epoch,
            wall_time=wall_time,
            detail=(
                f"STARTED {attempt.attempt_id} tool={proposal.tool_id} "
                f"effect_class={registration.effect_class.value} "
                f"binding={attempt.identity.body_digest()[:12]}"
            ),
            attempt=_ref(attempt, phase="STARTED", invocation_id=invocation_id),
        )

        # **DD3 — capture BEFORE the effect** (Core's runner does exactly this at its own write
        # site: "capture BEFORE the edit lands: this is what makes rollback preserve user
        # work -- the snapshot is taken after any user change is already on disk"). The paths
        # come from the registration's declared write targets over the exact args the attempt
        # authorized — the same body the binding digest covers, not a re-read of mutable state.
        # A refused attempt never reaches here, so denials leave no journal record (Core's
        # semantics: a refusal is not an edit). The journal is a parameter, never a Broker
        # field: the Broker holds no state (module docstring).
        declared_write_targets=list(_write_targets(proposal.tool_id,
            dict(proposal.call.args) if proposal.call is not None else {}))
        journal_outcome=None
        if journal is not None and declared_write_targets:
            if self.workspace_root is None:
                raise IllegalStateForJournal(
                    "a journal was passed to dispatch but the Broker has no workspace_root; "
                    "construct the Broker with workspace_root=... (DD3)"
                )
            from .native_edit_journal import NativeEditJournal,NativeEditJournalRefused
            try:
                if isinstance(journal,NativeEditJournal):
                    journal.capture_before(self.workspace_root,declared_write_targets,
                        proposal.tool_id,invocation_id=invocation_id)
                else:
                    journal.capture_before(self.workspace_root,declared_write_targets,proposal.tool_id)
            except NativeEditJournalRefused as exc:
                # **R110 — a journal refusal never escapes dispatch.** This capture runs after
                # STARTED and before the effect, and this method's own contract (docstring) is
                # that *no* refusal raises. The attempt lifecycle deliberately has no
                # STARTED→DENIED edge, so the one honest post-STARTED semantic is `_invoke`'s
                # §14 mapping just below: record the typed code, settle UNKNOWN, and let the
                # caller stop the run with a named termination reason instead of the exception
                # killing the owner thread (the diagnosed R80/R81 BACKEND_UNAVAILABLE/UNKNOWN
                # surface). Core's rule is unchanged — the comment above already pins it ("a
                # refusal is not an edit"): the adapter below is never invoked, and the declared
                # write target is byte-untouched on disk.
                log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.ACTION_PROPOSED,
                    authority_epoch=authority_epoch,wall_time=wall_time,
                    detail=(f"JOURNAL_REFUSED {attempt.attempt_id}: {exc.code} after STARTED "
                        f"— mapped to UNKNOWN, not FAILED (§14); the effect was never dispatched"))
                journal_outcome=ToolOutcome(
                    attempt_id=attempt.attempt_id,
                    payload=exc.code,
                    payload_digest="",
                    outcome_unknown=True,
                )

        # 6. dispatch — the effect happens here, and only here. A DD3 capture refusal (R110)
        #    short-circuits this step through the §14 mapping above: `journal_outcome` carries
        #    the UNKNOWN settlement and `_invoke` is never reached, so the adapter cannot run.
        import time
        import math
        measured_from = time.perf_counter()
        if journal_outcome is not None:
            outcome = journal_outcome
        else:
            outcome = self._invoke(
                attempt=attempt, log=log, authority_epoch=authority_epoch, wall_time=wall_time,
                invocation_id=invocation_id,
            )

        measured_usage = None
        if not outcome.outcome_unknown and isinstance(outcome.payload, str):
            # A small presentation cannot erase the original capture (for example,
            # Git's metadata phase). Unknown/unobserved bytes remain unmeasured.
            captured_bytes = outcome.output_bytes if type(outcome.output_bytes) is int and outcome.output_bytes >= 0 else 0
            measured_usage = dict(requests=0, tool_calls=1, tokens=0,
                                  output_bytes=max(len(outcome.payload.encode("utf-8")), captured_bytes),
                                  wall_seconds=math.ceil(max(0, time.perf_counter() - measured_from)))

        # 7. settle. KNOWN carries the verdict; UNKNOWN retains any receipt (§14).
        observation = ActionObservation(
            attempt_id=attempt.attempt_id,
            verdict=OutcomeVerdict.FAILED if outcome.failed else OutcomeVerdict.SUCCEEDED,
            payload=outcome.payload,
            payload_digest=outcome.payload_digest,
            effect_receipt=outcome.effect_receipt,
            affected_paths=outcome.affected_paths,
        )
        lifecycle=getattr(prepared_adapter,'lifecycle_settlement',None)
        closure=lifecycle(invocation_id) if callable(lifecycle) else None
        if getattr(prepared_adapter,'is_native_mcp',False) and closure is not None and closure.result is not None:
            measured_usage=dict(requests=1 if prepared_adapter.contract.transport=='streamable_http' else 0,
                tool_calls=1,tokens=0,output_bytes=closure.result.output_bytes_floor,wall_seconds=closure.result.wall_seconds_floor)
        if closure is not None and (proposal.tool_id=='job_start' or getattr(prepared_adapter,'is_native_mcp',False)):
            pending=getattr(prepared_adapter,'lifecycle_pending',lambda inv:False)(invocation_id)
            # This original invocation is still STARTED; ALIVE does not close its lifetime.
            if pending or attempt.state is not LifecycleState.STARTED:
                return DispatchResult(attempt=attempt,observation=observation,lifecycle_pending=pending,
                    read_result=dict(capture_complete=False,output_bytes=outcome.output_bytes,output_digest=outcome.output_digest))
        if outcome.outcome_unknown:
            # The receipt is kept even here: §22 requires that a lost acknowledgement not erase
            # the evidence that the world changed.
            attempt.settle_unknown(observation)
        else:
            attempt.settle_known(observation)

        # 8. observe — mark material as *captured*, **only if there is material**. See the module
        #    docstring: an unconditional `observe()` moves every settled attempt into an observed
        #    state, and before the lifecycle split that erased the KNOWN/UNKNOWN distinction §14
        #    requires. The split is what makes this condition safe; the condition is what keeps
        #    "settled but not observed" reachable (§25).
        material_captured = bool(observation.payload or observation.effect_receipt)
        if material_captured:
            attempt.observe()

        log.append(
            actor=Actor.TOOL,
            kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=authority_epoch,
            wall_time=wall_time,
            detail=(
                f"SETTLED {attempt.attempt_id} state={attempt.state.value} "
                f"verdict={observation.verdict.value} "
                f"receipt={'yes' if observation.effect_receipt else 'no'}"
            ),
            attempt=_ref(attempt, phase=attempt.state.value, invocation_id=invocation_id,
                         observation=observation),
        )

        # **DD3 — confirm what landed, by hash** (Core's `mark_applied` discipline): the
        # journal's record moves to applied only when the adapter reported success AND named
        # the paths it touched. A failed or unknown-outcome effect keeps its `captured`
        # record — the crash-window truth — which is what makes a later rollback (or the
        # reconcile pass) honest about what it may claim.
        if (
            journal is not None
            and outcome.affected_paths
            and not outcome.failed
            and not outcome.outcome_unknown
        ):
            from .native_edit_journal import NativeEditJournal
            if not isinstance(journal,NativeEditJournal):
                journal.mark_applied(self.workspace_root, list(outcome.affected_paths))

        return DispatchResult(
            attempt=attempt,
            refused_before_start=False,
            observation=observation if material_captured else None,
            measured_usage=measured_usage,
            read_result=(dict(capture_complete=outcome.capture_complete, output_bytes=outcome.output_bytes,
                              output_digest=outcome.output_digest)
                         if type(outcome.capture_complete) is bool and type(outcome.output_bytes) is int
                         and outcome.output_digest is not None else None),
        )

    def settle_budget_usage(self, dispatch, *, invocation_id):
        """Called only after actual Core effect settlement; missing facts stay unknown."""
        if self.budget_core is None or dispatch.refused_before_start:
            return None
        from .real_core_client_v05 import ResourceBounds
        measured = dispatch.measured_usage
        actual = ResourceBounds.model_validate(measured) if measured is not None else None
        return self.budget_core.settle_tool_usage(invocation_id, actual=actual, source="runtime_return_boundary")

    # -- the effect ---------------------------------------------------------------------

    def _invoke(
        self,
        *,
        attempt: ActionAttempt,
        log: ExecutionLog,
        authority_epoch: int,
        wall_time: float,
        invocation_id: str = "",
    ) -> ToolOutcome:
        """Call the adapter. **Passes no effect class** — the adapter cannot change the decision.

        An exception is mapped to `outcome_unknown`, deliberately and with the reason recorded in
        the log: the raise came from after dispatch began, so the effect may well have happened,
        and §14 forbids reading an absence of a reply as an absence of an effect.

        **No retry.** §19: this method is called exactly once per dispatch, and nothing here
        loops. `attempt.require_replay_allowed()` is not called because there is no second
        invocation to guard — the guard belongs at a future recovery site (R5), and calling it
        here would imply a replay path that does not exist.
        """
        invocation = ToolInvocation(
            attempt_id=attempt.attempt_id,
            tool_id=attempt.proposal.tool_id,
            args_digest=attempt.proposal.args_digest,
            # DD1: the arguments the adapter executes. Downward-only -- copied here from the
            # proposal so the adapter cannot reach back into Runtime state, and read by nothing
            # in this module or above it (the effect class came from the registry at step 2).
            args=dict(attempt.proposal.call.args) if attempt.proposal.call is not None else {},
        )
        adapter = self._adapter_for(invocation.tool_id)
        try:
            if invocation.tool_id == "delegate_coding_batch":
                return adapter.invoke_authorized(invocation, invocation_id=invocation_id)
            return adapter.invoke(invocation)
        except Exception as exc:  # noqa: BLE001 — see the docstring; this is the §14 mapping
            log.append(
                actor=Actor.TOOL,
                kind=RuntimeEventKind.ACTION_PROPOSED,
                authority_epoch=authority_epoch,
                wall_time=wall_time,
                detail=(
                    f"adapter raised after dispatch for {attempt.attempt_id}: "
                    f"{type(exc).__name__}: {exc} — mapped to UNKNOWN, not FAILED (§14)"
                ),
            )
            return ToolOutcome(
                attempt_id=attempt.attempt_id,
                payload="",
                payload_digest="",
                outcome_unknown=True,
                effect_receipt="",
            )
