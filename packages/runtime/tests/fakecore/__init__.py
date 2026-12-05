"""FakeCore — a test double for Zonghe Core. **Test infrastructure only.**

Authorised by the owner's `R0.5-ABI-3` ruling of 2026-09-23:

    "FakeCore / ContractFixture is authorised. It must:
       - live only in Runtime test infrastructure
       - implement the exact pinned ZR-ABI contract
       - be unreachable from production entrypoints
       - never become a second verifier
       - never become a second authority
       - never be packaged as production fallback
     Add a structural control proving production code cannot import it."

Each of those six clauses has a corresponding guard:

| clause | guard |
| --- | --- |
| lives only in test infra | this package lives under `tests/`, and `tests/` is not on the production import path |
| exact pinned contract | it implements the same `Hypercall` enum and response types as `zonghe_runtime.abi`; it does not define its own |
| unreachable from production | `tests/structural/test_no_production_import.py` walks every production module's AST |
| never a second verifier | it does not *evaluate* criteria; it returns a **pre-declared** verdict for a scenario, so it cannot disagree with Core — it has no opinion to disagree with |
| never a second authority | it emits `FinishDecision` only; it never emits a `DONE` state, and there is no API to set one |
| never a production fallback | no production module imports it, and it is not packaged (`pyproject.toml` excludes `tests*`) |

The third and fourth clauses are the subtle ones. A naive fake "returns success"; this one
**refuses by scenario**, which is what makes B5 a real negative control rather than a
happy-path stub.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from zonghe_runtime.abi import (
    ABIRefusal,
    ABIRefusalReason,
    ABI_VERSION,
    AuthorizationOutcome,
    AuthorizeActionRequest,
    AuthorizeActionResult,
    CONTRACT_SCHEMA,
    FinishDecision,
    FinishVerdict,
    Hypercall,
    LeaseOp,
    LeaseRequest,
    LeaseResult,
    OpenRunRequest,
    OpenRunResult,
    ProposeFinishRequest,
    SettleEffectRequest,
    SettleEffectResult,
    TaskAuthorityProjection,
    TaskAuthorityResult,
    TaskCriterion,
    ViewName,
    ViewRequest,
    ViewResult,
)

#: The build string this fake advertises. Deliberately distinct from any real Core build so a
#: leaked fake is identifiable in a log.
FAKE_CORE_BUILD: str = "fakecore/r1-test-double"


@dataclass
class FakeCoreState:
    """Mutable state of the double. Not exported as a production type."""

    run_id: str
    authority_epoch: int = 0
    #: (criterion_id, evidence_id) pairs this fake will treat as *required* for acceptance.
    required_evidence: set[tuple[str, str]] = field(default_factory=set)
    #: Pairs the fake has *admitted* — the analogue of Core's four-conjunct decision.
    #:
    #: **R9 C2-R0: nothing on the signed wire writes this any more.** Under ABI/0.2 the double
    #: filled it from `record_event`'s `core_event_id`, i.e. from a Guest frame naming a pairing —
    #: which is exactly the authority the boundary exists to deny. `record_event` is gone from
    #: ABI/0.3, and this set is now written only by `propose_finish`, resolving the proposed
    #: *locators* against the observations this double holds (Core's own canonical route), or by the
    #: explicitly `TEST_ONLY` seeding hook `admit_observation_for_test`.
    admitted_evidence: set[tuple[str, str]] = field(default_factory=set)
    #: Observations this double *holds*, as `(invocation_id, locator)` pairs. The analogue of Core's
    #: `OBSERVATION` store rows, which is what `propose_finish` resolves a locator claim against.
    #: Seeded by `admit_observation_for_test`; a criterion pairs with an invocation id or a locator
    #: (`file:` / `patch:` / `invocation:`), exactly as Core's resolver matches them.
    held_observations: list[tuple[str, str]] = field(default_factory=list)
    finish_proposals: list[ProposeFinishRequest] = field(default_factory=list)
    #: Scenario-driven: when True, `view` reports projections as UNAVAILABLE.
    views_unavailable: bool = False
    #: R2 — authorization scenario. `allow_actions` is the set of **binding digests** this fake
    #: will ALLOW. Anything else is DENIED, or REQUIRE_HUMAN when `require_human_for_unlisted`.
    #:
    #: Keyed by binding digest rather than by tool name on purpose: it makes the fake's own model
    #: of authorisation *bound to the exact body*, so a control that changes args cannot be
    #: accidentally permitted by a name-level rule. That is §11 modelled at the fixture, not
    #: merely asserted at the Runtime.
    allow_actions: set[str] = field(default_factory=set)
    require_human_for_unlisted: bool = False
    #: When True, an authorization reply is returned with the WRONG binding digest — the
    #: "authorization for a different body" attack as a fixture, so the Runtime's start-time
    #: check has something real to refuse.
    reply_with_foreign_binding: bool = False
    #: When set, replies carry this epoch instead of the live one — the stale-permit attack (§29).
    reply_under_epoch: int | None = None
    authorizations: list[AuthorizeActionRequest] = field(default_factory=list)
    #: **R9 C2-R2C - the double's settlement memory**, modelling Core's durable
    #: authorization rows: invocation id -> the binding digest this fake ALLOWed, so a
    #: settlement can be validated against an authorization that actually happened.
    settled_authorizations: dict[str, str] = field(default_factory=dict)
    #: Every `settle_effect` request, in order - the analogue of Core's settlement ledger.
    settled_effects: list[SettleEffectRequest] = field(default_factory=list)
    #: **The rig's declared production** (tool id -> the evidence ids that tool reports
    #: producing), set by `build_loop` from the scenario's `effects` declaration. This is how
    #: `settle_effect` knows WHICH required evidence a settled invocation produced - the
    #: scenario's declaration, not a criterion pairing carried on any frame.
    declared_production: dict[str, frozenset[str]] = field(default_factory=dict)
    #: **R9 C2-R2C — the double's settlement memory**, modelling Core's durable authorization
    #: rows: binding digests this fake has ALLOWed, keyed in arrival order so a settlement can
    #: be validated against an authorization that actually happened (and only once per
    #: invocation — a second settlement of the same invocation is a recognized replay).
    settled_authorizations: dict[str, str] = field(default_factory=dict)
    settled_effects: list[SettleEffectRequest] = field(default_factory=list)
    #: Scenario flag set by `FakeCore.allowing_all_actions()`. Kept separate from `allow_actions`
    #: so "permit everything" is never confused with "an empty permit set" — the two differ, and a
    #: control that wanted a denial must get one.
    permit_every_binding: bool = False
    #: --- R3: the three proof-state facts Core owns and the signed ABI already declares. ---
    #:
    #: `CoreFactView` (`zonghe_runtime/abi/authority.py`) has carried all three since R1; what was
    #: missing was a *fixture* able to report them and a *production reader* that asked for them.
    #: Adding them here is not an ABI change — it is the double catching up to the signed contract,
    #: which is the direction `FakeCore`'s docstring requires ("implement the exact pinned ZR-ABI
    #: contract").
    #:
    #: Each models a fact Core really owns, by measurement:
    #:   - `unavailable_gates`       <- ``GateCoverage.gates_unavailable`` / ``unavailable_checks``
    #:   - `inadmissible_evidence_ids` <- ``Admitted.refused`` in ``evidence_validity.partition``
    #:   - `pending_human_requirements` <- the human-authority path (``REQUIRE_HUMAN``,
    #:     ``verification_human``, ``state.wait_for_input``)
    unavailable_gates: list[str] = field(default_factory=list)
    #: Evidence Core REFUSED as inadmissible. Deliberately separate from `admitted_evidence`: a
    #: tool call that succeeded but whose proof was refused must leave a deficit, not vanish.
    inadmissible_evidence_ids: list[str] = field(default_factory=list)
    pending_human_requirements: list[str] = field(default_factory=list)
    #: R3: a gate that RAN and FAILED. Recorded on the double's state only — there is no
    #: `CoreFactView` field for it, which is the measured ABI gap the R3.1 RED doc §1.3 names.
    #: Deliberately NOT surfaced in the OBLIGATIONS projection, because the signed contract has
    #: no place to put it. Declared with `compare=False` so it does not perturb equality.
    failed_gates: list[str] = field(default_factory=list, compare=False)
    #: R3.7: whether a failed gate stops being reported once Core's **own** admission set covers
    #: `required_evidence`.
    #:
    #: This is the double modelling what a real Core does, and it is what makes §26's production B3
    #: sequence buildable: a gate that ran and objected keeps failing *until the thing it objected
    #: to is fixed and re-verified*, and the clearing happens inside Core's admission logic — the
    #: Runtime never touches this flag and cannot reach it. Contrast `with_failed_gate`, which
    #: reports the gate forever and is the right fixture when the question is "what does the Runtime
    #: do while a gate stays failed" (§27's "only Core clears it").
    #:
    #: Declared `compare=False` for the same reason as `failed_gates`.
    failed_gate_clears_on_admission: bool = field(default=False, compare=False)

    #: --- R5: the TaskAuthority projection and the run lease. ---
    #:
    #: `task_authority_unavailable` models a Core that cannot answer the projection — §80's
    #: recovery test: an effectful resume must be *blocked*, never fall back to a snapshot.
    task_authority_unavailable: bool = False
    spec_ref: str = "spec-fake"
    spec_version: int = 1
    authority_revision: str = "rev-1"
    #: (criterion_id, description, evidence_method) — the task's own words about what it wants.
    task_criteria: list[tuple[str, str, str]] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=list)
    must_not_modify: list[str] = field(default_factory=list)
    #: The lease, modelled on Core's `veritas.lease`: one holder, a heartbeat timeout and an expiry,
    #: all driven by an injected clock so the boundary cases are testable rather than waited for.
    lease_holder: str = ""
    lease_expiry_s: int = 0
    now_s: int = 0
    heartbeat_timeout_s: int = 60


class FakeCore:
    """A scripted, deterministic stand-in for Core's *boundary behaviour*.

    It models four things the owner's §6 ruling requires:

      1. **authority projection** — `view(AUTHORITY)` returns an epoch and a permission set.
      2. **verification feedback** — `view(OBLIGATIONS)` reports what is still owed.
      3. **finish proposal refusal** — `propose_finish` refuses when required evidence is absent.
      4. **finish proposal acceptance result** — the same call returns `ACCEPTED` when it is not.

    What it deliberately does **not** do: evaluate whether the work was actually done. It has
    no notion of correctness. It checks *evidence presence against a pre-declared set*, which is
    a boundary behaviour and not a verification. That is the difference between a test double
    and a second verifier, and it is why this class cannot drift from Core and still pass.

    Usage: build a scenario with `FakeCore.accepting_after(...)` or `FakeCore.missing_evidence(...)`.
    """

    def __init__(
        self,
        *,
        run_id: str = "run-1",
        authority_epoch: int = 0,
        required_evidence: set[tuple[str, str]] | None = None,
        views_unavailable: bool = False,
        allow_actions: set[str] | None = None,
        require_human_for_unlisted: bool = False,
        reply_with_foreign_binding: bool = False,
        reply_under_epoch: int | None = None,
    ) -> None:
        self.state = FakeCoreState(
            run_id=run_id,
            authority_epoch=authority_epoch,
            required_evidence=set(required_evidence or set()),
            views_unavailable=views_unavailable,
            allow_actions=set(allow_actions or set()),
            require_human_for_unlisted=require_human_for_unlisted,
            reply_with_foreign_binding=reply_with_foreign_binding,
            reply_under_epoch=reply_under_epoch,
        )
        #: The hypercall surface this double implements. Compared against the enum so a
        #: mismatch between the double and the pinned contract fails loudly.
        #:
        #: **R9 C2-R0: five, not six.** `RECORD_EVENT` left the enum with ABI/0.3, and this fixture's
        #: authorisation clause is "implement the exact pinned ZR-ABI contract" — so a member here that
        #: the enum no longer has is exactly the drift this comparison exists to catch. It caught it:
        #: keeping the member made 249 controls fail with
        #: `AttributeError: type object 'Hypercall' has no attribute 'RECORD_EVENT'`, which is the
        #: mismatch failing loudly, as designed.
        self.implemented: frozenset[Hypercall] = frozenset(
            {
                Hypercall.OPEN_RUN,
                Hypercall.AUTHORIZE_ACTION,
                Hypercall.VIEW,
                Hypercall.PROPOSE_FINISH,
                Hypercall.LEASE,
            }
        )

    # -- constructors for the two scenarios R1 needs -----------------------------------

    @classmethod
    def accepting_after(
        cls, required: set[tuple[str, str]], *, permit_every_binding: bool = False, **kw: object
    ) -> "FakeCore":
        """B1's fixture: acceptance once `required` evidence has been recorded.

        `permit_every_binding` is a **scenario setting** (see `allowing_all_actions`): R2 dispatch
        passes through `authorize_action`, and a completion-verdict scenario does not want to
        enumerate body digests. Defaults to False so a control that wants a denial still gets one.
        """
        core = cls(required_evidence=required, **kw)  # type: ignore[arg-type]
        core.state.permit_every_binding = permit_every_binding
        return core

    @classmethod
    def allowing_all_actions(cls, **kw: object) -> "FakeCore":
        """A fixture that permits **every** binding digest.

        R2.3 needs this because dispatch now passes through `authorize_action`, and a qualification
        scenario is about *Core's completion verdict*, not about authorization. Without a
        permit-everything fixture, every B1/B5 scenario would have to enumerate the body digests it
        will dispatch — which would turn a verdict control into an authorization control by
        accident, and couple twenty R1-era controls to a value they do not care about.

        This is a scenario setting on the **double**, not a Runtime behaviour: the fake is still
        consulted for every action, its answer is still recorded in `authorizations`, and a control
        that wants a denial simply uses `allow_actions=set()` (the default) or a selective set.
        """
        core = cls(**kw)  # type: ignore[arg-type]
        core.state.permit_every_binding = True
        return core

    @classmethod
    def missing_evidence(
        cls, required: set[tuple[str, str]], *, permit_every_binding: bool = False, **kw: object
    ) -> "FakeCore":
        """B5's fixture: evidence that the Runtime can never produce, so refusal is certain.

        The point of B5 is that a model may *believe* it is finished. This fixture makes that
        belief untranslatable into a completion, and the negative control then checks that the
        refusal changed the Runtime's behaviour.
        """
        core = cls(required_evidence=required, **kw)  # type: ignore[arg-type]
        core.state.permit_every_binding = permit_every_binding
        return core

    # -- R3 scenario constructors: Core's four proof states -----------------------------
    #
    # Each returns a core whose OBLIGATIONS projection carries one R3 fact, so a control can
    # measure whether the Runtime's *scheduling* changes because of it. These are scenario
    # settings on the double, not Runtime behaviours: nothing is permitted or refused here that
    # Core would not decide for itself.

    @classmethod
    def with_unavailable_gate(cls, gate: str = "Typecheck Gate", **kw: object) -> "FakeCore":
        """Core says a required gate is UNAVAILABLE — its capability is absent.

        Maps to ``GateCoverage.gates_unavailable``. §28: this is a deficit, never a pass.
        """
        core = cls(**kw)  # type: ignore[arg-type]
        core.state.unavailable_gates = [gate]
        core.state.permit_every_binding = True
        return core

    @classmethod
    def with_inadmissible_evidence(cls, evidence_id: str = "ev-stale-1", **kw: object) -> "FakeCore":
        """Core REFUSED evidence that was offered — scope/spec/environment/freshness failed.

        Maps to ``Admitted.refused``. §29: a successful tool call whose evidence was refused is
        not proof, and must leave a deficit behind.
        """
        core = cls(**kw)  # type: ignore[arg-type]
        core.state.inadmissible_evidence_ids = [evidence_id]
        core.state.permit_every_binding = True
        return core

    @classmethod
    def requiring_human(cls, requirement: str = "human:approve-criterion-change", **kw: object) -> "FakeCore":
        """Core requires a human decision before the work can proceed.

        Maps to the human-authority path (``REQUIRE_HUMAN`` / ``verification_human`` /
        ``state.wait_for_input``). §13: the Scheduler must return ``ASK_HUMAN``.
        """
        core = cls(**kw)  # type: ignore[arg-type]
        core.state.pending_human_requirements = [requirement]
        core.state.permit_every_binding = True
        return core

    @classmethod
    def with_failed_gate(cls, gate: str = "Tests Gate", **kw: object) -> "FakeCore":
        """Core reports a gate that ran and FAILED — and keeps reporting it.

        Maps to ``GateResult.status == "FAIL"`` / ``GateCoverage.blocking_checks`` / the verdict
        ``REPAIR_REQUIRED``.

        At the R3.1 RED commit the signed ABI had **no field** for this, and this constructor
        deliberately recorded the fact on the double's state without surfacing it — that silence
        *was* the measured gap. R3.2 added ``CoreFactView.failed_gates`` as a declared proposal
        (``docs/r3/R3-ABI-PROPOSAL-FAILED-GATE.md``), so the field is now reported like the
        others. The RED reading is preserved in git at ``2e8a4b6``.

        Use this when the question is *"what does the Runtime do while a gate stays failed"* — in
        particular §27's "only Core clears it", where the whole point is that no amount of Runtime
        work changes Core's answer. Use `with_failed_gate_until_evidence` when the question is the
        B3 *loop* and Core must eventually clear the gate (§26).
        """
        core = cls(**kw)  # type: ignore[arg-type]
        core.state.failed_gates = [gate]
        core.state.permit_every_binding = True
        return core

    @classmethod
    def with_failed_gate_until_evidence(
        cls,
        gate: str = "Tests Gate",
        *,
        required: set[tuple[str, str]],
        **kw: object,
    ) -> "FakeCore":
        """Core reports a failed gate **until its own admission set covers `required`**.

        R3.7 §26 — the fixture that makes B3's production causal sequence buildable:

            Core FAILED_GATE -> Frontier FAILED_GATE -> Scheduler REPAIR -> model supplies the
            repair action -> Broker authorization -> Broker effect -> Observation material ->
            Core still FAILED until new Core feedback -> Core clears -> Scheduler progresses ->
            PROPOSE_FINISH later

        **Where the clearing comes from, and why that is not the Runtime deciding.** The gate stops
        being reported when `required_evidence - admitted_evidence` becomes empty, and nothing on the
        signed wire writes `admitted_evidence`: it is written by `propose_finish` resolving a proposed
        *locator* against an observation this double holds (Core's canonical route), or by the
        explicit `TEST_ONLY` hook `admit_observation_for_test`. So the Runtime's tool call does not
        clear the gate; the Runtime reporting material and **Core resolving it against its own
        observations** does. That is §27's "only Core clears it" with the intermediate step made
        observable, and it is why a control can assert the gate is *still* reported on the turn the
        repair was dispatched.

        This is a scenario setting on the double, not a Runtime behaviour: the Runtime cannot read
        or write `failed_gate_clears_on_admission`, and the projection it sees is computed entirely
        inside the double.
        """
        core = cls(required_evidence=required, **kw)  # type: ignore[arg-type]
        core.state.failed_gates = [gate]
        core.state.failed_gate_clears_on_admission = True
        core.state.permit_every_binding = True
        return core

    # -- the signed hypercalls this double implements -----------------------------------

    def open_run(self, req: OpenRunRequest) -> OpenRunResult:
        return OpenRunResult(run_id=self.state.run_id, authority_epoch=self.state.authority_epoch)

    #: **`record_event` is not implemented, and its absence is the point** (R9 C2-R0).
    #:
    #: Under ABI/0.2 this double had a `record_event(req, *, authority_epoch)` method, and it was the
    #: only thing that wrote `state.admitted_evidence`. The owner's clause for this fixture is
    #: *"implement the exact pinned ZR-ABI contract"* — and the pinned contract is now ABI/0.3, which
    #: has five hypercalls and no `record_event`. A test-only member claiming signed membership would
    #: be precisely the drift `ABI-NC1`-style controls exist to catch, so there is none: a control
    #: that wants Core to hold proof calls `admit_observation_for_test` below, which is named for
    #: what it is and does **not** claim to be an operation.
    #:
    #: Historical record: the shape was `RecordEventRequest(kind: RuntimeEventKind, core_event_id,
    #: detail)`; the double appended it to `state.events` and, if `core_event_id` contained `:`,
    #: parsed a `(criterion, evidence)` pair out of the *identifier's punctuation* and admitted it.
    #: Both of those readings — the frame as a durable write, and an id as a fact — are the defect.

    def admit_observation_for_test(
        self, *, invocation_id: str, locator: str, criterion_id: str | None = None
    ) -> None:
        """**TEST_ONLY.** Model Core *holding an observation*, so a later `propose_finish` can resolve
        a locator against it.

        This is not a hypercall and must never be mistaken for one. It stands in for the half of the
        completion handshake that happens **inside** Core: Core's loop records an `OBSERVATION` store
        row from its own tool execution (`runner.py:2307`, `store.record_observation`), and a finish
        claim is then resolved against those rows by `evidence_resolution.bind_evidence`. A test rig
        cannot execute Core's loop, so it seeds that state directly — which is what makes the seeding
        honest rather than a bypass: after this call, the pair becomes admissible **only when
        `propose_finish` proposes a locator that matches**, exactly as it must with the real Core.

        `criterion_id` is an explicit rig statement that **Core has already bound** this observation to
        that criterion — a state Core reaches on its own after a verified run, and which a scenario
        needs whenever it asserts on `admitted_evidence` *before* any proposal. When it is `None`,
        nothing is admitted yet: the observation simply becomes resolvable, and `propose_finish` will
        admit it when a claim names it.
        """
        self.state.held_observations.append((invocation_id, locator))
        if criterion_id is not None:
            self.state.admitted_evidence.add((criterion_id, invocation_id))

    def _resolve_locator(self, reference: str) -> str | None:
        """Does this double hold an observation that answers `reference`? Returns its invocation id.

        A deliberately small transcription of Core's matching rule (`evidence_resolution.
        locator_matches`): the reference may be the invocation id itself, the recorded locator
        verbatim, or a bare `file:`/`patch:` path that the recorded locator's path ends with. It is
        small because it is a *fixture* — the real rule lives in Core and is not restated for
        production use here.
        """
        for invocation_id, locator in self.state.held_observations:
            if reference == invocation_id:
                return invocation_id
            if reference == locator or locator.startswith(reference + "#"):
                return invocation_id
            for prefix in ("file:", "patch:"):
                if locator.startswith(prefix):
                    recorded_path = locator[len(prefix):].split("#", 1)[0]
                    claimed_path = reference[len(prefix):] if reference.startswith(prefix) else reference
                    if claimed_path.split(":", 1)[0] == recorded_path.split(":", 1)[0]:
                        return invocation_id
        return None

    def authorize_action(
        self, req: AuthorizeActionRequest, *, authority_epoch: int
    ) -> AuthorizeActionResult:
        """R2 — decide whether one exact attempt may execute. Returns a `RECEIPT`-class answer.

        The fake decides by **binding digest**, never by tool name. That is the fixture modelling
        §11 rather than merely being tested against it: a name-keyed allow-list would let a
        changed-args attack through and the Runtime's control could not tell.

        Four behaviours, each reachable by construction so a control can ask for it:

        - stale epoch → DENY, with the epoch it *is* deciding under (so the Runtime's check and
          the fake's answer agree about the move);
        - unknown binding → DENY, or REQUIRE_HUMAN when the scenario asks for the human path;
        - known binding → ALLOW;
        - `reply_with_foreign_binding` → ALLOW but with a digest that does not match the request,
          i.e. "a reply about some other body", so the start-time check must refuse it.
        """
        self.state.authorizations.append(req)
        # **R9 C2-R2C.** The double now models Core's durable authorization memory: an allow
        # becomes a row a later `settle_effect` can be validated against, exactly as Core's
        # extracted settlement seam requires. Keyed by invocation id and written only when
        # the answer is an allow - a refusal authorizes nothing.
        if authority_epoch == self.state.authority_epoch and (
            req.binding_digest in self.state.allow_actions or self.state.permit_every_binding
        ):
            self.state.settled_authorizations[req.invocation_id] = req.binding_digest

        if authority_epoch != self.state.authority_epoch:
            return AuthorizeActionResult(
                invocation_id=req.invocation_id,
                outcome=AuthorizationOutcome.DENY,
                reason="authority epoch is stale",
                decided_under_authority_epoch=self.state.authority_epoch,
                binding_digest=req.binding_digest,
            )

        decided_epoch = (
            self.state.authority_epoch
            if self.state.reply_under_epoch is None
            else self.state.reply_under_epoch
        )

        if self.state.reply_with_foreign_binding:
            return AuthorizeActionResult(
                invocation_id=req.invocation_id,
                outcome=AuthorizationOutcome.ALLOW,
                # ALLOW, but bound to something other than what was asked about.
                reason="scenario: reply bound to a foreign body",
                decided_under_authority_epoch=decided_epoch,
                binding_digest="foreign-body-digest",
            )

        if req.binding_digest in self.state.allow_actions or self.state.permit_every_binding:
            return AuthorizeActionResult(
                invocation_id=req.invocation_id,
                outcome=AuthorizationOutcome.ALLOW,
                reason=(
                    "scenario: every binding permitted"
                    if self.state.permit_every_binding
                    else "binding digest is permitted"
                ),
                decided_under_authority_epoch=decided_epoch,
                binding_digest=req.binding_digest,
            )

        return AuthorizeActionResult(
            invocation_id=req.invocation_id,
            outcome=(
                AuthorizationOutcome.REQUIRE_HUMAN
                if self.state.require_human_for_unlisted
                else AuthorizationOutcome.DENY
            ),
            reason=(
                "scenario: unlisted effects require a human"
                if self.state.require_human_for_unlisted
                else "binding digest is not permitted"
            ),
            decided_under_authority_epoch=decided_epoch,
            binding_digest=req.binding_digest,
        )

    def settle_effect(
        self, req: SettleEffectRequest, *, authority_epoch: int
    ) -> "SettleEffectResult | ABIRefusal":
        """**R9 C2-R2C** - the double's model of Core's `settle_effect`: report the outcome
        of an ALREADY-AUTHORIZED invocation, and Core records the observation.

        Modelled on Core's extracted settlement seam, with the same shape of answer and the
        same fail-closed refusals:

        - an invocation the double never ALLOWed is `UNKNOWN_INVOCATION`;
        - a settlement whose binding digest does not bind the recorded body is
          `SETTLEMENT_CONFLICT`;
        - an already-settled invocation with the SAME facts is an idempotent answer (the
          same result again, no second observation); with different facts it fails closed.

        The observation is recorded under the invocation identity the wire carries. The
        scenario's declared evidence ids (the `WorldFixture` pairs a deterministic adapter
        reports) name those same observations: the double binds each still-unbound required
        evidence id to the invocation being settled, first settle wins, which is the
        fixture-side modelling of "this declared effect is the artifact the scenario named".
        The REAL route - Core hashing the real file it verifies in its own workspace and
        `evidence_resolution` resolving the claim - is proven against the real peer in
        `tests/contract/test_r9_c2r2c_real_core_client.py`; this double exists so loop-level
        controls can exercise the Runtime's scheduling machinery.
        """
        self.state.settled_effects.append(req)
        if authority_epoch != self.state.authority_epoch:
            return ABIRefusal(
                reason=ABIRefusalReason.AUTHORITY_STALE,
                detail="settlement composed under a stale authority epoch",
            )
        binding = self.state.settled_authorizations.get(req.invocation_id)
        if binding is None:
            return ABIRefusal(
                reason=ABIRefusalReason.UNKNOWN_INVOCATION,
                detail=f"no invocation {req.invocation_id!r} was ever authorized on this run",
            )
        if req.binding_digest != binding:
            return ABIRefusal(
                reason=ABIRefusalReason.SETTLEMENT_CONFLICT,
                detail="settlement identity disagrees with the recorded authorization",
            )
        if req.outcome not in ("SUCCEEDED", "FAILED", "OUTCOME_UNKNOWN"):
            return ABIRefusal(
                reason=ABIRefusalReason.UNTYPED_BODY,
                detail=f"outcome {req.outcome!r} is not a reported execution outcome",
            )
        outcome_word = {
            "SUCCEEDED": "applied",
            "FAILED": "not_applied",
            "OUTCOME_UNKNOWN": "OUTCOME_UNKNOWN",
        }[req.outcome]
        # Idempotency: the same invocation settling twice with the same facts is the SAME
        # settlement; with different facts it fails closed.
        prior = [
            existing for existing in self.state.settled_effects[:-1]
            if existing.invocation_id == req.invocation_id
        ]
        if prior:
            same = (
                prior[-1].outcome == req.outcome
                and prior[-1].affected_paths == req.affected_paths
                and prior[-1].tool == req.tool
            )
            if not same:
                return ABIRefusal(
                    reason=ABIRefusalReason.SETTLEMENT_CONFLICT,
                    detail="invocation is already settled with a different result",
                )
            locator = self._locators_for(req)
            return SettleEffectResult(
                invocation_id=req.invocation_id,
                settlement_state="SETTLED",
                outcome=outcome_word,
                locators=(locator,) if locator else (),
                idempotent=True,
                decided_under_authority_epoch=authority_epoch,
            )
        locator = self._locators_for(req)
        # The observation Core holds: keyed by the invocation identity the wire carried,
        # plus the scenario's declared evidence ids FOR THIS TOOL (the rig declared which
        # evidence each tool produces; a settlement of tool T produces T's evidence, and
        # nothing else).
        self.state.held_observations.append((req.invocation_id, locator))
        # The rig's declared production for this tool. A settlement binds ONLY the evidence
        # the scenario declares this tool to produce — a B5-shaped rig (`missing_evidence`,
        # whose tool produces nothing) therefore stays open no matter how many effects settle,
        # which is the no-convergence premise those controls are built on.
        produced = self.state.declared_production.get(req.tool, frozenset())
        for criterion_id, evidence_id in sorted(self.state.required_evidence):
            if evidence_id not in produced:
                continue
            already_held = any(held == evidence_id for held, _ in self.state.held_observations)
            if not already_held:
                self.state.held_observations.append((evidence_id, ""))
        return SettleEffectResult(
            invocation_id=req.invocation_id,
            settlement_state="SETTLED",
            outcome=outcome_word,
            locators=(locator,) if locator else (),
            idempotent=False,
            decided_under_authority_epoch=authority_epoch,
        )

    def _locators_for(self, req: "SettleEffectRequest") -> str:
        """The double's model of Core's locator derivation: one file locator per settled
        effect, from the reported path and the file's real bytes when the file exists where
        the double can see it (the analogue of Core hashing its own workspace)."""
        import hashlib as _hashlib
        from pathlib import Path as _Path

        if not req.affected_paths:
            return ""
        relative = req.affected_paths[0]
        root = getattr(self.state, "workspace_root", None)
        candidate = _Path(root) / relative if root else None
        if candidate is not None and candidate.is_file():
            content_hash = _hashlib.sha256(candidate.read_bytes()).hexdigest()[:16]
            return f"file:{relative}#{content_hash}"
        return f"file:{relative}"


    def view(self, req: ViewRequest, *, authority_epoch: int) -> ViewResult:
        if self.state.views_unavailable:
            return ViewResult(
                what=req.what,
                available=False,
                unavailable_reason="scenario: projections withheld",
            )
        if authority_epoch != self.state.authority_epoch:
            return ViewResult(
                what=req.what,
                available=False,
                unavailable_reason="AUTHORITY_STALE",
            )
        if req.what is ViewName.AUTHORITY:
            return ViewResult(
                what=req.what,
                available=True,
                projection={
                    "authority_epoch": self.state.authority_epoch,
                    "allowed_paths": [],
                    "may_execute": True,
                    "may_delegate": False,
                },
            )
        if req.what is ViewName.OBLIGATIONS:
            # **R9 C2-R2C — the 0.4 obligations semantics.**
            #
            # **R9 C3-C scope note.** REAL Core is canonical: the real peer's OBLIGATIONS
            # view (Core's own resolution semantics over its own observations) is the ground
            # truth, measured over the wire in tests/contract/test_r9_c3c_obligations.py.
            # This double intentionally models a NARROWER subset — the completion-handshake
            # scenario, where the rig's declared `(criterion, evidence)` pairs stand in for
            # the evidence identities a scenario needs — and nothing here contradicts the
            # real projection: material discharges the execution obligation, admission
            # stays propose-time, and no obligation state is ever a verdict. An obligation is open while Core
            # does not HOLD the evidence material it names, and it discharges when Core holds
            # it (via `settle_effect`, or via the rig's TEST_ONLY seeding). Discharging is NOT
            # admitting: admission still happens only when `propose_finish` resolves a claim
            # against what Core holds, exactly as before. Under ABI/0.3 this view had to model
            # admission-time discharge because Core could never come to hold a Runtime-caused
            # observation at all — that was the observation-origin gap. With `settle_effect`,
            # the Runtime CAN put the material in Core's hands, so the view reports what is
            # still left to EXECUTE, and the claim (the only remaining act) belongs to
            # `propose_finish`.
            # Discharge on held OR admitted: a resumed lifetime's Core may have admitted the
            # evidence earlier (the R5.8 fixture-fidelity seed replays durable admissions),
            # and an admission is exactly "the material is at Core" for this projection.
            held_ids = {invocation_id for invocation_id, _ in self.state.held_observations}
            held_ids |= {evidence for _, evidence in self.state.admitted_evidence}
            missing = sorted(
                (criterion, evidence)
                for criterion, evidence in self.state.required_evidence
                if evidence not in held_ids
            )
            projection = {
                "open_obligations": [f"{c}::{e}" for c, e in missing],
                "unproven_criteria": sorted({c for c, _ in missing}),
                "admissible_evidence_ids": [e for _, e in sorted(self.state.admitted_evidence)],
                "admissibility_source": "CORE",
            }
            # R3: the three proof-state facts. Reported only when the scenario sets them, so a
            # control that wants the R1/R2 shape still gets exactly it — a fixture that always
            # sent them would silently change every pre-R3 control's premise.
            if self.state.unavailable_gates:
                projection["unavailable_gates"] = list(self.state.unavailable_gates)
            if self.state.inadmissible_evidence_ids:
                projection["inadmissible_evidence_ids"] = list(self.state.inadmissible_evidence_ids)
            if self.state.pending_human_requirements:
                projection["pending_human_requirements"] = list(self.state.pending_human_requirements)
            live_failed_gates = list(self.state.failed_gates)
            if self.state.failed_gate_clears_on_admission:
                # R3.7 §26, restated for ABI/0.4 (R9 C2-R2C): a real gate stops failing once the
                # evidence it objected to EXISTS AT CORE — the repair executed and the settlement
                # put the material in Core's hands. Whether that evidence then ADMITS is a
                # different act entirely: it stays with `propose_finish` claim resolution, as it
                # must. Under ABI/0.3 this condition could only ever be read off the admission
                # set, because Core could never come to hold a Runtime-caused observation at all;
                # with `settle_effect` the held set is the honest clearing fact.
                held_ids = {invocation_id for invocation_id, _ in self.state.held_observations}
                held_ids |= {evidence for _, evidence in self.state.admitted_evidence}
                unsatisfied = {
                    (criterion, evidence)
                    for criterion, evidence in self.state.required_evidence
                    if evidence not in held_ids
                }
                if not unsatisfied:
                    live_failed_gates = []
            if live_failed_gates:
                projection["failed_gates"] = live_failed_gates
            return ViewResult(what=req.what, available=True, projection=projection)
        if req.what is ViewName.COUNTERS:
            return ViewResult(
                what=req.what,
                available=True,
                projection={"finish_proposals": len(self.state.finish_proposals)},
            )
        # Unknown projection: refuse rather than default. Fail-closed.
        return ViewResult(what=req.what, available=False, unavailable_reason="UNKNOWN_VIEW")

    def propose_finish(
        self, req: ProposeFinishRequest, *, authority_epoch: int
    ) -> FinishDecision:
        """The falsifiable core. Returns a `DECISION` — the only class the fake may emit.

        Refusal is the *expected* outcome when evidence is missing, and a refusal always
        carries a non-empty `residual_deficit` (D1a: a bound requires a non-empty residual
        deficit as a precondition).

        **R9 C2-R0: the proposal is now *resolved*, not merely checked against a set.** Each proposed
        reference is matched against the observations this double holds (`_resolve_locator`), and a
        match **admits** the pair — which is Core's canonical route: `criterion_evidence_refs` are
        locator claims, Core resolves them against what Core observed, and Core mints the evidence.
        Under ABI/0.2 the admission set was filled by a `record_event` frame instead, so the fake
        modelled a Guest *naming* its own proof; it no longer can, because there is no such frame.

        The frame still cannot admit anything by assertion: an unmatched reference admits nothing and
        shows up in `residual_deficit` verbatim.
        """
        self.state.finish_proposals.append(req)

        if authority_epoch != self.state.authority_epoch:
            return FinishDecision(
                verdict=FinishVerdict.REFUSED,
                reason="authority epoch is stale",
                decided_under_authority_epoch=self.state.authority_epoch,
                evidence_snapshot_hash=self._snapshot_hash(),
                residual_deficit=("authority_epoch",),
            )

        # Resolve each claim against the observations this double holds. Resolution is Core's act.
        for criterion_id, reference in req.criterion_evidence_refs:
            resolved = self._resolve_locator(reference)
            if resolved is not None:
                self.state.admitted_evidence.add((criterion_id, resolved))

        proposed = set(req.criterion_evidence_refs)
        admitted = proposed & self.state.admitted_evidence
        missing = sorted(self.state.required_evidence - admitted)

        if missing:
            return FinishDecision(
                verdict=FinishVerdict.MORE_EVIDENCE_REQUIRED,
                reason=f"{len(missing)} required evidence item(s) not admitted",
                decided_under_authority_epoch=self.state.authority_epoch,
                evidence_snapshot_hash=self._snapshot_hash(),
                residual_deficit=tuple(f"{c}::{e}" for c, e in missing),
            )

        return FinishDecision(
            verdict=FinishVerdict.ACCEPTED,
            reason="all required evidence admitted",
            decided_under_authority_epoch=self.state.authority_epoch,
            evidence_snapshot_hash=self._snapshot_hash(),
        )

    # -- helpers -----------------------------------------------------------------------

    # -- R5: the two hypercalls R5 implements -------------------------------------------

    def task_authority(self, *, authority_epoch: int) -> "TaskAuthorityResult":
        """What the task means (§6). Read-only, verdict-free, and unavailable as often as not.

        A fixture that *always* answered would make §80 unbuildable, so unavailability is a scenario
        setting (`state.task_authority_unavailable`) exactly like `views_unavailable`. A stale epoch
        is refused rather than answered, mirroring `view`'s behaviour and for the same reason: a
        projection composed under the wrong authority is not a projection of this run's task.
        """
        if self.state.task_authority_unavailable or self.state.views_unavailable:
            return TaskAuthorityResult(
                available=False,
                unavailable_reason="scenario: TASK_AUTHORITY withheld",
            )
        if authority_epoch != self.state.authority_epoch:
            return TaskAuthorityResult(
                available=False,
                unavailable_reason="AUTHORITY_STALE",
            )
        return TaskAuthorityResult(
            available=True,
            projection=TaskAuthorityProjection(
                spec_ref=self.state.spec_ref,
                spec_version=self.state.spec_version,
                authority_revision=self.state.authority_revision,
                criteria=tuple(
                    TaskCriterion(
                        criterion_id=cid, description=desc, evidence_method=method
                    )
                    for cid, desc, method in self.state.task_criteria
                ),
                allowed_paths=tuple(self.state.allowed_paths),
                must_not_modify=tuple(self.state.must_not_modify),
            ),
        )

    def lease(
        self, req: LeaseRequest, *, authority_epoch: int
    ) -> "LeaseResult | ABIRefusal":
        """The run lease, mirroring Core's `veritas.lease` semantics (§37).

        Three rules, all Core's: one live lease per run; a second owner is refused with the code that
        says *"your view of who holds this is out of date"* rather than "try again later"; and **loss
        is how the system notices while expiry is when it may act** — so an expired lease is takeable
        and a merely-descheduled one is not.

        Time is injected (`state.now_s`), because a lease whose expiry can only be observed by waiting
        is a lease whose boundary is never tested, and the boundary is the only place it matters.
        """
        if authority_epoch != self.state.authority_epoch:
            return ABIRefusal(
                reason=ABIRefusalReason.AUTHORITY_STALE,
                detail=f"lease request under epoch {authority_epoch}, live is "
                f"{self.state.authority_epoch}",
            )
        holder = req.holder or "<unnamed>"
        held = bool(self.state.lease_holder) and self.state.lease_expiry_s > self.state.now_s
        if req.op is LeaseOp.ACQUIRE:
            if held and self.state.lease_holder != holder:
                return LeaseResult(
                    op=req.op,
                    granted=False,
                    holder=self.state.lease_holder,
                    expiry_epoch_seconds=self.state.lease_expiry_s,
                    reason="STALE_LEASE: another writer holds this run",
                )
            ttl = int(req.ttl_seconds or self.state.heartbeat_timeout_s)
            self.state.lease_holder = holder
            self.state.lease_expiry_s = self.state.now_s + ttl
            return LeaseResult(
                op=req.op, granted=True, holder=holder, expiry_epoch_seconds=self.state.lease_expiry_s
            )
        if req.op is LeaseOp.HEARTBEAT:
            if held and self.state.lease_holder == holder:
                self.state.lease_expiry_s = self.state.now_s + int(
                    req.ttl_seconds or self.state.heartbeat_timeout_s
                )
                return LeaseResult(
                    op=req.op,
                    granted=True,
                    holder=holder,
                    expiry_epoch_seconds=self.state.lease_expiry_s,
                )
            return LeaseResult(
                op=req.op,
                granted=False,
                holder=self.state.lease_holder,
                reason="RUN_LEASE_LOST: the heartbeat's owner is not the holder",
            )
        # RELEASE
        if self.state.lease_holder == holder:
            self.state.lease_holder = ""
            self.state.lease_expiry_s = 0
        return LeaseResult(op=req.op, granted=True, holder=holder, reason="RELEASED")

    def _snapshot_hash(self) -> str:
        """A deterministic digest of the fake's evidence state.

        Carried on every decision so the VCT binding has something real to bind to. Not
        cryptographic — a scenario fixture, not a security boundary.
        """
        material = "|".join(f"{c}:{e}" for c, e in sorted(self.state.admitted_evidence))
        acc = 0
        for ch in material:
            acc = (acc * 31 + ord(ch)) & 0xFFFFFFFF
        return f"snap{acc:08x}"

    def bump_epoch(self) -> int:
        """Advance the authority revision, invalidating envelopes composed under the old one."""
        self.state.authority_epoch += 1
        return self.state.authority_epoch

    @property
    def abi_version(self) -> str:
        return ABI_VERSION

    @property
    def contract_schema(self) -> str:
        return CONTRACT_SCHEMA
