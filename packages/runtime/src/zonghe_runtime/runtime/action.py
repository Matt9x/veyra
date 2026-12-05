"""R2 — Action identity and the action lifecycle.

The owner's §7:

    "Before any execution: every action attempt gets a stable identity. At minimum reason about:
     run_id, action_id, attempt_id, tool_id, args_digest, authority_epoch, effect_class.
     Do not blindly use all fields. Find the minimum identity sufficient to answer:
       'What exact thing was authorised?' / 'What exact thing started?' / 'What exact thing
        returned?' / 'Is this receipt for the same attempt?' / 'May this attempt be retried?'"

The owner's §13:

    "Implement the smallest explicit lifecycle. Candidate: PROPOSED / AUTHORIZED / STARTED /
     SETTLED_KNOWN / SETTLED_UNKNOWN / OBSERVED. But test whether KNOWN needs SUCCEEDED/FAILED or
     whether outcome payload carries that. Avoid state explosion."

---

## The identity, and why each field earns its place

Five fields. The reasoning is per-question, because the owner asked for the *minimum* sufficient
identity rather than a transcript of everything known.

| question | field(s) that answer it | why the others cannot |
| --- | --- | --- |
| "What exact thing was authorised?" | `authorization.digest` (over tool_id + args_digest) | `attempt_id` alone says *which* attempt, not *what body*. An authorisation for `git status` must not cover `git push`. |
| "What exact thing started?" | `attempt_id` | Only a per-execution value distinguishes two starts of the same action in the same run. |
| "What exact thing returned?" | `attempt_id` | A result is bound to the attempt it answers; without it, a late result from a timed-out attempt looks like the retry's. |
| "Is this receipt for the same attempt?" | `attempt_id` + `authorization.digest` + `decided_under_authority_epoch` | A receipt must match the attempt *and* the authority revision it was granted under — §27/§28 require both, and either alone is forgeable-by-replay. |
| "May this attempt be retried?" | `effect_class` → `recovery_policy` | Retry-permission is a property of the *effect*, not of the attempt's identity; Core owns the mapping. |

`run_id` is used but **not stored per-attempt**: it is the enclosing scope, already on the log and
the Core request. Copying it into every attempt adds a field that can disagree with its container.

`authority_epoch` is stored **as part of the authorization**, not as a bare field, because the
epoch is only meaningful bound to a decision (§27: *"At minimum record: decided_under_authority_epoch,
action/args binding digest, decision"*). A bare `authority_epoch` on the attempt would be a second,
weaker copy of the same fact — and a value the attempt could carry without any decision behind it.

## The lifecycle, and the state-explosion question (§13)

Six states, and the owner's candidate is kept **except for one deliberate change**: `SETTLED_KNOWN`
does **not** split into `SUCCEEDED`/`FAILED`.

The owner asked this to be tested, so here is the measurement, not an opinion:
`OutcomeVerdict` (`SUCCEEDED` / `FAILED`) rides **inside the observation payload**, because the
distinction between "the tool reported failure" and "the tool reported success" is a property of
*what the tool said*, whereas the state's job is *whether the Runtime knows what happened*. The
load-bearing distinction the owner names in §14 is `FAILED != UNKNOWN` — and that distinction is
**between states**, so it must be in the state set. `SUCCEEDED` vs `FAILED` is *within* the known
state, so it belongs in the payload.

Splitting them would give four settled states (`SUCCEEDED`/`FAILED`/`UNKNOWN`) plus the
observation axis, and every consumer would have to match on both to answer "do we know?". The
six-state set answers the scheduling question directly and keeps the verdict in the payload,
which is exactly the "avoid state explosion" the owner asked for.

    PROPOSED ──authorize──> AUTHORIZED ──start──> STARTED ──settle──> SETTLED_KNOWN
        │                       │                    │                     │
        │                       │                    └──settle──> SETTLED_UNKNOWN
        │                       │                                          │
        └──── (denied) ─────────┘                        OBSERVED_UNKNOWN <─┘

    SETTLED_KNOWN ──observe──> OBSERVED_KNOWN

`DENIED` is a terminal state reached from `PROPOSED`, and it is **not** a settlement: a denied
action never started, so it has no outcome. §12's warning against confusing authorization with
acceptance is why denial is modelled as its own terminal rather than as `SETTLED_*`.

## §25 / §14 — observation is a cross product, discovered by R2.3

The R0.5 candidate set had one `OBSERVED`. That is wrong, and R2.3 measured why: `OBSERVED` was
reachable from **both** settled states, so the first time the Broker observed material it moved a
`SETTLED_UNKNOWN` attempt to a terminal state that had forgotten it was unknown. The KNOWN/UNKNOWN
distinction (§14, and §4's *"may not be coerced"*) was erased precisely when there was material to
reason about.

So `OBSERVED` splits into `OBSERVED_KNOWN` / `OBSERVED_UNKNOWN`, and the state count is **seven**.
That is the honest count, and it is recorded here rather than folded into a field for the reason
`LifecycleState` gives: a branch that reads a field to answer "do we know?" is a branch that can
forget to.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum

from .effect_class import EffectClass, RecoveryPolicy, policy_for, replay_permitted
from .tool_args import ToolCallArgs

# ======================================================================================
# §8 — the proposal. NON-AUTHORITATIVE, and structurally unable to carry authority.
# ======================================================================================


@dataclass(frozen=True)
class ActionProposal:
    """What the model proposes. A suggestion with **no authority and no effect class**.

    §8 is explicit about what this may NOT carry:

        "It may NOT carry: ALLOW / DENY / PASS / Evidence / DONE / idempotent=true as a
         self-asserted fact. Effect class must not be model-controlled."

    Note what is enforced by *shape* here rather than by a check:

    - **No effect class field exists.** The class arrives from the `ToolAdapter`'s registration
      (§9), so a model cannot express one even by accident. This is stronger than validating a
      model-supplied class, because there is no field to validate.
    - **No `idempotent` field exists.** Idempotency is `RecoveryPolicy`, derived from the class
      Core's mapping names. A model asserting it would be asserting a recovery decision.
    - **No verdict-shaped field exists.** `rationale` is free text for the log and is never
      parsed for control flow, so a model writing "this is definitely safe" changes nothing.

    `tool_id` rather than "action": the owner's §7 names `tool_id`, and the rename matters because
    the value must be *looked up in the registry* to be executable. A name that suggests an
    arbitrary command invites the caller to treat it as one.
    """

    tool_id: str
    args_digest: str
    #: Free-form model reasoning. Logged, never parsed for control flow.
    rationale: str = ""
    #: **DD1.** The tool call's arguments, opaque and downward-only. `args_digest` stays the field
    #: Core's authorization binds; `call` is how the *adapter* gets the path/pattern/content/argv it
    #: must execute. Nothing in the Runtime may read it to decide policy, permission, effect class
    #: or completion -- those remain the registry's, Core's and Core's respectively.
    call: "ToolCallArgs | None" = None

    def __post_init__(self) -> None:
        """Derive `args_digest` from `call` when supplied, so the pair cannot disagree.

        Mirrors `Proposal.__post_init__` exactly, for the same reason: an authorization for
        `tool X(args A)` must be structurally unusable to start `tool X(args B)`. When `call` is
        absent the explicit `args_digest` is preserved untouched, which keeps every pre-DD1 caller
        (including ones that pass `""`) behaving exactly as before.
        """
        if self.call is not None and self.call.digest != self.args_digest:
            object.__setattr__(self, "args_digest", self.call.digest)


# ======================================================================================
# §7 — identity
# ======================================================================================


@dataclass(frozen=True)
class ActionIdentity:
    """The minimum identity sufficient to answer the owner's five questions (§7).

    Immutable, and deliberately **not** carrying `authority_epoch`: the epoch belongs to the
    authorization (see module docstring). Constructed only through `ActionAttempt` methods so
    there is one producer.
    """

    attempt_id: str
    tool_id: str
    args_digest: str

    def body_digest(self) -> str:
        """A digest over the exact body attempted: which tool, with which arguments.

        This is what an authorization binds to (§11). It is **not** the attempt id: two attempts
        of the same body share this digest and differ by `attempt_id`, which is exactly how
        "same action, retried" is distinguishable from "different body, smuggled under an old
        approval".
        """
        return hashlib.sha256(f"{self.tool_id}|{self.args_digest}".encode("utf-8")).hexdigest()[:32]


class LifecycleState(str, Enum):
    """The seven states (§13). NOT split into SUCCEEDED/FAILED — see module docstring.

    **`OBSERVED` is not a single state, and R2.3 discovered why.** R2.1 modelled one `OBSERVED`
    reachable from both settled states, which was fine while nothing entered it. As soon as the
    Broker observed real material it became reachable from an `UNKNOWN` settlement — and because
    it was terminal and single, it **swallowed the KNOWN/UNKNOWN distinction exactly when an
    observation existed**. That is §14's load-bearing distinction (§4: *"It may not be coerced to
    FAILED ... nor to SUCCEEDED"*) disappearing at the moment it matters most, which is when there
    is material to reason about.

    So the observation axis is a **cross product, not a merge**: `OBSERVED` splits by what was
    observed. Two states, not one — and the count goes 6 → 7, which is worth stating plainly
    because the owner's §13 asked about state explosion and this is the opposite move: the state
    set grew by one to *prevent* information loss.

    Why not keep one `OBSERVED` and put the settlement in a field? Because the settled state is
    what a recovery path branches on (`07-…` §5: resolution "depends on the effect class" and on
    whether the outcome is known). A consumer reading a field to answer "do we know?" is a
    consumer that can forget to, which is the same argument Core makes for raising rather than
    returning a boolean.
    """

    PROPOSED = "PROPOSED"
    DENIED = "DENIED"
    AUTHORIZED = "AUTHORIZED"
    STARTED = "STARTED"
    SETTLED_KNOWN = "SETTLED_KNOWN"
    SETTLED_UNKNOWN = "SETTLED_UNKNOWN"
    OBSERVED_KNOWN = "OBSERVED_KNOWN"
    OBSERVED_UNKNOWN = "OBSERVED_UNKNOWN"


#: Which states may be reached from which. Total and explicit, so an illegal transition is a
#: raised error rather than a state the code can wander into. Mirrors the shape of Core's own
#: `ToolSettlement` guards (`record_execution_started` refuses from any non-intent state).
_ALLOWED_TRANSITIONS: dict[LifecycleState, frozenset[LifecycleState]] = {
    LifecycleState.PROPOSED: frozenset({LifecycleState.DENIED, LifecycleState.AUTHORIZED}),
    LifecycleState.AUTHORIZED: frozenset({LifecycleState.STARTED}),
    LifecycleState.STARTED: frozenset({LifecycleState.SETTLED_KNOWN, LifecycleState.SETTLED_UNKNOWN}),
    # Settlement is a fact; observation is a *later* fact about material. Each settled state
    # observes into the state that carries its own settlement forward.
    LifecycleState.SETTLED_KNOWN: frozenset({LifecycleState.OBSERVED_KNOWN}),
    LifecycleState.SETTLED_UNKNOWN: frozenset({LifecycleState.OBSERVED_UNKNOWN}),
    LifecycleState.DENIED: frozenset(),
    LifecycleState.OBSERVED_KNOWN: frozenset(),
    LifecycleState.OBSERVED_UNKNOWN: frozenset(),
}

#: The states in which the Runtime *knows* what happened — including the observed variants.
#: A consumer asking "is this attempt resolvable?" should use these sets rather than
#: re-deriving them from prose, so the KNOWN/UNKNOWN split has exactly one definition.
KNOWN_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.SETTLED_KNOWN, LifecycleState.OBSERVED_KNOWN}
)
UNKNOWN_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.SETTLED_UNKNOWN, LifecycleState.OBSERVED_UNKNOWN}
)

#: Terminal by construction (no outgoing edges). Used by the observation control.
TERMINAL_STATES: frozenset[LifecycleState] = frozenset(
    state for state, out in _ALLOWED_TRANSITIONS.items() if not out
)


class IllegalTransition(RuntimeError):
    """A lifecycle transition the state machine does not allow.

    Raised, not returned — the same reasoning Core applies to `ReplayRefused`: a boolean can be
    ignored by forgetting to check it, an exception cannot.
    """


class ActionAuthorizationRefused(RuntimeError):
    """An attempt was started without a valid authorization, or with a stale/foreign one.

    §11/§29: the authorization binds to the exact body at a named epoch. This is raised rather
    than returned so a dispatch site cannot proceed by not checking a flag.
    """


@dataclass(frozen=True)
class ActionAuthorization:
    """§27 — a **typed Core-origin** authorization.

    §27: *"Authorization returned by Core (or the test double) must be typed Core-origin. Do not
    use allowed=True with no provenance if a stronger binding exists. At minimum record:
    decided_under_authority_epoch, action/args binding digest, decision."*

    All three are here, plus `origin` fixed to `CORE`. The binding digest is computed **by the
    Runtime over the attempt's exact body** and compared at start — so an authorization granted
    for `tool X(args A)` is structurally unusable to start `tool X(args B)`: the digests differ
    and `ActionAttempt.begin` refuses.

    `REQUIRE_HUMAN` and `DENY` are both non-`ALLOW`; they differ in whether a human could unblock
    it, which is a downstream scheduling question R2 does not answer (§10 gives the vocabulary).
    """

    decision: str
    decided_under_authority_epoch: int
    binding_digest: str
    #: Core's own stated refusal/scope code for a non-ALLOW decision (e.g.
    #: SKILL_NAME_UNAVAILABLE), carried verbatim so the durable denial line can pin
    #: the EXACT code instead of a coarse decision word. Empty for refusals that
    #: never reached Core's decision layer (ABI-shaped refusals). It is EVIDENCE,
    #: not new authority: nothing branches on it.
    reason: str = ""
    #: Fixed literal, not a parameter (§27's "provenance" requirement). A Runtime-constructed
    #: authorization cannot claim this.
    origin: str = "CORE"

    def permits(self, identity: ActionIdentity, *, current_epoch: int) -> tuple[bool, str]:
        """Whether this authorization permits starting `identity` **right now**.

        Three independent checks, and each has its own refusal reason so a failure names its
        cause rather than collapsing into a generic "not allowed" (§29's TOCTOU control reads
        these reasons):

          1. the decision must be `ALLOW`;
          2. the body must match — the §11 binding;
          3. the authority revision must not have moved — the §28/§29 staleness check.

        Check 3 is why this takes `current_epoch` rather than trusting the one stored here: an
        authorization granted at epoch N is evidence about epoch N, and the Runtime must compare
        it against the epoch it is about to execute under. Doing this at the **start** site (not
        at authorization time) is what makes authorize→start a checked window rather than an
        assumption.
        """
        if self.decision != "ALLOW":
            return False, f"authorization decision is {self.decision!r}, not ALLOW"
        if self.binding_digest != identity.body_digest():
            return False, "authorization was granted for a different action body (digest mismatch)"
        if self.decided_under_authority_epoch != current_epoch:
            return False, (
                f"authority moved: granted under epoch {self.decided_under_authority_epoch}, "
                f"executing under {current_epoch}"
            )
        return True, ""


@dataclass(frozen=True)
class OutcomeVerdict(str, Enum):
    """What the tool *said*. Rides in the payload, not the state (§13)."""

    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class ActionObservation:
    """§24 — `ObservationMaterial` for one attempt, plus the captured verdict.

    §24: *"It may include: attempt id / tool result / artifact locator / content hash / exit code
    / stdout-stderr reference / world-effect receipt. But it is NOT EvidenceRecord unless Core
    turns it into one."*

    So this type carries material and an attempt id, and there is **no field for admission**.
    A structural control asserts the production Runtime cannot construct Core's evidence-authority
    types (§24's explicit requirement).
    """

    attempt_id: str
    verdict: OutcomeVerdict
    payload: str
    payload_digest: str
    #: Set when the tool reported a world effect it performed (B9's "the effect really happened").
    effect_receipt: str = ""
    #: **R9 C2-R2A (settlement input).** Workspace-relative paths the effect touched, carried
    #: verbatim from the `ToolOutcome` so the settlement report names what execution produced.
    affected_paths: tuple[str, ...] = ()


@dataclass
class ActionAttempt:
    """One attempt, from proposal to observation. §7's identity plus §13's lifecycle.

    Constructed with a proposal and the effect class the **tool registration** declares (§9).
    Note the constructor takes `effect_class` as an argument and there is no default: a caller
    cannot create an attempt without deciding the class, and the class cannot come from the
    proposal because `ActionProposal` has no such field.
    """

    proposal: ActionProposal
    effect_class: EffectClass
    attempt_id: str
    #: Monotonic attempt counter within the run, for stable ids without a uuid.
    attempt_number: int = 1
    #: **The identity Core was asked about**, when it differs from the model-facing one.
    #:
    #: The Runtime's model vocabulary and Core's authorization vocabulary are not the same
    #: set of names (see `tool_wiring.CORE_ACTION_NAME`). `identity` stays the name the
    #: MODEL used, so the log, the adapter lookup and the audit trail keep saying `grep`.
    #: `core_identity` is the name CORE authorized and settled, so the section-11 binding
    #: check at `begin()` and the settlement at the end of the dispatch both compare
    #: against the body Core actually bound. Without it the two disagree and every start is
    #: refused with a digest mismatch -- which is what a real end-to-end run measured
    #: before this field existed.
    #:
    #: `None` means "no translation", and every pre-mapping caller leaves it unset.
    core_identity: ActionIdentity | None = None
    _state: LifecycleState = field(default=LifecycleState.PROPOSED, repr=False)
    _authorization: ActionAuthorization | None = field(default=None, repr=False)
    _observation: ActionObservation | None = field(default=None, repr=False)
    _started: bool = field(default=False, repr=False)

    # -- identity ----------------------------------------------------------------------

    @property
    def identity(self) -> ActionIdentity:
        return ActionIdentity(
            attempt_id=self.attempt_id,
            tool_id=self.proposal.tool_id,
            args_digest=self.proposal.args_digest,
        )

    @property
    def authorized_identity(self) -> ActionIdentity:
        """The identity the section-11 binding is checked against.

        The Core-translated name when there is one, so `begin()` validates the body Core
        actually authorized. `identity` (the model-facing name) is what the log, the
        adapter lookup and the audit trail keep, which is what makes the translation
        auditable rather than silent.
        """
        return self.core_identity if self.core_identity is not None else self.identity

    @property
    def recovery_policy(self) -> RecoveryPolicy:
        return policy_for(self.effect_class)

    @property
    def replay_permitted(self) -> bool:
        """§19/§21 — whether this attempt may be automatically replayed after UNKNOWN."""
        return replay_permitted(self.effect_class)

    # -- state -------------------------------------------------------------------------

    @property
    def state(self) -> LifecycleState:
        return self._state

    @property
    def authorization(self) -> ActionAuthorization | None:
        return self._authorization

    @property
    def observation(self) -> ActionObservation | None:
        return self._observation

    def _transition(self, to: LifecycleState) -> None:
        allowed = _ALLOWED_TRANSITIONS[self._state]
        if to not in allowed:
            raise IllegalTransition(
                f"{self.attempt_id}: cannot move {self._state.value} -> {to.value}; "
                f"allowed from here: {sorted(s.value for s in allowed) or 'nothing (terminal)'}"
            )
        self._state = to

    # -- lifecycle ---------------------------------------------------------------------

    def record_authorization(self, authorization: ActionAuthorization) -> None:
        """Record Core's decision about this attempt.

        A non-`ALLOW` decision moves the attempt to `DENIED` — terminal, and **not** a
        settlement (§12). A denied action never started, so it has no outcome; modelling denial
        as `SETTLED_*` would claim an outcome nobody produced.
        """
        self._transition(
            LifecycleState.AUTHORIZED if authorization.decision == "ALLOW" else LifecycleState.DENIED
        )
        self._authorization = authorization

    def begin(self, *, current_epoch: int) -> None:
        """§15/§29 — record that this attempt STARTS, before dispatch.

        Three things happen here and the order matters:

        1. the authorization is re-validated against the **current** epoch and the exact body;
        2. the transition to `STARTED` happens;
        3. `_started` is set.

        If any check fails, `ActionAuthorizationRefused` is raised and the state stays
        `AUTHORIZED` — so a refused start leaves **no STARTED record**, which is what §29's
        negative control asserts.

        §15's durability caveat, stated rather than faked: this is a **process-local** fact (an
        in-memory field plus a log append). A process that dies between `begin` and the tool's
        side effect loses it. R2 does not implement recovery (§47); R5 must strengthen this to a
        durable pre-effect record. See `R2-DURABILITY-BOUNDARY.md`.
        """
        if self._authorization is None:
            raise ActionAuthorizationRefused(
                f"{self.attempt_id}: cannot start without an authorization decision"
            )
        # **Order matters, and this order was corrected by its own control.** The state check runs
        # FIRST: an attempt already past AUTHORIZED (DENIED, or already STARTED) is not a failed
        # authorization, it is an illegal transition, and reporting it as the former would blame
        # the permit for a state problem. The `IllegalTransition` is then raised by `_transition`.
        if self._state is not LifecycleState.AUTHORIZED:
            self._transition(LifecycleState.STARTED)  # raises with the precise diagnosis
        ok, why = self._authorization.permits(self.authorized_identity, current_epoch=current_epoch)
        if not ok:
            raise ActionAuthorizationRefused(
                f"{self.attempt_id}: refusing to start — {why}"
            )
        self._transition(LifecycleState.STARTED)
        self._started = True

    def settle_known(self, observation: ActionObservation) -> None:
        """The Runtime **knows** what happened. `observation.verdict` says success or failure."""
        self._transition(LifecycleState.SETTLED_KNOWN)
        self._observation = observation

    def settle_unknown(self, observation: ActionObservation | None = None) -> None:
        """§14 — UNKNOWN is load-bearing: *"no absence of a response can prove absence of an effect."*

        A timeout, a transport interruption after STARTED, or a cancellation during STARTED all
        land here **unless a probe proves otherwise**. There is deliberately no path from
        `STARTED` to `DENIED` or to a "not executed" state: the absence of a reply is not
        evidence that nothing happened, and `SETTLED_UNKNOWN` is the honest representation.
        """
        self._transition(LifecycleState.SETTLED_UNKNOWN)
        self._observation = observation

    def observe(self) -> None:
        """§25 — mark the outcome material as *captured*.

        Separate from settlement on purpose. Observation asserts a positive fact ("material
        describing the outcome exists"), so it is reachable only from a settled state, and
        `SETTLED_KNOWN` without observation is a legitimate, reachable condition when the tool
        returned but the material could not be captured.

        **The target state carries the settlement forward** (`OBSERVED_KNOWN` /
        `OBSERVED_UNKNOWN`), so observing does not erase whether the outcome was known. See
        `LifecycleState`'s docstring for why this is two states rather than one plus a field.
        """
        if self._observation is None:
            raise IllegalTransition(
                f"{self.attempt_id}: cannot mark observed without captured material; "
                "observation asserts that outcome material exists (§25)"
            )
        self._transition(
            LifecycleState.OBSERVED_KNOWN
            if self._state is LifecycleState.SETTLED_KNOWN
            else LifecycleState.OBSERVED_UNKNOWN
        )

    # -- the guarded replay question (§19) ---------------------------------------------

    def require_replay_allowed(self) -> None:
        """Refuse an automatic replay this attempt's effect class does not permit.

        The **enforcement** half, mirroring Core's `assert_replay_allowed` raising rather than
        returning: called by anything that would dispatch a second time, so a replay cannot happen
        by forgetting to check `replay_permitted`.
        """
        if not self.replay_permitted:
            raise ActionAuthorizationRefused(
                f"{self.attempt_id}: automatic replay refused for "
                f"{self.effect_class.value} (policy={self.recovery_policy.value}); "
                "an UNKNOWN outcome of this class must not be replayed by a machine"
            )
