"""R1.3 — the Scheduler: small, and important only because of its input.

The owner's §10 ruling is the specification:

    "Scheduler must remain small. Its importance is its input, not its complexity.
     Implement only the signed R1 step kinds. Do not resurrect REVALIDATE as a step if R0.5
     retired it. Do not add PlannerManager, TrapManager, DebtManager, SensoriumManager,
     HypervisorManager. Cognitive-health functionality is out of R1 unless strictly needed
     for B1/B5.

     Scheduler never: authorizes effects, changes Criterion, changes permission, accepts
     Evidence, decides PASS, decides DONE."

**How "never" is enforced here.** Not by convention: the scheduler's return type is a closed
union of *intents* whose members have no field capable of carrying a verdict, a permission, or
an admitted-evidence claim. `SchedulerOutcome` cannot say "passed" because there is nowhere to
put it — the same technique as the frontier's missing `SATISFIED` state.

**The one-step-per-turn rule** (§5: "what the scheduler chooses, exactly one per turn") is
structural: `decide()` returns exactly one outcome. There is no list, no plan, no batching.

**A bound is a scheduled outcome, not an exception** (`#02` §5, closes Amendment 2 / AP22):

    scheduler outcome: { STEP | STOP_FOR_SAFETY(reason, deficit) | ASK_HUMAN(reason) | TERMINATE(kind) }

Reaching a bound requires a **non-empty residual deficit** as a *precondition* (D1a) — not as a
side effect. `StopForSafety` refuses to construct with an empty deficit, because a safety stop
with nothing left undone is not a safety stop, it is a bare failure wearing a reason.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Sequence

from .frontier import (
    Frontier,
    FrontierTerm,
    FrontierTermKind,
    FrontierTermState,
)

# ======================================================================================
# The six step kinds. Closed.
# ======================================================================================


class StepKind(str, Enum):
    """The signed set (`#02` §5 as amended by R0.5). Exactly six.

    `REVALIDATE` is deliberately **absent**. R0.5 retired it as a step kind and retained it as
    a *frontier fact*: the behaviour it named — "verify again because the evidence aged out" —
    is reachable as `EXECUTE` of a verification action, and the *reason* lives in the frontier.
    Its absence here is asserted by `test_revalidate_is_not_a_step_kind`.
    """

    EXECUTE = "EXECUTE"
    OBSERVE = "OBSERVE"
    REPAIR = "REPAIR"
    ASK_HUMAN = "ASK_HUMAN"
    DELEGATE = "DELEGATE"
    PROPOSE_FINISH = "PROPOSE_FINISH"


#: RETIRED as a step kind, RETAINED as a frontier fact. Present as a named constant so a future
#: reader who greps for it finds the reason rather than an unexplained absence.
REVALIDATE_IS_A_FRONTIER_FACT_NOT_A_STEP = (
    "R0.5 retired REVALIDATE as a step kind: a stale verification obligation is a frontier "
    "term, and scheduling on it is EXECUTE of a verification action or OBSERVE of the "
    "resulting obligation. See #02 §5 as amended."
)


class TerminationKind(str, Enum):
    """R1's terminal kinds. A *subset* of Core's nine-member `TerminationKind`.

    Core has nine members (`DONE` + eight reasons). R1 declares only those it can produce, and
    the rest are Core's to produce. Note `STOP_FOR_SAFETY` is **not** among Core's nine at
    `1c1ac70` (`R0.5-CORE-1`): the owner ruled that the Runtime may *require and refuse on* the
    kind and may model it in the test double, but must not modify Core. So it appears in the
    Runtime's own vocabulary as an outcome, and its Core representation stays a proposal.
    """

    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    SEMANTIC_STOP = "SEMANTIC_STOP"
    VERIFIER_BLOCK = "VERIFIER_BLOCK"
    RUNTIME_ERROR = "RUNTIME_ERROR"


# ======================================================================================
# Outcomes: intents, not verdicts
# ======================================================================================


@dataclass(frozen=True)
class Step:
    """One step, with the frontier term that motivated it.

    `motivated_by` is required: a step with no frontier term behind it is a step the Runtime
    invented, and this design's whole claim is that scheduling is driven by proof state. An
    unmotivated step is therefore refused at construction rather than reviewed later.
    """

    kind: StepKind
    motivated_by: tuple[str, str]
    note: str = ""

    def __post_init__(self) -> None:
        if not self.motivated_by or not all(self.motivated_by):
            raise ValueError(
                "a step must name the frontier term that motivated it; the scheduler "
                "schedules on proof state, not on its own initiative"
            )


@dataclass(frozen=True)
class StopForSafety:
    """A typed safety stop with a reason and a **non-empty** residual deficit (D1a).

    Fields are `reason` and `deficit` and nothing else — no exception, no traceback, no
    partial success. The owner's §5 cross-cutting rule 5: *"a limit that surfaces as a raised
    error is a defect, regardless of whether the run stopped."*
    """

    reason: str
    deficit: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.reason:
            raise ValueError("a safety stop must carry a reason (AP22 / D1a)")
        if not self.deficit:
            raise ValueError(
                "a safety stop requires a NON-EMPTY residual deficit as a precondition, not as "
                "a side effect (D1a); a stop with nothing left undone is a bare failure, not a "
                "safety stop"
            )


@dataclass(frozen=True)
class AskHuman:
    """Escalate to a human. Never carries an approval — approval is a separate typed act."""

    reason: str


@dataclass(frozen=True)
class Terminate:
    """A typed termination. Carries a kind from the closed set, and never a verdict."""

    kind: TerminationKind
    reason: str
    deficit: tuple[str, ...] = ()


SchedulerOutcome = Step | StopForSafety | AskHuman | Terminate


# ======================================================================================
# The scheduler
# ======================================================================================


@dataclass(frozen=True)
class SchedulerConfig:
    """R1's whole tuning surface. Three integers, and no thresholds that decide correctness.

    `max_turns` is a *bound*, and reaching it produces a `Terminate(BUDGET_EXHAUSTED)` with a
    residual deficit — never an exception (AP22). `repeated_step_limit` is how the scheduler
    notices it is choosing the same step again and again: that is **churn**, the one transition
    the progress relation calls non-progress.

    **R6.3 adds one field, and it is a declaration rather than a threshold.**
    `delegate_eligible_terms` names the FrontierTerm keys whose obligation is *declared* solvable
    by bounded read-only research — the smallest possible signal (brief §47). It is deliberately:

      - **typed and explicit** — a set of term keys from the task fixture or the caller, never
        inferred from a criterion's free-form text. Brief §48 forbids a semantic classifier, an
        LLM router and a "research suitability score"; this is the deterministic Runtime-side
        declaration §47 asks for instead;
      - **empty by default** — a run that declares nothing keeps the pre-R6 schedule exactly.
        DELEGATE is therefore never chosen "because DELEGATE exists" (brief §12): with no
        declared eligibility the rule cannot fire, and an unknown eligibility stays `EXECUTE`;
      - **not a bound** — it decides *which* step serves an obligation, never correctness, and it
        cannot make a run terminate or continue.

    A structural control asserts the field is a set of keys rather than a callable, a threshold or
    a score, so the "no new research score" rule (brief §48) is checkable rather than promised.
    """

    max_turns: int = 50
    repeated_step_limit: int = 3
    repeated_args_limit: int = 2
    #: FrontierTerm keys declared solvable by bounded read-only research (brief §47). Empty = no
    #: delegation eligibility is declared, so the Scheduler never chooses DELEGATE.
    delegate_eligible_terms: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.delegate_eligible_terms, frozenset):
            raise TypeError(
                "delegate_eligible_terms must be a frozenset of FrontierTerm keys: the "
                "eligibility signal is a plain declaration, not a callable, a threshold or a "
                "score (brief §47/§48)"
            )


class Scheduler:
    """Chooses exactly one step per turn, from the frontier, and nothing else.

    Deliberately small: the decision procedure is a short ordered scan over frontier term
    kinds, and every branch names the term kind that drives it. There is no planner, no
    manager, no strategy object — the owner's §10 forbids them by name, and the reason they are
    forbidden is that each is a place where scheduling authority could accumulate.

    **What it cannot do**, structurally: none of `Step`, `StopForSafety`, `AskHuman` or
    `Terminate` has a field for a verdict, a permission, an admitted evidence claim, a
    criterion, or a completion. The scheduler's inability to decide PASS is not a discipline it
    observes; it is a property of its return type.
    """

    def __init__(self, *, config: SchedulerConfig | None = None) -> None:
        self.config = config or SchedulerConfig()

    def decide(
        self,
        *,
        frontier: Frontier,
        turn: int,
        recent_steps: Sequence[tuple[StepKind, str]] = (),
        core_build: str = "unknown",
        delegated_terms: frozenset[str] = frozenset(),
    ) -> SchedulerOutcome:
        """Return exactly one outcome.

        Order of checks, and why this order:

        1. **Bound first.** A bound must be evaluable regardless of the frontier, otherwise a
           run that never satisfies a precondition never terminates. Reaching it yields a typed
           `Terminate` with a residual deficit.
        2. **Churn.** Repeated identical steps mean the loop is not converging. That is
           `REPAIR` territory before it is `STOP_FOR_SAFETY` territory — repair is cheaper and
           the Runtime is allowed to try.
        3. **Human requirements**, because they block everything else: no amount of work the
           Runtime does can satisfy a pending human requirement.
        4. **Unsettled work**: observe before acting on anything else, because an unsettled
           action's outcome bears on multiple terms.
        5. **Deficit-driven selection**: inadmissible evidence → repair; unproven criteria →
           execute/observe; unavailable gates → observe (never a pass).
        6. **PROPOSE_FINISH**, and only when the frontier is a *complete view* with no open
           deficits. Note this is proposing — the scheduler cannot finish a run.

        `delegated_terms` is R6.4's input, and it is the smallest thing that keeps delegation
        convergent: the term keys this run has **already served with a child**. A term that already
        has a returned child is not delegated again, because a child's return is material rather
        than proof (brief §29/§30) — the next thing the parent owes is to *use* that material, not
        to ask for it again. Without this, a run whose obligation is not discharged by the child's
        return would re-issue the same delegation with the same motivator every turn, and the
        project's own churn detector would (correctly) end the run for lack of progress: one
        delegation per turn, forever, with nothing advancing. It is an input rather than state on
        this class because the Scheduler is small and stateless by design — the caller projects it
        from the durable log.
        """
        terms = frontier.terms

        # 1. Bounds, before anything else. A bound is an outcome, never an exception.
        if turn >= self.config.max_turns:
            return Terminate(
                kind=TerminationKind.BUDGET_EXHAUSTED,
                reason=f"turn budget {self.config.max_turns} reached",
                deficit=tuple(t.key for t in terms),
            )

        # 2. Churn. The only non-progress transition the scheduler can see directly.
        repeated = self._repeated_step(recent_steps)
        if repeated is not None:
            if self._churn_is_terminal(recent_steps):
                deficit = tuple(t.key for t in terms)
                if not deficit:
                    # **D1 — found by R8.3, repaired in R8.4.**
                    #
                    # `StopForSafety` requires a NON-EMPTY residual deficit as a *precondition*
                    # (D1a), and it is right to: a safety stop with nothing left undone is a bare
                    # failure wearing a reason. But a Frontier can be **empty**, and then there is
                    # no deficit to name — and no deficit may be invented to satisfy a constructor.
                    # Before this repair the branch below raised `ValueError` out of `__post_init__`
                    # and the run ended as an exception instead of a typed stop, on a shape that is
                    # reachable with no test-only anything: Core's `OBLIGATIONS` projection
                    # unavailable (`FakeCore(views_unavailable=True)`, or a stale epoch) plus a
                    # model that repeats an action.
                    #
                    # The typed non-success path **already exists** and needs no new mechanism:
                    # `Terminate`, a closed-set `TerminationKind`, and `RunOutcome.TERMINATED`.
                    #
                    # `SEMANTIC_STOP` is the honest member. The run cannot proceed because it
                    # cannot establish what is owed — a semantic inability, which is why it is not
                    # `RUNTIME_ERROR`; and no completion was proposed or blocked, which is why it is
                    # not `VERIFIER_BLOCK`. `BUDGET_EXHAUSTED` would be a lie: the budget is not
                    # what stopped it.
                    #
                    # **The deficit stays EMPTY, and `Terminate` is the type that can hold an empty
                    # one without asserting anything.** Nothing is synthesised: no criterion, no
                    # gate, no residual deficit, no new StepKind. The reason carries only facts the
                    # Runtime actually has.
                    return Terminate(
                        kind=TerminationKind.SEMANTIC_STOP,
                        reason=self._no_convergence_without_a_reportable_deficit(repeated, frontier),
                    )
                return StopForSafety(
                    reason=(
                        f"no convergence: {repeated[0]} on {repeated[1]!r} repeated "
                        f"{self.config.repeated_step_limit} times without a frontier change"
                    ),
                    deficit=deficit,
                )
            return Step(
                kind=StepKind.REPAIR,
                motivated_by=repeated,
                note="churn detected; repair before repeating",
            )

        # 3. Pending human requirements block everything.
        humans = [t for t in terms if t.kind is FrontierTermKind.PENDING_HUMAN_REQUIREMENT]
        if humans:
            return AskHuman(reason=f"pending human requirement: {humans[0].key}")

        # 4. Unsettled work is observed before anything new is attempted.
        unsettled = [
            t
            for t in terms
            if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK
            and t.state is FrontierTermState.AWAITING_VERIFICATION
        ]
        if unsettled:
            return Step(
                kind=StepKind.OBSERVE,
                motivated_by=unsettled[0].identity,
                note="settle outstanding work before starting more",
            )

        # 5. Deficit-driven selection.
        inadmissible = [t for t in terms if t.kind is FrontierTermKind.INADMISSIBLE_EVIDENCE]
        if inadmissible:
            return Step(
                kind=StepKind.REPAIR,
                motivated_by=inadmissible[0].identity,
                note="evidence refused; repair rather than re-assert",
            )

        # A gate that ran and objected. REPAIR, and placed after INADMISSIBLE_EVIDENCE on
        # purpose: refused proof is repaired before the gate that consumes it, because repairing
        # the change without admissible evidence would just produce another refusal. It is
        # placed before UNAVAILABLE_GATE because a failed gate is the more specific statement —
        # Core said something IS wrong with the change, whereas an unavailable gate says only
        # that we could not look.
        failed = [t for t in terms if t.kind is FrontierTermKind.FAILED_GATE]
        if failed:
            return Step(
                kind=StepKind.REPAIR,
                motivated_by=failed[0].identity,
                note="Core reported a failed gate; repair, then ask Core again (§27)",
            )

        unavailable = [t for t in terms if t.kind is FrontierTermKind.UNAVAILABLE_GATE]
        if unavailable:
            # An unavailable gate is a DEFICIT. The Runtime observes; it never treats the gate
            # as passed by being unreadable.
            return Step(
                kind=StepKind.OBSERVE,
                motivated_by=unavailable[0].identity,
                note="gate unavailable is a deficit, never a pass (Core I12)",
            )

        obligations = [t for t in terms if t.kind is FrontierTermKind.OPEN_OBLIGATION]

        # 5a. **The R6.3 DELEGATE eligibility rule** (brief §12/§47). It sits here — after every
        # safety blocker above and *before* the ordinary obligation work below — and that position
        # is the whole policy:
        #
        #   - a pending human requirement, unsettled Runtime work, inadmissible evidence, a failed
        #     gate and an unavailable gate have all already been decided above, so a delegation can
        #     never be selected over them (brief §13: a child is not a human replacement, not a
        #     settlement mechanism, not a verifier and not an authority oracle);
        #   - `obligations[0]` is the **first currently-open obligation from the live frontier**, the
        #     same term the EXECUTE rule below would have chosen. The delegation target is therefore
        #     the current FrontierTerm's identity, never a remembered motivator (brief §14/§46);
        #   - the rule fires only when that exact term's key is in the caller's declared
        #     `delegate_eligible_terms`. With no declaration the branch is unreachable, so ordinary
        #     work is not delegated "merely because DELEGATE exists" (brief §12), and an eligibility
        #     the Runtime cannot know stays EXECUTE (brief §48);
        #   - a term this run has **already served with a child** is not delegated again (§29/§30:
        #     the parent's next obligation is to *use* the returned material, not to re-request it),
        #     which is what keeps one obligation from producing an unbounded sequence of children.
        if obligations and self.config.delegate_eligible_terms:
            target = obligations[0]
            if (
                target.key in self.config.delegate_eligible_terms
                and target.key not in delegated_terms
            ):
                return Step(
                    kind=StepKind.DELEGATE,
                    motivated_by=target.identity,
                    note=(
                        "obligation declared solvable by bounded read-only research; delegate one "
                        "read-only child (§12/§47)"
                    ),
                )

        if obligations:
            return Step(
                kind=StepKind.EXECUTE,
                motivated_by=obligations[0].identity,
                note="discharge the oldest open obligation",
            )

        criteria = [t for t in terms if t.kind is FrontierTermKind.UNPROVEN_CRITERION]
        if criteria:
            return Step(
                kind=StepKind.EXECUTE,
                motivated_by=criteria[0].identity,
                note="produce evidence bearing on an unproven criterion",
            )

        # 6. Nothing visible is owed. Check completeness before proposing.
        if not frontier.is_complete_view:
            # An incomplete view must NOT be read as "no deficits". Do not propose finish on a
            # view we could not fully obtain.
            return Step(
                kind=StepKind.OBSERVE,
                motivated_by=("COMPLETENESS", "unavailable-projections"),
                note=(
                    "cannot propose finish on an incomplete view: "
                    f"{list(frontier.unavailable_projections)}"
                ),
            )

        return Step(
            kind=StepKind.PROPOSE_FINISH,
            motivated_by=("FRONTIER", "empty"),
            note="frontier is complete and shows no open deficit; proposing, not deciding",
        )

    # -- helpers -----------------------------------------------------------------------

    def _repeated_step(self, recent: Sequence[tuple[StepKind, str]]) -> tuple[str, str] | None:
        """Find a step kind repeated on the same motivator beyond the limit.

        Deliberately crude: it looks at the *kind* and the *motivator*, not at semantic
        similarity. A smarter detector would be a heuristic, and a heuristic that decides
        "this is the same work" is a judgement about the task — which the Runtime does not get
        to make.

        **Why the count ignores its own prior step kind.** Once churn is detected the scheduler
        chooses `REPAIR`, and that repair itself lands in `recent_steps`. A naive tail-scan
        would then see `[X, X, REPAIR]` and conclude there is no repetition — so the loop would
        alternate `REPAIR`/`EXECUTE` forever. (Found by a failing test; the first version had
        exactly that bug.) The scan therefore counts occurrences of the *churning* pair and
        treats an interleaved repair as evidence, not as a reset.
        """
        if len(recent) < self.config.repeated_step_limit:
            return None
        # Count by (kind, motivator), ignoring REPAIR entries, which are the scheduler's own
        # response to churn rather than a fresh attempt at the work.
        from collections import Counter

        counter: Counter[tuple[StepKind, str]] = Counter(
            item for item in recent if item[0] is not StepKind.REPAIR
        )
        for (kind, motivator), n in counter.items():
            if n >= self.config.repeated_step_limit:
                return (kind.value, motivator)
        return None

    def _no_convergence_without_a_reportable_deficit(
        self, repeated: tuple[str, str], frontier: Frontier
    ) -> str:
        """The reason for a terminal no-convergence whose Frontier offers no deficit to report.

        **Two different situations, named separately, because they are not the same fact.**

          - **the Frontier is empty *and incomplete*** — Core's obligations projection was not
            available, so the Runtime cannot say what is owed. The unavailable projection names are
            carried verbatim, because "we could not ask" is the whole content of the reading and a
            generic "no convergence" would hide it;
          - **the Frontier is empty *and complete*** — nothing is owed and nothing is converging.
            Reachable when the churn window outlives the deficit that opened it: once the terms are
            gone, the counter still holds the repeated pair, and rule 2 runs before rule 6.

        Neither case may be described as a deficit, and neither is. The reason states *no
        convergence* and *unable to proceed* in both, which is what the owner's D1 ruling requires
        it to carry; the projection names appear in the first because that is where they are known.
        """
        base = (
            f"no convergence: {repeated[0]} on {repeated[1]!r} repeated "
            f"{self.config.repeated_step_limit} times"
        )
        unavailable = list(frontier.unavailable_projections)
        if unavailable:
            return (
                f"{base}, and no frontier term can be reported: proof state unavailable "
                f"({', '.join(unavailable)}); unable to proceed"
            )
        return (
            f"{base} on an empty frontier: nothing is owed and nothing is converging; "
            f"unable to proceed"
        )

    def _churn_is_terminal(self, recent: Sequence[tuple[StepKind, str]]) -> bool:
        """A repair on an already-repaired motivator is terminal, not another repair.

        The logic: churn was detected, the scheduler chose `REPAIR`, the motivator did not
        change, and now the same churn is being seen again. The cheap option has been tried
        and did not help, so the honest outcome is a safety stop — not a second repair.

        Without this, the churn branch would loop forever choosing `REPAIR` once the limit is
        hit, which is the doom-loop failure the corpus records (LangGraph #6731: "Agent
        infinite looping until recursion limit error is hit"). Here it ends in a typed stop
        with a residual deficit.
        """
        return any(k is StepKind.REPAIR for k, _ in recent)
