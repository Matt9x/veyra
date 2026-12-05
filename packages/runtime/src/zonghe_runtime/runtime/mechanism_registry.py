"""R9 Mechanism C — the **Mechanism Registry**: the closed list of mechanisms the
apoptosis audit (`runtime/apoptosis.py`) is allowed to look at.

**Why this exists, and why it is a registry and not a grep.** D11
(`docs/architecture/00-ZONGHE-RUNTIME-CONSTITUTION.md` §D11) requires *every* mechanism to
enter with (a) a named negative control and (b) a named retirement condition. The R9.0 D11
final audit (`docs/r9/R9-D11-FINAL-AUDIT.md`) classified 44 register entries against their
*static* retirement conditions — but it asked **no periodic question** of the running system:
"which of these mechanisms has not fired in the last K runs?" TIANSHU #170 states the gap in
one line: *"72 hooks 里，有持续效果档案的是少数"* (of 72 hooks, only a minority carry a
persistent effectiveness record).

This module is the **object list** that audit runs over. It does **not** itself run the audit
and it does **not** change the lifecycle of any mechanism. It names what exists, cites which
negative control and which named retirement condition each mechanism carries, and leaves two
explicit placeholder slots for the Organizer to fill after subagent-A / subagent-B return.

**Hard boundaries (do not cross):**

* The trap set is the **closed 4** (`T-1`..`T-4`, `docs/architecture/13-SEMANTIC-TRAPS.md`
  §3.1/§4). This registry must never name a `T-5`; adding a trap is a versioned design change
  (`CG-NC4`), not an entry here.
* This module **does not modify** `abi/envelope.py` or `abi/hypercalls.py`. It *reads* the
  `Hypercall` enum and references it by value; it never re-declares it.
* `negative_control_ref` and `retirement_condition_ref` are **references** to named controls and
  named conditions that live in the architecture documents and the D11 register. This registry
  never invents a new control ID. Inventing one here would be a hook wearing a registry's
  clothes — the exact failure doc 13 §1 names.
* `placeholder=True` entries are **not** audited as live mechanisms. They are slots the
  Organizer fills; the audit skips them (see `apoptosis.audit`), so a half-filled registry is
  never mistaken for a retirement finding.

Corpus basis: TIANSHU founder memory `src/agent/star-genesis-data.ts:431` (immune system
lacking apoptosis) and issue #170 (2026-09-17, open).
"""

from __future__ import annotations

from dataclasses import dataclass

# The live hypercall names are READ from the ABI enum, not re-typed here. Importing the enum
# means the registry and the ABI cannot disagree: if ABI/0.5 removes a hypercall, the enum
# loses the member and this registry's reference stops resolving loudly rather than silently
# auditing a mechanism that no longer exists.
from ..abi.hypercalls import Hypercall


# ======================================================================================
# The registry entry
# ======================================================================================


#: The closed vocabulary of mechanism kinds this audit can observe. Adding a kind is a
#: versioned design change, not a free-text label.
#:
#: R9.1 added two kinds for the two new observation-channel mechanisms (Mechanism A =
#: Disagreement Escrow; Mechanism B = Provenance Seal). They are *not* traps, hypercalls,
#: or scheduler heuristics — they are sensors that publish observations / suggestions to
#: Core governance, and the audit must be able to ask "has anyone read this feed?" of them.
MECHANISM_KINDS: frozenset[str] = frozenset(
    {
        "trap",               # a semantic trap from the closed 4 (doc 13 §4)
        "hypercall",          # a member of the ZR-ABI Hypercall enum (doc 12 §4.2)
        "scheduler_heuristic",  # one ordered decision branch of Scheduler.decide() (scheduler.py)
        "gate",               # a verifier gate — see TODO below; none enumerated yet
        "observation_channel",  # R9.1 Mechanism A: DisagreementEscrow feed to Core governance
        "observation_stamp",    # R9.1 Mechanism B: ProvenanceSeal attached to existing hypercalls
    }
)


@dataclass(frozen=True)
class MechanismRef:
    """One auditable mechanism. A reference, not a handle: the audit cannot reach the
    mechanism through this and change it.

    Every field is a string *reference*:
      * `negative_control_ref` names the control whose stimulus must still be able to trip the
        mechanism (e.g. `CG-NC1`, `ABI-NC1`, `AP22`). If that control can no longer be
        triggered, the mechanism's safety net is gone and it is a retirement candidate.
      * `retirement_condition_ref` names the *named* retirement condition from the D11 register
        or doc 13 §4. The audit does not re-derive the condition; it reports the measured fact
        (firing count, adoption rate, NC liveness) in front of whichever owner signs the
        retirement.
    """

    mechanism_id: str
    kind: str
    negative_control_ref: str
    retirement_condition_ref: str
    #: Organizer placeholder. `True` means "do not audit this yet; subagent-A/B will fill it".
    placeholder: bool = False
    #: Who owns the slot when `placeholder=True` (subagent-A / subagent-B). Empty for live
    #: mechanisms.
    owner: str = ""

    def __post_init__(self) -> None:
        if self.kind not in MECHANISM_KINDS:
            raise ValueError(
                f"unknown mechanism kind {self.kind!r}; registry kinds are closed at "
                f"{sorted(MECHANISM_KINDS)}"
            )
        if not self.mechanism_id:
            raise ValueError("a mechanism must carry a non-empty mechanism_id")
        if not self.placeholder and not self.negative_control_ref:
            # DD-NC1: a mechanism with no negative control is an experiment, not a clause.
            # Refuse to register it as auditable.
            raise ValueError(
                f"mechanism {self.mechanism_id!r} has no negative control ref; D11 classifies "
                f"it as an experiment and refuses to list it as a clause (DD-NC1)"
            )
        if not self.placeholder and not self.retirement_condition_ref:
            raise ValueError(
                f"mechanism {self.mechanism_id!r} has no retirement condition ref; D11 "
                f"classifies it as an experiment and refuses to list it as a clause (DD-NC1)"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "mechanism_id": self.mechanism_id,
            "kind": self.kind,
            "negative_control_ref": self.negative_control_ref,
            "retirement_condition_ref": self.retirement_condition_ref,
            "placeholder": self.placeholder,
            "owner": self.owner,
        }


# ======================================================================================
# The closed 4 semantic traps (doc 13 §4). NOT extensible here: CG-NC4 requires a versioned
# design change to add a fifth.
# ======================================================================================

_TRAPS: tuple[MechanismRef, ...] = (
    MechanismRef(
        mechanism_id="T-1",
        kind="trap",
        negative_control_ref="CG-NC1",  # bind to a frontier term that never appears -> reported INERT
        retirement_condition_ref=(
            "doc13 §4 T-1: retire when false-positive rate over a named observation set "
            "exceeds a declared bound; the unverified-completion question returns to Core alone"
        ),
    ),
    MechanismRef(
        mechanism_id="T-2",
        kind="trap",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "doc13 §4 T-2: retire when the terminal vocabulary itself becomes total (every "
            "non-completion ending is structurally distinguishable) and T-2 is redundant"
        ),
    ),
    MechanismRef(
        mechanism_id="T-3",
        kind="trap",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "doc13 §4 T-3: retire when the frontier's derivation is found non-monotone (it can "
            "grow for legitimate reasons); the threshold must be re-derived or T-3 removed"
        ),
    ),
    MechanismRef(
        mechanism_id="T-4",
        kind="trap",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "doc13 §4 T-4: retire when 'marked stale' is always immediately followed by a "
            "revision; the trap adds nothing over marking and is removed"
        ),
    ),
)


# ======================================================================================
# The ZR-ABI hypercalls. Names are read from the enum (see module docstring). ABI/0.4 = the
# six-member closed surface: open_run, authorize_action, view, settle_effect, propose_finish,
# lease. `record_event` was REMOVED in ABI/0.3 and must never reappear here.
# ======================================================================================

_HYPERCALLS: tuple[MechanismRef, ...] = tuple(
    MechanismRef(
        mechanism_id=hc.value,
        kind="hypercall",
        # The closed-surface control: a 7th hypercall would be an unknown operation on the wire.
        negative_control_ref="ABI-NC1",
        retirement_condition_ref=(
            f"R9-D11 register: retire {hc.value} when Core publishes the surface this call "
            f"bridges across the framed-stdio transport and the Runtime's parallel seam becomes "
            f"a generated stub (no transport exists yet)"
        ),
    )
    for hc in Hypercall
)


# ======================================================================================
# The scheduler heuristics — one MechanismRef per ordered decision branch in
# `Scheduler.decide()` (runtime/scheduler.py). The order below matches the order of checks in
# `decide()`; that order is itself the policy (safety blockers outrank ordinary work).
#
# These are not six "step kinds" (EXECUTE/OBSERVE/...) — those are *outcomes*, not heuristics.
# Each row below is the *rule* that chooses an outcome, and each is independently observable
# from the log (a SCHEDULER_CHOICE entry whose detail begins `step=<KIND> because ...`).
# ======================================================================================

_SCHEDULER_HEURISTICS: tuple[MechanismRef, ...] = (
    MechanismRef(
        mechanism_id="sch.budget_bound",
        kind="scheduler_heuristic",
        negative_control_ref="AP22",  # a bound surfaces as a typed outcome, never an exception
        retirement_condition_ref=(
            "retire when the turn budget is owned by Core across the ABI and the Runtime no "
            "longer needs a local bound (no Core budget hypercall exists yet)"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.churn_detection",
        kind="scheduler_heuristic",
        negative_control_ref="AP25",  # guards that never retire: churn detector must stay measurable
        retirement_condition_ref=(
            "R9-D11 entry 13: retire when the frontier itself carries a term whose state "
            "becomes UNRESOLVED on repetition"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.pending_human_block",
        kind="scheduler_heuristic",
        negative_control_ref="D2a",  # cancellation/human requirement is a typed outcome
        retirement_condition_ref=(
            "retire when PENDING_HUMAN_REQUIREMENT terms can never appear in a run (e.g. the "
            "human-requirement channel moves wholly to Core DECISION notifications)"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.observe_unsettled_work",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "retire when unsettled Runtime work cannot exist (effects settle synchronously with "
            "no observation gap)"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.repair_inadmissible_evidence",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "retire when evidence admissibility is enforced structurally at the boundary and "
            "INADMISSIBLE_EVIDENCE terms can never reach the frontier"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.repair_failed_gate",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "R9-D11 entry 25: retire when the Scheduler can distinguish failed from unavailable "
            "gates without this ordered rule"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.observe_unavailable_gate",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",  # an unavailable gate is a deficit, never a pass (Core I12)
        retirement_condition_ref=(
            "R9-D11 entry 24: retire when Core's projection distinguishes failed from "
            "unavailable at the needed granularity"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.delegate_eligibility",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",  # fires only on a caller-declared eligibility; unbound = inert
        retirement_condition_ref=(
            "R9-D11 entry 38: retire the one-active-child sequential limit when concurrent "
            "read-scoped children are implemented AND B11 is claimed"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.execute_oldest_obligation",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "retire when OPEN_OBLIGATION terms cannot appear (obligations are Core-sourced and "
            "always projected resolved)"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.execute_unproven_criterion",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",
        retirement_condition_ref=(
            "retire when criteria can never be unproven at scheduling time"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.observe_incomplete_view",
        kind="scheduler_heuristic",
        negative_control_ref="CG-NC1",  # an incomplete view must not be read as no deficits
        retirement_condition_ref=(
            "R9-D11 entry 11: retire when the view becomes non-optional at the transport and "
            "unavailable_projections can no longer occur"
        ),
    ),
    MechanismRef(
        mechanism_id="sch.propose_finish",
        kind="scheduler_heuristic",
        negative_control_ref="D1",  # PROPOSE_FINISH is the only completion path; a Runtime cannot self-declare DONE
        retirement_condition_ref=(
            "D1 is the one-completion-verb clause; its retirement condition is UNSATISFIABLE "
            "by design (R9-D11 entry 8: completion_claim() declares permanence)"
        ),
    ),
)


# ======================================================================================
# Verifier gates.
#
# TODO(organizer / future round): the Runtime source contains NO `RuleVerifier` class and no
# enumerated gate list. The two gate-shaped frontier terms (FAILED_GATE, UNAVAILABLE_GATE)
# are **Core-sourced** projections (`frontier.py`: TermSource.CORE), not Runtime-owned gates.
# Core's own gate set lives in project-0010-Veritas (out of this repository's write scope;
# `gate_discrimination.py` is referenced from doc15 §5). Until a Runtime-side gate list is
# enumerated from code, this row is a placeholder reference — NOT a registered mechanism — so
# the audit does not fabricate gates it cannot see.
# ======================================================================================
_GATES_NOT_YET_ENUMERATED: tuple[MechanismRef, ...] = ()  # see TODO above


# ======================================================================================
# R9.1 — Mechanism A (Disagreement Escrow) and Mechanism B (Provenance Seal).
#
# Filled by the Organizer after subagent-A and subagent-B returned. Negative controls and
# retirement conditions are cited from each mechanism's R9 design document:
#
#   * escrow_disagreement  — docs/r9/R9-DISAGREEMENT-ESCROW-DESIGN.md §5 (NC-E1/E2/E3), §6 (R-E)
#   * provenance_seal       — docs/r9/R9-PROVENANCE-SEAL-DESIGN.md §6 (PS-NC1/2/3), §7 (R-P)
# ======================================================================================

_R9_MECHANISMS: tuple[MechanismRef, ...] = (
    MechanismRef(
        mechanism_id="escrow_disagreement",
        kind="observation_channel",
        negative_control_ref="NC-E1/E2/E3",
        retirement_condition_ref="R-E",
    ),
    MechanismRef(
        mechanism_id="provenance_seal",
        kind="observation_stamp",
        negative_control_ref="PS-NC1/PS-NC2/PS-NC3",
        retirement_condition_ref="R-P",
    ),
)


#: The auditable set. Live mechanisms first; placeholders last (and skipped by the audit).
REGISTERED_MECHANISMS: tuple[MechanismRef, ...] = (
    *_TRAPS,
    *_HYPERCALLS,
    *_SCHEDULER_HEURISTICS,
    *_GATES_NOT_YET_ENUMERATED,
    *_R9_MECHANISMS,
)


def live_mechanisms() -> tuple[MechanismRef, ...]:
    """The mechanisms the audit actually measures — every non-placeholder entry.

    Splitting this from `REGISTERED_MECHANISMS` is what lets the Organizer keep both slots
    visible in the registry without the audit reporting on mechanisms that do not exist yet.
    """
    return tuple(m for m in REGISTERED_MECHANISMS if not m.placeholder)
