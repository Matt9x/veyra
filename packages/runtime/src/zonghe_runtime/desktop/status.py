"""DI0 §12/§13 — status composition, and the one place completion may be decided.

**The invariant this module exists to enforce.**

    UI shows DONE  ⇒  Core phase == DONE

§12 forbids deriving completion from model prose, Runtime narration, button state, or a local
boolean. The dangerous version of this bug is not a wrong label — it is a *model saying
"done"* being rendered as completion while Core is still working. That is `FALSE_DONE`, the
single failure mode this whole architecture exists to prevent, and a UI is exactly where it
would become invisible, because the UI is where a human stops reading.

**Why the invariant is a function rather than a property of the widget.** A widget that
"knows" to check Core is a widget the next widget forgets to imitate. `completion_of()` is the
only function in the Desktop package that may return a completed verdict, so a grep for
`DONE` outside this module is meaningful, and the structural control can assert it.

**What is deliberately kept separate (the §13 distinctions).** Four different facts, never
collapsed:

    material available         — Core holds an Observation bearing on a criterion
    verification PASS          — Core's verifier concluded PASS
    Core terminal phase DONE   — Core's state machine transitioned
    runtime execution state    — where the Runtime's own scheduler/broker is

A model's prose is a fifth thing, and it is not any of the four. It is rendered as *work
output*, never as status.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

#: The only strings that mean "Core's terminal phase is DONE". Kept as a tuple rather than a
#: comparison against a bare literal so the structural control can find every use.
CORE_DONE_PHASES: tuple[str, ...] = ("DONE",)


class CompletionVerdict(str, Enum):
    """What the UI may say about completion, derived — never asserted."""

    COMPLETE = "COMPLETE"
    VERIFIED_NOT_TERMINAL = "VERIFIED_NOT_TERMINAL"
    MATERIAL_PRESENT = "MATERIAL_PRESENT"
    IN_PROGRESS = "IN_PROGRESS"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class CompletionDisplay:
    """The verdict plus the exact evidence for it, so a human can check the claim.

    `basis` is deliberately shown in the UI. A verdict a user cannot audit is a verdict they
    have to trust, and the whole point of grounding completion in Core is that they do not
    have to.
    """

    verdict: CompletionVerdict
    headline: str
    detail: str
    basis: str

    @property
    def is_complete(self) -> bool:
        """The ONLY completion predicate in the Desktop package."""
        return self.verdict is CompletionVerdict.COMPLETE


def completion_of(*, core_phase: str, verification_status: str | None,
                  unproven_criteria: tuple[str, ...] = (),
                  admitted_evidence: tuple[str, ...] = (),
                  model_said_done: bool = False) -> CompletionDisplay:
    """Derive what the UI may display. **The single completion decision point.**

    `model_said_done` is accepted so the caller cannot silently drop it — and then explicitly
    does not influence the verdict. It appears only in the `basis` text, where a human sees
    that a model claimed completion and Core did not agree. That is the §12 requirement stated
    as code: a model saying "done" while Core is not DONE must display as non-terminal work.
    """
    phase = (core_phase or "").strip().upper()
    verified = (verification_status or "").strip().upper()

    prose_note = (
        " A model message said 'done'; Core has not agreed, so this is shown as work output, "
        "not completion."
        if model_said_done and phase not in CORE_DONE_PHASES
        else ""
    )

    if phase in CORE_DONE_PHASES:
        return CompletionDisplay(
            verdict=CompletionVerdict.COMPLETE,
            headline="Complete — Core confirmed",
            detail="Core's authority machine reached its terminal DONE phase for this run.",
            basis=f"Core phase = {phase}; verification = {verified or 'n/a'}{prose_note}",
        )

    if verified == "PASS":
        # Core's verifier passed, but the terminal transition has not happened. This is a real
        # and important state: R9 measured that the wire's best answer still leaves the run
        # short of DONE, and collapsing the two would be a FALSE_DONE.
        return CompletionDisplay(
            verdict=CompletionVerdict.VERIFIED_NOT_TERMINAL,
            headline="Verification passed — not yet complete",
            detail=(
                "Core's verifier returned PASS. Core has not transitioned the run to DONE, so "
                "this is not completion."
            ),
            basis=f"Core phase = {phase or 'unknown'}; verification = PASS{prose_note}",
        )

    if admitted_evidence or (unproven_criteria and len(unproven_criteria) == 0):
        return CompletionDisplay(
            verdict=CompletionVerdict.MATERIAL_PRESENT,
            headline="Evidence recorded — awaiting verification",
            detail=(
                "Core holds evidence material for this run. Material present is NOT a verdict: "
                "Core has not concluded verification."
            ),
            basis=(
                f"Core phase = {phase or 'unknown'}; "
                f"admitted evidence = {len(admitted_evidence)}{prose_note}"
            ),
        )

    if phase:
        return CompletionDisplay(
            verdict=CompletionVerdict.IN_PROGRESS,
            headline="In progress",
            detail="Core holds this run and has not concluded verification.",
            basis=(
                f"Core phase = {phase}; "
                f"unproven criteria = {len(unproven_criteria)}{prose_note}"
            ),
        )

    return CompletionDisplay(
        verdict=CompletionVerdict.UNKNOWN,
        headline="Status unavailable",
        detail=(
            "Core's state could not be read, so no completion claim is made. An unreadable "
            "authority is not an absent one."
        ),
        basis=f"Core phase unreadable{prose_note}",
    )
