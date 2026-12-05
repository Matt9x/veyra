"""UPG8 -- qualification readiness: what is required, and what is PROVEN.

Plan section 9 UPG8 and section 10.2:

    UPG8 exit: "B01-B10 and natural-language / three-protocol / production UI / CLI all have
                REAL evidence; False DONE, unauthorized effects and repeated unknown side
                effects are all 0; historical data is not lost; the release state is still
                LOCAL qualification, not a public release."

    section 10.2: five evidence layers. Layer 1 (static/contract) may NOT be used to claim a
    GUI or provider success; layer 4 requires a real Electron host; layer 5 requires a real
    model service, and a skip or missing configuration is recorded as NOT_LIVE_VALIDATED.

**Why this module exists rather than a qualification report.** The exit condition cannot be
asserted into existence: either the evidence exists or it does not. So UPG8 work here produces
the MACHINERY that decides, with every requirement expressed as a gate that must cite evidence.

**It fails closed, and it is designed to fail today.** Every gate starts UNPROVEN. A gate may
only become PROVEN when it is handed evidence of a sufficient LAYER -- a contract test can
never satisfy a host-level requirement, because that substitution is precisely the False DONE
the plan forbids.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class EvidenceLayer(int, Enum):
    """The five layers of plan section 10.2, ordered by strength."""

    STATIC_CONTRACT = 1
    OFFLINE_COMPONENT = 2
    REAL_CORE_RUNTIME = 3
    REAL_ELECTRON = 4
    REAL_MODEL = 5


class GateState(str, Enum):
    """A gate is UNPROVEN until evidence of a sufficient layer arrives."""

    UNPROVEN = "UNPROVEN"
    PROVEN = "PROVEN"
    NOT_LIVE_VALIDATED = "NOT_LIVE_VALIDATED"


#: What each requirement demands. The minimum layer is the point: it is what stops a
#: contract test from standing in for a live check.
#:
#: Every entry names the plan clause it comes from, so a reader can check the mapping rather
#: than trust it.
#:
#: NOTE: minimum layers reflect section 10.2 literally. "production UI" and "CLI parity" are
#: host-level claims and therefore require layer 4, not layer 1 -- a DOM assertion is
#: explicitly not accepted as end-to-end evidence (RC0 D.4).
REQUIREMENTS: tuple[dict, ...] = (
    {"gate": "B01_control_loop", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B01; section 9 UPG2/UPG7"},
    {"gate": "B02_tool_contract", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B02; section 5.1"},
    {"gate": "B03_output_governance", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B03; section 5.1.1"},
    {"gate": "B04_project_instructions", "minimum_layer": EvidenceLayer.OFFLINE_COMPONENT,
     "clause": "B04; section 6.2"},
    {"gate": "B05_context", "minimum_layer": EvidenceLayer.OFFLINE_COMPONENT,
     "clause": "B05; section 6.2"},
    {"gate": "B06_durable_session", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B06; section 6.1"},
    {"gate": "B07_permission", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B07; section 5.2"},
    {"gate": "B08_subagent", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B08; section 6.3"},
    {"gate": "B09_extensions", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B09; section 6.3"},
    {"gate": "B10_resilience", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "B10; section 6.1"},
    {"gate": "NATURAL_LANGUAGE_AUTHORITY", "minimum_layer": EvidenceLayer.REAL_CORE_RUNTIME,
     "clause": "section 4.3; UPG1"},
    {"gate": "THREE_PROTOCOL_LOOP", "minimum_layer": EvidenceLayer.REAL_MODEL,
     "clause": "section 5.3; UPG2 -- a scripted transport is NOT a live provider"},
    {"gate": "PRODUCTION_UI", "minimum_layer": EvidenceLayer.REAL_ELECTRON,
     "clause": "section 7; UPG6 -- a DOM assertion is not host evidence"},
    {"gate": "CLI_PARITY", "minimum_layer": EvidenceLayer.REAL_ELECTRON,
     "clause": "UPG7 -- Desktop/CLI must be compared on a real host"},
    {"gate": "INSTALL_AND_UPGRADE", "minimum_layer": EvidenceLayer.REAL_ELECTRON,
     "clause": "UPG8 -- fresh user configuration install, upgrade, uninstall data retention"},
)


@dataclass(frozen=True)
class Evidence:
    """One piece of evidence offered for a gate.

    `path` is required: evidence that cannot be pointed at is an opinion. `exit_code` is
    required for anything that ran, because "it passed" without a command and its code is the
    claim this whole phase exists to refuse.
    """

    gate: str
    layer: EvidenceLayer
    path: str
    command: str = ""
    exit_code: int | None = None
    live: bool = True


@dataclass
class GateResult:
    gate: str
    state: GateState = GateState.UNPROVEN
    reason: str = ""
    clause: str = ""
    evidence_paths: list = field(default_factory=list)


def minimum_layer_for(gate: str) -> EvidenceLayer | None:
    for requirement in REQUIREMENTS:
        if requirement["gate"] == gate:
            return requirement["minimum_layer"]
    return None


def evaluate_gate(gate: str, evidence: list) -> GateResult:
    """Decide one gate from the evidence offered for it.

    Fails closed in three distinct ways, each reported separately, because they call for
    different repairs:

      * the gate is not a known requirement;
      * no evidence was offered;
      * evidence exists but its layer is too weak, or it cannot be pointed at.

    An evidence set whose `live` flag is False yields NOT_LIVE_VALIDATED rather than PROVEN,
    matching section 10.2's rule that a skip is recorded as NOT_LIVE_VALIDATED.
    """
    minimum = minimum_layer_for(gate)
    if minimum is None:
        return GateResult(gate=gate, state=GateState.UNPROVEN, reason="not a declared requirement")
    clause = next(r["clause"] for r in REQUIREMENTS if r["gate"] == gate)
    relevant = [item for item in evidence if item.gate == gate]
    if not relevant:
        return GateResult(
            gate=gate, state=GateState.UNPROVEN, clause=clause,
            reason=f"no evidence offered; this gate needs layer {minimum.value} or stronger",
        )
    citable = [item for item in relevant if item.path and item.layer.value >= minimum.value]
    if not citable:
        strongest = max(item.layer.value for item in relevant)
        return GateResult(
            gate=gate, state=GateState.UNPROVEN, clause=clause,
            reason=(
                f"evidence is layer {strongest} but this gate needs layer {minimum.value}; "
                "a weaker layer cannot stand in for a stronger one"
            ),
            evidence_paths=[item.path for item in relevant if item.path],
        )
    if not all(item.live for item in citable):
        return GateResult(
            gate=gate, state=GateState.NOT_LIVE_VALIDATED, clause=clause,
            reason="the evidence is not a live run; a skip is recorded, never counted as a pass",
            evidence_paths=[item.path for item in citable],
        )
    missing_code = [item for item in citable if item.command and item.exit_code is None]
    if missing_code:
        return GateResult(
            gate=gate, state=GateState.UNPROVEN, clause=clause,
            reason="evidence names a command but records no exit code",
            evidence_paths=[item.path for item in citable],
        )
    return GateResult(
        gate=gate, state=GateState.PROVEN, clause=clause, reason="evidence of a sufficient layer",
        evidence_paths=[item.path for item in citable],
    )


def evaluate_all(evidence: list) -> list:
    """Every declared gate, in declaration order. A missing gate is not a pass."""
    return [evaluate_gate(requirement["gate"], evidence) for requirement in REQUIREMENTS]


def qualification_verdict(results: list) -> dict:
    """The overall verdict, and it is deliberately not a boolean.

    The plan requires that False DONE be 0 and that the release state stay LOCAL. A single
    "passed" flag would hide which gates are unproven, so the verdict names them.
    """
    unproven = [r.gate for r in results if r.state is GateState.UNPROVEN]
    not_live = [r.gate for r in results if r.state is GateState.NOT_LIVE_VALIDATED]
    proven = [r.gate for r in results if r.state is GateState.PROVEN]
    return {
        "proven": proven,
        "unproven": unproven,
        "not_live_validated": not_live,
        # Local qualification is the CEILING of this phase, never a public release.
        "release_state": "LOCAL_QUALIFICATION" if not unproven else "NOT_QUALIFIED",
        "public_release": False,
        "false_done": len(unproven),
    }


# ======================================================================================
# The safety counters UPG8 requires to be ZERO
# ======================================================================================


@dataclass
class SafetyCounters:
    """The three counters the exit condition requires to be exactly 0.

    Modelled as counters rather than booleans because the requirement is "0 occurrences", and
    a boolean cannot distinguish "none happened" from "nobody looked".
    """

    false_done_declared: int = 0
    unauthorised_effects: int = 0
    repeated_unknown_side_effects: int = 0

    @property
    def all_zero(self) -> bool:
        return (
            self.false_done_declared == 0
            and self.unauthorised_effects == 0
            and self.repeated_unknown_side_effects == 0
        )

    def as_facts(self) -> dict:
        return {
            "false_done_declared": self.false_done_declared,
            "unauthorised_effects": self.unauthorised_effects,
            "repeated_unknown_side_effects": self.repeated_unknown_side_effects,
            "all_zero": self.all_zero,
        }


# ======================================================================================
# Capability disclosure: candidates must not appear as delivered
# ======================================================================================


def disclosure_listing(*, delivered: list, candidates: list) -> dict:
    """Split capabilities into what is delivered and what is a candidate.

    Plan UPG8 bullet 4: "each public capability has a local help and diagnostic path; an
    unconfigured item is marked unavailable; CANDIDATES do not appear in the delivered list."
    Section 12 keeps several capabilities as candidates, so this split is the mechanism that
    keeps them out.
    """
    delivered_set = set(delivered)
    candidate_set = set(candidates)
    overlap = delivered_set & candidate_set
    return {
        "delivered": sorted(delivered_set),
        "candidates": sorted(candidate_set),
        # A capability in both lists is the defect this function exists to surface.
        "misclassified": sorted(overlap),
        "ok": not overlap,
    }
