"""Laya's advisory contract: a provenance-bound, NON-AUTHORITATIVE opinion.

WHAT THIS MODULE IS
-------------------
One type triple and one protocol. Laya observes a fully-validated `ActorDecision`
at Zonghe's pre-authority seam and emits an *opinion* about it -- a dispersion
scalar and a closed-vocabulary recommendation. Nothing here can influence a run.

WHY "uncertainty" AND NOT "confidence"
--------------------------------------
A positively-named scalar invites `if confidence >= T: accept`, and its natural
absent value (`1.0`) reads as "fully confident" -- i.e. it fails OPEN. A
dispersion-named scalar inverts that: absence is `None` ("not estimated"), which
cannot be mistaken for certainty, and the only safe future reading is
`if uncertainty <= T: investigate`.

THE FIELD HAS NO DEFAULT, EVER. `None` is a LEGAL, EXPLICIT value meaning "Laya
did not estimate". Nothing may manufacture a number to fill it.

WHY THIS MODULE IMPORTS ALMOST NOTHING (guards G-2/G-3)
-------------------------------------------------------
The import set is deliberately tiny: `enum`, `hashlib`, `json`, `re`,
`datetime`, `typing`, and `pydantic`. In particular this module must NOT
import `contracts`, `evidence_validity`, `verifier`, `tools`,
`settlement`, `recovery`, `state`, or `permission_profile`, so that influence
on an authoritative decision is not merely forbidden but *unexpressible*.
`tests/test_laya_advisory_contract.py` asserts that import set.

Because `contracts.StrictModel` is one of the forbidden imports, this module
declares an equivalent local base with the same `extra="forbid"` doctrine.

THE INVARIANT
-------------
```text
uncertainty == 1.0   means ONLY "Laya reports high dispersion".
                     It does NOT mean fresh, verified, true, safe, risky,
                     denied, or eligible for review.
```
No code path may read it as any of those. See
`outputs/LAYA-ZONGHE-IMPLEMENTATION-CONTRACT.md` for the frozen contract.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr, field_validator, model_validator

#: ADR-0041: Laya's digest carries its OWN domain prefix, so it can never collide
#: with one of the 16 existing `veritas.*` domains. This is a protocol constant,
#: not a brand string -- it must not be re-derived from any display name.
INPUT_FINGERPRINT_DOMAIN = b"veritas.laya-advisory.v1\x00"

#: How old an advisory may be before it is STALE. This governs DISPLAY and
#: MEASUREMENT only. It is NOT an evidence-freshness rule and must never be
#: imported by `evidence_validity` (guard G-4): an advisory is not proof.
ADVISORY_MAX_AGE_S = 300.0

#: The closed vocabulary of OPINIONS. Note what is absent: there is no `ALLOW`
#: and no `DENY`. An implementer cannot accidentally read a recommendation as a
#: runtime authorization, because the words for one do not exist here.
class LayaRecommendation(StrEnum):
    """What Laya thinks a human might want to do. Every member is an OPINION.

    Normative meaning: NONE. There is no runtime consumer of this value; it is
    for humans and offline analysis only.
    """

    NO_OPINION = "no_opinion"
    REVIEW_SUGGESTED = "review_suggested"
    REVIEW_UNNECESSARY = "review_unnecessary"
    ESCALATE_SUGGESTED = "escalate_suggested"
    # Deliberately echoes VerificationConclusion.MORE_EVIDENCE_REQUIRED under a
    # DIFFERENT name, so an accidental cross-use shows up in a diff rather than
    # being silently type-compatible.
    MORE_EVIDENCE_ADVISED = "more_evidence_advised"


class LayaAdvisoryStatus(StrEnum):
    """Why this advisory exists at all. Absence is explicit, never implied."""

    PRESENT = "present"
    ABSENT = "absent"  # provider unavailable / disabled
    MALFORMED = "malformed"  # output failed validation
    TIMEOUT = "timeout"
    STALE = "stale"  # fingerprint / version mismatch


class LayaAdvisory(BaseModel):
    """One non-authoritative probabilistic opinion. NEVER evidence, NEVER a verdict.

    `extra="forbid"`: a bag of free-form metadata is how a schema stops
    describing reality, so unknown fields are a validation error rather than a
    silent extension point.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictInt = Field(default=1, ge=1)
    advisory_id: StrictStr
    #: Injected by the RUNNER, never accepted from Laya (threat T4/T6).
    run_id: StrictStr
    task_id: StrictStr
    observed_at: StrictStr  # ISO-8601 UTC
    provider_id: StrictStr
    model_id: StrictStr
    model_version: StrictStr
    formula_version: StrictStr
    #: sha256 over the canonical input bundle. A JOIN KEY, not a warrant: it
    #: answers "same input?" and never "good input?".
    input_fingerprint: StrictStr
    #: [0,1] or None. HIGHER = MORE UNCERTAIN. No default value, ever.
    #:
    #: NOTE the shape: the FIELD is nullable but it is NOT optional. `None` is a
    #: legal VALUE meaning "not estimated"; an absent KEY means the producer sent
    #: a non-conforming record, which is MALFORMED rather than "no opinion". A
    #: missing field must never be silently normalised into the safe reading.
    uncertainty: StrictFloat | None
    recommendation: LayaRecommendation
    rationale: StrictStr | None = None
    advisory_status: LayaAdvisoryStatus

    @field_validator("uncertainty")
    @classmethod
    def _validate_uncertainty(cls, value: float | None) -> float | None:
        """Reject, never clamp. Refusing is the only non-flattering direction."""
        if value is None:
            return None
        # `True` is not `1.0`: a bool here is a type error, not a measurement.
        if isinstance(value, bool):
            raise ValueError("uncertainty must be a float or None, not a bool")
        if math.isnan(value) or math.isinf(value):
            raise ValueError("uncertainty must be finite")
        if not (0.0 <= value <= 1.0):
            raise ValueError("uncertainty must be within [0.0, 1.0]")
        return value

    @field_validator("rationale")
    @classmethod
    def _cap_rationale(cls, value: str | None) -> str | None:
        """Display text: length-capped, and NEVER a locator or an EvidenceRecord."""
        if value is None:
            return None
        return value[:RATIONALE_MAX_CHARS]

    @model_validator(mode="before")
    @classmethod
    def _uncertainty_key_must_be_present(cls, data: Any) -> Any:
        """A missing `uncertainty` key is MALFORMED; an explicit `null` is legal.

        Enforced ahead of field validation so the error names the real defect.
        Without this, an ordinary optional field would let a truncated payload
        read as "not estimated" -- a claim the producer never made.
        """
        if isinstance(data, dict) and "uncertainty" not in data:
            raise ValueError(
                "uncertainty key is required; send an explicit null for 'not estimated'"
            )
        return data

    @model_validator(mode="after")
    def _status_and_payload_agree(self) -> "LayaAdvisory":
        """A discarded opinion must not be readable from its own record.

        `uncertainty is None` means "not estimated" and is legal. But a
        non-PRESENT status carrying a NUMBER would mean "this opinion was
        discarded" and "here is the number" at the same time -- so it is
        rejected outright rather than left for a reader to interpret.
        """
        if self.advisory_status != LayaAdvisoryStatus.PRESENT and self.uncertainty is not None:
            raise ValueError(
                "advisory_status="
                f"{self.advisory_status.value!r} must not carry an uncertainty value: "
                "a discarded opinion must not be readable from its own record"
            )
        return self

    def is_usable(self) -> bool:
        """True iff this record carries an opinion that measurement may consume.

        A non-PRESENT status carrying a number is incoherent and is rejected at
        construction; this predicate is the read-side half of the same rule.
        """
        return self.advisory_status == LayaAdvisoryStatus.PRESENT


#: Rationale is human-facing prose. Capping it keeps a runaway provider from
#: turning `metrics` into an unbounded payload.
RATIONALE_MAX_CHARS = 2000

_ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def utc_now_iso() -> str:
    """Timestamps are UTC ISO-8601 with a `Z` suffix, so an advisory's age is
    computable without knowing the producer's timezone."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_input_fingerprint(bundle: dict[str, Any]) -> str:
    """sha256 over a canonical JSON encoding of the input bundle.

    Canonicalisation is `sort_keys` + tight separators, matching the repository's
    existing digest discipline, so two callers that built the same bundle in
    different key orders agree on the digest.

    This is IDENTITY binding only. It proves which input Laya saw; it never
    proves the input was valid, sufficient, or fresh in the evidence sense.
    """
    encoded = json.dumps(bundle, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(INPUT_FINGERPRINT_DOMAIN + encoded).hexdigest()


def is_stale(observed_at: str, *, now: datetime | None = None) -> bool:
    """Whether an advisory is older than `ADVISORY_MAX_AGE_S`.

    Display/measurement only. An unparseable timestamp is STALE, not "fresh
    because we could not tell" -- the fail-closed direction.
    """
    if not _ISO_UTC.match(observed_at or ""):
        return True
    try:
        parsed = datetime.strptime(observed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        except ValueError:
            return True
    reference = now or datetime.now(timezone.utc)
    return (reference - parsed).total_seconds() > ADVISORY_MAX_AGE_S


@runtime_checkable
class LayaAdvisor(Protocol):
    """The injection seam.

    An advisor receives a read-only canonical bundle and returns an
    `LayaAdvisory` or raises. It is handed NO `ToolRuntime`, NO `RunState`, and
    NO credentials, so "cannot intercept the decision" is a property of its
    signature rather than a rule someone has to remember.
    """

    def advise(self, bundle: dict[str, Any]) -> LayaAdvisory:
        """Return an opinion about the bundle. Raising is always non-fatal."""
        ...


def build_bundle(
    *,
    run_id: str,
    task_id: str,
    decision_kind: str,
    tool: str | None,
    args: dict[str, Any] | None,
    rationale: str | None,
    model_requests: int,
    tool_calls: int,
    phase: str,
) -> dict[str, Any]:
    """Assemble the canonical input bundle Laya is allowed to see.

    Deliberately NOT included: the raw prompt, credentials, the workspace's
    contents, or any handle to the runtime. Laya gets the validated decision and
    run counters -- enough to form a completion-risk opinion, not enough to act.
    """
    return {
        "run_id": run_id,
        "task_id": task_id,
        "decision_kind": decision_kind,
        "tool": tool,
        "args": args or {},
        "rationale": rationale or "",
        "model_requests": model_requests,
        "tool_calls": tool_calls,
        "phase": phase,
    }
