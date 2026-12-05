"""Canonical reason-code catalog for Veritas SkillForge.

Every authoritative decision (safety, validation contract, promotion evaluation,
promotion commitment, selection, supersession, status transitions) carries reason
codes drawn from this single catalog. Free-form strings are never authoritative.

The parameterized safety form ``SAFETY_REJECT_<RULE_ID>`` (e.g. ``SAFETY_REJECT_R1``)
is produced exclusively by :func:`safety_reject_code`.
"""
from __future__ import annotations

import enum
import re

_SAFETY_REJECT_RE = re.compile(r"^SAFETY_REJECT_R(?:[1-9]|1[0-9])$")


class ReasonCode(str, enum.Enum):
    """Frozen catalog — see PROMOTION-CONTRACT.md §7. Never alias synonyms."""

    CANDIDATE_ONLY = "CANDIDATE_ONLY"
    INSUFFICIENT_INDEPENDENT_VALIDATION = "INSUFFICIENT_INDEPENDENT_VALIDATION"
    SCOPE_EVIDENCE_MISSING = "SCOPE_EVIDENCE_MISSING"
    SCOPE_TOO_BROAD = "SCOPE_TOO_BROAD"
    COUNTEREXAMPLE_FAILED = "COUNTEREXAMPLE_FAILED"
    COUNTEREXAMPLE_PASS = "COUNTEREXAMPLE_PASS"
    NEGATIVE_TRANSFER = "NEGATIVE_TRANSFER"
    PRECONDITION_UNMET = "PRECONDITION_UNMET"
    TRIGGER_NOT_MATCHED = "TRIGGER_NOT_MATCHED"
    TRIGGER_MATCHED = "TRIGGER_MATCHED"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    AMBIGUOUS_SKILL_SET = "AMBIGUOUS_SKILL_SET"
    MORE_SPECIFIC_SKILL_SELECTED = "MORE_SPECIFIC_SKILL_SELECTED"
    AUTHORITY_ESCALATION_ATTEMPT = "AUTHORITY_ESCALATION_ATTEMPT"
    COMMIT_UNAUTHORIZED = "COMMIT_UNAUTHORIZED"
    STALE_DECISION = "STALE_DECISION"
    EVIDENCE_OUTSIDE_ASSIGNMENT = "EVIDENCE_OUTSIDE_ASSIGNMENT"
    SUPERSEDED = "SUPERSEDED"
    SUPERSESSION_ILLEGAL = "SUPERSESSION_ILLEGAL"
    REGRESSION_DETECTED = "REGRESSION_DETECTED"
    HASH_MISMATCH = "HASH_MISMATCH"
    VALIDATION_NOT_INDEPENDENT = "VALIDATION_NOT_INDEPENDENT"
    USER_WORK_DAMAGE_DETECTED = "USER_WORK_DAMAGE_DETECTED"
    DISABLED = "DISABLED"
    VALIDATION_PASS = "VALIDATION_PASS"
    VALIDATION_FAIL = "VALIDATION_FAIL"
    PROMOTION_PASS = "PROMOTION_PASS"
    PROMOTION_FAIL = "PROMOTION_FAIL"

    @classmethod
    def codes(cls) -> frozenset[str]:
        return frozenset(member.value for member in cls)


def safety_reject_code(rule_id: str) -> str:
    """Return the canonical parameterized code for a safety rule rejection."""
    code = f"SAFETY_REJECT_{rule_id}"
    if not _SAFETY_REJECT_RE.match(code):
        raise ValueError(f"malformed safety rule id: {rule_id!r}")
    return code


def is_catalog_code(code: str) -> bool:
    """True iff ``code`` is an authoritative reason code (catalog or SAFETY_REJECT form)."""
    return code in ReasonCode.codes() or bool(_SAFETY_REJECT_RE.match(code))


def check_codes(codes) -> tuple[str, ...]:
    """Validate a sequence of reason codes against the catalog; return as tuple."""
    out: list[str] = []
    for code in codes:
        if not is_catalog_code(code):
            raise ValueError(f"non-catalog reason code: {code!r}")
        out.append(code)
    return tuple(out)
