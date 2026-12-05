"""Veritas SkillForge — evidence-gated skill governance engine.

AGENT MAY PROPOSE. AGENT MAY REQUEST EVALUATION. AGENT MAY NOT PROMOTE.
SKILL_HAS_NO_AUTHORITY_OVER_TRUTH_OR_PERMISSION.
"""
from __future__ import annotations

__version__ = "0.1.0"

from .contracts import (  # noqa: F401
    Actor,
    ActorRole,
    CandidateSpec,
    CheckResult,
    ConditionKind,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    ScopeLevel,
    EvidenceTier,
    ValidationPolicy,
    Verdict,
)
from .explain import ReasonCode, is_catalog_code, safety_reject_code  # noqa: F401
