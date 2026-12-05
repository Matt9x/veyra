"""ZR-ABI — the pinned Runtime/Core boundary.

This package implements the **minimum contract slice** each round requires, per the owner's
ruling of 2026-09-23 and `12-ZR-ABI.md`:

    "ZR-ABI is the architectural boundary. R1 only implements the minimum test-side
     contract slice necessary for B1 and B5. Do NOT create all six production hypercalls
     merely because the schema exists. A schema may declare future fields/messages.
     Production Runtime implementation may only consume what R1 requires."

**The surface is `ZR-ABI/0.3`, and it is five hypercalls.** R9 C2-R0 removed `record_event`, the
ABI/0.2 sixth: it admitted a Guest frame naming any Core `EventKind` with no allow-list anywhere, and
the Runtime's own semantic-admission table (`docs/r9/R9-C2R0-SEMANTIC-ADMISSION-TABLE.md`) found zero
surviving Guest-originated Core-durable fact classes for it to carry. See
`Hypercall` and `HISTORICAL_HYPERCALLS_0_2` in `hypercalls.py`.

Authority separation is structural, not documentary. See `authority.py` for the rule and
`tests/contract/` for the controls that enforce it.
"""

from .envelope import (
    ABI_VERSION,
    CONTRACT_SCHEMA,
    CORE_ONLY_CLASSES,
    RUNTIME_ORIGIN_CLASSES,
    MessageClass,
    ABIEnvelope,
    ABIError,
    ABIRefusalReason,
    ABIRefusal,
    check_authority_epoch,
    check_versions,
    refuse_class_origin,
)
from .hypercalls import (
    Hypercall,
    HISTORICAL_HYPERCALLS_0_2,
    RuntimeEventKind,
    IMPLEMENTED_HYPERCALLS,
    DEFERRED_HYPERCALLS,
    R1_IMPLEMENTED_HYPERCALLS,
    R1_DEFERRED_HYPERCALLS,
    OpenRunRequest,
    OpenRunResult,
    AuthorizeActionRequest,
    AuthorizationOutcome,
    AuthorizeActionResult,
    SettleEffectRequest,
    SettleEffectResult,
    ViewRequest,
    ViewName,
    ViewResult,
    ProposeFinishRequest,
    FinishVerdict,
    FinishDecision,
    LeaseOp,
    LeaseRequest,
    LeaseResult,
    # R9 mechanisms A & B — declared-only wire shapes (not wired into the closed enum
    # surface; see the block at the end of hypercalls.py for why).
    ProvenanceSealWire,
    PublishDisagreementRequest,
    PublishDisagreementResult,
)
from .authority import (
    AuthorityProjection,
    AuthorityUnavailable,
    CoreFactView,
    CompletionAuthority,
    EvidenceRef,
    ObservationMaterial,
    ForbiddenAuthorityField,
    TaskAuthorityProjection,
    TaskAuthorityResult,
    TaskCriterion,
    assert_not_authority_bearing,
)

__all__ = [
    "ABI_VERSION",
    "CONTRACT_SCHEMA",
    "CORE_ONLY_CLASSES",
    "RUNTIME_ORIGIN_CLASSES",
    "MessageClass",
    "ABIEnvelope",
    "ABIError",
    "ABIRefusalReason",
    "ABIRefusal",
    "check_authority_epoch",
    "check_versions",
    "refuse_class_origin",
    "Hypercall",
    "HISTORICAL_HYPERCALLS_0_2",
    "RuntimeEventKind",
    "IMPLEMENTED_HYPERCALLS",
    "DEFERRED_HYPERCALLS",
    "R1_IMPLEMENTED_HYPERCALLS",
    "R1_DEFERRED_HYPERCALLS",
    "OpenRunRequest",
    "OpenRunResult",
    "AuthorizeActionRequest",
    "AuthorizationOutcome",
    "AuthorizeActionResult",
    "ViewRequest",
    "ViewName",
    "ViewResult",
    "ProposeFinishRequest",
    "FinishVerdict",
    "FinishDecision",
    "LeaseOp",
    "LeaseRequest",
    "LeaseResult",
    "ProvenanceSealWire",
    "PublishDisagreementRequest",
    "PublishDisagreementResult",
    "AuthorityProjection",
    "CoreFactView",
    "CompletionAuthority",
    "AuthorityUnavailable",
    "TaskCriterion",
    "TaskAuthorityResult",
    "TaskAuthorityProjection",
    "EvidenceRef",
    "ObservationMaterial",
    "ForbiddenAuthorityField",
    "assert_not_authority_bearing",
]
