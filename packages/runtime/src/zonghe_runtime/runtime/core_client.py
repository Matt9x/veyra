"""The Core client seam — the *only* way the loop reaches Core.

This module defines the protocol the loop depends on. It is what makes the Core-seam isolation
possible: the loop knows `CoreClient`, and the test double happens to satisfy it, but nothing in
production names the double.

**Why a protocol rather than direct construction.** Per `R0.5-ABI-3` and the owner's §17:
if implementation seems to need a new Core API, the first question is *can the fixture and the
pinned schema express this?* If yes, continue without Core. This seam is what makes that
question answerable — the fixture plugs in here, and Core plugs in here later, and the loop
cannot tell the difference.

The methods mirror the signed hypercalls the Runtime consumes. They are deliberately **not** generic:
each takes a typed request and returns a typed result, so no `dict[str, Any]` can pass.

**R9 C2-R0 removed `record_event` from this seam.** Under `ZR-ABI/0.2` it was the sixth method, and it
was the only one on the whole protocol that could *write* Core durable history from a Guest frame: it
took a Core `EventKind` name and appended the validated row. Measured at Core `173ae87`, a forged
`CRITERION_ACCEPTED` permanently wedged `derive_effective_authority` for the entire task. There is now
no method here that names a Core event kind, and none that appends a Core event — see
`ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING`.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    AuthorizeActionResult,
    FinishDecision,
    LeaseRequest,
    LeaseResult,
    OpenRunRequest,
    OpenRunResult,
    ProposeFinishRequest,
    SettleEffectRequest,
    SettleEffectResult,
    TaskAuthorityResult,
    ViewRequest,
    ViewResult,
)


@runtime_checkable
class CoreClient(Protocol):
    """The Runtime's view of Core. Six methods: five signed hypercalls plus R5's `task_authority`.

    Every method takes `authority_epoch` explicitly rather than reading it from a stored
    attribute. That is deliberate: an epoch cached on the client is an epoch that can go stale
    silently, and the whole point of putting the epoch in the envelope is to make staleness a
    decision rather than an oversight.

    **What is absent is the design.** There is no `set_verification_status`, no `mark_done`,
    no `admit_evidence`, no `grant_permission` — and, since R9 C2-R0, no `record_event`. A client
    cannot be written against this protocol that acquires authority, because the protocol has no
    method to acquire it with; it also cannot be written one that writes Core's durable history,
    because there is no method that carries an event.

    **`authorize_action` is the R2 addition, and it is the one that could have violated that
    rule.** It is worth stating why it does not: the method *asks* a question and *receives* an
    answer. It does not set permission, does not cache it, and returns a value Core produced with
    the epoch and binding Core chose. The Runtime's only power over it is to decline to ask and
    to refuse to use the answer — both of which are the *weak* direction. A method that could
    *grant* would be a different thing, and no such method exists.

    **R5's `task_authority` is the same shape.** It asks what the task *means* (§5/§78). It exists so
    that a restart re-acquires Z1 from canonical authority rather than from a persisted Runtime
    snapshot, and it is the only method that can produce a `TaskAuthorityProjection` — whose `origin`
    is a fixed literal, so the caller cannot manufacture a Core-origin claim.

    **`lease` asks to be the single Runtime writer** (§37). The ABI declared it in R1 with the comment
    *"Declared, deliberately not implemented. R5 owns the lease"*; R5 implements it. It is an answer,
    not a grant: `LeaseResult` says whether this process may write, carries an expiry, and has no field
    that could be read as permission to act, completion authority or a verdict (§38).
    """

    def open_run(self, req: OpenRunRequest) -> OpenRunResult: ...

    def view(self, req: ViewRequest, *, authority_epoch: int) -> ViewResult: ...

    def propose_finish(
        self, req: ProposeFinishRequest, *, authority_epoch: int
    ) -> FinishDecision | ABIRefusal: ...

    def authorize_action(
        self, req: AuthorizeActionRequest, *, authority_epoch: int
    ) -> AuthorizeActionResult | ABIRefusal: ...

    def settle_effect(
        self, req: SettleEffectRequest, *, authority_epoch: int
    ) -> SettleEffectResult | ABIRefusal: ...

    def task_authority(self, *, authority_epoch: int) -> TaskAuthorityResult: ...

    def lease(self, req: LeaseRequest, *, authority_epoch: int) -> LeaseResult | ABIRefusal: ...


@runtime_checkable
class AuthorityEpochSource(Protocol):
    """Where the current authority revision comes from.

    Split from `CoreClient` because the epoch is *read*, and reading it must be possible
    without the ability to do anything else. A component that only needs to know "has the
    authority revision moved?" should not hold a full client.
    """

    def current_epoch(self) -> int: ...
