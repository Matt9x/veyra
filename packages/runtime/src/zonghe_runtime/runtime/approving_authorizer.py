"""DD3 — the approval-aware authorizer: the three keys meet Core's answer.

**Placement.** This wraps `ActionAuthorizer` — it does not replace the Broker's ask-Core step
with a local policy. The wrapper's whole job:

1. `deny`  → a typed `DENY` without asking Core. Core's profile may allow a capability; the
   operator's explicit `deny` for this exact request is the stricter answer, and the stricter
   answer wins. This is the one decision the wrapper makes, and it is an operator's, recorded —
   not a Runtime policy.
2. `allow-once`/`always` → pre-grant the **next** attempt of this exact body without waking
   Core. The grant is consumed (once for `allow-once`) in the same read.
3. otherwise → Core's own answer, relayed untouched.

**What is deliberately NOT here.** No capability evaluation, no effect-class reasoning, no cache:
those are Core's or the profile's. The wrapper cannot turn a Core DENY into an allow — a Core
refusal is returned even when an `always` is recorded, because an operator pre-grant is consent
for the *next attempt to be asked*, not an override of an authority that said no.

**The binding stays exact.** Whether the answer comes from the store or from Core, the returned
`binding_digest` is the asked attempt's own identity digest, so the Broker's start-site §11 check
binds the grant to the exact body — an approval for one write cannot start a different one.
"""

from __future__ import annotations

from dataclasses import dataclass

from .action import ActionAuthorization
from .approval_store import APPROVAL_ALLOW_ONCE, APPROVAL_ALWAYS, APPROVAL_DENY, ApprovalStore
from .authorizer import ActionAuthorizer, AuthorizationRequest


@dataclass(frozen=True)
class ApprovalAnswer:
    """What the wrapper decided and why, for the log. `asked_core` is the auditable fact."""

    decision: str
    asked_core: bool
    reason: str


class ApprovingAuthorizer:
    """The wrapped authorizer. Same `request_authorization` signature, one added store."""

    def __init__(self, *, wrapped: ActionAuthorizer, approvals: ApprovalStore) -> None:
        self.wrapped = wrapped
        self.approvals = approvals

    def request_authorization(
        self, request: AuthorizationRequest, *, authority_epoch: int
    ) -> ActionAuthorization:
        """Ask the store first, Core second. The store never overrides a Core refusal."""
        tool_id = request.tool_id
        # The "action" the three keys bind is the exact request body — the args digest, the same
        # identity the binding digest covers. A UI key recorded for one write does not bind a
        # different one.
        action = request.identity.args_digest
        recorded = self.approvals.consume(tool_id, action)

        if recorded == APPROVAL_DENY:
            # The operator's explicit refusal, recorded: a typed DENY without an ask.
            return ActionAuthorization(
                decision="DENY",
                decided_under_authority_epoch=authority_epoch,
                binding_digest=request.identity.body_digest(),
            )
        if recorded in (APPROVAL_ALLOW_ONCE, APPROVAL_ALWAYS):
            # The operator's pre-grant for this exact body. It IS the authorization for this
            # attempt — that is what "approve-then-run" means — and the start-site check still
            # binds it to the body.
            return ActionAuthorization(
                decision="ALLOW",
                decided_under_authority_epoch=authority_epoch,
                binding_digest=request.identity.body_digest(),
            )

        # Nothing recorded (or the recorded word is not one of the three): Core answers, as before.
        answer = self.wrapped.request_authorization(request, authority_epoch=authority_epoch)
        return answer
