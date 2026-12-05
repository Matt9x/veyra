"""R2 — the ActionAuthorizer: the producer of typed, Core-origin authorizations.

The R2.2 red control (`test_r22_red_there_is_no_producer_of_a_core_origin_authorization`) proved
this module's absence at `d650670`: R2.1 defined `ActionAuthorization` but nothing constructed one
from a Core reply, so the binding was only reachable by hand.

The owner's §10:

    "The Runtime asks: May this exact action attempt execute? Core / the test double replies:
     ALLOW | DENY | ASK / HUMAN_REQUIRED ... Do not let Runtime compute permission locally."

The owner's §11:

    "Authorization must be bound to the exact action. At minimum attack: different args, different
     action, different tool, different authority epoch, replay of old approval, same action id with
     changed body. A valid authorization for tool X(args A) must not authorise tool X(args B) or
     tool Y(args A)."

The owner's §28:

    "Attack: authorize under epoch N, authority moves to N+1, then execute. Expected: execution must
     not begin under stale authorization. Where the final recheck belongs: Broker? Core?
     authorization receipt validation? Decide with the existing Core model. Do not invent a second
     authority cache."

---

## §28's question, answered: the recheck belongs at the **start site**, not in a cache

§28 asks where the final recheck goes and warns against a second authority cache. The answer falls
out of the existing Core model rather than from preference:

- **Not in Core.** Core already refuses a stale-epoch envelope (`ABIRefusalReason.AUTHORITY_STALE`,
  pre-parse — `12-ZR-ABI.md` §3.1). But Core's answer at authorization time is a statement about
  *the epoch it was asked under*. Between that answer and dispatch, authority can move — and Core
  is not in that window. Asking again would be a second round trip with the same gap.
- **Not in a cache.** A cached "current epoch" is the thing §28 forbids, and it can be stale in
  exactly the way it is meant to detect.
- **At the start site.** `ActionAttempt.begin(current_epoch=...)` re-validates the receipt against
  the epoch **read from the same Core that will be used for the attempt**, immediately before the
  transition to `STARTED`. There is no stored epoch: the value is passed in, so there is nothing to
  go stale between reads.

So the recheck is a *validation of a receipt*, and this module's job is to produce a receipt shaped
so that validation can be exact. It does not cache, and it holds no authority.

## Why the authorizer is separate from the attempt

An `ActionAttempt` is a lifecycle record; the authorizer is a translation from the ABI to it. Keeping
them apart means the translation has one implementation and one place to audit, and it means a test
can assert the translation's *policy* (what a `REQUIRE_HUMAN` becomes) without running a loop.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    AuthorizationOutcome,
)
from .action import ActionAuthorization, ActionIdentity
from .core_client import CoreClient


@dataclass(frozen=True)
class AuthorizationRequest:
    """What the loop hands the authorizer: the identity to ask about, and the class Core needs.

    The effect class is carried as a **string** because that is what crosses the ABI (Core owns the
    vocabulary). The authorizer does not convert it, interpret it, or use it for policy — Core
    applies its own policy, which is the whole point of asking.
    """

    identity: ActionIdentity
    tool_id: str
    effect_class_name: str
    invocation_id: str
    #: The Core action name to authorize under -- `core_action_for(tool_id)`. Carried
    #: separately from `tool_id` so the name the model used stays on the record beside the
    #: name Core was asked about; a caller that leaves it empty falls back to `tool_id`,
    #: which is the pre-mapping behaviour for every tool without a translation.
    core_action: str = ""


class ActionAuthorizer:
    """Produces typed, Core-origin `ActionAuthorization` values, and nothing else.

    **What it does not do** (each absence is deliberate, and each is the reason §10 is satisfied):

    - It does not decide. Every field of what it returns comes from Core's reply, except the
      `origin` literal which is fixed by the type.
    - It does not cache. There is no field holding a previous answer or a current epoch.
    - It does not default. A refusal at the ABI level (`ABIRefusal`, e.g. a malformed envelope)
      produces a `DENY`-shaped authorization with the refusal as its reason — never an allow, and
      never an exception a caller could treat as "proceed".
    """

    def __init__(self, *, core: CoreClient) -> None:
        self.core = core

    def request_authorization(
        self, request: AuthorizationRequest, *, authority_epoch: int
    ) -> ActionAuthorization:
        """Ask Core about one exact attempt. Returns a typed authorization, never `None`.

        Returning an authorization-shaped value even on an ABI refusal is deliberate: `None` would
        put the burden on every call site to remember that "no answer" is not "allowed", and a
        forgotten check would be a silent grant. A `DENY`-shaped value with a stated reason cannot
        be forgotten — `ActionAttempt.record_authorization` moves to `DENIED`, which is terminal.

        Note the request's `binding_digest` is computed **here, over the identity** — the exact
        body the caller is about to attempt. That is what makes §11's binding real rather than
        declarative: the digest Core echoes back is the digest of this attempt's tool and args.
        """
        action = request.core_action or request.tool_id
        ack = self.core.authorize_action(
            AuthorizeActionRequest(
                invocation_id=request.invocation_id,
                action=action,
                args_digest=request.identity.args_digest,
                binding_digest=request.identity.body_digest(),
                effect_class=request.effect_class_name,
            ),
            authority_epoch=authority_epoch,
        )

        if isinstance(ack, ABIRefusal):
            # A malformed or refused envelope. NOT an allow, and not an exception: a denial with
            # a reason, so the lifecycle records it and stops.
            return ActionAuthorization(
                decision=AuthorizationOutcome.DENY.value,
                decided_under_authority_epoch=authority_epoch,
                binding_digest=request.identity.body_digest(),
            )

        return ActionAuthorization(
            decision=ack.outcome.value,
            decided_under_authority_epoch=ack.decided_under_authority_epoch,
            # **Core's** echoed digest, not a locally recomputed one. If Core answers about a
            # different body, this is the foreign value and the start-time check refuses it —
            # which is the `reply_with_foreign_binding` scenario made consequential.
            binding_digest=ack.binding_digest,
            # Core's own refusal/scope code for a non-ALLOW answer, carried verbatim as
            # evidence (G13 F5): the durable denial line can then pin the exact code.
            reason=getattr(ack, "reason", "") or "",
        )
