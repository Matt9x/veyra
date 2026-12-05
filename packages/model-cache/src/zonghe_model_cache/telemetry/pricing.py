"""MC4 optional actual-cost model -- trusted host-supplied pricing, exact decimal arithmetic.

## What this is NOT

* It does NOT hard-code live vendor prices, and performs no web lookup.
* It does NOT expose ``cost_saved``. MC4 cannot know what a provider call TODAY would have cost for a
  historical cache hit, so no counterfactual dollar figure is produced by default.
* It is NOT authority and NOT a cache decision input.

## Completeness

If a required billed token slot is UNKNOWN, the cost result becomes PARTIAL or UNKNOWN. Unknown tokens are
NEVER zero-filled. If the reasoning/output billing relationship is UNKNOWN, MC4 refuses to compute a
potentially double-counted complete cost.

## Exact arithmetic

Rates are integer micro-units and token counts are integers, so all arithmetic is exact integer math and
no binary floating point ever touches an accounting value.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .events import UNKNOWN, USAGE_SLOTS

__all__ = ["ReasoningBilling", "CostCompleteness", "PricingProfile", "CostResult", "cost_of_usage"]


class ReasoningBilling:
    """How a provider bills reasoning tokens RELATIVE TO output tokens.

    Providers differ, so the relationship is DECLARED rather than assumed. UNKNOWN forbids a complete cost
    because adding reasoning to output could double-count.
    """

    INCLUDED_IN_OUTPUT = "INCLUDED_IN_OUTPUT"
    SEPARATE = "SEPARATE"
    NOT_BILLED = "NOT_BILLED"
    UNKNOWN = "UNKNOWN"


class CostCompleteness:
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class PricingProfile:
    """Trusted, versioned host-supplied pricing data. Never fetched, never hard-coded from live rates.

    ``profile_id`` and ``currency`` are part of identity: monetary values from different profiles or
    currencies are NEVER aggregated into one total. MC4 has NO currency conversion layer.
    """

    profile_id: str
    provider_id: str
    model_id: str
    currency: str
    effective_label: str
    #: Integer micro-units (1e-6 currency units) per 1,000,000 tokens, per slot.
    rates_micro_per_million: dict = field(default_factory=dict)
    reasoning_billing: str = ReasoningBilling.UNKNOWN

    def __post_init__(self):
        if not self.profile_id or not self.currency:
            raise ValueError("INVALID_PRICING_PROFILE: profile_id and currency are required");
        for key, value in self.rates_micro_per_million.items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(
                    "INVALID_PRICING_PROFILE: rate for " + str(key) + " must be a non-negative integer"
                )
        if self.reasoning_billing not in (
            ReasoningBilling.INCLUDED_IN_OUTPUT,
            ReasoningBilling.SEPARATE,
            ReasoningBilling.NOT_BILLED,
            ReasoningBilling.UNKNOWN,
        ):
            raise ValueError("INVALID_PRICING_PROFILE: unknown reasoning_billing relationship")


@dataclass(frozen=True)
class CostResult:
    """An actual-cost result that always states its own completeness."""

    completeness: str
    currency: str | None
    profile_id: str | None
    known_cost_micro: int
    known_cost_component: int
    unknown_component_count: int
    reason: str = ""

    def as_dict(self):
        return {
            "completeness": self.completeness,
            "currency": self.currency,
            "profile_id": self.profile_id,
            "known_cost_micro": self.known_cost_micro,
            "known_cost_component": self.known_cost_component,
            "unknown_component_count": self.unknown_component_count,
            "reason": self.reason,
            "counterfactual_cost_saved": None,
            "note": "actual cost only; MC4 exposes no counterfactual dollar savings by default",
        }


#: Which slots are billed, and how many tokens are billed per unit of rate.
_BILLED_SLOTS = (
    "provider_uncached_input_tokens",
    "provider_cache_read_tokens",
    "provider_cache_write_tokens",
    "provider_output_tokens",
)


def cost_of_usage(usage, profile, *, provider_call_performed=True):
    """Exact actual cost of ONE provider computation, with explicit completeness.

    On a local cache HIT (provider_call_performed False) the actual current cost is EXACTLY 0, because no
    provider call happened. Origin (historical) usage must never be used to manufacture a current charge.
    """
    if not provider_call_performed:
        return CostResult(
            completeness=CostCompleteness.COMPLETE,
            currency=profile.currency,
            profile_id=profile.profile_id,
            known_cost_micro=0,
            known_cost_component=0,
            unknown_component_count=0,
            reason="no provider call was performed by this execution; current cost is exactly zero",
        )

    known_cost = 0
    known_components = 0
    unknown_components = 0

    for slot in _BILLED_SLOTS:
        rate = profile.rates_micro_per_million.get(slot)
        if rate is None:
            continue
        value = usage.get(slot, UNKNOWN)
        if isinstance(value, bool) or not isinstance(value, int):
            unknown_components += 1
            continue
        known_cost += (value * rate) // 1_000_000
        known_components += 1

    # Reasoning tokens: only billable when the relationship is explicitly declared.
    reasoning_rate = profile.rates_micro_per_million.get("provider_reasoning_tokens")
    reasoning_value = usage.get("provider_reasoning_tokens", UNKNOWN)
    reasoning_known = isinstance(reasoning_value, int) and not isinstance(reasoning_value, bool)

    if profile.reasoning_billing == ReasoningBilling.UNKNOWN:
        # Refuse a potentially double-counted complete cost.
        return CostResult(
            completeness=CostCompleteness.PARTIAL,
            currency=profile.currency,
            profile_id=profile.profile_id,
            known_cost_micro=known_cost,
            known_cost_component=known_components,
            unknown_component_count=unknown_components + (1 if reasoning_rate is not None else 0),
            reason=(
                "reasoning/output billing relationship is UNKNOWN; a complete cost could double-count "
                "reasoning tokens"
            ),
        )

    if profile.reasoning_billing == ReasoningBilling.SEPARATE and reasoning_rate is not None:
        if reasoning_known:
            known_cost += (reasoning_value * reasoning_rate) // 1_000_000
            known_components += 1
        else:
            unknown_components += 1

    if unknown_components:
        return CostResult(
            completeness=CostCompleteness.PARTIAL,
            currency=profile.currency,
            profile_id=profile.profile_id,
            known_cost_micro=known_cost,
            known_cost_component=known_components,
            unknown_component_count=unknown_components,
            reason="required billed token slot(s) are unknown; unknown was never zero-filled",
        )

    return CostResult(
        completeness=CostCompleteness.COMPLETE,
        currency=profile.currency,
        profile_id=profile.profile_id,
        known_cost_micro=known_cost,
        known_cost_component=known_components,
        unknown_component_count=0,
    )
