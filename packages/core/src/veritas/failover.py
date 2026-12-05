"""Classified provider failover (PW-8.2 / FAILOVER, default OFF).

Switching models changes BEHAVIOR, so this module is built to make the
switch provable rather than convenient:

- **Five classes, one decision.** An error is classified as
  ``RATE_LIMIT`` / ``SERVER_ERROR`` / ``AUTH`` / ``CONTRACT`` / ``TRANSPORT``
  from the facts the provider already reports (status code + error class).
  The class decides whether failover is even considered; nothing here
  re-guesses a status code.
- **Never replay an unknown-effect turn.** A turn that was ABORTED (cancel,
  deadline), that exhausted budget, or whose effect is UNKNOWN is NEVER
  replayed on another provider: the first provider may have landed
  something, and a second provider's answer would be a second attempt at
  the same effect. Those classes are refused outright, with the reason
  named.
- **Cooldown with periodic probes.** A failed provider enters a cooldown;
  after it elapses a PROBE is allowed (one attempt), and a probe failure
  doubles the cooldown up to a ceiling. The candidate order is the owner's
  explicit list -- the module never invents a provider.
- **Deterministic.** Pure functions over the facts; the caller owns the
  clock, so the tests can pin every boundary.
- **No silent model change.** Every decision returns a typed verdict naming
  the class and the chosen candidate (or "stay"), so the runner can record
  it durably; the default profile is never switched silently.

Default OFF: nothing imports the decision path until the flag is resolved.
"""
from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "FAILOVER_CLASSES",
    "NEVER_REPLAY_CLASSES",
    "FailoverDecision",
    "ProviderCooldown",
    "classify_failure",
    "choose_candidate",
]

#: The five classes an error is sorted into.
FAILOVER_CLASSES = ("RATE_LIMIT", "SERVER_ERROR", "AUTH", "CONTRACT", "TRANSPORT")

#: Classes whose turns must never be replayed on another provider.
#: AUTH/CONTRACT are permanent for the candidate (no point retrying); the
#: effect-safety refusal is separate (see ``never_replay``).
NEVER_REPLAY_CLASSES = frozenset({"AUTH", "CONTRACT"})

#: Cooldown arithmetic: start, ceiling, and the probe multiplier.
INITIAL_COOLDOWN_S = 30.0
MAX_COOLDOWN_S = 900.0


def classify_failure(*, status_code: int | None, error_class: str | None, effect_known: bool = True,
                     aborted: bool = False) -> str:
    """Sort one provider failure into a class.

    ``effect_known=False`` or ``aborted=True`` is NOT a failover candidate at
    all -- it is returned as ``UNKNOWN_EFFECT`` / ``ABORTED`` so the caller
    refuses to replay. Those are not members of ``FAILOVER_CLASSES`` on
    purpose: a class you can fail over on is a class you may retry.
    """
    if aborted:
        return "ABORTED"
    if not effect_known:
        return "UNKNOWN_EFFECT"
    normalized = (error_class or "").upper()
    if status_code == 429 or "RATE" in normalized:
        return "RATE_LIMIT"
    if status_code is not None and 500 <= status_code < 600:
        return "SERVER_ERROR"
    if status_code in (401, 403) or normalized in {"MISSING_CREDENTIAL", "HTTP_401", "HTTP_403"}:
        return "AUTH"
    if normalized in {"RESPONSE_CONTRACT", "INVALID_JSON", "PROVIDER_CONFIG_ERROR"}:
        return "CONTRACT"
    if normalized in {"TRANSPORT_ERROR", "DEADLINE_EXCEEDED", "CANCELLED"} or status_code is None:
        return "TRANSPORT"
    return "TRANSPORT"


@dataclass
class ProviderCooldown:
    """One provider's cooldown state (the caller supplies ``now``)."""

    provider_id: str
    until: float = 0.0
    level: int = 0

    def available(self, now: float) -> bool:
        return now >= self.until

    def record_failure(self, now: float) -> None:
        self.level += 1
        delay = min(INITIAL_COOLDOWN_S * (2 ** (self.level - 1)), MAX_COOLDOWN_S)
        self.until = now + delay

    def record_success(self) -> None:
        self.level = 0
        self.until = 0.0


@dataclass(frozen=True)
class FailoverDecision:
    """The typed verdict: stay, switch, or refuse (and why)."""

    action: str  # "stay" | "switch" | "refuse"
    failure_class: str
    provider_id: str | None = None
    reason: str = ""
    replay_safe: bool = False


def choose_candidate(
    *,
    failure_class: str,
    failed_provider: str,
    candidates: tuple[str, ...] | list[str],
    cooldowns: dict[str, ProviderCooldown] | None = None,
    now: float = 0.0,
) -> FailoverDecision:
    """Pick the next provider for a classified failure, or refuse.

    The candidate order is the owner's list, in order. A candidate that is
    still cooling down is skipped. The failed provider is never re-chosen
    for the SAME failure (that would be a retry, which ``retry_policy``
    already owns).
    """
    if failure_class not in FAILOVER_CLASSES:
        # ABORTED / UNKNOWN_EFFECT / anything unclassified: never replay.
        return FailoverDecision(
            action="refuse",
            failure_class=failure_class,
            reason=f"{failure_class} must not be replayed across providers (the effect may have landed)",
        )
    if failure_class in NEVER_REPLAY_CLASSES:
        return FailoverDecision(
            action="refuse",
            failure_class=failure_class,
            reason=f"{failure_class} is permanent for this configuration; switching providers cannot fix it",
        )
    cooldowns = cooldowns or {}
    for candidate in candidates:
        if candidate == failed_provider:
            continue
        state = cooldowns.get(candidate)
        if state is not None and not state.available(now):
            continue
        return FailoverDecision(
            action="switch",
            failure_class=failure_class,
            provider_id=candidate,
            reason=f"{failure_class} on {failed_provider}; {candidate} is available",
            replay_safe=False,
        )
    return FailoverDecision(
        action="stay",
        failure_class=failure_class,
        reason="no declared candidate is available; the run stops rather than guessing",
    )
