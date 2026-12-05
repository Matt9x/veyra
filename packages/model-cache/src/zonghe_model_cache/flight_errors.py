"""Typed coordination failures and outcomes for MC3 single-flight.

This vocabulary is deliberately small and deliberately SEPARATE from the MC2 storage vocabulary. A
coordination event is not a storage event: a waiter cancelling is not cache corruption, and a flight closing
is not a store becoming unavailable. Reusing MC2 errors here would blur two different layers of truth.

No member of this vocabulary carries authority. A flight outcome is local coordination truth only -- never
DONE, evidence, an observation, a receipt, or a Core verdict.
"""

from __future__ import annotations

__all__ = [
    "FlightError",
    "InvalidExecutionProfile",
    "ReentrantFlight",
    "FlightClosed",
    "WaiterCancelled",
    "WaiterTimeout",
    "ProducerFailed",
]


class FlightError(Exception):
    """Base class for every MC3 coordination failure. Not authority."""

    code: str = "FLIGHT_ERROR"

    def __init__(self, message: str, *, detail: str = "") -> None:
        super().__init__(message)
        self.message = message
        #: Bounded, non-secret local context. Never prompts, credentials or response bodies.
        self.detail = detail

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "detail": self.detail}


class InvalidExecutionProfile(FlightError):
    """The execution profile is malformed, or carries secret-shaped material.

    Raised rather than silently coalescing. Where an identity cannot be established without secret material,
    MC3 fails closed instead of fingerprinting the secret.
    """

    code = "INVALID_EXECUTION_PROFILE"


class ReentrantFlight(FlightError):
    """A producer asked the coordinator for the SAME FlightKey it is already producing.

    That would deadlock the producer on its own flight. Refused explicitly instead of silently joining the
    producer to itself.
    """

    code = "REENTRANT_FLIGHT"


class FlightClosed(FlightError):
    """The flight has retired, so the operation cannot be applied to it.

    Distinct from a terminal outcome: a flight may be terminal and still deliverable for a window, whereas a
    CLOSED flight has been removed from the registry and its generation is finished.
    """

    code = "FLIGHT_CLOSED"


class WaiterCancelled(FlightError):
    """This waiter detached voluntarily. Other waiters and the producer are unaffected."""

    code = "WAITER_CANCELLED"


class WaiterTimeout(FlightError):
    """This waiter local patience elapsed. WAITER-LOCAL only.

    Explicitly NOT a producer timeout: the producer keeps running and every other waiter keeps waiting.
    """

    code = "WAITER_TIMEOUT"


class ProducerFailed(FlightError):
    """The shared producer raised. Carries a safe failure CLASS, never a body or secret.

    `failure_class` is the exception type name (or a caller-supplied classification string). The exception
    object itself is never shared as mutable state across waiters.
    """

    code = "PRODUCER_FAILED"

    def __init__(self, message: str, *, failure_class: str = "", detail: str = "") -> None:
        super().__init__(message, detail=detail)
        self.failure_class = failure_class
