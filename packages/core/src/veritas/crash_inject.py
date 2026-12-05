"""Crash injection at the twelve named execution boundaries (WP-02c).

Why this module exists
----------------------
A recovery claim is only as good as the crash it was tested against. This module
makes "crash here, at exactly this point, in exactly this way" a first-class,
repeatable operation instead of a hand-written mock that drifts from the real
boundary it is supposed to model.

Boundaries (the denominator is fixed at 12)
-------------------------------------------
The names are normative: they are the contract the crash matrix counts against.
Adding an execution boundary means **extending the denominator**, never reusing or
quietly redefining a name. Each point answers "what has already happened, and what
has not, at the instant the process stops".

    C1   before message admission          nothing is durable yet
    C2   after message admission           the message is recorded; no run exists
    C3   after lease durable write         exclusivity claimed, nothing executed
    C4   before the model request          intent recorded, no provider call made
    C5   after response assembly           provider answered, nothing acted on
    C6   after tool intent is recorded     the action is declared, not authorised
    C7   after authorisation               permission granted, no side effect yet
    C8   after execution start             the side effect may be under way
    C9   after the external effect, before settlement
                                           side effect done, landed-state unknown
    C10  after settlement                  outcome durable, terminal state not
    C11  after the verifier report, before the terminal commit
                                           verdict known, not yet authoritative
    C12  after the terminal commit, before the receipt returns
                                           the run is finished; the caller cannot know

C9 is the one that matters most: a process that stops there has already changed the
world and cannot say so. Every later guarantee about not replaying a
non-idempotent effect is built on being able to reproduce that instant.

Crash kinds, and why they are different
---------------------------------------
`raise`           raises :class:`CrashInjected`. Deliberately derived from
                  ``BaseException``, not ``Exception``: if a crash were an ordinary
                  exception, any ``except Exception`` on the path would absorb it and
                  the boundary would report success while the process had "died".
                  A crash that can be swallowed is not a crash.

`kill`            terminates the process with :data:`KILL_EXIT_CODE` via
                  ``os._exit``: no ``finally``, no buffer flush, no atexit. This is
                  the only faithful model of process death, so the crash matrix must
                  run it in a subprocess.

`sqlite_interrupt` raises an ordinary ``sqlite3.OperationalError('interrupted')`` --
                  and that asymmetry is intentional. A genuinely interrupted SQLite
                  call *is* a catchable error the caller is expected to handle; what
                  matters is whether settlement logic treats the outcome as unknown
                  rather than as success.

Zero cost when off
------------------
``maybe_crash`` begins with a single ``os.environ.get`` that returns ``None`` in every
normal run, so the function can sit on hot paths. Nothing is parsed, allocated or
recorded unless ``VERITAS_CRASH_AT`` is set.

Relationship to the tool-level injectors
----------------------------------------
``tests/test_recovery.py``'s ``CrashProvider`` / ``CrashAfterEditProvider`` inject
failures *inside a provider call*. They model a misbehaving model. This module models
the process stopping. Both are needed; neither replaces the other.

Usage
-----
    with CrashScenario(CrashPoint.C9, CrashKind.RAISE):
        ...                                   # raises CrashInjected here

    VERITAS_CRASH_AT=C9 VERITAS_CRASH_KIND=sqlite_interrupt python -m ...
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from enum import Enum
from types import MappingProxyType
from typing import Iterator, Mapping

CRASH_AT_ENV = "VERITAS_CRASH_AT"
CRASH_KIND_ENV = "VERITAS_CRASH_KIND"
DEFAULT_KIND = "raise"
KILL_EXIT_CODE = 70
KILL_MARKER_PREFIX = "veritas-crash-inject:"


class CrashPoint(str, Enum):
    """The twelve boundaries. The value is the wire name used in the environment."""

    C1 = "C1"
    C2 = "C2"
    C3 = "C3"
    C4 = "C4"
    C5 = "C5"
    C6 = "C6"
    C7 = "C7"
    C8 = "C8"
    C9 = "C9"
    C10 = "C10"
    C11 = "C11"
    C12 = "C12"


class CrashKind(str, Enum):
    RAISE = "raise"
    KILL = "kill"
    SQLITE_INTERRUPT = "sqlite_interrupt"


# Read-only on purpose: a mutable registry could be extended at runtime, which would let
# the crash matrix's denominator grow without a reviewable commit.
BOUNDARIES: Mapping[CrashPoint, str] = MappingProxyType(
    {
        CrashPoint.C1: "before message admission -- nothing is durable yet",
        CrashPoint.C2: "after message admission -- the message is recorded; no run exists",
        CrashPoint.C3: "after lease durable write -- exclusivity claimed, nothing executed",
        CrashPoint.C4: "before the model request -- intent recorded, no provider call made",
        CrashPoint.C5: "after response assembly -- provider answered, nothing acted on",
        CrashPoint.C6: "after tool intent is recorded -- the action is declared, not authorised",
        CrashPoint.C7: "after authorisation -- permission granted, no side effect yet",
        CrashPoint.C8: "after execution start -- the side effect may be under way",
        CrashPoint.C9: "after the external effect, before settlement -- side effect done, landed-state unknown",
        CrashPoint.C10: "after settlement -- outcome durable, terminal state not",
        CrashPoint.C11: "after the verifier report, before the terminal commit -- verdict known, not yet authoritative",
        CrashPoint.C12: "after the terminal commit, before the receipt returns -- the run is finished; the caller cannot know",
    }
)

# The documented denominator. A new execution boundary must raise this number in the
# same commit that introduces the point, so the crash matrix's denominator can never
# silently lag behind the code.
BOUNDARY_COUNT = len(BOUNDARIES)

ALL_POINTS_ALIAS = "ALL"


class CrashInjected(BaseException):
    """Raised at a boundary.

    Derives from ``BaseException`` on purpose: ``except Exception`` must not be able
    to absorb a simulated crash. ``KeyboardInterrupt`` and ``SystemExit`` are the
    precedents -- a process-level stop is not an application error.
    """

    def __init__(self, point: CrashPoint, kind: CrashKind) -> None:
        super().__init__(f"crash injected at {point.value} ({kind.value})")
        self.point = point
        self.kind = kind


class UnknownCrashPoint(ValueError):
    """A name that is not one of the twelve boundaries."""


def resolve_point(name: str | CrashPoint) -> CrashPoint:
    """Coerce a name to a point, loudly. Used by tests and scenario setup.

    ``maybe_crash`` deliberately does *not* use this: a typo in a production-path
    insertion line must not crash a real run. Tests assert against the registry
    instead, which is what keeps the insertion lines honest.
    """
    if isinstance(name, CrashPoint):
        return name
    try:
        return CrashPoint(str(name).strip().upper())
    except ValueError as error:
        raise UnknownCrashPoint(
            f"{name!r} is not one of the {BOUNDARY_COUNT} known boundaries "
            f"({', '.join(point.value for point in CrashPoint)})"
        ) from error


def resolve_kind(name: str | CrashKind) -> CrashKind:
    if isinstance(name, CrashKind):
        return name
    try:
        return CrashKind(str(name).strip().lower())
    except ValueError as error:
        raise ValueError(
            f"{name!r} is not a crash kind ({', '.join(kind.value for kind in CrashKind)})"
        ) from error


def parse_spec(spec: str) -> frozenset[CrashPoint]:
    """Parse ``VERITAS_CRASH_AT``. Accepts one point, a comma list, or ``ALL``.

    A list means "crash at the first of these that the code reaches", which is how a
    matrix run pins one boundary per process while staying robust to layout changes.
    """
    text = str(spec).strip()
    if not text:
        return frozenset()
    if text.upper() == ALL_POINTS_ALIAS:
        return frozenset(CrashPoint)
    return frozenset(resolve_point(part) for part in text.split(",") if part.strip())


_CACHE_KEY: tuple[str | None, str | None] | None = None
_CACHE_SPEC: frozenset[CrashPoint] = frozenset()
_CACHE_KIND: CrashKind = CrashKind.RAISE


def _active_spec() -> tuple[frozenset[CrashPoint], CrashKind]:
    """Read the environment, re-parsing only when it changes.

    Cached rather than read per call so that a hot path can call ``maybe_crash``
    cheaply, and keyed on the raw values rather than computed once at import so that
    a test can patch the environment at runtime and be believed.
    """
    global _CACHE_KEY, _CACHE_SPEC, _CACHE_KIND
    raw_at = os.environ.get(CRASH_AT_ENV)
    raw_kind = os.environ.get(CRASH_KIND_ENV)
    key = (raw_at, raw_kind)
    if key != _CACHE_KEY:
        spec = parse_spec(raw_at) if raw_at else frozenset()
        kind = resolve_kind(raw_kind) if raw_kind else CrashKind(DEFAULT_KIND)
        _CACHE_KEY, _CACHE_SPEC, _CACHE_KIND = key, spec, kind
    return _CACHE_SPEC, _CACHE_KIND


def is_armed() -> bool:
    """True when at least one boundary is configured. Reads the environment."""
    return _active_spec()[0] != frozenset()


def is_active(point: str | CrashPoint) -> bool:
    """Whether this exact boundary will fire. For assertions, not for hot paths."""
    try:
        resolved = resolve_point(point)
    except UnknownCrashPoint:
        return False
    return resolved in _active_spec()[0]


def maybe_crash(point: str | CrashPoint, *, connection: sqlite3.Connection | None = None) -> None:
    """Stop the process here if this boundary is armed for this run.

    Hot-path shape: one ``os.environ.get`` in the normal case, then return. No
    parsing, no allocation, no bookkeeping, no logging. An unknown point name is a
    no-op rather than an error, because a typo in an insertion line must never be
    able to break a real run.
    """
    if os.environ.get(CRASH_AT_ENV) is None:
        return
    spec, kind = _active_spec()
    if not spec:
        return
    try:
        resolved = resolve_point(point)
    except UnknownCrashPoint:
        return
    if resolved not in spec:
        return
    if kind is CrashKind.KILL:
        # `os.write` to fd 2 rather than `print`: `os._exit` skips flushing, so a
        # buffered message would be lost exactly when it is most needed. The marker
        # is how a matrix run identifies which boundary died.
        os.write(2, f"{KILL_MARKER_PREFIX} {resolved.value}\n".encode("utf-8"))
        os._exit(KILL_EXIT_CODE)
    if kind is CrashKind.SQLITE_INTERRUPT:
        if connection is not None:
            try:
                connection.interrupt()
            except Exception:  # noqa: BLE001 - best effort; the raised error is the signal
                pass
        raise sqlite3.OperationalError("interrupted")
    raise CrashInjected(resolved, kind)


@contextmanager
def CrashScenario(
    point: str | CrashPoint = ALL_POINTS_ALIAS,
    kind: str | CrashKind = CrashKind.RAISE,
) -> Iterator[CrashPoint | None]:
    """Arm the environment for a block, then restore it.

    Yields the resolved point (``None`` when armed with ``ALL``, since more than one
    boundary is in play). The point and kind are validated here rather than at the
    boundary, so a mistake fails at scenario setup with a readable message instead of
    silently never firing.
    """
    from unittest import mock  # noqa: PLC0415 - keeps the production import lightweight

    if isinstance(point, str) and point.strip().upper() == ALL_POINTS_ALIAS:
        text = ALL_POINTS_ALIAS
        resolved: CrashPoint | None = None
    else:
        resolved = resolve_point(point)
        text = resolved.value
    resolved_kind = resolve_kind(kind)

    with mock.patch.dict(
        os.environ,
        {CRASH_AT_ENV: text, CRASH_KIND_ENV: resolved_kind.value},
        clear=False,
    ):
        yield resolved
    # mock.patch.dict restores the previous values, including "was not set at all".
