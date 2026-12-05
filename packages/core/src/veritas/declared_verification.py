"""I1 -- Declared Verification Execution Fidelity.

I0 got the model to verify after a mutation. I0's real runs then stopped on
something narrower: the model reached for the full suite with **`run_command`**,
which is capped by ``max_command_timeout_s`` (300s), while the TaskSpec had
already *declared* that same command as a verification check with a 600s timeout.
The generic path timed out, the outcome was UNKNOWN, and the run honestly blocked.

I1 closes exactly that gap and nothing else: when a requested command is the
task's own declared verification, run it on the canonical verification path.

**Exact match only.** No similarity, no substring, no "same pytest family", no
"looks like a test". Either the normalized argv and the cwd are identical to a
declared ``VerificationCheck``, or this module does nothing and the request stays
an ordinary ``run_command``. When in doubt it declines -- it never picks a check
on the model's behalf.

What I1 does NOT touch: TaskSpec, VerificationCheck, Criterion, gateway
permissions, ``allow_commands``, DONE authority, budget authority, the Verifier.
It only chooses the execution path for a command the task already declared.
"""

from __future__ import annotations

from dataclasses import dataclass

from .contracts import TaskSpec, VerificationCheck
from .verification_debt import normalize_argv

REQUESTED_TOOL = "run_command"
EFFECTIVE_TOOL = "run_tests"


def _normalize_cwd(value: object) -> str:
    text = str(value if value is not None else ".").replace("\\", "/").strip()
    text = text.rstrip("/")
    return text or "."


def same_cwd(left: object, right: object) -> bool:
    return _normalize_cwd(left) == _normalize_cwd(right)


def argv_exactly_matches(check_argv: list, requested_argv: list) -> bool:
    """Exact equality after interpreter normalization -- and nothing else.

    The one normalization kept from the existing code is dropping a leading
    interpreter, because the spec pins an absolute python path while the model
    types ``python``. There is deliberately **no** suffix or substring fallback
    here: a wrapped command is not the declared command.
    """
    expected = normalize_argv(check_argv)
    requested = normalize_argv(requested_argv)
    return bool(expected) and expected == requested


@dataclass(frozen=True)
class CanonicalVerification:
    """A requested run_command that is byte-for-byte a declared check."""

    check: VerificationCheck
    requested_argv: list[str]
    requested_cwd: str
    effective_argv: list[str]
    effective_timeout_s: int
    canonicalized: bool
    reason: str

    def audit(self) -> dict:
        """Traceable record: what was asked for vs what actually ran."""
        return {
            "requested_tool": REQUESTED_TOOL,
            "effective_tool": EFFECTIVE_TOOL if self.canonicalized else REQUESTED_TOOL,
            "canonicalized_verification": self.canonicalized,
            "verification_check_ids": [self.check.check_id],
            "requested_argv": list(self.requested_argv),
            "effective_argv": list(self.effective_argv),
            "requested_cwd": self.requested_cwd,
            "effective_cwd": _normalize_cwd(self.check.cwd),
            "effective_timeout_s": self.effective_timeout_s,
            "declared_timeout_s": int(self.check.timeout_s),
            "reason": self.reason,
        }


def match_declared_check(spec: TaskSpec, *, tool: str, args: dict) -> CanonicalVerification | None:
    """Return the declared check this invocation IS, or None.

    ``None`` means "not a declared verification" -- the caller must then execute
    the request normally.
    """
    if tool != REQUESTED_TOOL:
        return None
    argv = args.get("argv")
    if not isinstance(argv, list) or not argv:
        return None
    requested_cwd = _normalize_cwd(args.get("cwd", "."))

    for check in spec.verification_plan:
        if not check.applicable:
            continue
        if not argv_exactly_matches(check.argv, argv):
            continue
        if not same_cwd(check.cwd, requested_cwd):
            # same command, different working directory: NOT the declared check
            continue
        return CanonicalVerification(
            check=check,
            requested_argv=[str(item) for item in argv],
            requested_cwd=requested_cwd,
            effective_argv=[str(item) for item in check.argv],
            effective_timeout_s=int(check.timeout_s),
            canonicalized=True,
            reason="argv and cwd exactly match a declared applicable VerificationCheck",
        )
    return None
