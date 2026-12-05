"""R5 test infrastructure — real subprocess crash points.

**This package exists so that §77's "the crash must be real" is enforceable rather than asserted.**
`crash_points.py` holds the vocabulary and the runner; the controls in
`tests/contract/test_r5_*` spawn the runner, kill it at a named point, and then recover from disk in a
different process.

Two rules this package follows, both from the brief:

* §76 — *"Create deterministic crash hooks only in test infrastructure… Do NOT put a general debug
  crash framework into production."* The production package contains no crash point, no `os._exit`,
  and no test-only parameter; the only way a crash happens is that a test launched this runner.
* §39 — *"The second process must not share Python objects, in-memory FakeCore state, ExecutionLog
  instance, ContextEpoch object."* The runner is a separate interpreter. Everything it leaves behind is
  a file, and everything the recovering process learns, it must read from disk.
"""

from enum import Enum


class CrashPoint(str, Enum):
    """Where the runner dies, named after the brief's §40 list.

    The names are the *crash* vocabulary, not Core's `CrashPoint` (§21 mirrors Core's recovery
    taxonomy; this is test instrumentation). Each one labels a statement boundary in the runner's
    effect path, and each has a written expectation in §41 that the recovery controls assert.

    `C1..C3` are pre-effect: nothing may have happened in the world. `C4` and later are post-effect:
    the world may have moved and the Runtime may not know.
    """

    C1_BEFORE_AUTHORIZATION = "C1"
    C2_AFTER_AUTHORIZATION_BEFORE_STARTED = "C2"
    C3_AFTER_DURABLE_STARTED_BEFORE_INVOKE = "C3"
    C4_AFTER_WORLD_EFFECT_BEFORE_SETTLEMENT = "C4"
    C5_AFTER_SETTLEMENT_BEFORE_CORE_OBSERVATION = "C5"
    C6_AFTER_CORE_OBSERVATION_BEFORE_CHECKPOINT = "C6"
    C7_AFTER_FINISH_PROPOSAL = "C7"

    @property
    def pre_effect(self) -> bool:
        """Whether a crash here provably happened before any world effect could occur.

        Mirrors Core's own reading of the boundary (`settlement.py`'s `crashed_before_execution`):
        the answer comes from the *vocabulary*, never from a caller's flag.
        """
        return self in {CrashPoint.C1_BEFORE_AUTHORIZATION, CrashPoint.C2_AFTER_AUTHORIZATION_BEFORE_STARTED, CrashPoint.C3_AFTER_DURABLE_STARTED_BEFORE_INVOKE}
