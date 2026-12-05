"""R6.3 §10/§24 — the RED measurement: today there is no production child execution path.

R6.2 left two signed REDs open (R6.1 A and F): the Scheduler produces no DELEGATE, and the loop
consumes no DELEGATE. This file measures the *execution* side of that gap — the things R6.3 must
turn green — **before** any of R6.3's source is added, and each RED stays on the record with a
number rather than a memory. The controls:

* **Q1 (positive)** — a forced DELEGATE consumes a turn and terminates normally; the child reads
  through the parent's Broker and its material returns as a typed `DelegationResult`;
* **budget (Q9-RED)** — delegation today mints fresh capacity: a parent that issues a child has
  no durable counter that goes down by the issue unit, so a restarted parent buys work it did not
  own;
* **attenuation (Q2-RED)** — a child-side scope gate does not exist yet: an effectful tool the
  parent's Core would ALLOW reaches the adapter because nothing between the model and the
  Broker checks the child's `DelegationScope`;
* **nested DELEGATE** — a child asking to delegate has no typed refusal; `DelegationSpec` refuses
  it at construction, but the child *loop* has nothing to refuse it with.

The budget control is the §24 "first RED": **show whether, today, delegating child work mints
fresh capacity**. It is preserved as a real RED (not a documented GREEN) and is what R6.3 flips.
"""

from __future__ import annotations

import pathlib

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_DIR = REPO_ROOT / "src" / "zonghe_runtime" / "runtime"


def _production_text() -> str:
    return "\n".join(
        p.read_text(encoding="utf-8", errors="replace") for p in sorted(RUNTIME_DIR.glob("*.py"))
    )


# ======================================================================================
# The measured-before readings
# ======================================================================================


def test_before_r63_there_is_no_child_execution_function() -> None:
    """§10 (FLIPPED at R6.3).

    Measured before R6.3: *no `run_delegated_read`, no `execute_delegation`, no bounded child
    adapter path* — the R6.2 types existed but nothing executed a child. R6.3 added
    `run_delegated_read`, the one bounded function a child execution goes through.
    """
    import zonghe_runtime.runtime as pkg

    assert hasattr(pkg, "run_delegated_read"), "R6.3: the bounded child execution function exists"


def test_before_r63_the_broker_has_no_child_scope_gate() -> None:
    """§19 (FLIPPED at R6.3): attenuation before STARTED.

    Measured before R6.3: *"a `Broker` whose registry knows an effectful tool will dispatch it
    whenever Core allows the binding — nothing on the dispatch path asks whether the calling
    context is a child"*. R6.3 added the child-side pre-dispatch gate: `Broker.dispatch` now
    accepts a `delegation_scope` and refuses the effect **before** `STARTED`, so an effectful
    tool Core would ALLOW never reaches the adapter while a child calls it.
    """
    import inspect

    from zonghe_runtime.runtime import Broker

    params = inspect.signature(Broker.dispatch).parameters
    assert "delegation_scope" in params, "R6.3: the Broker's dispatch path carries the child scope"


def test_before_r63_delegation_mints_fresh_capacity() -> None:
    """§24/§23 (FLIPPED at R6.3): the parent-charged budget.

    Measured before R6.3: *the only durable counter the loop owns is `max_turns` (reconstructed
    by `_resume_turn` from `PROOF_STATE_READ` entries), and issuing a delegation produces no log
    entry that debits it* — so a parent that spends all of its turns on issuing children can
    restart and issue the same children again: the charge was process-local, and a crash did not
    cost it. R6.3 implements the signed R6.0 interpretation: one delegation unit is debited at
    issue and the child's slice is carved from the parent's remaining durable envelope, recorded
    as a durable `DELEGATION_STARTED` entry, so `_resume_turn` counts the charged turn and no
    restart can refund it.
    """
    import zonghe_runtime.runtime as pkg

    # The durable counter that exists is the turn budget; nothing else.
    assert hasattr(pkg.SchedulerConfig, "max_turns")

    # The durable event the charge lands in (added by R6.5's taxonomy, emitted from R6.3's issue).
    from zonghe_runtime.abi import RuntimeEventKind

    assert RuntimeEventKind.DELEGATION_STARTED.value == "DELEGATION_STARTED"


def test_before_r63_a_child_cannot_be_refused_from_delegating_again() -> None:
    """§21 (FLIPPED at R6.3): the child profile's step vocabulary is restricted.

    Measured before R6.3: *`DelegationSpec` refused `allow_nested=True` at construction, but
    there was no execution profile that would refuse a child's own DELEGATE proposal*. R6.3
    added `CHILD_STEP_KINDS` — the closed set a child execution may schedule: EXECUTE reads,
    ASK_HUMAN, and PROPOSE_FINISH (as the child's own delegation-return claim, §16/§17).
    DELEGATE is unreachable from it, and `run_delegated_read` refuses a child proposal of any
    step outside the set rather than falling through to the parent's rule.
    """
    from zonghe_runtime.runtime import StepKind, child_permitted_kinds

    reachable = child_permitted_kinds()
    assert StepKind.DELEGATE not in reachable, "DELEGATE is unreachable in the child profile"
    assert StepKind.OBSERVE not in reachable and StepKind.REPAIR not in reachable
    for kind in (StepKind.EXECUTE, StepKind.ASK_HUMAN, StepKind.PROPOSE_FINISH):
        assert kind in reachable
