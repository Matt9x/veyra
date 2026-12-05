"""The R9 C2-R0 gap register: **exactly** the controls that the observation-origin gap reddens.

**Why a register and not a rewritten suite.** `ZR-ABI/0.3` removes `record_event`, and that removal
takes away the only operation by which the Runtime could tell Core about an observation it caused. The
full consequence is measured in `tests/contract/test_r9_c2r0_observation_origin_gap.py`; what matters
here is what it does to the suite:

* **The completion handshake is unreachable from a runtime-dispatched effect.** Core's `OBLIGATIONS`
  projection reports the obligation, the Scheduler refuses to propose a finish on a frontier with an
  open deficit (`scheduler.py` rule 6), and the run stops with the deficit named. Sixty controls —
  every qualification, campaign, ablation and recovery control written on the
  effect→observation→admission→acceptance path — are reddened by that one fact.
* **They are reddened by the same fact, not by sixty defects.** This file makes that attributable: the
  exact node ids are enumerated, and a control asserts the register is neither a blanket exemption nor
  a guess.

**Why `xfail` rather than deletion or expectation-rewriting.** Rewriting sixty controls to expect
`STOPPED_FOR_SAFETY` would convert "the runtime cannot complete a run" into the *specification* — the
one change that would make the gap permanent and invisible. Deleting them would erase the controls that
must go green again the moment C3 lands the route. `xfail` with a reason keeps both: the controls still
run, still exercise everything they exercised, and still report the moment their precondition comes
back.

**`strict=False`, deliberately.** If C3 (or anything else) restores reachability, these controls pass
again and pytest reports `XPASS`. Making that a failure would turn a fix into a red suite; leaving it
non-strict means the register decaying into a stale exemption is *visible* as XPASS rather than silently
green. A control below asserts the registration is non-strict for exactly this reason.

**Owner ruling this file obeys.** Removing `record_event` does **not** prove production completion
reachability — `OBSERVATION_ORIGIN_REACHABILITY = BLOCKED`. R9 C2-R1 traced the full path on both sides
and found the obstacle is narrower than "Core has no representation": Core owns the settlement state
machine (`settlement.py:167`), the outcome vocabulary (`:136-138`), the `Observation` type
(`contracts.py:531`) and the store write (`store.py:272`), and the Runtime holds every identity those
need. What is missing is **one Core function that turns a validated receipt into an `Observation`**,
plus a locator the Runtime can emit. That is
`docs/r9/R9-C2R1-OBSERVATION-ORIGIN-CONTRACT.md` §5 and §8.

**What is registered here is a stop, not a permanent exemption.** The controls below must go green
again when the C2-R1 extraction lands and the settlement operation is authorized and built; until then
they are blocked, and `PRODUCTION_DONE_REACHABILITY = GAP_CONFIRMED_EARLY` is the honest register.
"""

from __future__ import annotations

#: The exact node ids reddened by the absence of an observation-origin route. Measured, not chosen: the
#: list was read off a full-suite run after the `record_event` removal, and
#: `test_the_gap_register_matches_the_measured_failures` re-establishes it by measurement.
GAP_XFAIL_NODE_IDS: frozenset[str] = frozenset()

#: The files those ids live in. Derived, never typed, so the two cannot disagree.
GAP_AFFECTED_FILES: frozenset[str] = frozenset(
    node_id.split("::", 1)[0] for node_id in GAP_XFAIL_NODE_IDS
)

#: The reason attached to every registration. One sentence a reader can act on, plus the stop condition
#: C3 owns. Kept here so the hook and the controls cannot describe the gap differently.
GAP_XFAIL_REASON = (
    "RETIRED (R9 C3-D). OBSERVATION_ORIGIN_REACHABILITY = READY: ABI/0.4's settle_effect "
    "landed, 49 controls converted at C2, and the remaining 11 R8-dataset controls were "
    "re-qualified at the current head through the C3-D requalification protocol "
    "(benchmarks/results/r9.3-requalification) after being re-measured passing un-xfailed. "
    "The R8 provenance guard had refused the historical pairing because the Core advance "
    "touched authority-bearing modules; the re-qualification dataset carries the current "
    "provenance and the historical datasets are preserved untouched. The register is kept "
    "as an empty structure so the mechanism (and the metadata controls that guard it) "
    "survive for any future, freshly measured deferral."
)

#: Whether an unexpected pass is a failure. `False`, and a control asserts it: if C3 restores the route,
#: XPASS is the signal that this register is stale, and turning a fix into a red suite would be worse
#: than leaving a visible marker.
GAP_XFAIL_STRICT = False


def is_gap_affected(node_id: str) -> bool:
    """Is this exact node id registered as reddened by the gap? Exact match only.

    Deliberately not a prefix test: a prefix rule would excuse every *future* control added to an
    affected file, which is how a register becomes a blanket exemption.
    """
    return node_id in GAP_XFAIL_NODE_IDS