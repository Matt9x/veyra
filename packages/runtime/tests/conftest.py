"""Test configuration and the shared qualification harness.

Puts `tests/` on `sys.path` so `import fakecore` resolves, and provides the FakeCore instance
factory the ABI controls use.

**R2.3 added `build_loop`.** Before the Broker existed, a qualification scenario built a loop with
`world=WorldFixture(effects={...})` and the loop dispatched through it. Dispatch now goes through a
`Broker` to a `ToolAdapter`, so every scenario needs three collaborators instead of one — and
copying that wiring into six files would mean six places to forget when it changes. `build_loop`
is that wiring in one place.

Note this file deliberately does **not** put `tests/` on the path for production code: the
structural control (`tests/structural/test_fakecore_isolation.py`) walks production ASTs and
would catch such a leak regardless of path configuration.
"""

from __future__ import annotations

import pathlib
import sys

TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))


def pytest_collection_modifyitems(config, items):
    """Register the R9 C2-R0 gap on the exact controls it reddens.

    **This is a documented blocker, not an exemption.** `ZR-ABI/0.3` removed `record_event`, and with it
    the only operation by which the Runtime could report an observation Core would hold. The completion
    handshake is therefore unreachable from a runtime-dispatched effect, and the controls written on
    that path cannot reach their expected outcome. The register names each one **exactly**
    (`tests/gap_register.py`), asserts why per control, and is checked against a measured full-suite run
    so it cannot be widened by hand.

    Registration is non-strict on purpose: when C3 lands the route, these controls pass again and pytest
    reports `XPASS`, which is how a stale exemption becomes visible instead of silently green.

    Nothing else is touched. A control added later to an affected *file* is not excused — the match is
    on node id, never on a prefix.
    """
    import pytest

    from gap_register import GAP_XFAIL_REASON, GAP_XFAIL_STRICT, is_gap_affected

    for item in items:
        if is_gap_affected(item.nodeid):
            item.add_marker(pytest.mark.xfail(reason=GAP_XFAIL_REASON, strict=GAP_XFAIL_STRICT))


def build_loop(*, core, adapter, tools=None, registry=None, effects=None,
               outcome_unknown_for=None, scheduler=None, config=None,
               task_authority=None, context_budget=None, working_set=(),
               core_observed_effects=False):
    """Build a `RuntimeLoop` whose dispatch goes through a Broker (§16/§31).

    Three ways to describe the tools, in increasing explicitness:

      - `effects={action: ((crit, ev), ...)}` — the old `WorldFixture` literal, kept because it is
        the most readable form for a qualification scenario. Wrapped in a
        `DeterministicToolAdapter`, and the registry is derived from the same keys, declaring each
        tool `PURE_READ`/`READ`.
      - `registry=` plus `tools=` — full control, for a scenario that needs a specific effect
        class (a `NON_IDEMPOTENT_COMMAND`, say) or a tool that is deliberately **not** registered.
      - `outcome_unknown_for={...}` — actions whose acknowledgement is lost after the effect
        (§21/§22's B9 fixture), modelled as a first-class outcome rather than an exception.

    **R4 added the three context arguments** and nothing else, so no pre-R4 scenario changes:
    `task_authority` is Z1's input, `context_budget` declares pressure (`None` = none, which is a
    state the compiled frame reports as `SKIPPED`), and `working_set` is the declared relevance input
    for Z3. A scenario that passes none of them gets a frame whose Z1 says TASK AUTHORITY UNAVAILABLE
    and whose Z3 says NO_RELEVANT_ARTIFACT_SELECTION_AVAILABLE — both honest, neither guessed.

    The `FakeCore` must permit the bodies a scenario will dispatch. `build_loop` does **not** do
    that for the caller: permission is Core's, and a helper that quietly permitted actions would
    be the "Runtime computes permission locally" defect §10 forbids, moved into a test fixture.

    **`core_observed_effects` (R9 C2-R0), and why it defaults to `False`.** A rig that declares
    `effects={action: (pair, ...)}` is declaring a world effect the Runtime will dispatch. Whether
    **Core** has observed that effect is a separate fact, and under ABI/0.3 it is *not* established by
    anything the Runtime can send:

      * `True` — the rig declares that Core has observed the effect it authorised, so the pair is
        admitted in Core's record before the run starts. Core's `OBLIGATIONS` projection is then empty
        at turn 0, the Scheduler proposes `PROPOSE_FINISH` immediately, and **the runtime never
        executes the effect** — several controls then fail on their own preconditions (`turns >= 1`,
        `tool.invocations == ["edit"]`) because the scenario shape they were written for no longer
        exists. It is not a gentler version of the old behaviour; it is a different scenario.
      * `False` — Core holds the observation and can resolve a locator claim against it
        (`admit_observation_for_test`, `TEST_ONLY`), but **nothing is admitted**, so Core's
        `OBLIGATIONS` projection still reports the obligation. The Scheduler proposes `PROPOSE_FINISH`
        only on a frontier with no open deficits (`scheduler.py` rule 6), so the run reaches
        `STOPPED_FOR_SAFETY` with the deficit named.

    `False` is the default because it is the state ABI/0.3 actually leaves a runtime-dispatched effect
    in, and a fixture that quietly set `True` would hide the gap this round measured. The gap, its
    measurement, and the controls it affects are in
    `tests/contract/test_r9_c2r0_observation_origin_gap.py`.

    The distinction from the retired `record_event` route is the whole point: this is a **rig
    declaring Core's state**, not a Guest frame writing Core's history.

    Returns `(loop, adapter, registry_or_None)` so a control can assert on the adapter's
    `invocations` — which is how "did the effect happen?" is measured.

    **R9 C2-R0 added one thing, and it is not a permission.** `effects={action: (pair, ...)}` now also
    seeds those pairs into the `FakeCore` as observations **Core holds**
    (`admit_observation_for_test`). Before this round the loop did that implicitly by sending each pair
    to Core through the signed `record_event`, which ABI/0.3 removes — and that removal is the whole
    point: the production route by which Core comes to *hold* a real world observation is
    `OBSERVATION_ORIGIN_REACHABILITY = NOT_YET_PROVEN`, and C3 owns proving it. A qualification rig
    cannot wait for C3, so it declares the observation the way Core's own loop would produce it, and
    `propose_finish` then has to *resolve a locator against it* to admit anything.

    The distinction is worth stating plainly: an `effects` literal is a **fixture's world**, not a
    frame, and it is not a permission. Permission is still `authorize_action`'s, and `build_loop` still
    refuses to grant any.
    """
    from zonghe_runtime.runtime import (
        ActionAuthorizer,
        Broker,
        DeterministicToolAdapter,
        EffectClass,
        PermissionClass,
        SchedulerConfig,
        ToolRegistration,
        ToolRegistry,
    )
    from zonghe_runtime.runtime.loop import RuntimeLoop

    if registry is None:
        effects = dict(effects or {})
        if tools is None:
            tools = DeterministicToolAdapter(
                effects=effects,
                outcome_unknown_for=frozenset(outcome_unknown_for or ()),
            )
            registry = ToolRegistry(
                tuple(
                    ToolRegistration(
                        tool_id=action,
                        effect_class=EffectClass.PURE_READ,
                        permission_class=PermissionClass.READ,
                    )
                    for action in sorted(effects)
                )
            )

    # Core holds what the world showed. Seeded only for pairs the **rig itself declared** -- nothing here
    # is a frame, and nothing here is a permission. With `core_observed_effects=False` the pair is
    # resolvable but **not bound**, which is what makes the observation-origin gap measurable.
    #
    # The route this stands in for is
    #
    #     Runtime dispatches a world effect  ->  Core holds the Observation  ->  Core admits evidence
    #
    # and under ABI/0.3 the middle link has no wire representation: `record_event` was it, and it is
    # removed. Registered as `OBSERVATION_ORIGIN_REACHABILITY = NOT_YET_PROVEN`; C3 owns it and must
    # stop with `PRODUCTION_DONE_REACHABILITY_GAP` if it cannot be built. See
    # `tests/contract/test_r9_c2r0_observation_origin_gap.py`.
    # **R9 C2-R2C — the seeding is now conditional on `core_observed_effects`, and the default
    # is the 0.4 route.** Under ABI/0.3 the rig had to pre-hold the observations unconditionally,
    # because nothing the Runtime could send would ever put them in Core's hands — that was the
    # observation-origin gap. Under ABI/0.4 the loop reports each executed effect through
    # `settle_effect`, and the double records the observation then. Pre-seeding unconditionally
    # would discharge every obligation before the first turn, the Scheduler would propose
    # immediately, and the effect the scenario declares would never run.
    #
    #   * `core_observed_effects=False` (the default) — **no seeding**: Core comes to hold the
    #     observation through the settlement the loop performs, which is the production route.
    #   * `core_observed_effects=True` — the rig declares the pair pre-admitted (bound) in
    #     Core's record, the shape-different scenario several controls assert on.
    # The rig's declared production, spoken to the double so `settle_effect` can bind the
    # evidence a settled tool actually produced (R9 C2-R2C).
    declared = getattr(core.state, "declared_production", None)
    if declared is not None:
        for action, pairs in (effects or {}).items():
            declared[action] = frozenset(evidence for _, evidence in pairs)
    seed = getattr(core, "admit_observation_for_test", None)
    if callable(seed) and core_observed_effects:
        for pairs in (effects or {}).values():
            for criterion_id, evidence_id in pairs:
                seed(
                    invocation_id=evidence_id,
                    locator=f"invocation:{evidence_id}",
                    criterion_id=criterion_id,
                )

    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=tools,
    )
    loop = RuntimeLoop(
        core=core,
        adapter=adapter,
        broker=broker,
        scheduler=scheduler,
        config=config or SchedulerConfig(),
        task_authority=task_authority,
        context_budget=context_budget,
        working_set=tuple(working_set),
    )
    return loop, tools, registry
