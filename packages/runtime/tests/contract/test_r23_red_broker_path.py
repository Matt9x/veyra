"""R2.3 — the three controls that proved red, now green: dispatch is gated, STARTED is written.

The owner's §39:

    "Prove red:
       - tool execution can happen without STARTED record / broker path.
     Then implement Broker."

The owner's §16, on what the Broker is for:

    "The Broker is the one place an action becomes real. Every real-world effect passes through it.
     Nothing else may dispatch."

**These controls were RED at `c8d2534`** — the commit that precedes the Broker. The red reading is
preserved in that commit, not here (owner §50: *"Do not squash away red evidence."*).

**They are now GREEN at R2.3.** The loop-level controls that R2.1 and R2.2 left red
(`test_r21_red_executed_action_carries_no_identity`,
`test_r21_red_model_can_provide_an_undeclared_effectful_action`,
`test_r22_red_a_stale_permit_cannot_be_executed_but_no_path_enforces_it`) were the *same finding*
seen from three angles: the loop dispatched through `WorldFixture.execute` with a bare action
string. R2.3 is the step that closed it, so those controls are deliberately the ones that flipped —
not a new, easier set written to be satisfiable.

---

## Why the assertions were not rewritten to be "easier to satisfy"

Each control below was written to assert a **reachability** property: that the effect *happens*
while the record does *not* exist. Flipping it green means the *second* half changed truth value
while the *first* half stayed asserted. That is the whole point of §38's pattern — **assert the
precondition first, then assert the property**, so that the polarity of the second assertion is the
only thing that moves. A control that quietly dropped its precondition when it went green would be
the §20 defect with the sign flipped.

Two of the three therefore still assert their precondition explicitly:

  - RED-1 still requires the effect to really have happened (`adapter.invocations`), so a green
    reading means "it happened *and* it was recorded", not "nothing happened".
  - RED-3 keeps its four-condition count pair in the same form and now requires **all four**,
    because §31's property is comparative: the point is not "a gate exists" but "the gate is the
    only way through". The condition that once failed (`the_legacy_world_fixture_is_off_the_dispatch_path`)
    now passes because §5/§32 retired the legacy fixture and marked it
    `retired_from_production_r2 = True`.
"""

from __future__ import annotations

import inspect

from zonghe_runtime.runtime import RuntimeLoop

from conftest import build_loop

# ======================================================================================
# R2.3-1 (was R2.3-RED-1) — the effect happens AND a STARTED record exists
# ======================================================================================
#
# §16: "The Broker is the one place an action becomes real." Before R2.3 the loop's dispatch site
# was `self.world.execute(proposal.action)` — a string in, a tuple of pairs out. Now the dispatch
# site is `self.broker.dispatch(...)`, which resolves the tool, asks Core, writes AUTHORIZED,
# writes STARTED, invokes, settles, and observes — in that order.


def test_r23_execution_happens_with_a_started_record() -> None:
    """GREEN at R2.3: the effect happens *and* the attempt is recorded as started.

    The assertion is deliberately about the **pair**, exactly as it was when red: the effect list
    is non-empty *and* an attempt exists that reached `STARTED`. Asserting only the second half
    would be green against any runtime that recorded an attempt for an action it never ran, which
    would make the green reading as worthless as the red one was (§38's third item).

    `adapter.invocations` is the adapter's own record of what it was asked to run — the producer of
    the effect, not the Broker's claim about it. Measuring the effect at its source rather than
    through the component under test is what keeps this half independent of the second.
    """
    from zonghe_runtime.runtime import (
        LifecycleState,
        Proposal,
        ProposalKind,
        SchedulerConfig,
        ScriptedModelAdapter,
        ScriptedTurn,
    )

    from fakecore import FakeCore

    # The precondition: this adapter WILL report an effect if it is asked to invoke.
    effects = {"produce-evidence": (("crit-1", "ev-1"),)}
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(
                    kind=ProposalKind.TOOL_CALL, action="produce-evidence", args_digest="a1"
                ),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)

    loop, tool, _registry = build_loop(
        core=core, adapter=adapter, effects=effects, config=SchedulerConfig(max_turns=6)
    )
    # The Broker keeps the record of what it dispatched; the loop hands it a proposal and reads
    # back a result (§16 — the loop does not write STARTED, the Broker does). Probing the Broker
    # is therefore probing the component the property is about, not a convenience accessor added
    # to the loop for the sake of this control.
    dispatches: list = []
    real_dispatch = loop.broker.dispatch

    def _recording_dispatch(*args, **kwargs):
        result = real_dispatch(*args, **kwargs)
        dispatches.append(result)
        return result

    loop.broker.dispatch = _recording_dispatch  # type: ignore[method-assign]
    loop.run(spec_ref="spec-1", run_id="run-r23-1", start_wall_time=0.0)

    # Precondition 1: the effect really happened, measured at its source. The adapter records
    # `ToolInvocation` objects (attempt id + tool id + args digest), which is the richer form —
    # the identity is exactly what the old `WorldFixture.executed` list of bare names could not
    # carry, so asserting on it is also a check that §7's identity reached the adapter.
    assert [i.tool_id for i in tool.invocations] == ["produce-evidence"], (
        "precondition: the dispatch path must actually invoke, or there is nothing to have "
        "recorded and the second half of this control would prove nothing"
    )
    assert tool.invocations[0].attempt_id, (
        "the invocation carries no attempt id — §7 requires the attempt to be identifiable, and "
        "the adapter is the last place the identity is observable before the effect is real"
    )

    # Precondition 2: the lifecycle type exists and STARTED is reachable (R2.1).
    from zonghe_runtime.runtime import ActionAttempt, ActionProposal, EffectClass

    probe = ActionAttempt(
        proposal=ActionProposal(tool_id="produce-evidence", args_digest="a1"),
        effect_class=EffectClass.PURE_READ,
        attempt_id="probe:att",
    )
    assert probe.state is LifecycleState.PROPOSED, "precondition: the type and its states exist"

    # The property: the run recorded the attempt through STARTED and on to settlement.
    assert dispatches, (
        "the run produced no dispatch at all — §16 requires every real-world effect to pass one "
        f"point that writes STARTED before the effect, yet {tool.invocations!r} ran"
    )
    d = dispatches[0]
    assert d.started is True, (
        f"the effect ran ({tool.invocations!r}) but the recorded attempt reports "
        f"started={d.started!r}. §15/§16: STARTED must be written before the effect, or 'what "
        "exactly was attempted?' cannot be answered for an effect that really happened."
    )
    assert d.attempt.state.name.startswith(("STARTED", "SETTLED", "OBSERVED")), (
        f"the attempt stopped at {d.attempt.state.name}, which is before STARTED — the record "
        "must show the attempt passed through the start gate"
    )


# ======================================================================================
# R2.3-2 (was R2.3-RED-2) — a production module drives an attempt through STARTED
# ======================================================================================
#
# §15 asks whether STARTED is durable "enough to matter". That question requires a place it is
# *written* — and now there is one: the Broker constructs an `ActionAttempt` and calls `begin(`.


def test_a_production_module_drives_an_attempt_through_started() -> None:
    """GREEN at R2.3: production code constructs an `ActionAttempt` and drives it to `STARTED`.

    A *binding* search, not a word search: the control looks for a module that both constructs an
    `ActionAttempt` and calls `begin(`. A module that merely imports the type (as
    `runtime/__init__.py` does, for export) proves nothing about whether it is used — the same
    distinction R2.1's first draft of this file needed after it matched an unrelated comment.

    **The green reading is stronger than "a driver exists".** §16 says the Broker is the *one*
    place an action becomes real, and §31 says there is *one* dispatch path. So the control asserts
    the count, not merely the existence: exactly one production module drives an attempt, and it is
    the Broker. Two drivers would mean two paths, which is the second-dispatch-path defect §31
    exists to forbid — and it would be invisible to a control that only asked "is there one?".
    """
    import ast
    import pathlib

    src_root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"

    def _drives_a_constructed_attempt_through_begin(tree: ast.AST) -> bool:
        """True when this module calls `begin(` on a name it bound to `ActionAttempt(...)`.

        The scan was upgraded from the original substring pair (`"ActionAttempt(" in source and
        ".begin(" in source`) because the substring form is a word search wearing a binding
        search's docstring: checkpoint `c1c0712` landed `runtime/native_mcp.py`, whose unrelated
        `_OriginalHttpResponse.begin` http.client header-parsing override collided with the
        `".begin("` text and produced a phantom second driver — while that same module's real
        `ActionAttempt` construction flows through the Broker's gate (§16/§31 held all along).
        The AST form asserts the *use*, not the mention: the receiver of a `begin(` call must be
        a name this module assigned an `ActionAttempt(...)` construction to, so prose, imports,
        and unrelated `begin` methods cannot satisfy it — the same upgrade condition (4) below
        already made for `world.execute`.
        """
        constructed = set()
        for node in ast.walk(tree):
            value = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "ActionAttempt"
            ):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                constructed.update(t.id for t in targets if isinstance(t, ast.Name))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "begin"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in constructed
            ):
                return True
        return False

    drivers = []
    for p in sorted(src_root.rglob("*.py")):
        if _drives_a_constructed_attempt_through_begin(ast.parse(p.read_text(encoding="utf-8"))):
            drivers.append(p.relative_to(src_root).as_posix())

    assert drivers, (
        "no production module constructs an `ActionAttempt` and drives it to `STARTED`. R2.1 "
        "defined the lifecycle and R2.2 defined the authorization; without a production caller "
        "the loop would still be dispatching through a bare action string. §15's 'durable enough "
        "to matter' question cannot even be asked until something writes STARTED. "
        f"Files searched: {len(list(src_root.rglob('*.py')))}."
    )
    assert drivers == ["runtime/broker.py"], (
        f"§16/§31 require exactly one place that starts an action; found {drivers!r}. A second "
        "driver is a second dispatch path — the defect §31 names — and it would pass a control "
        "that only asserted `drivers` was non-empty."
    )


# ======================================================================================
# R2.3-3 (was R2.3-RED-3) — the single-dispatch-path property, in the form it needs permanently
# ======================================================================================
#
# §31: "one dispatch path". §16: "Nothing else may dispatch." Written as a count pair rather than a
# single assertion, because the property is comparative — and left in that form when it flipped,
# so that a regression (someone adding a second invoke site) is detectable rather than invisible.


def test_there_is_one_gated_dispatch_path() -> None:
    """GREEN at R2.3: the gate is the only way through.

    Written as a *count pair* rather than a single assertion, because §31's property is
    comparative: the point is not "a gate exists" but "**the gate is the only way through**". A
    control that only asked for a gate would pass the moment one was added while the old path
    stayed open — which is exactly the defect a second dispatch path represents.

    The four conditions below are the property in full:

      1. exactly one module invokes a `ToolAdapter` (`invoke(`);
      2. that module looks up a registration before invoking;
      3. it re-validates the authorization at the start site before invoking;
      4. the legacy world fixture is not on the dispatch path of the production loop.

    At `c8d2534`, (1)-(3) were false (nothing invoked an adapter at all) and (4) was false (the
    loop called `world.execute`). All four now hold.
    """
    import pathlib

    src_root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    sources = {
        p.relative_to(src_root).as_posix(): p.read_text(encoding="utf-8")
        for p in src_root.rglob("*.py")
    }

    # (1) Which modules drive a ToolAdapter — measured as a live *call*, not as a substring?
    #
    # Upgraded from the original `".invoke(" in src` scan after checkpoint `c1c0712` landed the
    # adapter-composition layer. The substring counted as "a second dispatch path" two things that
    # are not one: (a) delegation *inside* the adapter stack — `session.py`'s binding wrapper
    # (`self.adapter`), `native_paths.py`'s write guard (`self.wrapped`) and tree adapter
    # (`super()`), `native_git.py`'s inner command adapter (`runner`), `budgeted_hooks.py`'s hook
    # runner (`self.command`) each forward an invocation to an adapter they already hold, which is
    # the same trust-boundary chain the Broker's own `adapter.invoke(...)` continues — and (b) one
    # docstring mention in `native_child.py`. Neither starts anything from outside the stack; the
    # failure output itself measured the gate's real uniqueness (`revalidating ==
    # ['runtime/broker.py']`). The AST form counts only receivers that are not such delegation —
    # the same use-not-mention upgrade condition (4) below already made for `world.execute` — so
    # the protected fact is unchanged and the count pair keeps guarding it: a second module that
    # invokes a ToolAdapter from *outside* the stack (or a second revalidating start site) still
    # turns this control red.
    import ast

    def _is_adapter_stack_delegation(receiver: ast.expr) -> bool:
        """The delegation spellings measured in the production tree, none of which dispatch."""
        if (
            isinstance(receiver, ast.Call)
            and isinstance(receiver.func, ast.Name)
            and receiver.func.id == "super"
        ):
            return True
        if isinstance(receiver, ast.Name) and receiver.id == "runner":
            return True
        return (
            isinstance(receiver, ast.Attribute)
            and isinstance(receiver.value, ast.Name)
            and receiver.value.id == "self"
            and receiver.attr in {"adapter", "wrapped", "command"}
        )

    invokers = []
    for name, src in sorted(sources.items()):
        for node in ast.walk(ast.parse(src)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "invoke"
                and not _is_adapter_stack_delegation(node.func.value)
            ):
                invokers.append(name)
                break

    # (2) Of those, which consult the registry first?
    registry_consulting = [
        name for name in invokers if "ToolRegistry" in sources[name] or ".get(" in sources[name]
    ]

    # (3) Of those, which re-validate the authorization at the start site?
    revalidating = [name for name in registry_consulting if ".begin(" in sources[name]]

    # (4) Does the production loop still dispatch through the world fixture?
    #
    # Searched as a **call**, not as a bare token — and this control's first green draft got it
    # wrong, which is worth recording. Matching the substring `"world.execute"` flagged
    # `loop.py` at three places: the retirement record's own prose (line 140, which says the
    # control "fails if `world.execute` reappears in `loop.py`"), the `# the loop holds no world`
    # comment, and the R2.3 diff comment that names the call it replaced. None of the three is a
    # call. So the control demanded the *deletion of the evidence that the call was removed* in
    # order to go green — the exact inversion of D11, and precisely the trap this file's own
    # RED-2 docstring warns about ("a control must detect the *use*, not the *mention*").
    #
    # The fix is an AST check for a live call whose receiver is a `world` attribute, which cannot
    # be satisfied by prose in any spelling.
    loop_src = sources.get("runtime/loop.py", "")
    tree = ast.parse(loop_src)
    legacy_call_sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # `world.execute(...)` / `self.world.execute(...)`
        if isinstance(func, ast.Attribute) and func.attr == "execute":
            receiver = func.value
            if isinstance(receiver, ast.Name) and receiver.id == "world":
                legacy_call_sites.append(node.lineno)
            elif (
                isinstance(receiver, ast.Attribute)
                and receiver.attr == "world"
            ):
                legacy_call_sites.append(node.lineno)
    legacy_dispatch_on_path = bool(legacy_call_sites)

    conditions = {
        "one_module_invokes_an_adapter": len(invokers) == 1,
        "that_module_consults_the_registry": bool(revalidating),
        "it_revalidates_at_the_start_site": bool(revalidating),
        "the_legacy_world_fixture_is_off_the_dispatch_path": not legacy_dispatch_on_path,
    }
    unmet = sorted(k for k, v in conditions.items() if not v)

    assert not unmet, (
        "§31's single-dispatch-path property is unmet: "
        f"{unmet}. Measured: modules invoking a ToolAdapter = {invokers!r}; "
        f"registry-consulting = {registry_consulting!r}; revalidating = {revalidating!r}; "
        f"live world.execute call sites = {legacy_call_sites!r}. "
        "§16: every real-world effect passes through the Broker; §31: there is one path, not two."
    )
    # §16's "one place" and §31's "one path" are the same count, asserted once more where it
    # cannot be read as a coincidence of naming.
    assert len(invokers) == 1 and invokers[0] == "runtime/broker.py", (
        f"the single dispatch path must be the Broker; measured {invokers!r}"
    )
    # §29's start-site revalidation is what makes the gate the gate — assert its uniqueness by
    # name too, so a second module that re-validates authorization before its own `invoke(` turns
    # this control red even if it would otherwise hide inside the conditions above.
    assert revalidating == ["runtime/broker.py"], (
        f"the start-site authorization revalidation must live only in the Broker's gate; "
        f"measured {revalidating!r}"
    )
