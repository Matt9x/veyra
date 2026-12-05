"""R2.1 — the controls for Action identity, effect classification, and the authorization gate.

The owner's §37:

    "Before implementation prove red:
       - action with no identity can be executed today;
       - model can currently provide an undeclared effectful action;
       - no effect-class binding exists.
     Then minimally implement."

**The first two were RED at `60f6446`.** The red reading was the evidence that R2.1 had real work
to do, and it is kept (owner §50: *"Do not squash away red evidence."*) — in the commit that
produced it, not by staying red here.

**They are now GREEN, gated by R2.3's Broker.** R2.1 built the identity and the effect-class
binding as *types*; the controls below are the loop-level statement that the types are actually
reached by a production run. That gap — types with no production caller — is why these two stayed
red through R2.1 and R2.2 and only closed when the Broker became the single dispatch path (§16).

The third control was always green and is retained because it asserts a property that must not
regress.

Why "prove red first" is not ceremony. Each control below asserts a property R2 claims to
establish. Written *after* implementation, a control proves only that the implementation is
self-consistent — it cannot distinguish "the property holds" from "the property was never
possible to violate". Written *before*, it demonstrates the violation was reachable, so the later
green reading means something.

Each control therefore asserts a **strengthened** property (what must become true), and carries
a matching `*_can_go_red` sibling in the R2.1 implementation control file that proves the
strengthened property can be sabotaged. A control that cannot go red is itself a defect (§20).
"""

from __future__ import annotations

import ast
import inspect

import pytest

from zonghe_runtime.runtime import RuntimeLoop

from conftest import build_loop

# ======================================================================================
# R2.1-1 (was R2.1-RED-1) — an executed action carries its identity
# ======================================================================================
#
# §7: "Before any execution: every action attempt gets a stable identity." Before R2.3 the loop
# called `self.world.execute(proposal.action)` — a bare string, positionally. Now the loop hands the
# `Broker` an `ActionProposal` plus an `attempt_id` and an `invocation_id`, and the Broker builds an
# `ActionAttempt` whose `ActionIdentity` binds the attempt to the exact tool and args digest. So
# "what exactly was authorised?" is answerable from the record.


def test_executed_action_carries_identity() -> None:
    """GREEN at R2.3: the dispatch entry point takes an identity, not a bare action name.

    This is deliberately a *signature* control rather than a behavioural one, and it stays one.
    A behavioural control ("run a loop and look for an id") would depend on which fixture ran; the
    signature is the invariant: is there a parameter through which an identity *could* arrive?

    The strengthened property R2.1 had to establish is that there is. The 2.3 answer is
    `Broker.dispatch`, which takes `attempt_id` and `invocation_id` as required keywords — an
    identity that cannot be omitted because it is part of the call's mandatory shape, rather than
    a default the caller may forget.
    """
    from zonghe_runtime.runtime import Broker

    params = inspect.signature(Broker.dispatch).parameters
    names = set(params)
    required = {
        name
        for name, p in params.items()
        if p.default is inspect.Parameter.empty
        and p.kind
        in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }

    identity_carrying = {"attempt", "attempt_id", "action_id", "identity", "authorization"}
    present = identity_carrying & names
    assert present, (
        f"`Broker.dispatch` takes {sorted(names)} and carries no attempt identity. §7 requires "
        "every attempt to be identifiable before execution: 'What exact thing was authorised?' "
        "must be answerable."
    )

    # Stronger than "a parameter exists": the identity must not be optional, or a caller can
    # dispatch anonymously by omitting it.
    assert {"attempt_id"} <= required, (
        f"the attempt identity is present but not required: optional={sorted(names - required)}. "
        "§7's identity is only load-bearing if a dispatch cannot happen without one."
    )

    # And the legacy path must not come back as a second, identity-free entry point. Checked on
    # the *call*, not the mention — the retirement record legitimately names the old call in prose.
    import pathlib

    loop_src = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src" / "zonghe_runtime" / "runtime" / "loop.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(loop_src)
    live_legacy_calls = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "execute"
        and (
            (isinstance(node.func.value, ast.Name) and node.func.value.id == "world")
            or (isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "world")
        )
    ]
    assert not live_legacy_calls, (
        f"a call to `world.execute` is live at line(s) {live_legacy_calls} — the identity-free "
        "dispatch path is back, and §31 permits one path only."
    )


# ======================================================================================
# R2.1-2 (was R2.1-RED-2) — an undeclared effectful action cannot execute
# ======================================================================================
#
# §8: effect class must not be model-controlled. §20: a tool with no declared effect class must
# NOT execute. Before R2.3 `Proposal` carried `kind`, `action`, `args_digest`, `rationale` — and
# the loop executed `proposal.action` unconditionally, consulting no registry. Now the Broker
# resolves the proposal through the `ToolRegistry` before anything else, and an unregistered tool
# raises `UnknownTool`, which the Broker converts into a typed refusal with **no STARTED record**.


def test_model_cannot_provide_an_undeclared_effectful_action() -> None:
    """GREEN at R2.3: an action nobody declared does not start.

    The owner's §37 asks whether an undeclared effectful action *can be executed today* — so the
    honest answer is measured, not scanned: this is a real run whose model names a tool that is
    absent from the registry, and the assertion is that the effect did **not** happen.

    The complementary half — that the refusal leaves *no STARTED record* rather than merely
    failing to produce evidence — is asserted in
    `test_r23_broker_lifecycle.py::test_undeclared_effect_class_does_not_start_and_leaves_no_started_record`,
    which is the §20 negative control proper. This control keeps the lighter, loop-level
    statement, because it is the one §37 asked to be proved red first.
    """
    from zonghe_runtime.runtime import (
        Proposal,
        ProposalKind,
        SchedulerConfig,
        ScriptedModelAdapter,
        ScriptedTurn,
    )

    from fakecore import FakeCore

    # The model names an action nobody declared, and the *adapter* would happily produce evidence
    # for it if it were ever asked. That makes the refusal attributable to the missing
    # *declaration* rather than to the tool being imaginary.
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(
                    kind=ProposalKind.TOOL_CALL,
                    action="never-declared-effectful-action",
                    args_digest="a1",
                ),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)

    # `effects` is empty, so the derived registry has no entry for the named action. Note this is
    # declared *through the registry*, not through the adapter's willingness: pass the adapter the
    # effect but register nothing, so the only thing standing between proposal and effect is the
    # declaration.
    from zonghe_runtime.runtime import DeterministicToolAdapter, ToolRegistry

    tool = DeterministicToolAdapter(
        effects={"never-declared-effectful-action": (("crit-1", "ev-1"),)}
    )
    loop, _t, _r = build_loop(
        core=core,
        adapter=adapter,
        tools=tool,
        registry=ToolRegistry(()),  # nothing declared
        config=SchedulerConfig(max_turns=6),
    )
    loop.run(spec_ref="spec-1", run_id="run-r21-2", start_wall_time=0.0)

    # The strengthened property R2.1 had to establish: this list must be EMPTY, because an
    # undeclared effect must not start.
    assert tool.invocations == [], (
        "an action with no declared effect class executed anyway "
        f"(invocations={[i.tool_id for i in tool.invocations]!r}). §20 requires the runtime to "
        "refuse rather than choose 'probably safe', with no STARTED record."
    )


# ======================================================================================
# R2.1-3 — an effect-class binding exists in the production tree
# ======================================================================================
#
# §9: effect class is a property of the ToolAdapter/tool registration. §34 anticipates an
# "effect-class declaration" mechanism. This control asserts the binding exists, by measurement over
# the production tree rather than by a literal grep of one word: the search is for the *concept*
# (an effect/recovery classification) in any spelling the mirror would use.


def test_an_effect_class_binding_exists() -> None:
    """GREEN: production modules bind an effect class and a recovery policy to a tool.

    **This control has already been corrected once, and the correction matters.** Its first
    draft matched the bare token `idempotent`, which appears in `envelope.py:114` inside the
    unrelated sentence *"Same id ⇒ must be idempotent"* (a replay-key comment). That made the
    control **pass for the wrong reason** — a false RED claim, which is the mirror image of the
    §20 defect. It is recorded here rather than silently repaired because "my control was
    detecting the wrong thing" is precisely the class of error this project keeps re-learning.

    The corrected search looks for a **binding**: a classification attached to an action/tool,
    or a replay-permission question. Bare adjectives and prose are excluded.

    The green reading asserts the *shape* of the binding, not merely its presence, because
    presence alone is satisfiable by a single type declaration with no user. Three things must
    hold together:

      1. the class is **attached** where a tool is declared (`effect_class=EffectClass.…` in a
         `ToolRegistration`);
      2. the class is **consumed** — read back out of a registration and used to answer a
         question (`registration.effect_class` / `policy_for(` / `replay_permitted(`);
      3. the consumption happens in a module **other than** the one that declares the enum, in at
         least two files, so that the binding is wired rather than co-located vocabulary.

    **Corrected while flipping green, and the near-miss is worth recording.** This control's
    green draft searched for `classify_effect(` and `assert_replay_allowed(`, copied from Core's
    vocabulary. Neither exists in the Runtime, so the control demanded a symbol the design never
    chose — a control asserting an *implementation* rather than a *property*. It would have been
    "green" only by weakening itself. The design instead consumes the class through
    `ToolRegistry.get()` → `ToolRegistration.effect_class` → `ActionAttempt.effect_class` →
    `policy_for` / `replay_permitted`, which is the same property expressed in this Runtime's own
    spelling. (Core's `classify_effect` remains the authority for *what* the class means; the
    Runtime mirrors the taxonomy, not the call graph — see `effect_class.py`'s mirror header.)
    """
    import pathlib
    import re

    src_root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    production = sorted(p for p in src_root.rglob("*.py"))

    # A *binding*, not a word: a class name, a policy name, or a classification call. The
    # `\bEffectClass\b`-style patterns are anchored to identifiers; the callable forms require
    # parentheses so that prose cannot match.
    binding = re.compile(
        r"\bEffectClass\b|\bRecoveryPolicy\b|effect_class\s*[:=]|recovery_policy\s*[:=]|"
        r"\bpolicy_for\s*\(|\breplay_permitted\s*\(|\bdeclared_effect\b",
    )
    attached = re.compile(r"effect_class\s*=\s*EffectClass\.")
    # Consuming the class *read back from a registration or an attempt* — not declaring it.
    consumed = re.compile(
        r"\.effect_class\b|registration\.effect_class|\bpolicy_for\s*\(|\breplay_permitted\s*\("
    )
    declares_the_vocabulary = "runtime/effect_class.py"

    sources = {p.relative_to(src_root).as_posix(): p.read_text(encoding="utf-8") for p in production}
    hits = {n: binding.findall(s) for n, s in sources.items()}
    hits = {n: f for n, f in hits.items() if f}

    assert hits, (
        "no production module binds an effect class or recovery policy to an action "
        f"({len(production)} modules searched, binding-pattern). §9/§34 require the "
        "effect-class binding to exist before any execution can be gated on it."
    )

    attaching_modules = sorted(n for n, s in sources.items() if attached.search(s))
    consuming_modules = sorted(
        n for n, s in sources.items() if consumed.search(s) and n != declares_the_vocabulary
    )

    assert attaching_modules, (
        "the effect-class vocabulary exists but is never attached to a tool — a declaration no "
        "registration carries is a type with no user (§9: the effect class is a property of the "
        "tool registration)."
    )
    assert consuming_modules, (
        f"no module outside {declares_the_vocabulary} ever *reads* an effect class back and asks "
        "it a question, so the binding is decorative. §9/§34 require the classification to gate "
        "something, not merely to be declared."
    )
    assert len(set(attaching_modules) | set(consuming_modules)) >= 2, (
        "the binding lives in a single module, which is consistent with a vocabulary that exists "
        "but is not wired: the classification must be attached where tools are declared *and* "
        "consumed where actions are dispatched. "
        f"attaching={attaching_modules!r} consuming={consuming_modules!r}"
    )
