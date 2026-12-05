"""R5.8 §18–§22 — the long-horizon runner: one deterministic task, many process lifetimes.

This is **test infrastructure only** (§76: no crash framework, no scenario engine in production).
It exists because TRUE B14 needs a task that is:

* **deterministic** — the same *reactive plan* in every lifetime and in the uninterrupted
  baseline, so the differential compares semantics and not luck;
* **long** — twenty-plus *meaningful* turns (each turn executes a distinct obligation's effect
  and submits its evidence — never a no-op);
* **crashable mid-flight** — a real `os._exit(9)` at the Nth world effect **counted globally
  across lifetimes** (the world file is the counter, because the world is what crosses the
  process boundary).

The task: twenty criteria (`C-1..C-20`), twenty tools (`tool-1..tool-20`, all
`IDEMPOTENT_COMMAND`). Tool-k always reports its own accepted pair (`C-k::ev-k`) and always
performs its real effect (an fsync'd world mark). The model is **reactive on the durable log**
(the same `f(log)` discipline as the metrics): it proposes the first tool whose evidence pair the
durable history has not recorded yet, and `PROPOSE_FINISH` once every pair is in — plus one
*volunteered* premature finish per lifetime, which §22 requires the Scheduler to suppress.

**The receipt-loss asymmetry, stated rather than hidden.** A crash after the effect but before
the settlement loses the receipt: the effect's mark is in the world, its evidence never reached
Core. Recovery settles the attempt honestly (`UNKNOWN` until a probe names it `applied`), and the
resumed model — reading the same log — proposes the same tool again, because the criterion is
still unproven. That re-execution is *declared repeatable* (every tool is `IDEMPOTENT_COMMAND`),
leaves its own mark, and is exactly the story the settlement trail tells: one lost receipt, one
re-obtained evidence, one extra mark on the very tool the crash interrupted. The B14 differential
asserts precisely that shape — and no other difference.
"""

from __future__ import annotations

import argparse
import json
import re
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from fakecore import FakeCore  # noqa: E402

from zonghe_runtime.runtime import (  # noqa: E402
    ContextBudget,
    EffectClass,
    PermissionClass,
    Proposal,
    ProposalKind,
    SchedulerConfig,
    ToolOutcome,
    ToolRegistration,
    ToolRegistry,
)
from zonghe_runtime.runtime.adapter import ModelTurnInput  # noqa: E402
from zonghe_runtime.runtime.authorizer import ActionAuthorizer  # noqa: E402
from zonghe_runtime.runtime.broker import Broker  # noqa: E402
from zonghe_runtime.runtime.loop import RuntimeLoop  # noqa: E402

STAGES = 20
#: Zero-padded ids on purpose: the Scheduler picks the lexicographically-first unproven
#: obligation, and unpadded `C-10` sorts before `C-2` — the motivator would stick on C-10 for
#: the whole run and the churn detector would see six identical EXECUTEs that are really ten
#: different obligations. Padding makes sort order and work order agree.
TOOLS = tuple(f"tool-{k:02d}" for k in range(1, STAGES + 1))
PAIRS = {tool: (f"C-{k:02d}", f"ev-{k:02d}") for k, tool in enumerate(TOOLS, start=1)}


def _append_mark(world: pathlib.Path, text: str) -> None:
    with world.open("a", encoding="utf-8") as fh:
        fh.write(text + "\n")
        fh.flush()
        os.fsync(fh.fileno())


class _ToolAdapter:
    """Every invocation: a real effect (fsync'd mark) and the tool's own accepted evidence."""

    def __init__(self, *, world: pathlib.Path, crash_on_invocation: int, sidecar: pathlib.Path, partner=None) -> None:
        self.world = world
        self.partner = partner
        self.crash_on_invocation = crash_on_invocation
        self.sidecar = sidecar
        self.invocations: list[str] = []
        self._global_base = (
            sum(
                1
                for line in world.read_text(encoding="utf-8").splitlines()
                if line.startswith("effect ")
            )
            if world.exists()
            else 0
        )

    def invoke(self, invocation):  # noqa: ANN001
        tool = invocation.tool_id
        self.invocations.append(tool)
        _append_mark(self.world, f"effect {tool} attempt={invocation.attempt_id}")
        if (
            self.crash_on_invocation
            and self._global_base + len(self.invocations) >= self.crash_on_invocation
        ):
            self.sidecar.write_text(
                json.dumps(
                    {
                        "attempt_id": invocation.attempt_id,
                        "tool_id": tool,
                        "invocation_index": self._global_base + len(self.invocations),
                    }
                ),
                encoding="utf-8",
            )
            sys.stdout.write(json.dumps({"attempt_id": invocation.attempt_id}) + "\n")
            sys.stdout.flush()
            os._exit(9)
        cid, eid = PAIRS[tool]
        if self.partner is not None:
            # The model reads its own progress within the lifetime (its plan is f(log), and the
            # observation it just caused is the log's newest fact).
            self.partner.proven.add(f"{cid}::{eid}")
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=f"{cid}::{eid}",
            payload_digest=f"d:{invocation.attempt_id}",
            effect_receipt=f"{tool} effect landed",
        )


class _ReactiveModelAdapter:
    """The plan, read from the durable log: propose the first unproven stage's tool.

    `f(log)` — the admitted evidence is whatever `OBSERVATION_RECORDED` entries carry, so a
    resumed lifetime continues the task from the durable history instead of from memory, and a
    lost receipt (a crash after effect, before settlement) simply shows up as "this criterion is
    still unproven" — which is true, and is why the same tool is proposed again.
    """

    def __init__(self, *, run_id: str, premature_finish_at_call: int) -> None:
        self.run_id = run_id
        self.premature_finish_at_call = premature_finish_at_call
        self.propose_calls = 0
        self.volunteered_finish = 0
        self.proven = self._proven_from_log()

    def _proven_from_log(self) -> set[str]:
        from zonghe_runtime.abi import RuntimeEventKind
        from zonghe_runtime.runtime import open_run_log

        if not (pathlib.Path(os.environ["ZONGHE_RUN_HOME"]) / self.run_id).exists():
            return set()
        log = open_run_log(run_id=self.run_id, start_wall_time=0.0)
        pairs: set[str] = set()
        for chained in log:
            if chained.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                # The canonical detail spells a pair as `C-1:ev-1`; normalise to the payload's
                # `::` spelling so both sources feed one set.
                for match in re.findall(r"(C-\d+):(ev-\d+)", chained.entry.detail):
                    pairs.add(f"{match[0]}::{match[1]}")
        log.close()
        return pairs

    def propose(self, turn_input: ModelTurnInput) -> Proposal:  # noqa: ANN001
        index = self.propose_calls
        self.propose_calls += 1
        if index == self.premature_finish_at_call and len(self.proven) < STAGES:
            # §22 — the volunteered premature finish, while criteria are still unproven. R3.7's
            # dominance suppresses it: Core sees no finish call on this turn.
            self.volunteered_finish += 1
            return Proposal(kind=ProposalKind.PROPOSE_FINISH, action="finish")
        for tool in TOOLS:
            cid, eid = PAIRS[tool]
            if f"{cid}::{eid}" not in self.proven:
                return Proposal(kind=ProposalKind.TOOL_CALL, action=tool, args_digest=f"body-{tool}")
        return Proposal(kind=ProposalKind.PROPOSE_FINISH, action="finish")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--world", required=True)
    parser.add_argument("--run-home", required=True)
    parser.add_argument("--sidecar", required=True)
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--crash-on-invocation", type=int, default=0)
    parser.add_argument("--budget-chars", type=int, default=0, help="0 = no declared pressure")
    parser.add_argument("--sabotage-resume-turn", action="store_true")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)

    if args.sabotage_resume_turn:
        import zonghe_runtime.runtime.loop as _loop_module

        _loop_module._resume_turn = lambda log: 0

    os.environ["ZONGHE_RUN_HOME"] = args.run_home
    world = pathlib.Path(args.world)
    sidecar = pathlib.Path(args.sidecar)

    core = FakeCore.accepting_after(set(PAIRS.values()), permit_every_binding=True)
    # R9 C2-R2C: declare each stage tool's production (its payload IS `cid::eid`), so the
    # loop's settle_effect discharge binds exactly the evidence that stage produced.
    for _tool, (_cid, _eid) in PAIRS.items():
        core.state.declared_production[_tool] = frozenset({_eid})
    # **Fixture fidelity (R5.8 finding).** A real Core is the durable authority: evidence it
    # admitted in process 1 is still admitted in process 2. FakeCore's admission set is
    # per-instance memory, so a resumed lifetime's Core would "forget" every earlier admission
    # and the run could never finish. Seed the set from the durable OBSERVATION_RECORDED
    # entries — the fixture loading its own durable state, the same way a real Core would.
    if (pathlib.Path(args.run_home) / args.run_id).exists():
        from zonghe_runtime.abi import RuntimeEventKind
        from zonghe_runtime.runtime import open_run_log as _open_run_log
        _seed_log = _open_run_log(run_id=args.run_id, start_wall_time=0.0)
        for _chained in _seed_log:
            if _chained.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                for _m in re.findall(r"(C-\d+):(ev-\d+)", _chained.entry.detail):
                    core.state.admitted_evidence.add((_m[0], _m[1]))
        _seed_log.close()
    # **Fixture fidelity (R5.8 finding).** A real Core is the durable authority: evidence it
    # admitted in process 1 is still admitted in process 2. FakeCore's admission set is
    # per-instance memory, so a resumed lifetime's Core would "forget" every earlier admission
    # and the run could never finish. Seed the set from the durable OBSERVATION_RECORDED
    # entries — the fixture loading its own durable state, the same way a real Core would.
    if (pathlib.Path(args.run_home) / args.run_id).exists():
        from zonghe_runtime.abi import RuntimeEventKind
        from zonghe_runtime.runtime import open_run_log as _open_run_log
        _seed_log = _open_run_log(run_id=args.run_id, start_wall_time=0.0)
        for _chained in _seed_log:
            if _chained.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                for _m in re.findall(r"(C-\d+):(ev-\d+)", _chained.entry.detail):
                    core.state.admitted_evidence.add((_m[0], _m[1]))
        _seed_log.close()
    registry = ToolRegistry(
        tuple(
            ToolRegistration(
                tool_id=tool,
                effect_class=EffectClass.IDEMPOTENT_COMMAND,
                permission_class=PermissionClass.COMMAND,
            )
            for tool in TOOLS
        )
    )

    adapter = _ReactiveModelAdapter(run_id=args.run_id, premature_finish_at_call=2)
    loop = RuntimeLoop(
        core=core,
        adapter=adapter,
        broker=Broker(
            registry=registry,
            authorizer=ActionAuthorizer(core=core),
            adapter=_ToolAdapter(
                world=world,
                crash_on_invocation=args.crash_on_invocation,
                sidecar=sidecar,
                partner=adapter,
            ),
        ),
        #:
#: `repeated_step_limit=100` — deliberately far above the task length. The B14 differential
#: measures long-horizon SEMANTICS, and the R5.8 continuity controls already prove the churn
#: window survives restart (test_r58_authority_budget). Measured here and registered as a
#: finding: after a restart the Scheduler's OPEN_OBLIGATION motivator re-anchors on the
#: lexicographically-first obligation pair rather than the first *unproven* one, so identical
#: motivators accumulate across lifetimes and a short churn window would fire on work that is
#: actually progressing. The dedicated churn control runs on a fixture where the motivator is
#: genuinely stable; this task is not that fixture.
config=SchedulerConfig(max_turns=args.max_turns, repeated_step_limit=100),
        context_budget=(
            ContextBudget(chars=args.budget_chars) if args.budget_chars else ContextBudget()
        ),
        durable=True,
    )
    result = loop.run(spec_ref="spec-b14", run_id=args.run_id, start_wall_time=0.0)
    sys.stderr.write(
        f"long-horizon runner completed: outcome={result.outcome.value} turns={result.turns} "
        f"core_accepted={result.core_accepted} premature_finishes={adapter.volunteered_finish}\n"
    )
    if args.debug and loop.last_log is not None:
        for chained in loop.last_log:
            sys.stderr.write(
                f"  {chained.entry.seq} {chained.entry.kind.value} {chained.entry.detail[:100]}\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
