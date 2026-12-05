"""R5 — a runner that performs a real effect and then kills its own process.

Invoked by the recovery controls as a subprocess:

    python tests/crashpoints/run_and_die.py \
        --run-id r5-b8 --world <file> --run-home <dir> --crash-at C4 [--marks-sidecar <file>]

It is deliberately a *script* rather than a fixture: §39 requires durability to cross a real process
boundary, and the only honest way to test that is to run the production loop in a fresh interpreter,
let it write what it writes, and then die with `os._exit` so no `finally`, no `atexit`, and no
interpreter shutdown can flush anything on its way out.

**What "kill" means here.** `os._exit(9)` terminates the process immediately — no exception handling,
no buffering flush, no teardown. An exception caught by the same process (§77) would leave every
in-memory object alive and prove nothing.

The runner prints one JSON line to stdout describing what it did before dying, so the parent can
compare its own reconstruction against the runner's own account *without* trusting that account as
truth: the durable artefacts and the world file are the evidence, and the JSON is a convenience.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import uuid

# The test package must be importable in this interpreter. The parent sets PYTHONPATH.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from crashpoints import CrashPoint  # noqa: E402

from fakecore import FakeCore  # noqa: E402

from zonghe_runtime.runtime import (  # noqa: E402
    DeterministicToolAdapter,
    EffectClass,
    PermissionClass,
    Proposal,
    ProposalKind,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    ToolOutcome,
    ToolRegistration,
    ToolRegistry,
)
from zonghe_runtime.runtime.broker import Broker  # noqa: E402
from zonghe_runtime.runtime.authorizer import ActionAuthorizer  # noqa: E402
from zonghe_runtime.runtime.loop import RuntimeLoop  # noqa: E402


def _append_mark(world: pathlib.Path, text: str) -> None:
    """The world effect: append a line and **fsync**, so it is on disk before the process dies.

    This is the B8 effect (§51): a non-idempotent journal append. Without the fsync the crash could
    lose the very effect the test is about, and the test would then be measuring the file cache
    rather than the Runtime.
    """
    with world.open("a", encoding="utf-8") as fh:
        fh.write(text + "\n")
        fh.flush()
        os.fsync(fh.fileno())


class _CrashingAdapter:
    """A tool adapter that performs a real world effect and then dies at a named point.

    `session_id` stands for the model/provider session this adapter is part of (R5.8 §10): the
    resumed process must be able to prove its adapter is a *different session*, and the sidecar is
    the dying process's own account of which session it lost.

    R5.8 additions, all test instrumentation (§76 — no crash framework in production):
    `crash_on_invocation` lets a benchmark die at the Nth effect rather than the first, which is
    what the long-horizon controls need to crash *mid-churn*.
    """

    def __init__(
        self,
        *,
        world: pathlib.Path,
        crash_at: CrashPoint,
        sidecar: pathlib.Path,
        crash_on_invocation: int = 1,
    ) -> None:
        self.world = world
        self.crash_at = crash_at
        self.sidecar = sidecar
        self.crash_on_invocation = crash_on_invocation
        self.session_id = f"provider-{uuid.uuid4().hex[:8]}"
        self.invocations: list[object] = []

    def invoke(self, invocation):  # noqa: ANN001, ANN201 — mirrors ToolAdapter
        self.invocations.append(invocation)
        if (
            len(self.invocations) >= self.crash_on_invocation
            and self.crash_at is CrashPoint.C3_AFTER_DURABLE_STARTED_BEFORE_INVOKE
        ):
            # STARTED should already be durable; the effect must not happen.
            self._die(invocation, world_effect=False)
        _append_mark(self.world, f"effect attempt={invocation.attempt_id}")
        if (
            len(self.invocations) >= self.crash_on_invocation
            and self.crash_at is CrashPoint.C4_AFTER_WORLD_EFFECT_BEFORE_SETTLEMENT
        ):
            self._die(invocation, world_effect=True)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload="criterion-1::evidence-1",
            payload_digest="d:mark",
            effect_receipt=f"appended mark for {invocation.attempt_id}",
        )

    def _die(self, invocation, *, world_effect: bool) -> None:  # noqa: ANN001
        self.sidecar.write_text(
            json.dumps(
                {
                    "attempt_id": invocation.attempt_id,
                    "invocation_id": getattr(invocation, "invocation_id", ""),
                    "tool_id": invocation.tool_id,
                    "args_digest": invocation.args_digest,
                    "crash_at": self.crash_at.value,
                    "world_effect": world_effect,
                    "session_id": self.session_id,
                    "model_turns": len(
                        [i for i in self.invocations]
                    ),
                }
            ),
            encoding="utf-8",
        )
        sys.stdout.write(
            json.dumps({"crash_at": self.crash_at.value, "attempt_id": invocation.attempt_id}) + "\n"
        )
        sys.stdout.flush()
        # Immediate termination: no finally, no atexit, no interpreter shutdown.
        os._exit(9)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--world", required=True)
    parser.add_argument("--run-home", required=True)
    parser.add_argument("--sidecar", required=True)
    parser.add_argument("--spec-ref", default="spec-r5")
    #: The declared effect class. Defaults to the non-idempotent command, because that is the class
    #: whose recovery is the hardest case: §24's "must never auto-replay" is about this one.
    parser.add_argument("--effect-class", default="NON_IDEMPOTENT_COMMAND")
    #: `NONE` = never die; the runner runs the loop to its typed terminal outcome and exits 3.
    parser.add_argument("--crash-at", default="C4")
    #: How many scripted model turns the runner carries (the loop stops earlier on its own bounds).
    parser.add_argument("--turns", type=int, default=4)
    #: The loop's turn budget for this lifetime. The *run's* budget continuity across lifetimes is
    #: what the R5.8 budget controls measure.
    parser.add_argument("--max-turns", type=int, default=3)
    #: Die at the Nth tool invocation rather than the first (long-horizon mid-churn crashes).
    parser.add_argument("--crash-on-invocation", type=int, default=1)
    #: `accepting` = the evidence-admitting fixture; `missing` = evidence is never admissible, so
    #: the Scheduler keeps working the same deficit — the no-convergence task §27 needs.
    parser.add_argument("--core-mode", choices=("accepting", "missing"), default="accepting")
    #: §24's removal-proof switch: zero the durable turn seeding in THIS process only, so a
    #: resumed lifetime mints a fresh budget and the extra work becomes measurable.
    parser.add_argument("--sabotage-resume-turn", action="store_true")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)

    if args.sabotage_resume_turn:
        import zonghe_runtime.runtime.loop as _loop_module

        _loop_module._resume_turn = lambda log: 0

    crash_at = CrashPoint(args.crash_at) if args.crash_at != "NONE" else None
    world = pathlib.Path(args.world)
    sidecar = pathlib.Path(args.sidecar)
    # The durable root the Runtime will use. Set before anything constructs a run, so the runner and
    # the recovery controls agree on one location without either of them inventing a convention.
    os.environ["ZONGHE_RUN_HOME"] = args.run_home

    adapter = _CrashingAdapter(
        world=world,
        crash_at=crash_at or CrashPoint.C7_AFTER_FINISH_PROPOSAL,
        sidecar=sidecar,
        crash_on_invocation=args.crash_on_invocation,
    )

    # The class the caller declared. `NON_IDEMPOTENT_COMMAND` is the default because its replay is
    # the harm (§24); `IDEMPOTENT_COMMAND` is what a probe-based reconciliation scenario declares.
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="journal-append",
                effect_class=EffectClass(args.effect_class),
                permission_class=PermissionClass.COMMAND,
            ),
        )
    )
    # An open obligation, so the Scheduler's first step is EXECUTE and the tool really runs; the
    # evidence is never produced, so the run cannot accidentally finish before the crash point.
    # `missing` mode swaps in B5's fixture: the tool's evidence is never admissible, so the run
    # keeps working the same deficit — the no-convergence shape the budget controls need.
    if args.core_mode == "missing":
        core = FakeCore.missing_evidence({("C-1", "ev-1")}, permit_every_binding=True)
    else:
        core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=adapter,
    )
    loop = RuntimeLoop(
        core=core,
        adapter=ScriptedModelAdapter(
            [
                ScriptedTurn(
                    proposal=Proposal(
                        kind=ProposalKind.TOOL_CALL,
                        action="journal-append",
                        args_digest="body-1",
                    )
                )
                for _ in range(args.turns)
            ]
        ),
        broker=broker,
        config=SchedulerConfig(max_turns=args.max_turns, repeated_step_limit=3),
        # §11/§74 — the Log, durably implemented. Same primitive, a file behind it: the whole point
        # of the runner is that the *process* dies, so what it leaves must not be an object.
        durable=True,
    )
    loop.run(spec_ref=args.spec_ref, run_id=args.run_id, start_wall_time=0.0)
    if args.debug and loop.last_log is not None:
        for chained in loop.last_log:
            sys.stderr.write(
                f"  {chained.entry.seq} {chained.entry.kind.value} {chained.entry.detail[:100]}\n"
            )
        sys.stderr.write(f"  invocations: {len(adapter.invocations)}\n")
    # If the crash point never fired, say so rather than exiting 0 in silence.
    sys.stderr.write("runner completed without crashing\n")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
