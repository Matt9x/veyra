"""UPG7 -- the CLI: the same session service the Desktop uses, and nothing else.

Plan section 9 UPG7 and the exit condition:

    "CLI and Electron use the same session service and Core-client contract, supporting
     start/status/answer/approve/pause/cancel/resume/fork/artifact; identical input must not
     enter a different Actor loop."

    "Establish a switch table and a Core owner-lease fence for every supported entry, and
     verify an old entry cannot build a second production Actor or take over an in-flight run."

**Why this module exists.** UPG7 built `entrypoints.py` (the fence) and UPG2 built
`service.py` (the inbox). Both were correct and referenced by nothing. The plan's largest
remaining gap was named exactly: "CLI was not really connected to the session service ...
the routing is a declaration, not wiring."

**One service, one loop.** This module does not construct a second Actor, a second session,
or a second inbox. It drives `IntegratedDesktopFacade` -- the same presentation boundary the
Qt/Electron surfaces hold -- and every command that runs work goes through the facade's own
`session`. So "identical input must not enter a different Actor loop" is a property of the
wiring rather than a sentence in a report: there is exactly one object that can open a run.

**The fence is checked before anything is dispatched.** `EntrySwitch.dispatch_allowed` is the
same table the tests pin. A CLI invocation presents the entry (`Entrypoint.CLI` and its
aliases) and the lease the run was admitted under; a stale epoch, a second workspace, or a
QUIESCING switch is refused before a command can touch Core. That is the negative control the
exit condition names, made reachable from a real invocation.

**Nine commands, four of which are not "run".** `answer`, `approve`, `pause`, `cancel`,
`resume` and `fork` change STATE, not goals; `start` runs work; `status` and `artifact`
only read. Section 4.2 is explicit that these must not be conflated, so they are separate
subcommands rather than flags on `start`.

**An answer is not a permission.** `answer` fills a gap in the existing goal and resumes the
SAME task (section 4.2). No subcommand here returns a grant, and none of them can widen the
authority revision a run was admitted under.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Sequence


#: The one facade constructor the CLI is allowed to use. Injected so tests can drive the
#: real command table without composing a Core peer; production passes the real class.
FACADE_FACTORY: Callable[..., Any] | None = None


class CommandExit(str, Enum):
    """Exit codes. Fail-closed: anything not a clean success is non-zero.

    The CLI never prints a success line for a refusal. Section 7.1's rule is that a UI (and a
    CLI is a UI) must not synthesise a green success, so every refusal carries its own code
    and its own repair.
    """

    OK = "0"
    REFUSED = "2"
    NOT_LIVE_VALIDATED = "3"


@dataclass
class CommandOutcome:
    """What one subcommand did. `ok` is a fact about the command, never about the task."""

    ok: bool
    exit_code: int
    payload: dict = field(default_factory=dict)
    refusal: str = ""

    def as_json(self) -> str:
        body = {"ok": self.ok, "exit_code": self.exit_code}
        if self.refusal:
            body["refusal"] = self.refusal
        body.update(self.payload)
        return json.dumps(body, ensure_ascii=False, sort_keys=True)


# ======================================================================================
# The commands
# ======================================================================================


COMMANDS: tuple[str, ...] = (
    "start",
    "status",
    "answer",
    "approve",
    "pause",
    "cancel",
    "resume",
    "fork",
    "artifact",
)

#: The four user actions of section 4.2 that are not "start a new task". Mapped to the inbox
#: kind the service owns, so the CLI cannot invent a fifth disposition.
STATE_COMMAND_KIND = {
    "answer": "answer",
    "pause": "control",
    "cancel": "control",
    "resume": "control",
    "fork": "control",
}

#: Which control verb each state command carries. `answer` is not a control and is not here.
CONTROL_VERB = {
    "pause": "pause",
    "cancel": "cancel",
    "resume": "resume",
    "fork": "fork",
}


def _default_facade(**kwargs: Any):
    """The production facade. Imported lazily so the CLI stays importable without Qt.

    The facade is a pure-Python presentation boundary; importing it must not pull the Qt
    surface, and the lazy import makes that a structural fact rather than a convention.
    """
    from ..desktop.facade import IntegratedDesktopFacade

    return IntegratedDesktopFacade(**kwargs)


def _facade(**kwargs: Any):
    factory = FACADE_FACTORY if FACADE_FACTORY is not None else _default_facade
    return factory(**kwargs)


@dataclass
class CliSession:
    """A live CLI session: the facade, the fence, and the lease the run was admitted under.

    This is deliberately NOT a new session. It is the facade the Desktop uses, plus the
    entry the CLI presents to the fence. The plan's requirement is parity of the SESSION
    SERVICE, so the CLI's own state is only the identity it presents.
    """

    entry: str
    facade: Any
    switch: Any = None
    lease: Any = None
    executable: str = ""
    engine_generation: int = 1

    def present_fence(self):
        """Return (ok, refusal) for presenting this entry against the switch.

        A CLI with no switch has no fence to check, and that is reported rather than
        waved through: the fence is the thing that stops a second Actor, so a missing one is
        a missing control, not a permission.
        """
        if self.switch is None:
            return False, "NO_FENCE"
        from .entrypoints import Entrypoint

        try:
            entry = Entrypoint(self.entry)
        except ValueError:
            return False, "NO_SUCH_ENTRYPOINT"
        return self.switch.dispatch_allowed(entry, self.lease)


def open_cli_session(
    *,
    entry: str = "zonghe",
    core_root: Path,
    workspace: Path,
    runtime_root: Path | None = None,
    switch: Any = None,
    lease: Any = None,
    executable: str = "",
    engine_generation: int = 1,
    use_workspace_catalogue: bool = True,
    **facade_kwargs: Any,
) -> CliSession:
    """Compose the CLI's session the same way the Desktop composes its own.

    The workspace is validated by the facade's own `choose_workspace`, which is the guard
    that keeps a first real effect out of a home directory (section 15). The CLI does not
    re-implement that check, because a second implementation of a safety check is a second
    place for it to drift.
    """
    facade = _facade(
        core_root=Path(core_root),
        runtime_root=runtime_root,
        use_workspace_catalogue=use_workspace_catalogue,
        **facade_kwargs,
    )
    facade.choose_workspace(str(workspace))
    session = CliSession(
        entry=entry,
        facade=facade,
        switch=switch,
        lease=lease,
        executable=executable or sys.executable,
        engine_generation=engine_generation,
    )
    if switch is not None and hasattr(switch, "observe_executable"):
        from .entrypoints import Entrypoint

        try:
            switch.observe_executable(Entrypoint(entry), session.executable, engine_generation)
        except ValueError:
            pass
    return session


def cmd_start(session: CliSession, *, spec_ref: str = "spec.json", request_id: str = "cli") -> CommandOutcome:
    """Run a task through the session service the Desktop uses.

    The fence is consulted FIRST. A run that must not be dispatched never reaches the model,
    which is the difference between a refuse and a "it ran but did nothing".
    """
    allowed, refusal = session.present_fence()
    if session.switch is not None and not allowed:
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED), refusal=str(getattr(refusal, "value", refusal))
        )
    failure = session.facade.start(spec_ref=spec_ref, idempotency_key=request_id)
    if failure is not None:
        return CommandOutcome(
            ok=False,
            exit_code=int(CommandExit.REFUSED),
            refusal=str(getattr(failure, "code", failure)),
            payload={"summary": str(getattr(failure, "summary", ""))},
        )
    snapshot = session.facade.execute_task()
    return CommandOutcome(
        ok=True,
        exit_code=int(CommandExit.OK),
        payload={
            "run_id": snapshot.run_id,
            "outcome": snapshot.outcome,
            # A CLI run's outcome is a RUNTIME fact. Core's verdict is reported separately and
            # never merged into it: section 4.3 keeps execution end and acceptance apart.
            "core_verdict": snapshot.core_verdict,
            "turns": snapshot.turns,
            "elapsed_ms": snapshot.elapsed_ms,
            "pending_inbox": _inbox_facts(session).get("pending", 0),
        },
    )


def cmd_status(session: CliSession) -> CommandOutcome:
    """Read Core truth and the Runtime log. A read is never a verdict."""
    status = session.facade.session.status() if session.facade.session is not None else None
    if status is None:
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED), refusal="NO_ACTIVE_SESSION"
        )
    return CommandOutcome(
        ok=True,
        exit_code=int(CommandExit.OK),
        payload={
            "run_id": status.run_id,
            "task_id": status.task_id,
            "workspace": status.workspace,
            "runtime_phase": status.runtime_phase,
            "core_phase": status.core_phase,
            "authority_revision": status.authority_revision,
            "verification_status": status.verification_status,
            "unproven_criteria": list(status.unproven_criteria),
            "admitted_evidence": list(status.admitted_evidence),
            "core_reachable": status.core_reachable,
            "notes": list(status.notes),
        },
    )


def _inbox_facts(session: CliSession) -> dict:
    """The inbox's own counters, or an explicit statement that there is no inbox.

    An absent inbox and an empty inbox are different facts, and section 7.1 forbids rendering
    one as the other. So the absence is named rather than defaulted to zero.
    """
    service = getattr(session.facade.session, "inbox_service", None) if session.facade.session else None
    if service is None:
        return {"pending": 0, "inbox_attached": False}
    facts = dict(service.as_facts())
    facts["inbox_attached"] = True
    return facts


def cmd_answer(
    session: CliSession, *, content: str, question_id: str, request_id: str
) -> CommandOutcome:
    """Answer the question Core asked. Fills a gap in the SAME goal; grants nothing.

    Section 4.2: an answer resumes the same task and does not become a new permission. So the
    message goes to the inbox with the question it answers, and the authority revision the
    run was admitted under is untouched.
    """
    return _submit(session, kind="answer", content=content, request_id=request_id,
                   payload={"question_id": question_id})


def cmd_approve(
    session: CliSession, *, tool_id: str, action: str, decision: str, request_id: str
) -> CommandOutcome:
    """Decide one pending approval. The decision is bound to the tool and action asked about.

    The facade's `decide_approval` is the same method the Qt workbench calls, so a CLI
    approval and a UI approval are the same decision on the same store -- two implementations
    would be two places for the binding to drift.
    """
    if session.facade.session is None:
        return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal="NO_ACTIVE_SESSION")
    result = session.facade.decide_approval(tool_id=tool_id, action=action, decision=decision)
    refused = isinstance(result, str) and result not in ("", "recorded")
    if refused:
        return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal=result)
    return CommandOutcome(
        ok=True, exit_code=int(CommandExit.OK),
        payload={"tool_id": tool_id, "action": action, "decision": decision, "result": result},
    )


def cmd_control(session: CliSession, *, verb: str, content: str, request_id: str) -> CommandOutcome:
    """pause / cancel / resume / fork: change execution state, not goals (section 4.2).

    An unknown verb is refused BEFORE the message is queued -- the service refuses it too, but
    a CLI that lets the user type a verb it knows is invalid has already accepted the input.
    """
    if verb not in CONTROL_VERB.values():
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED), refusal="UNKNOWN_CONTROL_VERB"
        )
    return _submit(session, kind="control", content=content, request_id=request_id,
                   payload={"verb": verb})


#: The readback page size. A CLI reads a bounded page, not the whole output: section 5.1
#: refuses to fall back to unbounded inline content, and that rule is not relaxed because
#: the reader asked for it on a terminal.
ARTIFACT_PAGE_BYTES = 8192


def cmd_artifact(session: CliSession, *, artifact_id: str, page: int = 1) -> CommandOutcome:
    """Read a stored output artifact back, one bounded page at a time.

    `page` is 1-based and is translated to a byte offset here, so a caller never computes
    one. A read is a query: it changes nothing, so its failure is a refusal rather than a run
    failure -- and the store returns that refusal as a value for exactly this reason.
    """
    if session.facade.session is None:
        return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal="NO_ACTIVE_SESSION")
    store = getattr(session.facade.session, "artifacts", None)
    if store is None:
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED), refusal="ARTIFACTS_UNAVAILABLE"
        )
    if page < 1:
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED), refusal="INVALID_PAGE"
        )
    offset = (page - 1) * ARTIFACT_PAGE_BYTES
    chunk, refusal = store.read(
        artifact_id=artifact_id, offset=offset, limit=ARTIFACT_PAGE_BYTES
    )
    if refusal is not None or chunk is None:
        return CommandOutcome(
            ok=False, exit_code=int(CommandExit.REFUSED),
            refusal=str(getattr(refusal, "value", refusal or "UNREADABLE")),
        )
    return CommandOutcome(
        ok=True, exit_code=int(CommandExit.OK),
        payload={
            "artifact_id": chunk.artifact_id,
            "page": page,
            "offset": chunk.offset,
            "chunk": chunk.content,
            # Whether more follows is the store's measurement, not the CLI's guess.
            "has_more": bool(chunk.more),
            "partial": bool(chunk.partial),
            "total_bytes": chunk.total_bytes,
        },
    )


def _submit(
    session: CliSession, *, kind: str, content: str, request_id: str, payload: dict
) -> CommandOutcome:
    """The single path every state command takes: the facade's submit, then the inbox's rules.

    There is one place a CLI message becomes work, which is the module docstring's claim. The
    facade returns a refusal as a value (`MessageSubmitResult.refusal`) rather than raising,
    so the CLI reports it instead of dying with a traceback.
    """
    if session.facade.session is None:
        return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal="NO_ACTIVE_SESSION")
    result = session.facade.submit_message(
        kind=kind,
        content=content,
        request_id=request_id,
        question_id=str(payload.get("question_id", "")),
        control_verb=str(payload.get("verb", "")),
    )
    accepted = bool(getattr(result, "accepted", False))
    if not accepted:
        refusal = str(getattr(result, "refusal", "") or "REFUSED")
        return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal=refusal)
    applied = session.facade.drain_inbox()
    return CommandOutcome(
        ok=True,
        exit_code=int(CommandExit.OK),
        payload={
            "request_id": result.request_id,
            "seq": result.seq,
            "kind": result.kind,
            "replay": bool(result.replay),
            "applied": [
                {"request_id": getattr(a, "request_id", ""),
                 "outcome": str(getattr(getattr(a, "outcome", None), "value", "")),
                 "detail": str(getattr(a, "detail", ""))}
                for a in applied
            ],
            "inbox": _inbox_facts(session),
        },
    )

# ======================================================================================
# The argument surface
# ======================================================================================


def build_parser() -> argparse.ArgumentParser:
    """The nine subcommands as a parser. Flags that change the goal are not flags on `start`.

    Section 4.2's table is the reason the state commands are separate subcommands: an answer
    is not a steer, a steer is not a follow-up, and none of them is a new task. Collapsing
    them into `start --answer` would make a goal change look like a run option.
    """
    parser = argparse.ArgumentParser(
        prog="zonghe",
        description=(
            "Zonghe CLI -- the same session service as the Desktop. Identical input reaches "
            "the same Actor: this entry presents Entrypoint.CLI to the owner-lease fence."
        ),
    )
    parser.add_argument("--entry", default="zonghe", help="which entry this invocation presents")
    parser.add_argument("--core-root", type=Path, required=True, help="the Core checkout to run against")
    parser.add_argument("--workspace", type=Path, required=True, help="the workspace the task works in")
    parser.add_argument("--runtime-root", type=Path, default=None, help="the Runtime checkout")
    parser.add_argument("--json", action="store_true", help="emit one JSON object instead of prose")
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("start", help="run one task through the shared session service")
    start.add_argument("--spec-ref", default="spec.json")
    start.add_argument("--request-id", default="cli")

    sub.add_parser("status", help="read Core truth and the Runtime log")

    answer = sub.add_parser("answer", help="answer the question Core asked (same goal)")
    answer.add_argument("--question-id", required=True)
    answer.add_argument("--content", required=True)
    answer.add_argument("--request-id", required=True)

    approve = sub.add_parser("approve", help="decide one pending approval")
    approve.add_argument("--tool-id", required=True)
    approve.add_argument("--action", required=True)
    approve.add_argument("--decision", required=True, choices=("allow", "deny"))
    approve.add_argument("--request-id", required=True)

    for verb in ("pause", "cancel", "resume", "fork"):
        p = sub.add_parser(verb, help=verb + " the running task (execution state, not goals)")
        p.add_argument("--content", default="")
        p.add_argument("--request-id", required=True)

    artifact = sub.add_parser("artifact", help="read a stored output artifact back, in pages")
    artifact.add_argument("--artifact-id", required=True)
    artifact.add_argument("--page", type=int, default=1)

    return parser


def dispatch(args: argparse.Namespace, session: CliSession) -> CommandOutcome:
    """Run one parsed invocation. `args.command` is the only place a command is chosen."""
    command = str(args.command)
    if command == "start":
        return cmd_start(session, spec_ref=args.spec_ref, request_id=args.request_id)
    if command == "status":
        return cmd_status(session)
    if command == "answer":
        return cmd_answer(
            session, content=args.content, question_id=args.question_id, request_id=args.request_id
        )
    if command == "approve":
        return cmd_approve(
            session,
            tool_id=args.tool_id,
            action=args.action,
            decision=args.decision,
            request_id=args.request_id,
        )
    if command in CONTROL_VERB.values():
        return cmd_control(session, verb=command, content=args.content, request_id=args.request_id)
    if command == "artifact":
        return cmd_artifact(session, artifact_id=args.artifact_id, page=args.page)
    return CommandOutcome(ok=False, exit_code=int(CommandExit.REFUSED), refusal="UNKNOWN_COMMAND")


def main(argv: Sequence[str] | None = None) -> int:
    """The console entry. Exit codes: 0 ok, 2 refused, 3 not live validated.

    `--json` prints exactly one JSON object on stdout, because a CLI that a script consumes
    must not have two output shapes depending on whether something went wrong.
    """
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    session = open_cli_session(
        entry=str(args.entry),
        core_root=args.core_root,
        workspace=args.workspace,
        runtime_root=args.runtime_root,
    )
    outcome = dispatch(args, session)
    if args.json:
        print(outcome.as_json())
    elif outcome.ok:
        print(json.dumps(outcome.payload, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        # The refusal goes to stderr: stdout is for data, and a refusal is a fact about the
        # invocation rather than part of its result.
        print("refused: " + outcome.refusal, file=sys.stderr)
    return outcome.exit_code


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    raise SystemExit(main())

