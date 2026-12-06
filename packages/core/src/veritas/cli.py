"""The ``veritas`` console entrypoint, plus the WP-18 ``--jsonl`` event surface.

WP-18 (source plan section 8.6) turns this CLI into a machine-consumable
surface. The design decisions live here because ``--help`` can only carry so
much; ``daily_cli.py`` reuses this module's helpers so the two entrypoints
cannot drift.

One event per line, every line a complete typed event
-----------------------------------------------------
The stream is NOT a second event vocabulary. It is a mirror of the typed
events the runner already emits through ``store.append_event`` (WP-04b):
``veritas.events`` envelopes with ``schema_version="v1"`` whose payloads
satisfy their kind's model. There is no header line -- a stream whose first
line is special is a stream every consumer must special-case. A partial
token delta is NOT an event kind in the v1 contract, so no delta line can
exist and none is invented (see ``--include-deltas``).

The store leads, the stream follows
-----------------------------------
The forwarding sink (``_TypedEventForwarder``) writes a line only AFTER the
durable append returned its sequence number, so the stream can never claim an
event the store refused. A sink failure is fail-soft exactly like the runner's
own emission discipline: the durable record is the authority, and the mirror
must never break the run.

jsonl mode REPLACES the human-readable stdout output
----------------------------------------------------
With ``--jsonl``, stdout carries ONLY typed-event lines (the pretty
TaskResult JSON, the daily status board and the minimal-spec note are all
suppressed); diagnostics and the recovery token go to stderr. Without
``--jsonl`` the existing output is unchanged.

Fail-closed exit codes (section 8.6)
------------------------------------
A non-interactive run (``--jsonl``, or stdin is not a TTY) that ends with an
obligation never masquerades as a generic failure and never waits for a human:

    0  DONE -- the verifier stays the only DONE authority; an obligation never
       downgrades a run the verifier completed
    2  generic failure -- UNCHANGED (config/prerequisite errors, and any
       non-DONE terminal with no named obligation)
    3  QUESTION_REQUIRED -- a question awaits an answer. ADR-0023: only the
       answer channel closes a question; resume and steer are refused while
       one is open
    4  APPROVAL_REQUIRED -- a permission-profile PROMPT was hit with no valid
       approval binding (ADR-0025); an operator must approve or deny
    5  OUTCOME_UNKNOWN -- a settlement is AWAITING_HUMAN: the landed state of
       an effect could not be decided, and auto-replay is forbidden

Precedence when several obligations fire in one run: QUESTION, then APPROVAL,
then OUTCOME_UNKNOWN.

The recovery token
------------------
Emitted on stderr as one greppable line::

    VERITAS_RECOVERY_TOKEN: {json object}

in BOTH modes (stderr is never the jsonl stream). In the jsonl stream the same
facts are carried by the typed events themselves -- QUESTION_RAISED,
AUTHORIZATION_DECIDED(DENIED:APPROVAL_REQUIRED) / APPROVAL_REQUESTED, and
TOOL_SETTLED(outcome="OUTCOME_UNKNOWN") -- no invented kind and no non-event
line is ever added to the stream. The token names WHAT is needed:
``token_version``, ``obligation``, ``task_id``, ``run_id`` and, per obligation,
``question_ids``/``session_id``, ``approval_ids``/``tools``/``invocation_ids``,
or ``invocation_ids``/``tools``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from . import command_identity, environment, glossary

# --- WP-18 contract: defined once in veritas.application, imported here --------
#
# The exit codes, the recovery token and the typed-event mirror are the shared
# application contract, not part of this entry point. They used to be defined here,
# which meant `veritas-daily` imported its exit semantics from a sibling CLI.
from .application import (  # noqa: E402
    EXIT_APPROVAL_REQUIRED,
    EXIT_ENVIRONMENT_CANNOT_CERTIFY,
    EXIT_GENERIC_ERROR,
    EXIT_OUTCOME_UNKNOWN,
    EXIT_QUESTION_REQUIRED,
    RECOVERY_TOKEN_PREFIX,
    TypedEventForwarder,
    access_pair,
    build_recovery_token,
    classify_exit,
    emit_jsonl_record,
    emit_recovery_token,
    exit_vocabulary_line,
    fail_closed_decider,
    finish_run,
    read_typed_envelopes,
    render_run_report,
    stdin_is_tty,
    write_jsonl_stream,
)
from .contracts import ActorDecision, Criterion, PermissionProfileV2, TaskSpec
from .prerequisites import PrerequisiteError, require_store_outside_repo, system_prompt_text
from .provider import OpenAICompatibleProvider, ProviderError, ScriptedProvider
from .runner import DEFAULT_PROVIDER_PROTOCOL, AgentRunner
from .store import StateStore
from .tools import ToolRuntime, tool_limits

# --- the parser and the handlers ---------------------------------------------


#: The machine surface of a finished run. Before P5-G the human reading *was* this
#: dump, so answering "why did it stop" meant parsing JSON (PG-1, PG-3). ``--json``
#: keeps every byte of it available and names it, which is what lets the default
#: become a sentence instead of an object.
_JSON_RESULT_HELP = (
    "把整份结果对象打印到 stdout / print the whole read-back result object as JSON instead of the "
    "short human reading. These are the same bytes the human surface printed before ADR-0040 P5-G, "
    "so a script that parsed it only has to ask for it; the fields and their names do not change. "
    "In --jsonl mode stdout is already the typed event stream, where the same terminal facts are "
    "in the RUN_TERMINAL record, so this flag changes nothing there."
)


def _result_surface(result, as_json: bool, typed_events: list[dict] | None = None) -> str:
    """The one decision both run-driving verbs make about what a person sees.

    A function rather than two lambdas on purpose: ``run`` and ``demo`` must render the
    same object the same way, and a copy per entry point is how the parity P5-G
    measures quietly stops holding.

    ``typed_events`` ride along because the human reading names refusals as well as
    results (PG-2), and those are durable records rather than fields of the result. The
    machine branch ignores them: ``--json`` prints the same ``TaskResult`` bytes it
    printed before, so a human-surface addition cannot change a machine surface (§7.2).
    """
    if as_json:
        return result.model_dump_json(indent=2)
    return render_run_report(result, typed_events)


def _parser(*, prog: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog if prog is not None else command_identity.prog_for(__name__),
        description="权限、证据与完成裁决 / Veyra Core — authority, evidence, and completion decisions.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            # 9 is advertised because `doctor` can return it; 4 is advertised because this
            # is the one surface that installs a permission profile into its runtime.
            exit_vocabulary_line(includes_environment_verdict=True, includes_approval_verdict=True)
            + "\n9 只属于 doctor：它是对本机环境的判定，不是任务状态 "
            "/ 9 is `doctor`'s verdict about this machine, never a task status\n"
            + glossary.describe(
                "workspace", "task", "run", "criterion", "evidence", "verification", "done"
            )
            + "\n「gate」是内部词；对用户显示为"
            + glossary.zh("check")
            + "。"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo", help="跑确定性本地演示 / run the deterministic local demo")
    demo.add_argument(
        "--jsonl",
        action="store_true",
        help=(
            "把 stdout 换成 events v1 类型化事件流 / replace the human-readable result with the "
            "versioned typed-event stream on stdout: one complete events-v1 EventEnvelope per "
            "line, no header, deltas off. Diagnostics and any recovery token go to stderr. "
            "Exit codes: 0 done, 3 question required, 4 approval required, "
            "5 OUTCOME_UNKNOWN, 2 generic."
        ),
    )
    demo.add_argument("--json", action="store_true", help=_JSON_RESULT_HELP)
    demo.add_argument(
        "--include-deltas",
        action="store_true",
        help=(
            "选择纳入 token 增量（当前无效果） / opt IN to partial token deltas in --jsonl mode. "
            "The events v1 contract has no delta kind, so today this changes nothing and no delta "
            "event is invented; the flag exists so a future contract extension can be opted into "
            "without a new surface. Default: OFF."
        ),
    )
    demo.set_defaults(handler=_demo)
    run = subparsers.add_parser(
        "run",
        help="对一个项目执行一次任务（脚本化 provider） / run a scripted provider against a project",
    )
    from .provider import ENV_PROVIDER_PROFILES

    provider_profiles = ["auto", *sorted(ENV_PROVIDER_PROFILES)]
    run.add_argument("--repo", required=True, type=Path, help=(
        "要被代理改动的项目 / the workspace the agent works in. The run's own record must "
        "live outside it (see --state-db), because a store inside the repo is something the "
        "agent could rewrite."
    ))
    run.add_argument("--task-spec", required=True, type=Path, help=(
        "整份任务定义（canonical TaskSpec JSON） / the whole task definition, as canonical "
        "TaskSpec JSON. Validated against the strict contract before anything runs, so a field "
        "the model does not have is refused rather than quietly ignored."
    ))
    run.add_argument("--provider", choices=("scripted", "openai-compatible"), default="scripted", help=(
        "决定由谁做出 / who decides the next step: a scripted local decision list (no network) "
        "or an OpenAI-compatible model."
    ))
    run.add_argument("--decisions", type=Path, help=(
        "脚本化 provider 读取的决定序列 / the JSON ActorDecision list the scripted provider "
        "replays. Deterministic and offline: it changes who decides, not what the task is "
        "allowed to do or what counts as done."
    ))
    run.add_argument("--model", help=(
        "OpenAI 兼容供应商的模型 id / model id for the OpenAI-compatible provider; it selects "
        "which model works, not what the task may touch."
    ))
    run.add_argument("--base-url", help=(
        "OpenAI 兼容接口地址（不含 /chat/completions） / an OpenAI-compatible base URL, written "
        "without the trailing /chat/completions the client appends."
    ))
    run.add_argument("--provider-profile", choices=tuple(provider_profiles), default="auto", help=(
        "从环境变量里读哪一份供应商配置（拼错会在启动前被拒绝） / which provider profile to "
        "resolve from the environment: " + " | ".join(provider_profiles) + ". `auto` takes the "
        "first profile whose credential variable is set, in the order "
        "veritas.provider declares them; a profile names where a key is read from and never "
        "carries the key itself."
    ))
    run.add_argument("--api-key-env", help=(
        "旧式覆盖：从指定环境变量读取密钥 / legacy override: read the key from this environment "
        "variable instead of resolving a profile. The variable NAME is what this flag carries."
    ))
    run.add_argument("--system-prompt", type=Path, default=None, help=(
        "用这个文件替换系统提示词 / replace the system prompt with this file. Without it the run "
        "uses the canonical prompt packaged inside the installed Python package, so the "
        "directory you launch from cannot quietly change the agent's instructions."
    ))
    run.add_argument("--state-db", type=Path, default=environment.DEFAULT_STATE_DB_PATH, help=(
        "任务与运行记录写入的 SQLite 路径 / the SQLite store this run records into. Relative to "
        "the working directory, and refused inside --repo unless --allow-store-inside-repo."
    ))
    run.add_argument("--trace", type=Path, default=Path("traces/latest.jsonl"), help=(
        "逐步事件记录的落盘路径 / where the step-by-step trace is written. Same placement rule "
        "as --state-db, for the same reason."
    ))
    run.add_argument(
        "--allow-store-inside-repo",
        action="store_true",
        help=(
            "越过权威存储的位置守卫，仅供一次性夹具使用 / override the authority-store placement "
            "guard and let --state-db / --trace live inside --repo. Only for a disposable "
            "fixture: the agent would then be able to rewrite the record of its own run."
        ),
    )
    run.add_argument("--allow-commands", action="store_true", help=(
        "允许在本机执行命令 / let the agent run host-local commands. Off unless asked for; this "
        "is the same execution-layer permission a permission profile decides, not a way to "
        "widen it."
    ))
    run.add_argument("--read-only", action="store_true", help=(
        "机械只读，并且压过 --allow-commands / mechanical read-only, and it wins over "
        "--allow-commands: the execution layer refuses apply_patch, run_command and run_tests "
        "whatever the model asks for. A verification obligation narrows itself to what is "
        "permitted here and never opens a closed channel."
    ))
    run.add_argument(
        "--provider-protocol",
        choices=("v1", "v2"),
        default=DEFAULT_PROVIDER_PROTOCOL,
        help=(
            "模型应答如何被解读 / how each model response is decoded. `v2` (default) reads an "
            "ordered multi-call turn and settles every proposed call through the same single "
            "authorization pipeline -- strictly serial, writes never parallel (ADR-0024). `v1` "
            "decodes exactly one decision per turn. This flag selects the wire contract, not "
            "what the task may do or what counts as done: both stacks share one authority path."
        ),
    )
    run.add_argument(
        "--jsonl",
        action="store_true",
        help=(
            "把 stdout 换成 events v1 类型化事件流 / replace the human-readable result with the "
            "versioned typed-event stream on stdout: one complete events-v1 EventEnvelope per "
            "line, no header, deltas off. Diagnostics and any recovery token go to stderr. "
            "Non-interactive fail-closed exit codes: 3 question required, 4 approval "
            "required, 5 OUTCOME_UNKNOWN (0 done, 2 generic)."
        ),
    )
    run.add_argument(
        "--include-deltas",
        action="store_true",
        help=(
            "选择纳入 token 增量（当前无效果） / opt IN to partial token deltas in --jsonl mode. "
            "The events v1 contract has no delta kind, so today this changes nothing and no "
            "delta event is invented; the flag exists so a future contract extension can be "
            "opted into without a new surface. Default: OFF."
        ),
    )
    run.add_argument("--json", action="store_true", help=_JSON_RESULT_HELP)
    run.add_argument(
        "--permission-profile",
        type=Path,
        default=None,
        help=(
            "载入 PermissionProfileV2 JSON（ADR-0025）作为授权判定的一项输入 / load a "
            "PermissionProfileV2 JSON (ADR-0025) as an INPUT to the runtime's authorization "
            "decision. ToolRuntime.authorize stays the sole decision point, so a PROMPT outcome "
            "with no valid approval binding surfaces as an APPROVAL_REQUIRED record in the "
            "typed stream and fails closed with exit 4."
        ),
    )
    run.set_defaults(handler=_run)
    doctor = subparsers.add_parser(
        "doctor",
        help=(
            f"{glossary.pair('diagnostics')}：报告本机环境与本机不可证的主张；"
            "不写任何东西 / report the environment a verdict depends on; changes nothing"
        ),
        description=(
            "Prints the environment fingerprint: interpreter, PySide6, bytecode and IO "
            "encoding, workspace paths, the Pi package and node resolution, git, and which "
            "credential variables are set. Credentials are reported as presence only -- "
            "this output is meant to be pasted into a bug report. It creates no store, no "
            "task state and no directory beyond what reading requires."
        ),
    )
    doctor.add_argument("--json", action="store_true", help=(
        "把指纹输出成 JSON 而不是行 / emit the fingerprint as one JSON object instead of lines. "
        "The object carries its own schema name, so a reader can tell which contract produced it."
    ))
    doctor.add_argument("--workspace", type=Path, default=None, help=(
        "顺带报告这个仓库的 git 身份 / also report this repo's git identity, so a verdict that "
        "depends on which checkout was certified can be traced to it."
    ))
    doctor.set_defaults(handler=_doctor)
    return parser


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    from .native_entrypoints import dispatch_native
    native = dispatch_native(argv, surface="cli")
    if native is not None:
        return native
    from .prerequisites import configure_stdio

    configure_stdio()
    args = _parser(prog=prog).parse_args(argv)
    try:
        return args.handler(args)
    except PrerequisiteError as exc:
        # P1-1 / P1-2: a missing prerequisite is a controlled, human-readable
        # failure -- no traceback, and no partially executed task. The check runs
        # before any run state exists, so returning here is a clean BLOCKED start.
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_GENERIC_ERROR


def _doctor(args: argparse.Namespace) -> int:
    """Report the environment; exit non-zero when a prerequisite is unresolvable.

    The exit code is about the *environment*, not about any task -- there is no task
    here. A non-zero means "a verdict produced on this machine would not be
    reproducible elsewhere", which is the only claim this command is qualified to make.
    """
    payload = environment.fingerprint()
    problems: list[str] = []
    pi_path, pi_problem = environment.pi_package_presence()
    payload["pi_package_resolved"] = str(pi_path) if pi_path else None
    if pi_problem:
        problems.append(pi_problem)
    try:
        payload["node_resolved"] = environment.resolve_node()
    except environment.EnvironmentError_ as exc:
        payload["node_resolved"] = None
        problems.append(str(exc))
    if not payload["git_available"]:
        problems.append("git is not runnable; the ownership baseline cannot be established at all")

    # The GUI interpreter is reported, never demanded. A machine that only runs the CLI
    # has no Qt half to certify, and calling that a failure would make `doctor` refuse
    # to certify a correct installation. The note says which checks will therefore skip.
    qt_path, qt_problem = environment.gui_python()
    payload["qt_python_resolved"] = str(qt_path) if qt_path else None
    notes = [] if qt_path else [f"desktop half unavailable: {qt_problem}"]

    if args.workspace is not None:
        completed = subprocess.run(
            ["git", "-C", str(args.workspace), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, shell=False,
        )
        payload["workspace_head"] = completed.stdout.strip() or None
        if completed.returncode != 0:
            payload["workspace_head"] = None
            problems.append(f"{args.workspace}: not a readable git worktree")

    if args.json:
        payload["notes"] = notes
        print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True, default=str))
    else:
        print(environment.render_fingerprint(payload))
        if payload.get("workspace_head"):
            print(f"workspace head    : {payload['workspace_head']}")
    for note in notes:
        print(f"NOTE {note}", file=sys.stderr)
    if problems:
        print("\nPROBLEMS", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_ENVIRONMENT_CANNOT_CERTIFY
    print("\nENVIRONMENT: complete for the surfaces installed here")
    return 0


def _run(args: argparse.Namespace) -> int:
    spec = TaskSpec.model_validate_json(args.task_spec.read_text(encoding="utf-8"))
    try:
        profile = None
        if args.permission_profile is not None:
            profile = PermissionProfileV2.model_validate_json(
                args.permission_profile.read_text(encoding="utf-8")
            )
        if args.provider == "scripted":
            if args.decisions is None:
                raise ProviderError("--decisions is required with --provider scripted")
            decisions = [ActorDecision.model_validate(item) for item in json.loads(args.decisions.read_text(encoding="utf-8"))]
            provider = ScriptedProvider(decisions)
        else:
            system_prompt = args.system_prompt.read_text(encoding="utf-8") if args.system_prompt is not None else system_prompt_text()
            # the SAME canonical builder the facade and the TUI use; the
            # documented flags keep their meaning exactly
            from .provider import build_provider

            provider = build_provider(
                {
                    "profile": args.provider_profile,
                    "model": args.model,
                    "base_url": args.base_url,
                    "api_key_env": args.api_key_env,
                },
                system_prompt=system_prompt,
            )
    except (OSError, ValueError, ProviderError) as exc:
        # jsonl mode keeps stdout a pure event stream: a run that never started
        # has no events, so the machine error object goes to stderr instead.
        destination = sys.stderr if args.jsonl else sys.stdout
        print(json.dumps({"status": "CONFIG_ERROR", "error": str(exc)}), file=destination)
        return 2
    # P1 wiring: refuse an authority store / trace that would live inside the tree
    # the agent may write. Raised as PrerequisiteError so main() turns it into a
    # plain-language message and exit 2, before any run state exists.
    state_db = require_store_outside_repo(
        args.repo, args.state_db, label="--state-db", allow_inside=args.allow_store_inside_repo
    )
    trace_path = require_store_outside_repo(
        args.repo, args.trace, label="--trace", allow_inside=args.allow_store_inside_repo
    )
    store = StateStore(state_db)
    try:
        # WP-18: the forwarder wraps the store so the jsonl stream (when on) and
        # the fail-closed classifier both consume the SAME typed events the
        # runner emits -- no second emission path, no re-derivation in the CLI.
        stream = emit_jsonl_record if args.jsonl else None
        forwarder = TypedEventForwarder(store, sink=stream)
        # One derivation for both CLIs, so `--read-only` cannot mean two things (PD-1).
        allow_writes, allow_commands = access_pair(
            read_only=args.read_only, allow_commands=args.allow_commands
        )
        result = AgentRunner(
            provider=provider,
            runtime=ToolRuntime(
                args.repo,
                allow_writes=allow_writes,
                allow_commands=allow_commands,
                permission_profile=profile,
                **tool_limits(spec.budget),
            ),
            store=forwarder,
            # Runner tightens this to the TaskSpec's remaining time after
            # context assembly, rather than reissuing a full request budget.
            provider_request_deadline_s=spec.budget.max_elapsed_s,
            # Phase A (ADR-0024): this surface states its wire contract instead of
            # inheriting a default, so `--provider-protocol v1` is a first-class,
            # reproducible comparison rather than a code edit.
            provider_protocol=args.provider_protocol,
        ).run(spec)
        store.export_jsonl(result.run_id, trace_path)
        # WP-54: the tail is the shared application contract, not a local copy. The
        # only thing this entry point still decides is what a human sees afterwards.
        return finish_run(
            result,
            forwarder.envelopes,
            jsonl_mode=args.jsonl,
            recovery_kwargs={"state_db": state_db},
            streamed_live=True,
            human_report=lambda: print(_result_surface(result, args.json, forwarder.envelopes)),
        )
    finally:
        store.close()


def _demo(args: argparse.Namespace) -> int:
    from .owner_migration import DisposableFixtureScope
    with DisposableFixtureScope() as fixture_scope:
        directory=fixture_scope.root
        root = Path(directory) / "repo"
        root.mkdir()
        (root / "README.md").write_bytes(b"Veritas demo\n")
        spec = TaskSpec(
            task_id="demo-readme",
            repo_root=str(root),
            request="Read README.md and provide evidence.",
            success_conditions=[Criterion(criterion_id="C1", description="README was read", evidence_method="read_file")],
        )
        decisions = [
            ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"}),
            ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="read_file returned evidence"),
        ]
        db = Path(directory) / "state.sqlite3"
        trace = Path(directory) / "trace.jsonl"
        store = StateStore(db)
        try:
            # WP-18: same forwarding sink as `run` -- the demo's jsonl stream is
            # the runner's own typed events, mirrored after the durable append.
            stream = emit_jsonl_record if args.jsonl else None
            forwarder = TypedEventForwarder(store, sink=stream)
            result = AgentRunner(provider=fixture_scope.bind_provider(ScriptedProvider(decisions)), runtime=ToolRuntime(root), store=forwarder,fixture_scope=fixture_scope).run(spec)
            store.export_jsonl(result.run_id, trace)
            return finish_run(
                result,
                forwarder.envelopes,
                jsonl_mode=args.jsonl,
                streamed_live=True,
                human_report=lambda: print(_result_surface(result, args.json, forwarder.envelopes)),
            )
        finally:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
