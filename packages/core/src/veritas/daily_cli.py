"""Veritas daily-driver command line -- the installed product surface.

Installed as the ``veritas-daily`` console script::

    veritas-daily run --repo PATH --request "..."
    veritas-daily status --repo PATH
    veritas-daily pause --repo PATH [--reason "..."]
    veritas-daily resume --repo PATH
    veritas-daily diff --repo PATH
    veritas-daily verify --repo PATH
    veritas-daily rollback --repo PATH
    veritas-daily history --repo PATH

All command output is plain language. The raw evidence (events, journal,
reports) stays on disk and stays traceable; users never need to open it.

WP-18 adds a versioned machine surface to the run-driving commands (``run``,
``resume``)::

    veritas-daily run --repo PATH --request "..." --jsonl

With ``--jsonl`` stdout carries ONLY the versioned typed-event stream -- one
complete events-v1 ``EventEnvelope`` per line, no header, partial token deltas
off (``--include-deltas`` opts in, and the events v1 contract has no delta
kind, so nothing is invented) -- REPLACING the human status board; the
recovery token and diagnostics go to stderr. The stream is the runner's own
durable typed events (``store.append_event``, WP-04b) read back from the
task's state store: one stream, no re-derivation, no second vocabulary.
Non-interactive runs fail closed with machine-distinguishable exit codes --
0 DONE, 3 question required, 4 approval required, 5 OUTCOME_UNKNOWN, 2
generic -- and a ``VERITAS_RECOVERY_TOKEN:`` line on stderr naming WHAT is
needed. That run vocabulary is rendered from ``application.RUN_EXIT_VOCABULARY``,
which ``veritas`` renders too, so the two entry points cannot promise different
codes for one condition. ``veritas`` additionally advertises 9 (environment
cannot certify): it is the verdict of its ``doctor`` verb, and this command has
no verb that certifies the machine, so it has no way to return 9.

This module owns the logic. ``scripts/veritas_cli.py`` is a thin compatibility
wrapper around :func:`main`, so the installed script and the repository script
cannot drift apart.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import command_identity, glossary

# WP-54: the application contract comes from veritas.application, not from a sibling
# entry point. `veritas-daily` used to import its exit codes from veritas/cli.py, which
# made one CLI a dependency of another and left the desktop unable to reuse the
# classification without importing an argument parser.
from .application import (
    access_pair,
    exit_vocabulary_line,
    finish_run,
    read_typed_envelopes,
    stdin_is_tty,
)
from .dailydriver import VeritasApp

# WP-55: the projection builders are Core-owned and deliberately Qt-free
# (desktop/__init__.py keeps them cheap so a missing PySide6 cannot break the import),
# which is why the TUI already consumes them from outside the desktop. The CLI joins
# that list instead of inventing a fourth description of the same run.
from .desktop.projections_v2 import build_task_projection, freshness_label, projection_is_stale
from .prerequisites import PrerequisiteError, require_git_executable
from .store import StateStore


def _app(args: argparse.Namespace) -> VeritasApp:
    # P1-3 mechanical read-only. Both mutation channels are closed in the EXECUTION layer
    # and `--read-only` WINS over `--allow-commands`; that precedence is derived once for
    # every surface by `application.access_pair`, not re-typed here.
    allow_writes, allow_commands = access_pair(
        read_only=bool(getattr(args, "read_only", False)),
        allow_commands=args.allow_commands,
    )
    return VeritasApp(
        Path(args.repo),
        allow_commands=allow_commands,
        allow_writes=allow_writes,
        # WP-18: in --jsonl mode stdout is a pure typed-event stream, so the
        # human progress printer (which also writes stdout) is switched off.
        progress=None if getattr(args, "jsonl", False) else _progress_printer,
    )


def _override_factory(args: argparse.Namespace):
    """Explicit --model/--provider-profile override; None-based resume flags
    must NOT build a factory (the persisted provider spec is the default)."""
    from .provider import OpenAICompatibleProvider

    profile = getattr(args, "provider_profile", None)
    model = getattr(args, "model", None)
    if not model and (not profile or profile == "auto"):
        return None
    return lambda: OpenAICompatibleProvider.from_env(
        profile=profile or "auto", model=model, system_prompt=VeritasApp._system_prompt()
    )


def _progress_printer(kind: str, payload: dict) -> None:
    if kind == "thinking":
        print("  ... working")
    elif kind == "tool":
        if payload.get("status") == "SUCCEEDED":
            files = ", ".join(payload.get("files", []) or [])
            suffix = f" ({files})" if files else ""
            print(f"  [tool] {payload.get('tool')}{suffix}")
        elif payload.get("status") == "DENIED":
            print(f"  [denied] {payload.get('tool')} - policy refused this action")
        else:
            print(f"  [tool] {payload.get('tool')} - {payload.get('status')}")
    elif kind == "verifying":
        print("  ... verifying")
    elif kind == "terminal":
        print(f"  == {payload.get('status')}: {payload.get('summary')}")


def _print_status(status: dict) -> None:
    """Render one task through the SAME projection the desktop renders.

    WP-55: the fields a v2 projection carries (task_id, state, request, summary,
    files_changed) come from ``build_task_projection`` here too, so a run cannot be
    described one way in the terminal and another way in the window. The projection
    adds no facts -- it stamps the envelope (schema_version / source_event_id /
    freshness) around what Core said -- so everything below that is still read from
    Core's own record, and nothing is re-spelled from a second vocabulary.

    The version and the freshness are printed rather than implied: a reader must be
    able to tell which contract produced the words in front of them, and a stale
    projection must not read like a live one.
    """
    now_s = time.time()
    projection = build_task_projection(status, now_s=now_s)
    print(f"Task     {projection.task_id}")
    print(f"State    {projection.state}")
    print(f"Schema   {projection.schema_version} (source {projection.source_event_id})")
    # One clock for the whole board, and the structured predicate rather than the rendered
    # label: reading the clock twice let the stamp and the staleness verdict disagree, and
    # parsing "freshness: ..." back into a decision put the interpretation on this side.
    if projection_is_stale(projection, now_s=now_s):
        print(f"Stale    {freshness_label(projection, now_s=now_s)}")
    print(f"Request  {projection.request or status.get('request', '')}")
    if projection.summary:
        print(f"Summary  {projection.summary}")
    print(f"Goal     {status['current_goal']}")
    if status.get("pause_reason"):
        print(f"Paused   {status['pause_reason']}")
    authority = status.get("authority") or {}
    if authority.get("superseded_reason"):
        print(authority["superseded_reason"])
    for criterion in authority.get("criteria", []):
        print(f"判据   {criterion['description']}")
    for obligation in authority.get("obligations", []):
        print(f"核验义务 {obligation['target']} —— {obligation['reason']}（{authority['obligation_effect']}）")
    for refusal in authority.get("obligation_refusals", []):
        # A candidate the obligation policy refused is neither an obligation above nor an
        # evidence gap below; without this line a reader of DONE cannot learn that a proof
        # this run wanted was withheld. The effect sentence is Core's; the reason is read
        # through ``glossary``, because PG-6 measured that this line used to hand the reader
        # two internal identifiers as if they were an explanation.
        print(
            f"核验候选未采纳 {glossary.explain_refusal(refusal)} —— {authority['obligation_refusal_effect']}"
        )
    for proposal in authority.get("proposals", []):
        # §8.4: this line and the one above may never read the same way. An obligation is
        # extra checking against a name nobody is changing; accepting a proposal rewrites
        # what counts as done, so the line that offers it says so and names the revision
        # the human is deciding against -- the number the Core will refuse a stale one on.
        # Both consequence sentences are Core's words, read out of the same view.
        print(
            f"候选判据 {proposal['description']} —— {authority['proposal_effect']}；"
            f"accept --proposal {proposal['proposal_id']}"
            f" --expected-revision {authority['revision']}"
        )
    for item in (status.get("last_result") or {}).get("unresolved_items", []):
        print(f"证据不足 {item}")
    if status.get("budget"):
        b = status["budget"]
        print(
            f"Budget   tools {b['tool_calls_used']}/{b['tool_calls_max']}, "
            f"model requests {b['model_requests_used']}/{b['model_requests_max']}, "
            f"active time {b['active_elapsed_s']}s/{b['elapsed_max_s']}s"
        )
    if status.get("subgoals"):
        print("Steps")
        for sg in status["subgoals"]:
            mark = {"DONE": "[x]", "IN_PROGRESS": "[~]", "BLOCKED": "[!]"}.get(sg["status"], "[ ]")
            print(f"  {mark} {sg['description']} - {sg['status'].lower()}")
    if projection.files_changed:
        print("Changed  " + ", ".join(projection.files_changed))
    elif status.get("files_touched"):
        print("Files    " + ", ".join(status["files_touched"]))
    if status.get("last_result"):
        last = status["last_result"]
        print(f"Last     {last['status']}: {last['summary']}")
        if last.get("files_changed"):
            print(f"Changed  {', '.join(last['files_changed'])}")


def _print_diff(diff) -> None:
    sections = [
        ("Your changes", diff.user_changes),
        ("Zonghe changes", diff.veritas_changes),
        ("CONFLICT (changed after Zonghe - left untouched)", diff.conflicts),
        ("No longer on disk", diff.reverted),
    ]
    for title, items in sections:
        if items:
            print(f"{title}:")
            for item in items:
                print(f"  {item}")
    if not any(items for _, items in sections):
        print("No changes on disk.")


def _task_typed_events(app: VeritasApp, result) -> list[dict]:
    """Read the task's durable typed stream back (WP-18).

    The app builds a per-segment store internally and closes it when the
    segment returns, so the CLI consumes the SAME records the runner appended
    by reopening that one store -- a read-back, not a second emission path.
    """
    store = StateStore(Path(app.meta_root) / result.task_id / "state.sqlite3")
    try:
        return read_typed_envelopes(store, result.run_id)
    finally:
        store.close()


def _open_question_identity(app: VeritasApp, result) -> tuple[list[str] | None, str | None]:
    """The durable question identity the ANSWER channel consumes (ADR-0023).

    The daily question book owns the ids an interactive session answers with,
    so the recovery token names THOSE (the run's QUESTION_RAISED events carry
    the runner-internal ids). A book that cannot be read must not break the
    fail-closed tail: the token falls back to the stream's own ids.
    """
    if result.terminal_status != "WAITING_FOR_INPUT":
        return None, None
    try:
        open_questions = app.unanswered(result.task_id)
    except Exception:  # noqa: BLE001 - identity lookup only; the token degrades, the exit code does not
        return None, None
    if not open_questions:
        return None, None
    return [question.question_id for question in open_questions], open_questions[0].session_id


def _finish_run_surface(app: VeritasApp, args: argparse.Namespace, result) -> int:
    """The shared tail of the run-driving commands (WP-18, single-sourced by WP-54).

    jsonl mode replaces the human output with the typed-event stream; without
    --jsonl the existing output is untouched. In a non-interactive context
    (--jsonl, or stdin is not a TTY) an obligation fails closed: a
    machine-distinguishable exit code plus the recovery token on stderr.
    An interactive TTY keeps today's behaviour exactly.

    The classification, the token and the stream all come from
    :func:`veritas.application.finish_run` -- this entry point only supplies its own
    human surface and the question identity that lives outside the run.
    """
    jsonl = bool(getattr(args, "jsonl", False))
    fail_closed = jsonl or not stdin_is_tty()
    events: list[dict] = []
    recovery_kwargs: dict = {}
    if fail_closed:
        events = _task_typed_events(app, result)
        question_ids, session_id = _open_question_identity(app, result)
        recovery_kwargs = {"question_ids": question_ids, "session_id": session_id}

    def human_report() -> None:
        if args.command == "resume":
            _print_status(app.status(args.task_id))
        else:
            _print_status(app.status())
            if not (args.success or args.verify_command or args.spec_file):
                print("Note: no explicit success conditions were given, so this task has a minimal spec. Use --success / --verify-command / --spec-file for real work.")

    return finish_run(
        result,
        events,
        jsonl_mode=jsonl,
        fail_closed=fail_closed,
        human_report=human_report,
        recovery_kwargs=recovery_kwargs,
    )


#: The flags a ``--spec-file`` run would accept and then throw away. The spec file IS the
#: task definition, so ``VeritasApp.run_task`` reads the criteria, checks, path scope and
#: budget from it alone; ``--request`` and ``--subgoal`` are absent because both are
#: honoured on that path. Named once, for the help text and the refusal to read from, so
#: the promise cannot drift from the enforcement.
SPEC_FILE_DISPLACED: tuple[tuple[str, str], ...] = (
    ("--success", "success"),
    ("--verify-command", "verify_command"),
    ("--allowed-path", "allowed_path"),
    ("--must-not-modify", "must_not_modify"),
    ("--budget-override", "budget_override"),
)

#: Every verb addresses a workspace, and the task record is derived from that path (it
#: lives beside the repo as ``.<repo>.veritas``), so the same two sentences serve all
#: nine verbs instead of being spelled out and drifting nine times.
REPO_HELP = (
    "要操作的项目 / the workspace to act on. Its project record lives beside it as "
    ".<repo-name>.veritas."
)
TASK_HELP = (
    "要操作的任务（省略即最近一个） / which task to act on; omit it for the most recent one."
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=command_identity.prog_for(__name__),
        description=(
            "按判据核验的长程编程代理 综核 Zonghe daily driver "
            "/ a verification-first coding agent"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            # No 9: no verb here certifies the machine. No 4 either: the only
            # APPROVAL_REQUESTED event in the product comes from a permission-profile
            # PROMPT, and this surface installs no profile -- `VeritasApp` has no channel
            # for one, so its permission decisions are the v1 refusals, never an approval.
            exit_vocabulary_line(
                includes_environment_verdict=False, includes_approval_verdict=False
            )
            + "（非交互时一律失败关闭 fail closed）\n"
            + glossary.describe(
                "workspace", "task", "run", "criterion", "evidence",
                "verification", "changes", "history", "access_level",
            )
        ),
    )
    parser.add_argument("--allow-commands", action="store_true", help=(
        "允许执行命令工具 / let the agent run commands. Off unless asked for, and "
        "--read-only overrides it."
    ))
    parser.add_argument(
        "--read-only",
        action="store_true",
        help=(
            "机械只读，压过 --allow-commands / mechanical read-only: the execution layer "
            "refuses apply_patch, run_command and run_tests regardless of what the model "
            "asks for. Wins over --allow-commands."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="开始一个新任务 / start a new task")
    run.add_argument("--repo", required=True, help=REPO_HELP)
    run.add_argument("--request", help=(
        "要代理做的事 / what the agent is asked to do. Optional when --spec-file carries it; "
        "given beside --spec-file it changes what the run is told, not what the spec records."
    ))
    run.add_argument("--subgoal", action="append", default=[], help=(
        "声明一个子目标（可重复） / declare a subgoal the run works through (repeatable)"
    ))
    from .contracts import Budget
    from .provider import ENV_PROVIDER_PROFILES

    provider_profiles = ["auto", *sorted(ENV_PROVIDER_PROFILES)]
    scope_help = (
        "核验范围，不在写入时拦下 / a scope decided at verification, not at write time. "
        "The execution layer confines writes to the workspace and never reads this list; a "
        "change outside it is what fails the security check afterwards."
    )
    run.add_argument("--must-not-modify", action="append", default=[], metavar="PATH", help=(
        "禁止改动的路径（可重复） / a path that must not change. " + scope_help
    ))
    run.add_argument("--allowed-path", action="append", default=[], metavar="PATH", help=(
        "允许改动的路径（可重复；默认整个仓库） / work confined to these paths "
        "(repeatable; default: whole repo). " + scope_help
    ))
    run.add_argument("--success", action="append", default=[], metavar="TEXT", help=(
        "声明一条判据（可重复） / declare a 判据 (criterion) the task must satisfy. These are "
        "what 核验 checks and what a 完成 claim is made against, so omitting them leaves the "
        "request itself as the only criterion."
    ))
    run.add_argument("--verify-command", action="append", default=[], metavar="CMD", help=(
        "必须退 0 的核验命令（可重复） / a verification command that must exit 0 (repeatable). "
        "Needs --allow-commands: running it is command execution, and the same permission policy "
        "that controls the agent's own commands controls this."
    ))
    run.add_argument("--spec-file", type=Path, help=(
        "整份任务定义（canonical TaskSpec JSON） / the whole task definition, as canonical "
        "TaskSpec JSON. It replaces "
        + ", ".join(flag for flag, _ in SPEC_FILE_DISPLACED)
        + "; giving one of those beside --spec-file is refused before the task starts rather "
        "than quietly ignored, because the file would win."
    ))
    run.add_argument("--scripted-decisions", type=Path, help=(
        "回放预置的决定序列（本地确定性 provider，用于测试与演示） / replay a scripted list of "
        "ActorDecisions from a JSON file instead of calling a model. Deterministic and offline; "
        "it changes who decides, not what the task's authority is."
    ))
    run.add_argument("--budget-override", action="append", default=[], metavar="KEY=VALUE", help=(
        "覆盖预算字段（可重复，形如 max_tool_calls=5） / override one budget field. KEY must be "
        "one of: " + ", ".join(sorted(Budget.model_fields))
        + "; the value is checked against the budget model before the run starts."
    ))
    run.add_argument("--allow-commands", action="store_true", default=argparse.SUPPRESS, help=(
        "允许执行命令工具 / let the agent run commands. Off by default; "
        "--read-only overrides it, so asking for both gives a read-only run."
    ))
    run.add_argument("--read-only", action="store_true", default=argparse.SUPPRESS, help=(
        "机械只读，并且压过 --allow-commands / mechanical read-only, and it wins over "
        "--allow-commands: the execution layer refuses apply_patch, run_command and run_tests "
        "whatever the model asks for."
    ))
    run.add_argument("--model", help=(
        "指定模型 id（OpenAI 兼容供应商） / model id for the OpenAI-compatible provider; "
        "it selects which model works, not what the task is allowed to do."
    ))
    run.add_argument("--provider-profile", default="auto", choices=provider_profiles, help=(
        "供应商配置（拼错会在启动前被拒绝） / which provider profile to resolve from the "
        "environment: " + " | ".join(provider_profiles) + ". `auto` picks the first profile "
        "whose credential variable is set."
    ))
    run.add_argument(
        "--jsonl",
        action="store_true",
        help=(
            "把 stdout 换成 events v1 类型化事件流 / replace the human status board with the "
            "versioned typed-event stream on stdout: one complete events-v1 EventEnvelope per "
            "line, no header, deltas off. Diagnostics and any recovery token go to stderr. "
            "Non-interactive fail-closed exit codes: 3 question required, 4 approval required, "
            "5 OUTCOME_UNKNOWN (0 done, 2 generic)."
        ),
    )
    run.add_argument(
        "--include-deltas",
        action="store_true",
        help=(
            "选择纳入 token 增量（当前无效果） / opt IN to partial token deltas in --jsonl mode. "
            "The events v1 contract has no delta kind, so today this changes nothing and no delta "
            "event is invented; the flag exists so a future contract extension can be opted into "
            "without a new surface. Default: OFF."
        ),
    )

    for name, help_text in (
        ("status", "显示任务状态 / show task state"),
        ("pause", "请求在下一个安全边界暂停 / request a pause at the next safe boundary"),
        ("resume", "继续一个暂停或中断的任务 / continue a paused or interrupted task"),
        ("diff", f"显示{glossary.zh('changes')}是谁改的 / show who changed what"),
        ("verify", f"重新{glossary.zh('verification')} / re-run verification"),
        ("rollback", "撤销综核的修改，保留你的工作 / undo Zonghe edits, keep your work"),
        ("title", f"显示或重命名任务的显示标题（G4） / show or rename a task's display title"),
        ("history", f"列出任务与终态（{glossary.zh('history')}是只读投影） / list tasks and outcomes"),
        ("search", "在一个任务的类型化事件里做字面扫描（G4） / literal-scan a task's typed events"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--repo", required=True, help=REPO_HELP)
        cmd.add_argument("--task-id", help=TASK_HELP)
    # G4 (ADR-0056): the display title of one task. Read by default; --set renames
    # G4 (ADR-0063): the literal event scan. Reads the SAME durable typed events
    # the runner already appended; no ranking, no second index, no new table.
    search_cmd = sub.choices["search"]
    search_cmd.add_argument("--query", required=True, help=(
        "要找的字面文本（大小写不敏感） / the literal text to find (case-insensitive)."
    ))
    search_cmd.add_argument("--limit", type=int, default=100, help=(
        "最多返回多少条命中 / at most this many hits (oldest first). Default: 100."
    ))
    # (operator source, persisted; the fallback is deterministic from the request).
    title_cmd = sub.choices["title"]
    title_cmd.add_argument("--set", dest="set_title", help=(
        "重命名任务（操作者来源，持久化） / rename the task (operator source, persisted). "
        "Without it the verb prints the current title and where it came from."
    ))
    # G2 (ADR-0054): the machine-readable half of the durable terminal record.
    # `last-result.json` already carries the full ``metrics`` dict at both terminal
    # paths; this flag reads that SAME record back instead of writing a second copy.
    status_cmd = sub.choices["status"]
    status_cmd.add_argument("--metrics", action="store_true", help=(
        "用 JSON 打印上一次终态的 metrics 字典 / print the last terminal result's metrics "
        "dict as JSON. The dict is read from the task's own durable last-result.json --"
        " no second copy is written, and the human status board is replaced, not mixed with it."
    ))

    resume_cmd = sub.choices["resume"]
    resume_cmd.add_argument("--model", help=(
        "本次继续使用的模型 / model id for this resume. It selects which model continues the "
        "work; the permission profile recorded at the start of the task is not changed by it."
    ))
    resume_cmd.add_argument("--provider-profile", default=None, choices=provider_profiles, help=(
        "本次继续使用的供应商配置（拼错会在启动前被拒绝） / provider profile for this resume: "
        + " | ".join(provider_profiles) + ". The profile names where the credential is read "
        "from, never carries it."
    ))
    resume_cmd.add_argument(
        "--jsonl",
        action="store_true",
        help=(
            "把 stdout 换成 events v1 类型化事件流 / replace the human status board with the "
            "versioned typed-event stream (see `run --jsonl`); same fail-closed exit codes."
        ),
    )
    resume_cmd.add_argument(
        "--include-deltas",
        action="store_true",
        help=(
            "选择纳入 token 增量（当前无效果） / opt IN to partial token deltas in --jsonl mode "
            "(no effect under the events v1 contract; see `run --include-deltas`)."
        ),
    )
    pause_cmd = sub.choices["pause"]
    pause_cmd.add_argument("--reason", default="user request", help=(
        "记下为什么暂停 / the reason recorded beside the pause, so a later reader of "
        "`status` and `history` learns why the run stopped where it did."
    ))
    # The one new verb P4-F needs (§8.2): accepting a proposal is an authority action, so it
    # cannot ride on status/verify/history. Nothing else on this surface writes a spec.
    accept_cmd = sub.add_parser(
        "accept",
        help="接纳一个候选判据 / accept a criterion proposal (this changes what counts as done)",
    )
    accept_cmd.add_argument("--repo", required=True, help=REPO_HELP)
    accept_cmd.add_argument("--task-id", help=TASK_HELP)
    accept_cmd.add_argument("--proposal", required=True, metavar="ID", help=(
        "要接纳的候选判据 / which 候选判据 (criterion proposal) to accept. Accepting one is an "
        "authority act: it changes what the task counts as done."
    ))
    accept_cmd.add_argument(
        "--expected-revision",
        required=True,
        type=int,
        metavar="N",
        help=(
            "你决策时看到的权威版本号 / the authority revision you were shown when you decided. "
            "Required, and a chain that has moved since then refuses rather than accepting "
            "against a definition of done you never saw."
        ),
    )
    return parser


def _budget_overrides(items: list[str]) -> dict[str, int]:
    """Validate ``--budget-override`` at the boundary instead of crashing mid-run.

    Neither the field names nor their bounds are restated here: both come from
    ``Budget``, so the CLI cannot accept a key the spec has already dropped.
    """
    from pydantic import ValidationError

    from .contracts import Budget

    overrides: dict[str, int] = {}
    for item in items:
        key, sep, value = (part.strip() for part in item.partition("="))
        if not sep:
            _parser().error(f"argument --budget-override: expected KEY=VALUE, got {item!r}")
        try:
            Budget(**{key: int(value)})
        except ValidationError as refusal:
            _parser().error(f"argument --budget-override {item!r}: {refusal.errors()[0]['msg']}")
        except ValueError:
            _parser().error(f"argument --budget-override {item!r}: the value is not an integer")
        overrides[key] = int(value)
    return overrides


def _refuse_displaced_spec_file(args: argparse.Namespace) -> None:
    """Refuse the flags a ``--spec-file`` run would accept and then ignore.

    The spec file IS the task definition, so Core reads the criteria, checks, path scope
    and budget from it alone. Taking ``--budget-override max_tool_calls=5`` beside it and
    starting the task on the file's budget would be this surface receiving an instruction
    and doing nothing with it -- worse than a crash, because the run that follows looks
    like the one that was asked for. Refused before anything is registered; this decides
    nothing about authority, it just declines to discard what the user typed.
    """
    if args.spec_file is None:
        return
    displaced = sorted(flag for flag, dest in SPEC_FILE_DISPLACED if getattr(args, dest, None))
    if displaced:
        _parser().error(
            "argument --spec-file: " + ", ".join(displaced)
            + " would be ignored, because the spec file is the whole task definition."
            " Put those values in the file, or drop --spec-file and let the flags assemble the spec."
        )


def main(argv: list[str] | None = None) -> int:
    """The user-facing entry point: it turns a named Core condition into an exit code.

    ``UnknownTaskError`` used to escape as a traceback at exit 1 -- a code outside
    the documented 0/2/3/4/5 vocabulary -- and carried the state store's absolute
    path with it. 2 is the generic error the epilog already promises.
    """
    from .native_entrypoints import dispatch_native
    native = dispatch_native(argv, surface="daily")
    if native is not None:
        return native
    from .dailydriver import UnknownTaskError
    from .prerequisites import configure_stdio

    configure_stdio()
    try:
        return _dispatch(argv)
    except UnknownTaskError as missing:
        print(f"找不到任务 / no such task: {missing}", file=sys.stderr)
        return 2


def _dispatch(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # P1-1: THE shared prerequisite preflight. It runs before the app is built
    # and before any task state exists, so a missing `git` is a controlled
    # non-zero exit with a plain-language message -- never a traceback, and never
    # a task started against a fabricated empty ownership baseline.
    try:
        require_git_executable()
    except PrerequisiteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    app = _app(args)

    if args.command == "run":
        override = _override_factory(args)
        if override is not None:
            app.provider_factory = override
        provider = None
        if args.scripted_decisions:
            import json as _json

            from .contracts import ActorDecision
            from .provider import ScriptedProvider

            decisions = [ActorDecision.model_validate(item) for item in _json.loads(args.scripted_decisions.read_text(encoding="utf-8"))]
            provider = ScriptedProvider(decisions)
        overrides = _budget_overrides(args.budget_override)
        _refuse_displaced_spec_file(args)

        request = args.request
        if request is None and args.spec_file:
            import json as _json2

            request = _json2.loads(args.spec_file.read_text(encoding="utf-8"))["request"]
        result = app.run_task(
            request,
            subgoals=args.subgoal or None,
            must_not_modify=args.must_not_modify or None,
            allowed_paths=args.allowed_path or None,
            success_criteria=args.success or None,
            verify_commands=args.verify_command or None,
            spec_file=args.spec_file,
            budget_overrides=overrides or None,
            provider=provider,
            provider_spec={"profile": args.provider_profile, "model": args.model},
        )
        return _finish_run_surface(app, args, result)
    if args.command == "status":
        if getattr(args, "metrics", False):
            # G2 (ADR-0054): the metrics reader is the machine surface; the human
            # board stays untouched. One record, read back -- nothing re-derived.
            print(json.dumps(app.metrics_read(args.task_id), indent=2, ensure_ascii=False, sort_keys=True, default=str))
            return 0
        _print_status(app.status(args.task_id))
        return 0
    if args.command == "pause":
        outcome = app.pause(args.reason, task_id=args.task_id)
        print(f"Pause requested for {outcome['task_id']}; it takes effect at the next safe boundary.")
        return 0
    if args.command == "accept":
        # INV-8: this surface asks and the Core decides. The action is the one VeritasApp
        # already owns, and every refusal the authority path raises is reported as a refusal
        # with a non-zero exit -- an acceptance that was not persisted did not happen.
        from .runner import AuthorityViolation

        try:
            receipt = app.accept_criterion_proposal(
                args.proposal,
                expected_revision=args.expected_revision,
                task_id=args.task_id,
            )
        except AuthorityViolation as refusal:
            print(f"接纳未生效：{refusal}", file=sys.stderr)
            return 2
        if receipt["replayed"]:
            print(f"该接纳已记录过（{receipt['event_id']}），完成条件没有第二次改变。")
            return 0
        print("这会改变完成条件。当前判据：")
        for criterion_id in receipt["success_conditions"]:
            print(f"判据   {criterion_id}")
        return 0
    if args.command == "resume":
        override = _override_factory(args)
        if override is not None:
            app.provider_factory = override
        result = app.resume(args.task_id)
        return _finish_run_surface(app, args, result)
    if args.command == "diff":
        _print_diff(app.diff(args.task_id))
        return 0
    if args.command == "verify":
        report = app.verify(args.task_id)
        print(f"Verification: {report['human']}")
        for gate in report["gates"]:
            print(f"  {gate['status']:>6}  {gate['gate']} - {gate['reason']}")
        return 0 if report["conclusion"] == "PASS" else 2
    if args.command == "rollback":
        outcome = app.rollback(args.task_id)
        for line in outcome["detail"]:
            print(line)
        return 0 if outcome["fully_reverted"] else 2
    if args.command == "history":
        for entry in app.history():
            print(f"{entry['task_id']}  {entry['state']:<10}  {entry.get('request', '')}")
            if entry.get("summary"):
                print(f"    {entry['last_status']}: {entry['summary']}")
        return 0
    if args.command == "search":
        task_id = app._resolve(args.task_id) if args.task_id else app._latest_task_id()
        store_path = app.meta_root / task_id / "state.sqlite3"
        if not store_path.exists():
            print(f"task {task_id} has no event store yet", file=sys.stderr)
            return 2
        from .store import StateStore

        store = StateStore(store_path, read_only=True)
        try:
            runs = store.connection.execute(
                "SELECT run_id FROM runs WHERE task_id = ? ORDER BY created_at DESC LIMIT 1",
                (task_id,),
            ).fetchall()
            if not runs:
                print(f"task {task_id} has no runs yet", file=sys.stderr)
                return 2
            hits = store.search_events(runs[0]["run_id"], args.query, limit=max(1, args.limit))
        finally:
            store.close()
        if not hits:
            print("no events matched")
            return 0
        for hit in hits:
            summary = json.dumps(hit["payload"], ensure_ascii=False, default=str)
            print(f"{hit['sequence']}  {hit['kind']}  {summary[:200]}")
        return 0
    if args.command == "title":
        if getattr(args, "set_title", None):
            outcome = app.rename_task(args.set_title, task_id=args.task_id)
            print(f"{outcome['task_id']}  <-  {outcome['title']} (operator)")
            return 0
        record = app.task_title(args.task_id)
        origin = "operator rename" if record["source"] == "operator" else "fallback: first words of the request"
        print(f"{record['task_id']}  {record['title']}  ({origin})")
        return 0
    _parser().error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
