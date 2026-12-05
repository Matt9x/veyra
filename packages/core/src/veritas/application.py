"""The shared application contract: typed events, recovery, and the exit code.

Why this module exists (WP-54)
------------------------------
Everything in here used to live in :mod:`veritas.cli` -- the module that is also the
``veritas`` entry point. So ``veritas-daily`` imported its exit contract from a sibling
CLI, and the desktop could not have reused the classification without importing a
command-line parser. The contract and one of its consumers were the same file, which
is how two entry points drift apart while both look like they "use cli.py".

This module is the single home for the three things that must not differ per entry
point:

* **the typed event stream** -- mirrored off the durable append, never re-derived
  (:class:`TypedEventForwarder`, :func:`read_typed_envelopes`);
* **the recovery token** -- what the run still owes a human
  (:func:`build_recovery_token`), in the documented precedence
  QUESTION > APPROVAL > OUTCOME_UNKNOWN;
* **the exit code** -- :func:`classify_exit`, where ``DONE`` wins and an obligation
  never downgrades it.

It deliberately owns **no** execution authority. Nothing here can reach
``RunState.finish``, ``RuleVerifier``, or ``ToolRuntime.authorize``; the terminal status
it reads is already decided by the time a result gets here. :func:`finish_run` renders
and classifies -- it does not run.

The divergence this module does NOT erase, stated plainly: ``veritas run`` drives
``AgentRunner`` directly against a caller-supplied store, while ``veritas-daily`` and
the desktop drive ``VeritasApp``, which owns the store, the provider registry and the
task directory. Both consume the same contract below, so both report the same outcome
for the same run; they are not the same entry point and are not pretending to be.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable

from . import glossary
from .events import EventEnvelope
from .store import StateStore
from .tools import ERROR_CLASS_APPROVAL_REQUIRED

# --- the fail-closed exit contract ---------------------------------------------

EXIT_DONE = 0
EXIT_GENERIC_ERROR = 2
EXIT_QUESTION_REQUIRED = 3
EXIT_APPROVAL_REQUIRED = 4
EXIT_OUTCOME_UNKNOWN = 5
# Produced at exactly one place in the product: `veritas doctor`. It is a verdict about
# the machine, never about a task, and an entry point with no verb that certifies the
# environment has no way to reach it -- which is why the two CLIs advertise different sets.
EXIT_ENVIRONMENT_CANNOT_CERTIFY = 9

# The human-readable vocabulary, in display order, with the codes' names as producers.
# Both CLI epilogs render their exit-code line from this tuple so the promise on one
# surface cannot silently become a different promise on the other.
RUN_EXIT_VOCABULARY: tuple[tuple[int, str], ...] = (
    (EXIT_DONE, "0 完成 done"),
    (EXIT_GENERIC_ERROR, "2 通用错误 generic"),
    (EXIT_QUESTION_REQUIRED, "3 需回答问题 question required"),
    (EXIT_APPROVAL_REQUIRED, "4 需审批 approval required"),
    (EXIT_OUTCOME_UNKNOWN, "5 结果未知 outcome unknown"),
)
ENVIRONMENT_EXIT_VOCABULARY: tuple[tuple[int, str], ...] = (
    (EXIT_ENVIRONMENT_CANNOT_CERTIFY, "9 环境不可证 environment cannot certify"),
)


def exit_vocabulary(
    *,
    includes_environment_verdict: bool,
    includes_approval_verdict: bool,
) -> tuple[tuple[int, str], ...]:
    """The codes THIS surface can return, in display order.

    9 is reachable only through a verb that certifies the environment. 4 is reachable
    only through a permission-profile PROMPT, which a surface can only hit if it installs
    a profile into the runtime it runs -- so an entry point without that entry must not
    advertise it. Both are questions about the surface, and each is asked here rather
    than written into an epilog by hand.
    """
    codes = tuple(
        entry
        for entry in RUN_EXIT_VOCABULARY
        if includes_approval_verdict or entry[0] != EXIT_APPROVAL_REQUIRED
    )
    if includes_environment_verdict:
        codes = codes + ENVIRONMENT_EXIT_VOCABULARY
    return codes


def exit_vocabulary_line(
    *,
    includes_environment_verdict: bool,
    includes_approval_verdict: bool,
) -> str:
    codes = exit_vocabulary(
        includes_environment_verdict=includes_environment_verdict,
        includes_approval_verdict=includes_approval_verdict,
    )
    return "退出码 exit codes: " + " · ".join(label for _code, label in codes)


def access_pair(*, read_only: bool, allow_commands: bool) -> tuple[bool, bool]:
    """``(allow_writes, allow_commands)`` for the two request flags a caller may pass.

    The one derivation of what ``--read-only`` means: it WINS rather than combining with
    ``--allow-commands`` into a weaker mode. Both mutation channels are closed in the
    execution layer (``ToolRuntime.authorize``), so this is a statement of operator intent,
    not a second decision.
    """
    return (not read_only, bool(allow_commands) and not read_only)


# The obligation name IS the events-v1 vocabulary (QUESTION_RAISED /
# APPROVAL_REQUESTED / the settlement outcome), not a third taxonomy.
_OBLIGATION_EXIT = {
    "QUESTION": EXIT_QUESTION_REQUIRED,
    "APPROVAL": EXIT_APPROVAL_REQUIRED,
    "OUTCOME_UNKNOWN": EXIT_OUTCOME_UNKNOWN,
}

RECOVERY_TOKEN_PREFIX = "VERITAS_RECOVERY_TOKEN:"

_RECOVERY_DETAILS = {
    "QUESTION": (
        "a question is open; answer it through the answer channel (ADR-0023) -- "
        "resume and steer cannot close it"
    ),
    "APPROVAL": (
        "a permission-profile PROMPT has no valid approval binding (ADR-0025); "
        "an operator must approve or deny the pending approval"
    ),
    "OUTCOME_UNKNOWN": (
        "a settlement is awaiting human resolution; the landed state is undecided "
        "and automatic replay is forbidden"
    ),
}


def stdin_is_tty() -> bool:
    """The non-interactivity probe. Anything unreadable counts as scripted."""
    try:
        return bool(sys.stdin.isatty())
    except Exception:  # noqa: BLE001 - a closed/unreadable stdin is not a human
        return False


def fail_closed_decider(jsonl_mode: bool) -> bool:
    """Non-interactive = the machine surface (--jsonl) or no human at stdin."""
    return bool(jsonl_mode) or not stdin_is_tty()


def emit_jsonl_record(record: dict) -> None:
    """One stream line, flushed immediately so an automation can follow live."""
    print(json.dumps(record, sort_keys=True, ensure_ascii=False), file=sys.stdout, flush=True)


class TypedEventForwarder:
    """A transparent StateStore wrapper: the jsonl stream mirrors the run.

    This is the whole answer to "no second event stream": the runner emits typed
    events exactly once, through ``store.append_event``, and the CLI attaches to THAT
    path. Nothing is re-derived, re-shaped or re-emitted, and the store is written
    first -- the mirror only ever reports what is already durable. Every other store
    call is delegated untouched.

    The envelopes are also kept in durable order for the fail-closed classifier, so
    non-jsonl mode answers its obligation question from the same records.
    """

    def __init__(self, store: StateStore, sink=None):
        self._store = store
        self._sink = sink
        self.envelopes: list[dict] = []

    def append_event(self, envelope: EventEnvelope) -> int:
        sequence = self._store.append_event(envelope)
        record = envelope.model_dump(mode="json")
        record["sequence"] = int(sequence)
        self.envelopes.append(record)
        if self._sink is not None:
            try:
                self._sink(record)
            except Exception:  # noqa: BLE001 - the mirror never breaks the run
                # Same discipline as the runner's own emission: the failure is
                # visible (metrics["event_emission_errors"] upstream), the run
                # is not killed, and no further writes are attempted.
                self._sink = None
        return sequence

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._store, name)


def read_typed_envelopes(store: StateStore, run_id: str) -> list[dict]:
    """Read back the durable typed stream of one run as envelope dicts.

    An entry point that cannot wrap the store (the app builds it per segment) consumes
    the SAME records from the SAME table the runner appended to -- still one stream,
    read back in durable order, still nothing re-derived.

    The pre-typed schema is asked first, which is how ``StateStore.authority_events``
    answers the same question: that log recorded no typed events, so the honest reading is
    "none". Measured rather than assumed -- a v1 ``events`` table has no ``kind`` column at
    all, so without this the read raises ``no such column: kind`` instead of saying empty.
    """
    if store.schema_version() < 2:
        return []
    rows = store.connection.execute(
        "SELECT sequence, event_id, kind, correlation_id, schema_version,"
        " payload_json, created_at, run_id"
        " FROM events WHERE run_id = ? AND kind IS NOT NULL ORDER BY sequence",
        (run_id,),
    ).fetchall()
    return [
        {
            "sequence": int(row["sequence"]),
            "event_id": row["event_id"],
            "kind": row["kind"],
            "schema_version": row["schema_version"],
            "correlation_id": row["correlation_id"],
            "occurred_at": row["created_at"],
            "run_id": row["run_id"],
            # the envelope's task_id is nullable; the durable table keeps the
            # run-level task binding in the runs table, and this line must say
            # exactly what the durable row says
            "task_id": None,
            "payload": json.loads(row["payload_json"]),
        }
        for row in rows
    ]


def write_jsonl_stream(events: list[dict]) -> None:
    """Write the jsonl stream to stdout, validating EVERY line first.

    The gate runs before the first line is written: a stream that violates its own
    contract must fail loudly as a generic failure (diagnostic on stderr, no
    half-trusted stream on stdout), never pass corruption off as parseable.
    """
    parsed = [EventEnvelope.model_validate(event) for event in events]
    for event in parsed:
        emit_jsonl_record(event.model_dump(mode="json"))


def build_recovery_token(
    result,
    typed_events: list[dict],
    *,
    question_ids: list[str] | None = None,
    session_id: str | None = None,
    state_db: Path | None = None,
) -> dict | None:
    """The machine-parseable fail-closed payload, or None when nothing is owed.

    ``question_ids``/``session_id`` come from the caller when a durable question
    identity exists outside the run (the daily question book, whose ids are what
    the answer channel consumes); otherwise they are derived from the run's own
    QUESTION_RAISED events. Detection is by typed event, in the documented
    precedence QUESTION > APPROVAL > OUTCOME_UNKNOWN.
    """
    events = typed_events or []
    raised = [e for e in events if e.get("kind") == "QUESTION_RAISED"]
    if result.terminal_status == "WAITING_FOR_INPUT" or question_ids or raised:
        token = {
            "token_version": "v1",
            "obligation": "QUESTION",
            "task_id": result.task_id,
            "run_id": result.run_id,
            "question_ids": list(question_ids or (e["payload"].get("question_id") for e in raised)),
            "session_id": session_id
            or next((e["payload"].get("session_id") for e in raised), None),
            "detail": _RECOVERY_DETAILS["QUESTION"],
        }
        if state_db is not None:
            token["state_db"] = str(state_db)
        return token
    approval = [
        e
        for e in events
        if e.get("kind") == "AUTHORIZATION_DECIDED"
        and str(e["payload"].get("decision", "")).endswith(ERROR_CLASS_APPROVAL_REQUIRED)
    ]
    if approval:
        token = {
            "token_version": "v1",
            "obligation": "APPROVAL",
            "task_id": result.task_id,
            "run_id": result.run_id,
            "approval_ids": sorted(
                {
                    e["payload"]["approval_id"]
                    for e in events
                    if e.get("kind") == "APPROVAL_REQUESTED" and e["payload"].get("approval_id")
                }
            ),
            "tools": sorted({e["payload"].get("tool") for e in approval if e["payload"].get("tool")}),
            "invocation_ids": sorted(
                {e["payload"].get("invocation_id") for e in approval if e["payload"].get("invocation_id")}
            ),
            "detail": _RECOVERY_DETAILS["APPROVAL"],
        }
        if state_db is not None:
            token["state_db"] = str(state_db)
        return token
    unknown = [
        e
        for e in events
        if e.get("kind") == "TOOL_SETTLED" and e["payload"].get("outcome") == "OUTCOME_UNKNOWN"
    ]
    if unknown:
        token = {
            "token_version": "v1",
            "obligation": "OUTCOME_UNKNOWN",
            "task_id": result.task_id,
            "run_id": result.run_id,
            "invocation_ids": sorted(
                {e["payload"].get("invocation_id") for e in unknown if e["payload"].get("invocation_id")}
            ),
            "tools": sorted({e["payload"].get("tool") for e in unknown if e["payload"].get("tool")}),
            "detail": _RECOVERY_DETAILS["OUTCOME_UNKNOWN"],
        }
        if state_db is not None:
            token["state_db"] = str(state_db)
        return token
    return None


#: The wire identity of the recovery-token line. Every events line stamps itself
#: (``schema_version``), ``doctor --json`` stamps ``veritas.environment/1``, and a
#: script that greps this line and branches on ``obligation`` had no way to tell which
#: contract wrote it. Stamped here, at the one producer of the line, not by callers.
RECOVERY_TOKEN_SCHEMA = "veritas.recovery/1"


def emit_recovery_token(token: dict) -> None:
    """One greppable stderr line: prefix + a single JSON object."""
    print(
        RECOVERY_TOKEN_PREFIX
        + json.dumps({**token, "schema": RECOVERY_TOKEN_SCHEMA}, sort_keys=True, ensure_ascii=False),
        file=sys.stderr,
        flush=True,
    )


def classify_exit(result, token: dict | None, *, fail_closed: bool) -> int:
    """The WP-18 exit contract. DONE wins; obligations never downgrade it."""
    if result.terminal_status == "DONE":
        return 0
    if fail_closed and token is not None:
        return _OBLIGATION_EXIT[token["obligation"]]
    return 2


#: The prefix Core writes on the refusals inside an ``AUTHORIZATION_DECIDED`` decision
#: (``tools.py`` calls the counterpart ``DECISION_ALLOW``). Read, never written, here.
DENIED_PREFIX = "DENIED:"


def refused_actions(typed_events: list[dict] | None) -> list[str]:
    """The actions this run asked for and was refused, as sentences. PG-2.

    Measured in the dogfood record: a ``--read-only`` run whose write was refused printed
    ``changed_files`` and ``还缺`` both empty, so nothing a person reads said a refusal had
    happened at all. Each entry here names one durable ``AUTHORIZATION_DECIDED`` record
    that is already in the run's event stream -- the same rows ``build_recovery_token``
    reads below, from the same argument.

    It is a restatement of a record, not a second decision. Nothing is re-derived: the
    policy is not consulted, no freshness or validity is interpreted (INV-7, INV-8), and
    the result never feeds ``DONE`` (INV-2). That is why a refused write can sit beside an
    earned ``DONE`` without downgrading it -- the read-only run that finished by reading is
    still done, and the person now also learns what they blocked.

    Repeats are counted, not dropped: three refused attempts of one kind are one sentence
    with ``x3`` on it, because a paraphrase that loses the count is a different claim.
    """
    order: list[tuple[str, str]] = []
    counts: dict[tuple[str, str], int] = {}
    for event in typed_events or []:
        if event.get("kind") != "AUTHORIZATION_DECIDED":
            continue
        payload = event.get("payload") or {}
        decision = str(payload.get("decision") or "")
        if not decision.startswith(DENIED_PREFIX):
            continue
        key = (str(payload.get("tool") or ""), decision)
        if key not in counts:
            counts[key] = 0
            order.append(key)
        counts[key] += 1
    return [
        glossary.explain_denial(tool, decision)
        + (f" x{counts[(tool, decision)]}" if counts[(tool, decision)] > 1 else "")
        for tool, decision in order
    ]


def render_run_report(result, typed_events: list[dict] | None = None) -> str:
    """The human reading of a finished run, composed from Core's own fields.

    P5-G measured (PG-1, PG-3) that this surface was the read-back model dumped as
    JSON, so answering "why did it stop", "what did it change" or "what is it still
    missing" meant reading JSON. Every value below is one field of the single
    ``TaskResult`` the runner built after its terminal commit -- nothing is
    re-derived here and nothing is decided here (INV-7, INV-11); the whole object
    stays available under ``--json``, unchanged.

    The status and conclusion words are Core's verbatim. Each ``还缺`` entry goes through
    ``glossary.explain``, which only ever names a thing the token already names: the
    sentence Core wrote after the token is printed unchanged, and any entry the table does
    not know is printed whole. A softer paraphrase would be a second claim about the same
    fact, and a word the table invented would be a claim about a fact Core never stated.

    PG-2 is the reason the typed stream is an input here. This surface used to print
    ``改了什么: 无 none`` and ``还缺: 无 none`` for a ``--read-only`` run that had a write
    refused -- both true, and together silent about the thing the person actually did,
    which was block an action. The refusal line is read off the run's durable
    ``AUTHORIZATION_DECIDED`` records and appears only when there is one, so a run with no
    refusal reads exactly as it did before.
    """
    lines = [
        f"{glossary.pair('run')}: {result.terminal_status}",
        f"{glossary.pair('verification')}: {result.summary}",
        f"{glossary.pair('changes')}: {', '.join(result.changed_files) or '无 none'}",
    ]
    refused = refused_actions(typed_events)
    if refused:
        lines.append(f"{glossary.REFUSED_LABEL}: {'; '.join(refused)}")
    lines.append(
        f"{glossary.REMAINS_LABEL}: "
        f"{'; '.join(glossary.explain(item) for item in result.unresolved_items) or '无 none'}"
    )
    # §11.3: this surface may never read as success when the claim was not earned.
    # ``false_done`` is Core's own flag and the desktop reads the same one
    # (``facade.py``'s ``is_done``), so this is a fact restated, not a second verdict.
    # ``verified_success`` is NOT usable here: measured at the demo and the scripted
    # runs it stays ``None`` on an earned DONE, so testing it would cry wolf.
    if result.false_done:
        lines.append(
            f"注意 note: {glossary.zh('claim')} {glossary.pair('verification')} 不支持 /"
            " the completion claim is not supported by verification"
        )
    return "\n".join(lines)


def finish_run(
    result,
    typed_events: list[dict],
    *,
    jsonl_mode: bool,
    human_report: Callable[[], None],
    fail_closed: bool | None = None,
    recovery_kwargs: dict | None = None,
    streamed_live: bool = False,
) -> int:
    """The shared tail of every run-driving command, in one place.

    Three entry points used to carry near-copies of this sequence, and a copy that
    drifts is a bug that only appears in the entry point nobody tested: the token
    computed with different inputs, the human report printed in machine mode. The
    order below is the contract -- classify last, and never let the human surface
    leak into the machine one.

    ``streamed_live`` distinguishes the two ways an entry point can legitimately put
    events on stdout. ``veritas run`` attaches a sink to the store wrapper, so each
    line is written the moment it is durable and the stream is already complete here;
    ``veritas-daily`` cannot wrap the store (the app builds it per segment), so it
    reads the same rows back and this function writes them. Getting that flag wrong
    emits the stream twice, which the L1 durable-order assertion catches.

    ``human_report`` stays per entry point on purpose: what a person should see after
    ``run`` and after ``resume`` genuinely differs. What must not differ is the
    outcome, and that is decided above this line by the verifier.
    """
    fail_closed = fail_closed_decider(jsonl_mode) if fail_closed is None else fail_closed
    token = None
    if fail_closed:
        token = build_recovery_token(result, typed_events, **(recovery_kwargs or {}))
    if jsonl_mode:
        if not streamed_live:
            write_jsonl_stream(typed_events)
    else:
        human_report()
    if fail_closed and token is not None:
        emit_recovery_token(token)
    return classify_exit(result, token, fail_closed=fail_closed)
