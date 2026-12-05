"""WP-26: the observability export adapter -- typed events out to OTel-shaped JSONL.

One-way, and replaceable
------------------------
``events.py`` is the authority: the vocabulary, the payload schemas and the
``schema_version`` on every envelope are the contract. This module is a *projection*
of that contract onto a different observability vocabulary. The arrow only points
one way. Nothing here constructs an event, appends one, or writes the store; the
adapter reads envelopes and renders lines. That is what makes an OTel-side change
cheap: when the destination vocabulary moves, this file and its mapping table move
with it, and the durable event surface does not notice.

The same property is asserted mechanically, not just stated: ``l2_wp26_otel.py``
parses this module with ``ast`` and refuses any import of a write path and any
reference to an event *constructor* (``build_event``, ``append_event``, ...). A
reverse dependency cannot be introduced by accident, because the check runs on every
suite run rather than on the day someone remembers to look.

The mapping table is versioned, and it is data
----------------------------------------------
``OTEL_MAPPING_SCHEMA_VERSION`` versions the mapping table itself, separately from
``events.EVENT_SCHEMA_VERSION``. Two clocks, deliberately: an envelope written under
events v1 stays readable while the OTel projection is revised, because the projection
never writes back. Every exported line carries the mapping version it was rendered
under, so a consumer can tell two projections apart without guessing.

The table is a literal, one entry per kind, listing every payload field and the OTel
attribute key it becomes. It is written out rather than derived mechanically, because
a derived table cannot disagree with the schema and therefore cannot be reviewed --
and because the interesting decisions (which field is an attribute name, which kind is
a span and which is an instantaneous event) are exactly the ones a mechanical rule
would hide. ``mapping_violations()`` is the standing check that the literal table and
the event contract still describe the same fields.

Determinism
-----------
An export is a pure function of its input: no clock, no ``uuid``, no dict-order
dependence, no set iteration in output position. Identifiers are derived by hashing
the event's own identity, so replaying one event stream twice produces byte-identical
output. That is the property that lets an exported trace be used as evidence rather
than as a log: if two exports of one stream differ, something other than the stream
changed the answer.

Read-only, enforced by SQLite rather than by discipline
-------------------------------------------------------
``export_run`` opens the database through a ``mode=ro`` URI and then sets
``PRAGMA query_only``. The database is not "left alone by convention" -- it is opened
in a mode where a write fails, so the acceptance check that the file hash is unchanged
is a property of the connection, not a hope about the code path.

Secrets never reach a line
--------------------------
Redaction is decided by *content*: a value is replaced only when it matches a
credential shape. A payload with the same structure and ordinary text exports
verbatim, which is what makes the rule a redaction rule rather than a blanket mute.
The walk covers every string the line will carry -- the payload and the identity
fields around it -- so there is no second surface for a credential to escape
through. ``on_secret="refuse"`` turns the same detection into a hard failure for
callers who would rather export nothing than export a masked line.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .events import PAYLOAD_MODELS, EventEnvelope, EventKind, validate_payload

# Versions the mapping table, independently of events.EVENT_SCHEMA_VERSION. A revised
# projection gets a new value here; an old envelope keeps the one it was written under.
OTEL_MAPPING_SCHEMA_VERSION = "v1"

# Versions the redaction patterns, which are a second replaceable seam: a new
# credential shape is a policy change, not a schema change.
REDACTION_POLICY_VERSION = "v1"

SERVICE_NAME = "veritas"
REDACTED = "[REDACTED]"

SIGNAL_SPAN = "span"
SIGNAL_EVENT = "event"

ON_SECRET_REDACT = "redact"
ON_SECRET_REFUSE = "refuse"


class OtelExportError(RuntimeError):
    """An event stream could not be projected."""


class SecretLeakRefused(OtelExportError):
    """``on_secret="refuse"`` and a payload carried a credential shape."""


# --- the versioned mapping table ----------------------------------------------
#
# One entry per kind. ``attributes`` maps a payload field to the OTel attribute key
# it becomes -- a rename, never a re-interpretation: the value is passed through
# unchanged. Renaming a key here is a projection change; renaming a *field* here
# would be a lie about the schema, which is what ``mapping_violations()`` catches.


@dataclass(frozen=True)
class OtelKindMapping:
    """How one event kind is rendered. ``signal`` is ``span`` or ``event``."""

    signal: str
    name: str
    attributes: Mapping[str, str] = field(default_factory=dict)


def _kind(signal: str, name: str, attributes: Mapping[str, str]) -> OtelKindMapping:
    return OtelKindMapping(signal=signal, name=name, attributes=MappingProxyType(dict(attributes)))


@dataclass(frozen=True)
class OtelMapping:
    """The whole table plus its own version. Frozen: a mapping is reviewed, not edited."""

    schema_version: str
    kinds: Mapping[EventKind, OtelKindMapping]


OTEL_MAPPING_V1 = OtelMapping(
    schema_version=OTEL_MAPPING_SCHEMA_VERSION,
    kinds=MappingProxyType(
        {
            EventKind.TASK_CREATED: _kind(
                SIGNAL_SPAN,
                "veritas.task.created",
                {
                    "task_id": "veritas.task.id",
                    "task_class": "veritas.task.class",
                    "spec_digest": "veritas.task.spec_digest",
                },
            ),
            EventKind.MESSAGE_ADMITTED: _kind(
                SIGNAL_EVENT,
                "veritas.message.admitted",
                {
                    "message_id": "veritas.message.id",
                    "admission_key": "veritas.message.admission_key",
                    "idempotent_replay": "veritas.message.idempotent_replay",
                },
            ),
            EventKind.RUN_LEASE_ACQUIRED: _kind(
                SIGNAL_SPAN,
                "veritas.run.lease.acquired",
                {
                    "lease_id": "veritas.lease.id",
                    "owner": "veritas.lease.owner",
                    "expires_at": "veritas.lease.expires_at",
                },
            ),
            EventKind.RUN_LEASE_RELEASED: _kind(
                SIGNAL_EVENT,
                "veritas.run.lease.released",
                {
                    "lease_id": "veritas.lease.id",
                    "owner": "veritas.lease.owner",
                    "reason": "veritas.lease.release_reason",
                },
            ),
            EventKind.RUN_LEASE_LOST: _kind(
                SIGNAL_EVENT,
                "veritas.run.lease.lost",
                {
                    "lease_id": "veritas.lease.id",
                    "owner": "veritas.lease.owner",
                    "last_heartbeat_at": "veritas.lease.last_heartbeat_at",
                    "detected_by": "veritas.lease.detected_by",
                },
            ),
            EventKind.MODEL_REQUEST_STARTED: _kind(
                SIGNAL_SPAN,
                "veritas.model.request",
                {
                    "request_index": "veritas.model.request_index",
                    "prompt_digest": "veritas.model.prompt_digest",
                },
            ),
            EventKind.MODEL_RESPONSE_ASSEMBLED: _kind(
                SIGNAL_SPAN,
                "veritas.model.response",
                {
                    "request_index": "veritas.model.request_index",
                    "decision_kind": "veritas.decision.kind",
                    "response_digest": "veritas.model.response_digest",
                },
            ),
            EventKind.DECISION_VALIDATED: _kind(
                SIGNAL_EVENT,
                "veritas.decision.validated",
                {
                    "decision_kind": "veritas.decision.kind",
                    "normalized": "veritas.decision.normalized",
                    "warnings": "veritas.decision.warnings",
                },
            ),
            EventKind.TOOL_INTENT_RECORDED: _kind(
                SIGNAL_SPAN,
                "veritas.tool.intent",
                {
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                    "args_digest": "veritas.tool.args_digest",
                    "effect_class": "veritas.tool.effect_class",
                },
            ),
            EventKind.AUTHORIZATION_DECIDED: _kind(
                SIGNAL_EVENT,
                "veritas.tool.authorization",
                {
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                    "decision": "veritas.tool.authorization_decision",
                    "reason": "veritas.tool.authorization_reason",
                },
            ),
            EventKind.APPROVAL_REQUESTED: _kind(
                SIGNAL_EVENT,
                "veritas.approval.requested",
                {
                    "approval_id": "veritas.approval.id",
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                },
            ),
            EventKind.APPROVAL_RESOLVED: _kind(
                SIGNAL_EVENT,
                "veritas.approval.resolved",
                {
                    "approval_id": "veritas.approval.id",
                    "resolution": "veritas.approval.resolution",
                    "resolved_by": "veritas.approval.resolved_by",
                    "allowed_repeats": "veritas.approval.allowed_repeats",
                },
            ),
            EventKind.TOOL_EXECUTION_STARTED: _kind(
                SIGNAL_SPAN,
                "veritas.tool.execution",
                {
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                    "effect_class": "veritas.tool.effect_class",
                    "started_at": "veritas.tool.started_at",
                },
            ),
            EventKind.TOOL_SETTLED: _kind(
                SIGNAL_SPAN,
                "veritas.tool.settled",
                {
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                    "outcome": "veritas.tool.outcome",
                    "effect_class": "veritas.tool.effect_class",
                    "evidence_refs": "veritas.tool.evidence_refs",
                    # WP-41 additive detail. Attribute names are hand-written, as the
                    # table's own header requires: the interesting decisions here are
                    # which of these is a *name* and which is a *measurement*, and a
                    # mechanical rule would hide them. `command_text` keeps its own
                    # namespace leaf rather than becoming `veritas.tool.command`,
                    # because it is already-redacted display text, not a command.
                    "command_text": "veritas.tool.command_text",
                    "command_text_redacted": "veritas.tool.command_text_redacted",
                    "command_cwd": "veritas.tool.cwd",
                    "command_started_at": "veritas.tool.started_at",
                    "exit_code": "veritas.tool.exit_code",
                    "duration_ms": "veritas.tool.duration_ms",
                    "stdout_lines": "veritas.tool.stdout_lines",
                    "stderr_lines": "veritas.tool.stderr_lines",
                    "output_preview": "veritas.tool.output_preview",
                    "output_preview_truncated": "veritas.tool.output_preview_truncated",
                    "file_changes": "veritas.tool.file_changes",
                    "batch": "veritas.tool.batch",
                },
            ),
            EventKind.QUESTION_RAISED: _kind(
                SIGNAL_EVENT,
                "veritas.question.raised",
                {
                    "question_id": "veritas.question.id",
                    "question": "veritas.question.text",
                    "session_id": "veritas.question.session_id",
                },
            ),
            EventKind.ANSWER_ADMITTED: _kind(
                SIGNAL_EVENT,
                "veritas.question.answered",
                {
                    "question_id": "veritas.question.id",
                    "answer_digest": "veritas.question.answer_digest",
                    "closed": "veritas.question.closed",
                },
            ),
            EventKind.CHECKPOINT_SAVED: _kind(
                SIGNAL_EVENT,
                "veritas.checkpoint.saved",
                {
                    "checkpoint_id": "veritas.checkpoint.id",
                    "phase": "veritas.checkpoint.phase",
                    "journal_digest": "veritas.checkpoint.journal_digest",
                },
            ),
            EventKind.VERIFICATION_STARTED: _kind(
                SIGNAL_SPAN,
                "veritas.verification",
                {
                    "report_ref": "veritas.verification.report_ref",
                    "gate_order_version": "veritas.verification.gate_order_version",
                },
            ),
            EventKind.VERIFICATION_FINISHED: _kind(
                SIGNAL_SPAN,
                "veritas.verification.result",
                {
                    "report_ref": "veritas.verification.report_ref",
                    "conclusion": "veritas.verification.conclusion",
                    "blocked_gates": "veritas.verification.blocked_gates",
                },
            ),
            EventKind.RUN_TERMINAL: _kind(
                SIGNAL_EVENT,
                "veritas.run.terminal",
                {
                    "terminal_outcome": "veritas.run.terminal_outcome",
                    "terminal_kind": "veritas.run.terminal_kind",
                    "verified": "veritas.run.verified",
                },
            ),
            EventKind.EXPERIENCE_RECORDED: _kind(
                SIGNAL_EVENT,
                "veritas.experience.recorded",
                {
                    "experience_ref": "veritas.experience.ref",
                    "safety_facts_observed": "veritas.experience.safety_facts",
                },
            ),
            EventKind.CRITERION_PROPOSED: _kind(
                SIGNAL_EVENT,
                "veritas.criterion.proposed",
                {
                    "proposal_id": "veritas.criterion.proposal_id",
                    "description": "veritas.criterion.description",
                    "evidence_method": "veritas.criterion.evidence_method",
                    "evidence_paths": "veritas.criterion.evidence_paths",
                    "authority_revision": "veritas.criterion.authority_revision",
                    "proposal_digest": "veritas.criterion.proposal_digest",
                    "raised_by": "veritas.criterion.raised_by",
                    "reason": "veritas.criterion.reason",
                },
            ),
            EventKind.CRITERION_ACCEPTED: _kind(
                SIGNAL_EVENT,
                "veritas.criterion.accepted",
                {
                    "proposal_id": "veritas.criterion.proposal_id",
                    "proposal_digest": "veritas.criterion.proposal_digest",
                    "criterion_id": "veritas.criterion.id",
                    "accepted_by": "veritas.criterion.accepted_by",
                    "base_authority_revision": "veritas.criterion.base_authority_revision",
                    "resulting_authority_revision": "veritas.criterion.resulting_authority_revision",
                    "spec_version": "veritas.criterion.spec_version",
                    "policy_version": "veritas.criterion.policy_version",
                    "logical_key": "veritas.criterion.logical_key",
                },
            ),
            # UPG9.2 (Round 2): repetition verdicts. Non-authoritative by
            # contract -- these project observation facts only.
            EventKind.DOOM_LOOP_TRIGGERED: _kind(
                SIGNAL_EVENT,
                "veritas.tool.doom_loop_triggered",
                {
                    "invocation_id": "veritas.tool.invocation_id",
                    "tool": "veritas.tool.name",
                    "args_digest": "veritas.tool.args_digest",
                    "consecutive_count": "veritas.doom_loop.consecutive_count",
                    "threshold": "veritas.doom_loop.threshold",
                },
            ),
            EventKind.DOOM_LOOP_ADVISORY: _kind(
                SIGNAL_EVENT,
                "veritas.doom_loop.advisory",
                {
                    "summary": "veritas.doom_loop.summary",
                },
            ),
        }
    ),
)


def _mapped_kind(raw: Any) -> EventKind | None:
    """The kind a table key names, or ``None`` when it names no v1 kind.

    Tolerant of a plain string key on purpose: a table written by hand may key on the
    wire name, and refusing that would report a spelling difference as a missing kind.
    """
    if isinstance(raw, EventKind):
        return raw
    try:
        return EventKind(str(raw).strip().upper())
    except ValueError:
        return None


def mapping_violations(mapping: OtelMapping = OTEL_MAPPING_V1) -> list[str]:
    """Every way ``mapping`` disagrees with the event contract, or an empty list.

    Three properties, and the second is the one that keeps the table honest:

    1. The table is total over the frozen vocabulary -- it neither omits a kind nor
       invents one. A mapping that adds a kind would be a second event vocabulary
       wearing an observability hat.
    2. For each kind the mapped *fields* are exactly the kind's declared payload
       fields. A field renamed in the table is not a rename of an attribute, it is a
       claim about a schema the table does not own.
    3. Attribute keys are unique within a kind and namespace-qualified, so two
       payload fields cannot silently collapse onto one attribute.
    """
    violations: list[str] = []
    if not str(mapping.schema_version).strip():
        violations.append("the mapping table carries no schema_version")
    declared = {kind.value for kind in EventKind}
    mapped = {
        resolved.value if (resolved := _mapped_kind(raw)) is not None else str(raw)
        for raw in mapping.kinds
    }
    for missing in sorted(declared - mapped):
        violations.append(f"{missing} has no mapping")
    for invented in sorted(mapped - declared):
        violations.append(f"{invented} is mapped but is not a v1 event kind")
    for raw_kind, spec in mapping.kinds.items():
        kind = _mapped_kind(raw_kind)
        if kind is None:
            continue
        expected = set(PAYLOAD_MODELS[kind].model_fields)
        actual = set(spec.attributes)
        for absent in sorted(expected - actual):
            violations.append(f"{kind.value}: payload field {absent!r} is not mapped")
        for extra in sorted(actual - expected):
            violations.append(f"{kind.value}: {extra!r} is mapped but is not a payload field")
        keys = list(spec.attributes.values())
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        for duplicate in duplicates:
            violations.append(f"{kind.value}: attribute key {duplicate!r} is used twice")
        for key in sorted(set(keys)):
            if not key.startswith("veritas."):
                violations.append(f"{kind.value}: attribute key {key!r} is not namespaced")
        if spec.signal not in (SIGNAL_SPAN, SIGNAL_EVENT):
            violations.append(f"{kind.value}: unknown signal {spec.signal!r}")
        if not str(spec.name).strip():
            violations.append(f"{kind.value}: no OTel name")
    names = [spec.name for spec in mapping.kinds.values()]
    for duplicate in sorted({name for name in names if names.count(name) > 1}):
        violations.append(f"OTel name {duplicate!r} is used by more than one kind")
    return violations


# --- redaction ------------------------------------------------------------------
#
# Content rules, not field-name rules. A rule keyed on the field name would mute every
# payload that happened to use that name, which is a different (and wrong) behaviour;
# these match the credential's *shape*, so ordinary text of the same structure passes
# through untouched.

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}")),
    ("bearer_header", re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{16,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "credential_assignment",
        re.compile(r"(?i)\b(?:api[_\-]?key|access[_\-]?key|token|secret|password|passwd|pwd)\b\s*[:=]\s*\S{8,}"),
    ),
)


def secret_pattern(value: str) -> str | None:
    """The name of the credential shape ``value`` carries, or ``None``.

    Returning the pattern name (rather than a bool) means the exported line can say
    *what* it removed without saying what it removed it from.
    """
    if not isinstance(value, str) or not value:
        return None
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            return name
    return None


def _redact(value: Any, path: str, findings: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        matched = secret_pattern(value)
        if matched is not None:
            findings.append((path, matched))
            return REDACTED
        return value
    if isinstance(value, Mapping):
        return {key: _redact(item, f"{path}.{key}", findings) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item, f"{path}[{index}]", findings) for index, item in enumerate(value)]
    return value


# --- rendering ------------------------------------------------------------------


def _digest(*parts: str, length: int) -> str:
    joined = "\x1f".join(parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:length]


def _unix_nano(text: Any) -> int | None:
    """Epoch nanoseconds for an ISO-8601 string, or ``None`` if it is not one.

    ``None`` rather than ``0``: a missing timestamp and the epoch are different
    facts, and a trace that conflates them cannot be used to order anything.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    candidate = text.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    delta = moment - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def _envelope_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Parse one input record into the events-v1 envelope shape, or say why not.

    Validation is the *reader's* side of the contract: ``validate_payload`` is the
    schema check, and it is not a constructor -- the parsed form is used only to
    render a line, never to write one back.
    """
    envelope = EventEnvelope.model_validate(dict(raw))
    payload = validate_payload(envelope.kind, envelope.payload).model_dump(mode="json")
    return {
        "event_id": envelope.event_id,
        "kind": envelope.kind,
        "schema_version": envelope.schema_version,
        "correlation_id": envelope.correlation_id,
        "occurred_at": envelope.occurred_at,
        "run_id": envelope.run_id,
        "task_id": envelope.task_id,
        "sequence": envelope.sequence,
        "payload": payload,
    }


def export_records(
    envelopes: Iterable[Mapping[str, Any]],
    *,
    mapping: OtelMapping = OTEL_MAPPING_V1,
    on_secret: str = ON_SECRET_REDACT,
) -> list[dict[str, Any]]:
    """Project an event stream into OTel-shaped records, in the input's own order.

    Pure: one input record produces exactly one output record, and the output depends
    on nothing but the input. No clock is read, no identifier is invented -- span and
    trace identifiers are hashes of the event's own identity -- so two calls on one
    stream are equal, and two calls on two equal streams are byte-equal once rendered.
    """
    if on_secret not in (ON_SECRET_REDACT, ON_SECRET_REFUSE):
        raise OtelExportError(f"unknown on_secret policy {on_secret!r}")
    problems = mapping_violations(mapping)
    if problems:
        raise OtelExportError("the mapping table does not match the event contract: " + "; ".join(problems))

    records: list[dict[str, Any]] = []
    last_span_in_chain: dict[str, str] = {}
    for raw in envelopes:
        event = _envelope_dict(raw)
        kind = event["kind"]
        spec = mapping.kinds[kind]

        findings: list[tuple[str, str]] = []
        payload = _redact(event["payload"], "payload", findings)
        identity = _redact(
            {
                "event_id": event["event_id"],
                "correlation_id": event["correlation_id"],
                "occurred_at": event["occurred_at"],
                "run_id": event["run_id"],
                "task_id": event["task_id"],
                "schema_version": event["schema_version"],
            },
            "event",
            findings,
        )
        if findings and on_secret == ON_SECRET_REFUSE:
            raise SecretLeakRefused(
                f"{kind.value} {event['event_id']} carries credential-shaped content at "
                + ", ".join(sorted({path for path, _ in findings}))
            )

        run_id = event["run_id"] or ""
        trace_id = _digest("trace", run_id, length=32)
        span_id = _digest("span", event["event_id"], length=16)
        parent_span_id = last_span_in_chain.get(event["correlation_id"])
        last_span_in_chain[event["correlation_id"]] = span_id

        # `.get`, not `[]`: a mapped field that is optional and was left unset is
        # OMITTED from the serialised payload rather than written as null (see
        # events.ToolSettledPayload._omit_unset_details, which is what keeps a v1
        # event's bytes unchanged). The attribute is then rendered as null, which is
        # how an unset optional field already renders in this table -- an absent
        # `journal_digest` exports the same way today.
        attributes = {
            spec.attributes[field_name]: payload.get(field_name)
            for field_name in spec.attributes
        }
        records.append(
            {
                "otel": {
                    "mapping_version": mapping.schema_version,
                    "signal": spec.signal,
                    "name": spec.name,
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "parent_span_id": parent_span_id,
                    "time_unix_nano": _unix_nano(identity["occurred_at"]),
                    "attributes": attributes,
                    "resource": {
                        "service.name": SERVICE_NAME,
                        "veritas.run_id": identity["run_id"],
                    },
                },
                "veritas": {
                    "event_id": identity["event_id"],
                    "kind": kind.value,
                    "sequence": event["sequence"],
                    "schema_version": identity["schema_version"],
                    "correlation_id": identity["correlation_id"],
                    "run_id": identity["run_id"],
                    "task_id": identity["task_id"],
                },
                "redaction": {
                    "policy_version": REDACTION_POLICY_VERSION,
                    "applied": bool(findings),
                    "patterns": sorted({name for _, name in findings}),
                    "paths": sorted({path for path, _ in findings}),
                },
            }
        )
    return records


def render_jsonl(records: Iterable[Mapping[str, Any]]) -> str:
    """The wire form: one complete record per line, keys sorted, UTF-8, ``\\n`` only.

    Sorted keys and an explicit newline are not cosmetic: they are what makes "the
    same stream twice" comparable as bytes rather than as parsed objects.
    """
    return "".join(
        json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n" for record in records
    )


def write_trace(records: Iterable[Mapping[str, Any]], destination: Path) -> int:
    """Write the JSONL trace atomically. Returns the number of lines written."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = render_jsonl(records)
    temp = destination.with_suffix(destination.suffix + ".tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    temp.replace(destination)
    return text.count("\n")


# --- the read side: read-only, and provably so ---------------------------------


@contextmanager
def open_read_only(path: Path) -> Iterator[sqlite3.Connection]:
    """A connection that cannot write, whichever way the caller tries.

    Two independent locks: the ``mode=ro`` URI is enforced by SQLite itself, and
    ``PRAGMA query_only`` refuses a write even on a connection that could otherwise
    perform one. An export therefore cannot be the reason a database changed.
    """
    target = f"file:{Path(path).as_posix()}?mode=ro"
    connection = sqlite3.connect(target, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only = ON")
        yield connection
    finally:
        connection.close()


def read_run_events(path: Path, run_id: str) -> list[dict[str, Any]]:
    """The run's typed events as envelope dicts, oldest first, read without writing.

    Legacy rows are excluded by ``kind IS NOT NULL``: the two vocabularies share one
    table, and a state dump parsed as a typed payload would be a fabrication.
    """
    with open_read_only(path) as connection:
        known = connection.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if known is None:
            raise KeyError(run_id)
        rows = connection.execute(
            "SELECT sequence, event_id, kind, correlation_id, schema_version,"
            " payload_json, created_at, run_id"
            " FROM events WHERE run_id = ? AND kind IS NOT NULL ORDER BY sequence",
            (run_id,),
        ).fetchall()
    return [
        {
            "event_id": row["event_id"],
            "kind": row["kind"],
            "schema_version": row["schema_version"],
            "correlation_id": row["correlation_id"],
            "occurred_at": row["created_at"],
            "run_id": row["run_id"],
            # the envelope's task_id is nullable and the durable row does not carry it;
            # the line must say exactly what the row says
            "task_id": None,
            "sequence": int(row["sequence"]),
            "payload": json.loads(row["payload_json"]),
        }
        for row in rows
    ]


def export_run(
    path: Path,
    run_id: str,
    destination: Path,
    *,
    mapping: OtelMapping = OTEL_MAPPING_V1,
    on_secret: str = ON_SECRET_REDACT,
) -> int:
    """Read one run's typed events read-only and write its JSONL trace.

    The count returned is the number of exported records, which equals the number of
    typed events read: one line per event, no line without an event.
    """
    events = read_run_events(path, run_id)
    return write_trace(export_records(events, mapping=mapping, on_secret=on_secret), destination)
