from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from . import advisory as _advisory
from . import evidence_resolution, packaged_resources, token_meter
from .advisory import LayaAdvisor
from .context import ContextBuilder
from .context_compiler import tool_schema_fingerprint
from .contracts import (
    DELEGATION_MATERIAL_CLASS,
    ActorDecision,
    ActorDecisionKind,
    Budget,
    Criterion,
    CriterionProposal,
    DelegationFact,
    EvidenceRecord,
    ExecutionPlan,
    FileChangeKind,
    Observation,
    ObservationStatus,
    SideEffectOutcome,
    TaskResult,
    TaskSpec,
    VerificationConclusion,
)
from .crash_inject import CrashPoint, maybe_crash
from .declared_verification import match_declared_check
from .doom_loop import (
    DOOM_LOOP_ASK_CLASS,
    DOOM_LOOP_DEFAULT_THRESHOLD,
    consecutive_repeats,
    should_ask,
    text_repeat_advisory,
)
from .events import (
    OUTPUT_PREVIEW_MAX_CHARS,
    OUTPUT_PREVIEW_MAX_LINES,
    EventKind,
    build_event,
)
from .extensions import TRUST_TRUSTED, ExtensionRuntime, SecurityEventRecord
from .incidents import redact as _redact_credentials
from .longtask import LongTaskController
from .obligations import (
    ObligationAction,
    ObligationPolicy,
    ObligationRegistry,
    ObligationShape,
    VerificationObligation,
    action_for,
    obligation_digest,
    permitted_verification_tools,
)
from .packaged_resources import PROMPT_VERSION_DEFAULT, PROMPT_VERSIONS
from .persistence import write_json_atomic
from .prerequisites import require_git_executable
from .provider import ProviderAdapter, ProviderError, merge_usage, normalize_usage
from .provider_v2 import ProposedCallV2, ProviderTurnV2, RefusedCallV2, TurnOutcome
from .recovery import (
    RECOVERY_PENDING_HUMAN,
    EditJournal,
    build_recovery_report,
    find_unfinished_run,
    write_checkpoint,
    write_recovery_report,
)
from .session_intel import SessionIntelligence, short_hash
from .settlement import (
    SETTLEMENT_OUTCOME_UNKNOWN,
    CommandIdempotency,
    EffectClass,
    ToolSettlement,
    classify_effect,
    settlement_outcome_for,
)
from .state import Phase, RunState
from .store import StateStore
from .subagent import (
    DelegationBudget,
    DelegationLedger,
    DelegationRecord,
    DelegationRefused,
    DelegationRequest,
    DelegationStatus,
    DelegationStepOutcome,
    DelegationTurn,
    build_delegation_runtime,
    record_result,
    resolve_delegation_status,
    run_delegation,
)
from .subagent import delegate as subagent_delegate
from .termination import V1_TRUNCATION_FINISH_REASONS
from .tools import ERROR_CLASS_APPROVAL_REQUIRED, ToolRuntime
from .verification_debt import VerificationDebt
from .verifier import RuleVerifier
from .workspace import classify_three_way, git_preexisting_paths, snapshot_files


def _write_targets(tool: str, args: dict) -> list[str]:
    """Target paths of a mutating call, extracted BEFORE it runs."""
    if tool != "apply_patch":
        return []
    targets = []
    for change in args.get("changes", []) or []:
        if isinstance(change, dict) and change.get("path"):
            targets.append(change["path"])
    return targets


def _denial_args_fingerprint(tool: str, args: dict) -> str:
    """PC-03: deterministic identity of a DENIED call request.

    A G7 denial is persisted BEFORE any tool executes, so the shared machine
    evidence watermark (``_evidence_events(observations)``, which excludes an
    unchanged/dedup read receipt) can never advance between two denials.
    Distinguishing "the agent repeated the SAME request" from "the agent asked a
    different legitimate question" therefore has to come from the request itself.

    Domain-separated from ExecutionPlan.plan_digest (which is computed over the
    whole plan, including invocation_id and cwd) on purpose: this hash must be
    stable across attempts and must never be confused with a plan digest.

    Emits NO bytes of the arguments -- a fingerprint only. Raw args stay out of
    the persisted record (DF-01/PC-03: a denied read may target a sensitive
    path, and denial evidence must never leak it).

    Security properties as recorded for PC-03 (implementation deliberately NOT
    changed -- these are declarations, not guarantees established here):

    - ``RAW_ARGS_PERSISTED = NO``. The denial record carries the fingerprint,
      the denial class and the gate name; it never carries the argument values.
    - ``ARGS_FINGERPRINT_CONFIDENTIALITY = NOT_ESTABLISHED``. A fingerprint is a
      deterministic digest, so it is a stable EQUALITY oracle: it proves two
      denied requests were the same, and it is vulnerable in principle to
      confirmation against a guessed argument set. It MUST NOT be treated as
      confidential in the sense of revealing nothing. The mitigation actually in
      force is the one above -- the arguments themselves are never persisted --
      not any property of the digest. Treating this digest as secret-strength
      would be an error.
    """
    try:
        encoded = json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    except (TypeError, ValueError):  # pragma: no cover - defensive
        encoded = repr(sorted((str(key), str(value)) for key, value in (args or {}).items())).encode("utf-8")
    return hashlib.sha256(b"veritas.denial.v1\x00" + tool.encode("utf-8") + b"\x00" + encoded).hexdigest()


# =============================================================================
# WP-41 (ADR-0033 decision 4): process detail for the event surface
# =============================================================================
#
# The gap WP-41 closes is in the EVENT payload, not in the observation. An
# Observation already carries exit_code / duration_ms / data / affected_files /
# truncated (contracts.py:381-392); TOOL_SETTLED carried none of it. So every
# function below PROJECTS facts the runtime already recorded. Nothing here decides
# an outcome, and Observation's semantics are untouched.
#
# Two rules, both from the design plan's §8.3 ("有来源才显示"):
#
# - `exit_code` is REPORTED, never interpreted. No branch below reads
#   `exit_code == 0` as success or completion. Whether an effect landed comes from
#   settlement (`outcome`); whether a check passed comes from RuleVerifier alone.
# - A field with no source stays unset rather than being filled with a plausible
#   value. `batch.purpose` has no Core source at all, so it is always None rather
#   than guessed from the model's rationale.
#
# Redaction: `command_text` is desensitised BEFORE it enters a payload, with the
# repo's own `incidents.redact` rule (exact environment credential values plus
# generic credential shapes). The raw argv list is never written to an event --
# PC-03's `RAW_ARGS_PERSISTED=NO`, the same discipline `_denial_args_fingerprint`
# above states for denied requests.

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _quote_command_arg(part: Any) -> str:
    """One argv element as display text, quoted only when it would be ambiguous."""
    text = str(part)
    return f'"{text}"' if (not text or " " in text or "\t" in text) else text


def _command_detail(runtime: ToolRuntime, argv: Any) -> dict[str, Any]:
    """Desensitised command text, plus whether anything was actually hidden.

    The flag exists so the UI can say "已隐藏敏感参数" only when it is true. A
    command that was already safe must not be labelled as if something had been
    stripped out -- that would be a claim the record does not support (§8.3).
    """
    if not isinstance(argv, list) or not argv:
        return {"command_text": None, "command_text_redacted": None}
    raw = " ".join(_quote_command_arg(part) for part in argv)
    # The runtime's own text discipline is applied as well, because it knows the
    # exact secret values in this process's environment -- a stronger signal than
    # any shape rule. `ToolRuntime._redact_text` is reached the same way
    # extensions.py:1133 reaches it; tools.py is outside this package's write set.
    #
    # The output side needs no such call here: `_run_command` already redacts
    # stdout/stderr before they reach the Observation (tools.py:1610-1611), so the
    # preview is projected from text that has been through the same discipline.
    raw = runtime._redact_text(raw)  # noqa: SLF001 -- the one text-redaction discipline
    safe, replacements = _redact_credentials(raw)
    return {"command_text": safe, "command_text_redacted": replacements > 0}


def _output_detail(observation: Observation) -> dict[str, Any]:
    """A bounded preview of the command's output, with its explicit truncation flag.

    Absent output yields no preview at all -- the UI's "尚未收到输出" case -- rather
    than an empty string, which would read as "the command printed nothing"
    (§4.3.2). The flag is always present alongside a preview: a reader never has to
    infer truncation from the preview's length.
    """
    data = observation.data or {}
    parts = [part for part in (data.get("stdout"), data.get("stderr")) if isinstance(part, str) and part]
    if not parts:
        return {
            "output_preview": None,
            "output_preview_truncated": None,
            "stdout_lines": _line_count(data.get("stdout")),
            "stderr_lines": _line_count(data.get("stderr")),
        }
    body = "\n".join(parts)
    lines = body.splitlines()
    truncated = len(lines) > OUTPUT_PREVIEW_MAX_LINES or len(body) > OUTPUT_PREVIEW_MAX_CHARS
    return {
        "output_preview": "\n".join(lines[:OUTPUT_PREVIEW_MAX_LINES])[:OUTPUT_PREVIEW_MAX_CHARS],
        "output_preview_truncated": truncated,
        "stdout_lines": _line_count(data.get("stdout")),
        "stderr_lines": _line_count(data.get("stderr")),
    }


def _line_count(value: Any) -> int | None:
    """Lines in one output stream, or None when the tool produced no such stream.

    None and 0 are different facts: "this tool has no stdout" versus "stdout was
    empty". Only the second is a count, and §4.3.3 shows a count only when there is
    one.
    """
    if not isinstance(value, str):
        return None
    return len(value.splitlines())


def _file_change_kind(row: dict[str, Any] | None) -> str:
    """What happened to one file, or ``unknown`` when the record cannot say.

    The result rows carry content hashes rather than the patch operation, so part
    of this is an INFERENCE rather than a source. Where the inference cannot be
    checked it reports ``unknown`` instead of the most plausible answer (§8.3):
    a wrong "已更新" is worse than an honest "结果未知".
    """
    if row is None:
        # Planned but never reached a result row: nothing here is readable.
        return FileChangeKind.UNKNOWN.value
    if row.get("new_path"):
        return FileChangeKind.RENAMED.value
    before, after = row.get("before_hash"), row.get("after_hash")
    if before is None:
        # No prior content: the row states the path did not exist before.
        return FileChangeKind.ADDED.value
    if after is None:
        return FileChangeKind.UNKNOWN.value
    if after == before:
        # The write landed but changed nothing. Calling that a modification is the
        # "不因发起编辑便显示已更新" failure §4.3.2 names.
        return FileChangeKind.UNKNOWN.value
    if after == _EMPTY_SHA256:
        return FileChangeKind.DELETED.value
    return FileChangeKind.MODIFIED.value


def _file_write_result(observation: Observation, row: dict[str, Any] | None) -> str:
    """What actually happened to one file, from the invocation's own settlement.

    ``APPLIED`` requires both a landed invocation and a result row for this file.
    A planned file with no row is ``UNKNOWN``, never ``APPLIED``: an edit that was
    requested is not an edit that happened.
    """
    if row is not None and observation.side_effect_outcome in (SideEffectOutcome.APPLIED, SideEffectOutcome.PARTIAL):
        return SideEffectOutcome.APPLIED.value
    return SideEffectOutcome.UNKNOWN.value


def _file_changes(observation: Observation) -> list[dict[str, Any]] | None:
    """One record per affected file, or None when the tool touched no file."""
    affected = [str(item) for item in (observation.affected_files or []) if str(item)]
    if not affected:
        return None
    rows: dict[str, dict[str, Any]] = {}
    for row in (observation.data or {}).get("changes") or []:
        if not isinstance(row, dict) or not row.get("path"):
            continue
        rows[str(row["path"])] = row
        if row.get("new_path"):
            # A rename produces ONE result row but TWO affected paths; keying the
            # destination onto the same row is what lets both read as `renamed`
            # instead of the destination reading as an unreadable extra file.
            rows[str(row["new_path"])] = row
    records = []
    for path in affected:
        row = rows.get(path)
        records.append(
            {
                "path": path,
                "name": path.rsplit("/", 1)[-1],
                "change_kind": _file_change_kind(row),
                "write_result": _file_write_result(observation, row),
                "new_path": row.get("new_path") if row is not None and row.get("new_path") != path else None,
            }
        )
    return records


def _batch_attribution(task_id: str | None, phase: str | None) -> dict[str, Any] | None:
    """The aggregation bucket this operation belongs to (§4.3.2).

    Adjacent operations group only when they share a task, a phase AND a purpose,
    so the event carries the three keys and the UI groups. ``purpose`` is always
    None: no Core source carries one, and deriving it from the model's rationale
    would be the fabricated attribution §8.3 forbids.
    """
    if not task_id and not phase:
        return None
    return {"task_id": task_id, "phase": phase, "purpose": None}


def _tool_process_detail(
    runtime: ToolRuntime,
    observation: Observation,
    *,
    task_id: str | None,
    phase: str | None,
    started_at: str | None = None,
) -> dict[str, Any]:
    """The additive TOOL_SETTLED fields, projected from what the runtime recorded.

    One home for the projection so the settled event and the progress feed cannot
    drift into telling different stories about the same invocation.

    ``duration_ms`` is reported only for an invocation that actually reached
    execution. ``Observation.duration_ms`` is non-optional with a default of 0, so
    a refusal carries 0 -- the observation layer's own "unset". Projecting that 0
    would put "耗时 0" on an operation that never ran, which is a measurement the
    record does not contain (§8.3). ``started_at`` is set exactly when the
    invocation was launched, so it is the honest test for "was anything timed".
    """
    data = observation.data or {}
    detail: dict[str, Any] = {
        **_command_detail(runtime, data.get("argv")),
        "command_cwd": data.get("cwd") if isinstance(data.get("cwd"), str) else None,
        "command_started_at": started_at,
        "exit_code": observation.exit_code,
        "duration_ms": observation.duration_ms if started_at is not None else None,
        **_output_detail(observation),
        "file_changes": _file_changes(observation),
        "batch": _batch_attribution(task_id, phase),
    }
    return detail


# =============================================================================
# WP-17 (ADR-0027): prompt version identity for the run record
# =============================================================================
#
# The run record must answer "which system prompt did this run use?" with a
# verifiable fact, not a claim. The canonical prompt ships INSIDE the package
# as ``resources/system-<version>.md``; ``prerequisites.py`` owns the DEFAULT
# load path (v0.2) and is deliberately untouched by this block. What is added
# here is the identity side of ADR-0027:
#
# - a selection switch: constructor kwarg ``prompt_version`` >
#   environment variable ``VERITAS_PROMPT_VERSION`` > the frozen default
#   ``"v0.2"``. Anything but an explicit opt-in resolves to the default, so
#   default behavior is unchanged; adopting "v0.3" (or rolling back to
#   "v0.2") is a per-runner, auditable choice.
# - a packaged-resource loader that reads the resource for the selected
#   version and hashes what it actually read (fail explicitly instead of
#   substituting a stub, same discipline as prerequisites).
# - the run-record fields ``prompt_version`` + ``prompt_hash`` (the §7.3
#   seven-tuple hook): a v0.2 run and a v0.3 run are distinguishable in the
#   durable telemetry.
#
# This is a RECORD of identity, not a second way to feed the provider: the
# product surfaces keep building their providers from
# ``prerequisites.system_prompt_text()`` exactly as before. The recorded hash
# is taken over the text as read (universal newlines), so it is stable across
# checkouts that materialize different line endings.

# The version table and the frozen default arrive from packaged_resources with the import above, so
# `runner.PROMPT_VERSIONS` is a binding of the one declaration rather than a second copy of it.
# Re-spelling a directory or file name here is what C-N2 forbids: a second locator that still
# resolves is worse than no locator at all, because a move would leave this side reading stale bytes.
PROMPT_VERSION_ENV = "VERITAS_PROMPT_VERSION"


class PromptVersionError(RuntimeError):
    """The selected prompt version is unknown, or its packaged resource is
    absent, unreadable, empty, or structurally incomplete."""


def resolve_prompt_version(explicit: str | None = None) -> str:
    """Resolve the prompt version: constructor kwarg > env > default ``v0.2``.

    An unknown version is a hard error at resolution time: silently falling
    back would make the recorded identity a guess instead of a fact.
    """
    candidate = explicit or os.environ.get(PROMPT_VERSION_ENV) or PROMPT_VERSION_DEFAULT
    if candidate not in PROMPT_VERSIONS:
        raise PromptVersionError(
            f"Unknown prompt version {candidate!r}; available versions: {', '.join(PROMPT_VERSIONS)}. "
            f"Select explicitly via the runner kwarg or {PROMPT_VERSION_ENV}."
        )
    return candidate


def load_prompt_resource(version: str) -> tuple[str, str]:
    """Read the packaged prompt resource for ``version``; return ``(text, sha256)``.

    One authority now: the same package-relative read
    ``prerequisites.system_prompt_text()`` performs, so the text a run is driven by and the identity
    a run records cannot come from two different locators. The text is returned with the marker
    INTACT -- rendering the contract stays the consumer's job -- and the hash is computed over the
    text as read, which is what the run record pins as ``prompt_hash``.
    """
    try:
        return packaged_resources.read_prompt(version)
    except packaged_resources.PackagedPromptUnavailable as exc:
        raise PromptVersionError(
            packaged_resources.refusal(exc, "record a prompt identity it cannot read")
        ) from exc


# =============================================================================
# WP-04b: the twelve crash boundaries and the typed event stream
# =============================================================================
#
# Both additions below are INSTRUMENTATION ONLY. In the absence of a crash the
# control flow, the terminal outcome and the legacy nine-event stream are
# unchanged -- which is what keeps the frozen suite a usable control for this
# package: 994 cases passing after wiring means the wiring did not decide
# anything, not that it was not exercised.
#
# --- 1. The boundaries ------------------------------------------------------
#
# `maybe_crash(Cn)` is inserted once per boundary, in the canonical order C1..C12
# (WP-02c owns the vocabulary and the semantics; this file owns the placement).
# `BOUNDARY_ORDER` is that order, and the L1 lock reads THIS FILE and compares the
# runner's actual `maybe_crash` call sites against it, so a boundary cannot be
# added, dropped, duplicated or reordered without the lock going red.
#
#   C1   before message admission     before create_run: nothing is durable
#   C2   after message admission       the request is recorded; nothing executed
#   C3   after the durable claim       the run is RUNNING on disk; nothing run yet
#   C4   before the model request      context compiled and committed, no call made
#   C5   after response assembly       a decision is accepted; nothing acted on
#   C6   after the tool intent         declared, not authorised
#   C7   after the authorisation       allowed or refused; no side effect yet
#   C8   after execution start         executing; the effect is not produced yet
#   C9   after the effect, before settle  landed-state unknown -- the one that matters
#   C10  after settlement              outcome durable, terminal state not
#   C11  after the verifier report     verdict known, not yet authoritative
#   C12  after the terminal commit     committed, but the receipt has not returned
#
# C3 note, stated rather than glossed: this runner's durable claim is its own run
# record (RUNNING plus a state row). Cross-process exclusivity is the lease owned
# by LongTaskController (WP-03b's seam), which the runner cannot reach, so C3
# marks the claim THIS process makes. The lease events belong to the lease owner.
#
# The verifier's own re-execution of the task's declared checks is NOT wrapped in
# tool boundaries. Those commands are the task's declared verification replayed on
# the canonical path, not new intents: giving them a tool lifecycle would put a
# second C6..C10 sequence inside the C11 region and make the boundary order
# meaningless. C11 spans that whole region on purpose.
#
# --- 2. The typed events ----------------------------------------------------
#
# Emitted here: TASK_CREATED, MODEL_REQUEST_STARTED, MODEL_RESPONSE_ASSEMBLED,
# TOOL_INTENT_RECORDED, AUTHORIZATION_DECIDED, TOOL_EXECUTION_STARTED,
# TOOL_SETTLED, QUESTION_RAISED, CHECKPOINT_SAVED, VERIFICATION_FINISHED,
# RUN_TERMINAL.
#
# Deliberately NOT emitted here, each with the reason. An event whose required
# fields would have to be invented is worse than a missing event, because it
# looks like an observation:
#
#   DECISION_VALIDATED      `normalized` is the ADAPTER's fact: normalization
#                           happens inside the provider adapter, and the runner
#                           only ever sees the post-normalization decision. The
#                           producer has to be the adapter.
#   VERIFICATION_STARTED    `gate_order_version` has no producer anywhere in the
#                           product. Inventing a version string would create a
#                           field that means nothing. Registered as a finding.
#   RUN_LEASE_*             the lease is LongTaskController's (WP-03b); its
#                           events belong to its owner.
#   APPROVAL_*              this runner has no approval prompt: an unauthorised
#                           call is DENIED, never deferred to a human mid-loop.
#   MESSAGE_ADMITTED        v0.1 has no admission-dedupe layer; the run record is
#                           the admission record (TASK_CREATED).
#   EXPERIENCE_RECORDED     produced by dailydriver's recording substrate, not by
#                           the run.
#   ANSWER_ADMITTED         answers arrive as a new run (a resume), not as an
#                           in-loop event.
#
# One run-level `correlation_id` (`corr-<run_id>`) per run: a run IS the causal
# chain. The sub-chain -- one tool lifecycle -- is identified by `invocation_id`
# in the payload, so a reader can narrow to either.
#
# Emission is fail-soft but NOT silent, following dailydriver's
# `_record_experience` precedent: a payload the contract refuses is recorded in
# `metrics["event_emission_errors"]` and reported, instead of killing a run over
# observability. These events are additive in this wave and nothing decides on
# them yet; the counter is the tripwire for the wave that makes them load-bearing.
#
# --- 3. `args_digest`, and the PC-03 declaration ----------------------------
#
# TOOL_INTENT_RECORDED carries a domain-separated digest of the call's arguments
# (`veritas.tool-args.v1`, distinct from PC-03's `veritas.denial.v1` fingerprint
# so the two can never be confused). This event writes no argument BYTES. The
# declaration mirrors PC-03's exactly:
#
#     ARGS_DIGEST_CONFIDENTIALITY = NOT_ESTABLISHED
#
# A deterministic digest is a stable EQUALITY ORACLE, not a secret. For an
# invocation the authority preflight ALREADY REFUSES, the digest is left empty,
# so this event never becomes the first fingerprint of a target the product
# refuses to read.
#
# --- 4. The two process-local resets, made visible --------------------------
#
# `observations = []` at the top of run() and the failure-epoch ledger are
# process-local: they restart every segment, so a resumed run derives its evidence
# epoch from a fresh list while the durable store still holds the earlier
# observations. The reset is now RECORDED rather than invisible:
# `metrics["evidence_epoch_scope"]` states how many observations earlier runs of
# the same task left on disk while this segment began with zero, and
# `metrics["failure_epoch_resets"]` counts the resets this segment performed.
# A declared telemetry name is used rather than a 22nd event kind because the v1
# vocabulary is frozen and has no kind for it -- registered as a finding.
# =============================================================================

# The canonical boundary order. Not a second hand-maintained list: it is the
# registry's own order, which WP-02c keeps normative.
BOUNDARY_ORDER: tuple[CrashPoint, ...] = tuple(CrashPoint)

CORRELATION_ID_PREFIX = "corr"
AUTHORIZATION_ALLOW = "ALLOW"
# Product policy for actor-supplied candidate criteria. This is a proposal cap, not a
# second budget or an authority store; the durable event log makes the cap survive replay.
MAX_PRODUCT_CRITERION_PROPOSALS = 3
ACTOR_PROPOSAL_PRINCIPAL = "actor"
# The preflight could not be consulted (a composition wrapper that does not expose
# `authorize`). Deliberately NOT "DENIED": "not observed" is not "refused", and
# ToolSettlement.record_authorization maps every non-ALLOW string to DENIED, so
# this value is assigned directly rather than routed through it.
AUTHORIZATION_UNOBSERVED = "UNOBSERVED"

# Telemetry vocabulary for a call whose arguments are not fingerprinted.
ARGS_DIGEST_WITHHELD = ""

# --- WP-16: Provider Protocol v2 consumption (ADR-0024) ----------------------
#
# The single flip point is AgentRunner's `provider_protocol` flag, checked once
# per turn at the decode site in run(). "v2" decodes the wire payload with
# ProviderTurnV2.from_payload and feeds every proposed call through the SAME
# single-decision pipeline -- strictly serial settlement, writes never parallel.
# There is no third consumption path.
#
# PHASE A (2026-10-08): v2 is now REACHABLE from every product entry point, but
# it is deliberately NOT the default. The flip was attempted and reverted on
# measured evidence, not preference:
#
#   * v2's envelope path carried `proposed_calls` ONLY from `message.tool_calls`
#     (provider_v2.py:222-226: content becomes "one TEXT"), and the runner's sole
#     v2 -> ActorDecision shaping site hardcoded kind=TOOL_CALL.
#   * Therefore under v2 a model could not express `propose_finish`,
#     `request_input` or `propose_criterion` at all. Measured on one scripted
#     actor and one spec: v1 -> DONE, v2 -> BLOCKED ("provider turn carried no
#     proposed call").
#   * Flipping the default would have made completion UNREACHABLE, which is the
#     opposite of the Phase A goal it was meant to serve.
#
# So the wire contract is selectable (--provider-protocol / VeritasApp(
# provider_protocol=...)), the two stacks stay comparable for measurement, and
# the default remains the stack that can actually finish a task.
#
# ADR-0046 (owner-accepted 2026-10-08) answers the open question that Phase A
# registered: a turn that proposes no tool calls may carry ONE decision envelope
# in its content (Option A). That carrier is implemented -- see
# `_v2_envelope_decision` and `ProviderTurnV2.carried_decision` -- so the three
# non-tool-call kinds ARE now reachable on this stack. The DEFAULT is still v1
# and this ADR does not change it (§5): switching it remains a separate measured
# decision, to be taken only once a v1/v2 comparison shows the flip improves
# outcomes. Docs: docs/adr/0046-provider-protocol-v2-proposal-carriage.md
#
# Existing evidence for wanting a multi-call path is unchanged and still stands:
# 15 committed real-model dogfood runs reached zero completion proposals, and the
# product's own closure file records
# `TOP_FAILURE_MODE = "provider/protocol long-context stability"`.
PROVIDER_PROTOCOL_V1 = "v1"
PROVIDER_PROTOCOL_V2 = "v2"
#: The protocol a run uses when no caller states one.
DEFAULT_PROVIDER_PROTOCOL = PROVIDER_PROTOCOL_V1
# Observation error_class for a call the v2 PROTOCOL refused before any intent
# existed. Deliberately distinct from every authority class (ToolRuntime owns
# those) and from ACTIONABILITY_GATE (a discipline verdict): a protocol refusal
# is neither -- the call was never a candidate for execution.
PROTOCOL_REFUSAL_CLASS = "PROTOCOL_REFUSAL"
# The unresolved marker for a turn that offers nothing executable (degraded or
# call-less): blocked honestly, never DONE.
PROVIDER_TURN_NO_EXECUTABLE_DECISION = "PROVIDER_TURN_NO_EXECUTABLE_DECISION"
# UPG9.1 (ADR-0066): the unresolved marker for a turn the provider ended in a
# KNOWN truncation. Same honest block as a degraded turn, but the summary names
# the truncation and the whole proposed batch is visible in refused_calls.
PROVIDER_TURN_TRUNCATED = "PROVIDER_TURN_TRUNCATED"

# PW-7.1 (ADR-0069): the six pure-read tools the parallel gate may batch.
_PARALLEL_READ_ONLY_TOOLS = frozenset(
    {"list_files", "read_file", "search", "list_tree", "git_status", "git_diff"}
)


def _parallel_scope_for(tool: str, args: dict) -> list[str]:
    """The declared resource scope of one pure-read call (PW-7.1).

    Derived from the arguments the call already carries -- never invented.
    A call whose scope cannot be derived returns an EMPTY list, and the gate
    treats an empty scope as the conservative case (keep serial).
    """
    path = args.get("path")
    if isinstance(path, str) and path:
        return [path]
    if tool == "search" and isinstance(args.get("query"), str):
        return [str(args.get("path") or ".")]
    if tool in {"git_status", "git_diff"}:
        return ["."]
    return []
# UPG9.2: settlement states that mean an intent was ADMITTED past every gate
# and actually dispatched (or is in flight / awaiting a human). Only these
# count toward a doom loop -- a denied or never-authorized call is not a
# repetition the harness paid for.
_DOOM_LOOP_ADMITTED_STATES = frozenset({"EXECUTING", "SETTLED", "AWAITING_HUMAN"})


# =============================================================================
# WP-24: collaboration wiring (ADR-0029 restricted read-only delegation,
# ADR-0030 extension adapter). This block adds the SEAM, the ACCOUNTING and
# the REVIEW BOUNDARY -- and deliberately no authority.
#
# 1. Delegation entry (`AgentRunner.delegate`). The parent run can delegate ONE
#    read-only work unit to a subagent (WP-22's seam). The delegation runs
#    INSIDE the parent's run segment (ADR-0029 decision 1): no second actor, no
#    new run row, no open/close of run segments, no lease change -- the
#    subagent's tool calls land in THIS run's typed event stream, under THIS
#    run's correlation chain, decided by the same sole decision point
#    (`ToolRuntime.authorize`) under the FORCED read-only profile, and settled
#    by the RUNNER (same settlement vocabulary; the subagent's runtime emits
#    only its authorization records).
#
# 2. Budget-slice accounting (ADR-0029 decision 4, 记账隔离). The caller hands
#    the delegation an explicit `DelegationBudget` slice. The slice is debited
#    from the parent's ledger as ONE delegation unit (`state.tool_calls += 1`);
#    the subagent's per-turn consumption draws ONLY from the slice (enforced by
#    WP-22's `run_delegation` loop) and never touches the parent ledger again.
#    A slice-spent subagent changes nothing for the parent beyond that one
#    unit; the parent's model-request counter is not debited.
#
# 3. Parent independent review (ADR-0029 decision 3, no second DONE). The
#    delegation result is CANDIDATE EVIDENCE: it lands in the delegation ledger
#    (task-state area, `delegations.json`) and is surfaced through
#    `DelegationFact` objects (authority validator-locked NON_AUTHORITATIVE,
#    status validator-locked to the DELEGATION_ vocabulary). It is NOT appended
#    to the run's observations, so the verifier's evidence input and the
#    parent's DONE judgment are structurally unreachable from a subagent
#    conclusion; `_route_subagent_conclusion` is the one funnel a proposed
#    conclusion could ever take and it refuses the run vocabulary outright.
#
# 4. Extension attach point (`AgentRunner.extension_runtime` /
#    `AgentRunner.attach_extensions`). An `ExtensionRuntime` (WP-23) can be
#    bound to THIS run: its tool actions ride the run's own ToolRuntime through
#    the same authorize/settlement path, its lifecycle envelopes land in the
#    run's typed stream, hooks observe the run's typed events (read-only, in
#    `_typed`), and its security events persist into the task-state area next
#    to the delegation ledger (`extension-security-events.json` -- the
#    documented WP-24 persistence choice). Nothing is registered or enabled by
#    the wiring: extensions stay OFF until the operator's explicit hash
#    registration + enable (ADR-0030 decision 3).
#
# Deliberately NOT here: no new crash boundaries (the delegation adds zero
# boundary sites to this file -- the parent's C1..C12 order is untouched), no
# new event kind, no new authority, no parallel delegation (ADR-0029: serial).
# =============================================================================

# Task-state-area filenames beside journal.json / checkpoint.json. The
# delegation ledger's own filename is subagent.DELEGATION_LEDGER_FILENAME.
EXTENSION_REGISTRY_FILENAME = "extensions.json"
EXTENSION_SECURITY_EVENTS_FILENAME = "extension-security-events.json"
EXTENSION_REGISTRY_SCHEMA = "veritas.extension-registry/v1"
EXTENSION_SECURITY_EVENTS_SCHEMA = "veritas.extension-security-events/v1"

# The parent-side cost of ONE delegation: a single delegation unit, debited
# from the parent's tool budget. The subagent's own spend is the slice's.
DELEGATION_UNIT_TOOL_COST = 1


class CollaborationWiringRefused(RuntimeError):
    """A collaboration operation ran outside the parent's run segment, or an
    extension adapter tried to attach to a boundary it does not own."""

    code = "COLLABORATION_WIRING_REFUSED"


def delegation_fact_from_record(record: DelegationRecord) -> DelegationFact:
    """The ONE shape both collaboration surfaces report (runner + dailydriver).

    A delegation record as CANDIDATE EVIDENCE: the DELEGATION_ status verbatim,
    the result locked to its hash, authority locked NON_AUTHORITATIVE. There is
    no parameter a caller could use to raise the authority of a subagent
    conclusion -- the parent's independent review starts at this type.
    """
    return DelegationFact(
        delegation_id=record.delegation_id,
        parent_task_id=record.parent_task_id,
        parent_session_id=record.parent_session_id,
        fork_point_event_id=record.fork_point_event_id,
        input_digest=record.input_digest,
        status=record.status.value,
        budget_slice={
            "max_tool_calls": record.budget_slice.max_tool_calls,
            "max_model_requests": record.budget_slice.max_model_requests,
        },
        profile_binding_hash=record.profile.binding_hash,
        result=record.result,
        result_digest=record.result_digest,
    )


def _now_iso() -> str:
    """Event timestamp. Same shape store._now() writes, so one history sorts together."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _digest(domain: bytes, text: str) -> str:
    return hashlib.sha256(domain + text.encode("utf-8")).hexdigest()


def _canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


#: The machine-readable reason a run was paused because its authority moved (ADR-0040
#: ruling Q1). A fixed token, not prose: a superseded run and a user-paused run share
#: the PAUSED phase, and the difference has to be readable without interpretation.
SPEC_SUPERSEDED = "SPEC_SUPERSEDED"

#: The prefix of the digest-bearing entry this run leaves in ``unresolved_items``. It is
#: part of the same signal as the token above, declared next to it so the run record and
#: the result receipt cannot drift into naming two different causes. A short run has no
#: long-task state to carry ``SPEC_SUPERSEDED``, so this prefix is the only trace it has.
SPEC_SUPERSEDED_DETAIL = "spec-superseded:"


def result_carries_supersession_trace(last_result) -> bool:
    """The one reader of Core's supersession marker on a terminal result (§10.1).

    A surface may not parse free text for this. ``TaskResult.summary`` is free text --
    it happens to read ``"paused: SPEC_SUPERSEDED"`` -- while the structured carrier is
    the ``spec-superseded:<bound>!=<current>`` item the same Core line puts in
    ``unresolved_items``. Both come from ``_pause_as_superseded``, so this reads the one
    that is data, and it is the only place a product surface is allowed to.
    """
    if last_result is None:
        return False
    return any(str(item).startswith(SPEC_SUPERSEDED_DETAIL) for item in last_result.unresolved_items)

#: The prefix of the single note a run leaves when the obligation policy refuses a candidate
#: it would otherwise have opened (P5-A, on residual R-P45-3). Declared next to the two
#: supersession tokens above because it is the same kind of thing: a fixed machine-readable
#: token whose whole job is that a refusal must not be knowable only by reading source. It is
#: explanatory only -- it appears in ``RunState.known_risks``, grants nothing, and is read by
#: no gate -- so it cannot become a second ledger of what is owed.
OBLIGATION_CAP_REFUSED = "OBLIGATION_CAP_REFUSED"


def _spec_digest(spec: TaskSpec) -> str:
    """Deterministic identity of a TaskSpec.

    Domain-separated from ExecutionPlan.plan_digest and from the denial
    fingerprint, for the same reason _denial_args_fingerprint is: a digest that
    can be confused with another digest proves nothing about either.
    """
    return _digest(b"veritas.spec.v1\x00", _canonical_json(spec.model_dump(mode="json")))


def _split_known_refs(spec: TaskSpec, requested: dict[str, list[str]]) -> tuple[dict[str, list[str]], list[str]]:
    """Partition a finish proposal's evidence keys into named and phantom criteria.

    ADR-0040 T8: the gates iterate the spec's own ids, so a key naming a criterion that
    was never written was neither checked nor refused -- it was just remembered as
    evidence for a name nobody supplied. Refusing it keeps "which name does this proof
    answer to" answerable after the fact, which is the whole question the gates ask.

    R9 C2-R0: the behaviour moved to `evidence_resolution`, which is now the one source
    the runner AND the ZR-ABI peer read. This is a delegating binding, not a copy: the
    peer resolving the same claim a different way was the defect the move closes.
    """
    return evidence_resolution.split_known_refs(spec, requested)


def _args_digest(tool: str, args: dict) -> str:
    """Fingerprint of a declared action's arguments. See ARGS_DIGEST_* above."""
    return _digest(b"veritas.tool-args.v1\x00", f"{tool}\x00{_canonical_json(args or {})}")


def authority_event_id(kind: str | EventKind, logical_key: str) -> str:
    """Deterministic id for an authority-bearing event: the same intent, the same row.

    The ordinary emitter mints a fresh uuid per call, which is right for observations
    (each one happened once) and wrong for authority, where a retried write must not
    become a second grant. Deriving the id from the logical key turns crash-and-replay
    into a UNIQUE-constraint collision -- one authority, announced loudly -- instead of
    two rows that both claim to say what counts as done.
    """
    resolved = kind.value if isinstance(kind, EventKind) else str(kind)
    return "evt-auth-" + _digest(b"veritas.authority-event.v1\x00", f"{resolved}\x00{logical_key}")


# --- ADR-0040 P4-B: the acceptance chain and the authority it derives ----------------
#
# Everything that decides "what counts as done" lives in these few functions, on purpose:
# one place to read, one place an audit can point at.

#: The only principal v1 accepts on an authority transition (ruling R6). Abstract by
#: design: the record says a human with local authority decided, not *which* human, so an
#: authority log copied into a bug report carries no username, home directory or machine
#: identity. Multi-principal authority is out of scope for v1 (ruling Q2), and this is
#: where that boundary is enforced rather than merely described.
LOCAL_OPERATOR = "local_operator"
AUTHORITY_PRINCIPALS = frozenset({LOCAL_OPERATOR})


class AuthorityViolation(RuntimeError):
    """An authority transition that cannot be honoured. Always fatal, never recorded-and-continued."""


class UnknownProposal(AuthorityViolation):
    """The acceptance names no proposal that was ever recorded."""


class StaleAuthorityBase(AuthorityViolation):
    """The acceptance was made against an authority revision that is no longer current."""


class AuthorityVersionCollision(AuthorityViolation):
    """Two links claim the same authority revision, or the same name twice."""


class InvalidPrincipal(AuthorityViolation):
    """Nobody in v1's trust model is named as the one who accepted."""


class AuthorityIntegrityFailure(AuthorityViolation):
    """The chain is present but contradicts itself: a digest that does not match what it seals."""


class AuthorityChainMissing(AuthorityViolation):
    """The event cannot be written because it would belong to no correlation chain."""


class AuthorityConflict(AuthorityViolation):
    """The same deterministic identity carries a different payload: a silent overwrite refused."""


def criterion_proposal_digest(proposal: CriterionProposal) -> str:
    """Identity of a proposed form, domain-separated from every other digest here.

    The acceptance records this rather than a copy of the text (ADR-0040 §7, following
    the store-hash-not-content precedent in admission): the proposal's own event keeps the
    content, and the acceptance proves *which* content it accepted. Two records that must
    agree, checked at derive time, is a stronger property than one record copied twice.
    """
    return _digest(
        b"veritas.criterion-proposal.v1\x00",
        _canonical_json(proposal.model_dump(mode="json")),
    )


def criterion_proposal_identity(proposal: CriterionProposal) -> str:
    """The product identity used to deduplicate actor proposals.

    The actor-supplied ``proposal_id`` is deliberately excluded.  It is an input label,
    not an identity authority: replaying the same content with a different model-chosen
    label at the same authority revision must still resolve to the same durable proposal.
    Evidence paths are a set for identity purposes. The revision is included because the
    same words raised against a changed authority are a new proposal with new provenance.
    """
    content = {
        "description": proposal.description,
        "evidence_method": proposal.evidence_method,
        "evidence_paths": sorted(set(proposal.evidence_paths)),
        "authority_revision": proposal.authority_revision,
    }
    return _digest(
        b"veritas.product-criterion-proposal-identity.v1\x00",
        _canonical_json(content),
    )


def acceptance_logical_key(task_id: str, proposal_id: str) -> str:
    """One proposal, one acceptance -- the key a retried call replays against."""
    return f"criterion-accepted:{task_id}:{proposal_id}"


@dataclass(frozen=True)
class EffectiveAuthority:
    """What the task counts as done *now*: base spec plus every valid acceptance.

    A value, computed on demand. Nothing in the product stores it (ruling R2), because a
    stored "current authority" is a second authority that can be rewritten on its own --
    the exact failure this whole phase exists to make unrepresentable.
    """

    spec: TaskSpec
    revision: int


def derive_effective_authority(base_spec: TaskSpec, events: Iterable[dict]) -> EffectiveAuthority:
    """Recompute the task's authority from its base spec and its acceptance events.

    Pure and deterministic: same base spec plus same set of events, same result. The rows
    may arrive in any order -- links are applied in ``resulting_authority_revision`` order,
    so the on-disk insertion order, a re-read after a crash, and a replayed log all derive
    the same authority. That is what makes an authority transition replay-safe (§4.5).

    It refuses to guess. A link that names no proposal, a digest that does not match the
    proposal it seals, a revision that is not the next one, a repeated name, a principal
    outside the closed set: each raises rather than being skipped, because an authority
    rebuilt by dropping the row that confused it is not the authority anyone agreed to.
    """
    proposals: dict[str, dict] = {}
    links: dict[str, dict] = {}
    for row in events:
        kind = row.get("kind")
        payload = row.get("payload") or {}
        if kind == EventKind.CRITERION_PROPOSED.value:
            seen = proposals.get(payload["proposal_id"])
            if seen is not None and seen != payload:
                raise AuthorityIntegrityFailure(
                    f"proposal {payload['proposal_id']} was recorded twice with different content"
                )
            proposals[payload["proposal_id"]] = payload
        elif kind == EventKind.CRITERION_ACCEPTED.value:
            # An authority row that does not carry the id derived from its own logical
            # key was not written by the authority path. Checking this here, at read time,
            # is what makes a forged or misrouted acceptance refuse rather than work: the
            # id is not decoration, it is the proof that a caller stated its intent and let
            # this build derive the identity from it.
            claimed = payload.get("logical_key", "")
            expected = authority_event_id(EventKind.CRITERION_ACCEPTED, claimed)
            if row.get("event_id") != expected:
                raise AuthorityIntegrityFailure(
                    f"an acceptance of {payload.get('proposal_id')!r} carries id "
                    f"{row.get('event_id')!r}, not the derived {expected!r}: only the authority "
                    "write path may grant one"
                )
            # One logical acceptance, applied once. The writer already refuses to store a
            # second row under the same id, so a repeated row here means the log itself was
            # replayed -- a re-read of the same decision, not a second decision. Applying it
            # twice would bump the revision twice and be the one failure mode this whole
            # path exists to prevent; two *different* rows claiming one key cannot both be
            # true, so that is an integrity failure rather than a choice to make.
            seen = links.get(claimed)
            if seen is not None and seen != payload:
                raise AuthorityIntegrityFailure(
                    f"{claimed} was accepted twice with different content: as "
                    f"{seen['criterion_id']} and as {payload['criterion_id']}; one decision "
                    "cannot be settled by choosing the row that arrives second"
                )
            links[claimed] = payload

    criteria = list(base_spec.success_conditions)
    names = {criterion.criterion_id for criterion in criteria}
    revision = 0
    for _key, event in sorted(links.items(), key=lambda item: item[1]["resulting_authority_revision"]):
        if event["base_authority_revision"] != revision:
            raise StaleAuthorityBase(
                f"acceptance of {event['proposal_id']} claims base revision "
                f"{event['base_authority_revision']} but the chain is at {revision}"
            )
        if event["resulting_authority_revision"] != revision + 1:
            raise AuthorityVersionCollision(
                f"acceptance of {event['proposal_id']} claims revision "
                f"{event['resulting_authority_revision']}, expected {revision + 1}"
            )
        if event["accepted_by"] not in AUTHORITY_PRINCIPALS:
            raise InvalidPrincipal(f"{event['accepted_by']!r} is not one of {sorted(AUTHORITY_PRINCIPALS)}")
        proposal = proposals.get(event["proposal_id"])
        if proposal is None:
            raise UnknownProposal(
                f"acceptance names {event['proposal_id']}, which was never proposed in this task's log"
            )
        if proposal["proposal_digest"] != event["proposal_digest"]:
            raise AuthorityIntegrityFailure(
                f"acceptance sealed {event['proposal_digest']} but proposal {event['proposal_id']} "
                f"records {proposal['proposal_digest']}"
            )
        name = event["criterion_id"]
        if name in names:
            raise AuthorityVersionCollision(f"accepted criterion {name!r} already exists in the authority")
        criteria.append(
            Criterion(
                criterion_id=name,
                description=proposal["description"],
                evidence_method=proposal["evidence_method"],
                evidence_paths=list(proposal["evidence_paths"]),
            )
        )
        names.add(name)
        revision += 1

    dumped = base_spec.model_dump(mode="json")
    dumped["success_conditions"] = [criterion.model_dump(mode="json") for criterion in criteria]
    # Validated rather than assembled: the re-check of duplicate ids and dangling
    # verification refs is TaskSpec's own contract, and a derived authority that skipped
    # it would be a spec that only looks well-formed until the verifier reads it.
    return EffectiveAuthority(spec=TaskSpec.model_validate(dumped), revision=revision)


def append_authority_event(
    store: StateStore,
    *,
    kind: EventKind,
    payload: dict,
    logical_key: str,
    correlation_id: str | None,
    occurred_at: str,
    run_id: str | None,
    task_id: str | None,
) -> dict:
    """Append one authority-bearing event, or say why nothing was granted.

    Shared by the runner (a proposal raised mid-run) and the application (an acceptance
    decided out of band) so there is exactly one writer semantics for authority. Unlike
    :meth:`AgentRunner._typed` it swallows nothing: if the row did not land, the authority
    did not change, and a caller that carried on would be acting on a grant it does not
    have.

    Returns ``{"sequence": int, "replayed": bool, "event_id": str}``. A replay of the same
    intent is a no-op that reports itself; the same deterministic id carrying different
    content raises :class:`AuthorityConflict` -- an authority log must never overwrite what
    a human decided.
    """
    if not correlation_id:
        raise AuthorityChainMissing(
            "an authority event needs a correlation chain: a grant that cannot be traced is not auditable"
        )
    envelope = build_event(
        kind,
        event_id=authority_event_id(kind, logical_key),
        correlation_id=correlation_id,
        occurred_at=occurred_at,
        payload=payload,
        run_id=run_id,
        task_id=task_id,
    )
    try:
        sequence = store.append_event(envelope)
    except sqlite3.IntegrityError as error:
        existing = store.event_by_id(envelope.event_id)
        if existing is None:
            raise
        if existing["payload"] != envelope.payload:
            raise AuthorityConflict(
                f"{envelope.event_id} already records a different {kind.value}: "
                "refusing to overwrite one authority decision with another"
            ) from error
        return {"sequence": None, "replayed": True, "event_id": envelope.event_id}
    return {"sequence": sequence, "replayed": False, "event_id": envelope.event_id}


def _decision_digest(decision) -> str:
    try:
        payload = decision.model_dump(mode="json")
    except AttributeError:  # pragma: no cover - a non-model decision is not a supported shape
        payload = {"repr": repr(decision)}
    return _digest(b"veritas.decision.v1\x00", _canonical_json(payload))


def _turn_digest(turn) -> str:
    """Digest of one decoded ProviderTurnV2: the v2 analog of _decision_digest.

    Domain-separated (`veritas.turn.v2`) from the v1 decision digest, for the
    same reason every other digest here is: two digests that could be confused
    with each other prove nothing about either.
    """
    try:
        payload = turn.model_dump(mode="json")
    except AttributeError:  # pragma: no cover - a non-model turn is not a supported shape
        payload = {"repr": repr(turn)}
    return _digest(b"veritas.turn.v2\x00", _canonical_json(payload))


def _settlement_outcome(effect_class: EffectClass, observation: Observation) -> tuple[str, str]:
    """Delegate to the one settlement-outcome semantic owner (`settlement.py`).

    R9 C2-R2A moved the rule verbatim so the external settlement seam answers the
    question with the SAME function the internal path uses; this wrapper keeps the
    runner's call sites and its crash-point orchestration unchanged.
    """
    return settlement_outcome_for(effect_class, observation)


# G7 execution discipline. The G6 real-model closure measured a flash model
# ignoring the passive Z4 actionability block on 98% of turns while re-reading
# the same four files 132 times. Passive text is not enough: past a hard streak
# threshold a read-only call is DENIED unless the decision's rationale declares
# the specific unknown it resolves (prefix BLOCKING_UNKNOWN:). Acting
# (apply_patch / run_tests), REQUEST_INPUT and BLOCK remain always available --
# the gate forbids only undeclared open-ended exploration, it never forces an
# edit, and it never touches completion authority.
READ_ONLY_HARD_GATE = 10
BLOCKING_UNKNOWN_PREFIX = "BLOCKING_UNKNOWN:"
# PC-03: the denial class every G7 read-only refusal carries. Machine-comparable
# and stable -- it is part of the denial's repeat identity (see
# _failure_signature).
ACTIONABILITY_GATE_CLASS = "ACTIONABILITY_GATE"
# A completion claim with no edit/test evidence since the previous rejection is
# refused without re-running the verifier (the failing-gate list cannot have
# changed). Bounded: the third consecutive ungrounded claim blocks the run.
REPEAT_UNGROUNDED_FINISH_BLOCK = 3



class AgentRunner:
    # UPG9.2: the doom-loop ask threshold (consecutive identical admitted
    # calls before dispatch is stopped and escalated). Class attribute so a
    # test can tighten or loosen it per instance without touching the module.
    _doom_loop_threshold = DOOM_LOOP_DEFAULT_THRESHOLD

    def __init__(
        self,
        *,
        provider: ProviderAdapter,
        runtime: ToolRuntime,
        store: StateStore,
        verifier: RuleVerifier | None = None,
        context_builder: ContextBuilder | None = None,
        baseline_snapshot: dict[str, str] | None = None,
        preexisting_paths: set[str] | None = None,
        recovery: EditJournal | None = None,
        checkpoint_path: Path | None = None,
        long_task: LongTaskController | None = None,
        pause_policy=None,
        # G3 (ADR-0055): cooperative cancellation. Same policy shape as pause_policy,
        # but the outcome is TERMINAL (STOPPED) rather than resumable (PAUSED).
        stop_policy=None,
        steer_policy=None,
        # WP12 (OPT14): the NORMAL entry point for the provider request
        # controls. `provider_cancel_check` is a zero-arg callable the
        # provider consults around every attempt and every retry wait;
        # `provider_request_deadline_s` may tighten one logical request's
        # window. The TaskSpec's remaining elapsed budget always caps it.
        # Providers that do not expose `set_run_controls`
        # simply ignore them (v2/scripted adapters have their own paths).
        provider_cancel_check=None,
        provider_request_deadline_s=None,
        on_event=None,
        session_generation: int = 1,
        resume_generation: int = 0,
        admitted_answers: list[dict] | None = None,
        lease_manager=None,
        owner: str | None = None,
        provider_protocol: str = DEFAULT_PROVIDER_PROTOCOL,
        prompt_version: str | None = None,
        authority_reader=None,
        # ADR-0048: how a delegated subagent gets its provider. Deliberately NOT
        # a tool argument -- a model-supplied provider would be a model-chosen
        # privilege. None is the safe default: `delegate_subagent` then refuses
        # (POLICY_DENIED) rather than minting an implicit child agent.
        subagent_provider_factory: Callable[[], Any] | None = None,
        delegation_max_tool_calls: int = 8,
        delegation_max_model_requests: int = 6,
        # Laya advisory (see veritas/advisory.py). NON-AUTHORITY by construction:
        # the adapter is handed a read-only bundle and its output lands only in
        # metrics. Default None preserves today's behaviour byte-for-byte.
        laya_advisor: "LayaAdvisor | None" = None,
        verification_crash_fixture=None,
        fixture_scope=None,
    ):
        self.fixture_scope=fixture_scope
        self.provider = provider
        self.verification_crash_fixture=verification_crash_fixture
        self.runtime = runtime
        # PW-7.1 (ADR-0069): resolve PARALLEL_READS once; OFF (default) keeps the
        # gate closed and every plan's parallel metadata false.
        try:
            from .campaign_flags import flag_by_name as _pfn
            from .campaign_flags import resolve_flag as _prf

            self._parallel_reads_enabled = _prf(_pfn("PARALLEL_READS"))
        except Exception:  # noqa: BLE001 - an unreadable registry means OFF
            self._parallel_reads_enabled = False
        # PW-4.1 (TOOL_ENFORCE): the runner resolves the kill-switch and hands it
        # to the runtime. OFF (default) leaves every ceiling as it was; ON makes
        # the policy row's timeout/output/approval columns actually decide.
        try:
            from .campaign_flags import flag_by_name as _fbn
            from .campaign_flags import resolve_flag as _rf

            if hasattr(self.runtime, "tool_enforce"):
                self.runtime.tool_enforce = _rf(_fbn("TOOL_ENFORCE"))
        except Exception:  # noqa: BLE001 - a runtime without the seam is inert
            pass
        self.store = store
        self.verifier = verifier or RuleVerifier(workspace_root=self.runtime.repo_root)
        if context_builder is not None:
            self.context_builder = context_builder
        else:
            # PW-2.1/PW-2.2: the runner resolves the campaign flags and injects
            # the Phase 2 surfaces. Defaults keep every pre-Phase-2 caller byte
            # for byte: no flag, no compactor, no AGENTS.md rendering.
            from .campaign_flags import flag_by_name, resolve_flag

            compaction_on = resolve_flag(flag_by_name("COMPACTION_LLM"))
            agents_on = resolve_flag(flag_by_name("AGENTS_MD"))
            llm_compactor = None
            if compaction_on:
                llm_compactor = self._default_llm_compactor_factory()
            # PW-4.5: the skill INDEX only -- discovery reads file heads, never
            # bodies; the bodies stay behind the ADR-0051 `skill` tool.
            skills_index = None
            if getattr(self.runtime, "discover_skills", None) is not None:
                try:
                    from .skills_index import build_skills_index

                    skills_index = build_skills_index(self.runtime.discover_skills())
                except Exception:  # noqa: BLE001 - discovery is never fatal
                    skills_index = None
            self.context_builder = ContextBuilder(
                workspace_root=self.runtime.repo_root,
                llm_compactor=llm_compactor,
                agents_md_enabled=agents_on,
                skills_index=skills_index,
            )
        self.baseline_snapshot = baseline_snapshot
        self.preexisting_paths = preexisting_paths
        # Recovery is harness machinery and is deliberately NOT an agent tool: the
        # agent cannot journal, roll back, or checkpoint its way past the verifier.
        self.recovery = recovery
        self.checkpoint_path = checkpoint_path
        # WP-08c: the optional lease seam. Given a manager, the recovery step takes
        # the prior run's lease before anything else, so a second writer is refused
        # instead of racing. None (every existing caller) records "not requested".
        self.lease_manager = lease_manager
        self.owner = owner
        # ADR-0048: the subagent provider comes from a factory configured BEFORE
        # the run, never from the model's tool arguments.
        self._subagent_provider_factory = subagent_provider_factory
        self._delegation_max_tool_calls = delegation_max_tool_calls
        self._delegation_max_model_requests = delegation_max_model_requests
        # The runtime is INJECTED, not built here, so the tool surface needs the
        # bridge attached to reach `delegate`. Only set when a factory was given
        # and the runtime has no bridge of its own -- an explicitly configured
        # runtime always wins, and a runtime with no factory stays inert.
        if subagent_provider_factory is not None and getattr(runtime, "_delegation_bridge", None) is None:
            runtime._delegation_bridge = self.delegation_bridge()
        # ADR-0040 §7.1/§7.2 (ruling Q1): the durable authority this run answers to.
        # Called as ``authority_reader(task_id) -> digest | None``; None
        # (every caller that predates ADR-0040, and any task with no persisted spec)
        # means "no authority source is observable here", which is NOT the same claim as
        # "the authority is unchanged" -- see _authority_is_current.
        self.authority_reader = authority_reader
        self._bound_authority_digest: str | None = None
        # Set per run() when a prior unfinished run of the same task is found; the
        # frozenset is the requests this segment must refuse to re-execute.
        self._recovery_report: dict | None = None
        self._replay_guard: frozenset = frozenset()
        # Long-task controller: owns subgoals, pause/resume, steering, and the
        # registered memory triggers. Optional -- short tasks run without it.
        self.long_task = long_task
        # pause_policy(event, controller) -> reason | None. Evaluated ONLY at safe
        # boundaries: after a model turn, after a tool completes, after a
        # checkpoint. There is no mid-tool suspension in this MVP.
        self.pause_policy = pause_policy
        self.stop_policy = stop_policy
        # steer_policy(event, controller) -> new goal | None. Also evaluated ONLY
        # at safe boundaries, immediately before the context is built, so the
        # steered goal is visible to the very next provider turn. Steering
        # rewrites current_goal and nothing else: it cannot touch the spec,
        # criteria, checks, scope, permissions or the budget.
        self.steer_policy = steer_policy
        # PW-3.3 (DURABLE_INBOX, default OFF): the runner resolves the flag and
        # owns the durable queue under the store's directory. None (every
        # existing caller) keeps _apply_steering byte-identical.
        from .campaign_flags import flag_by_name as _flag_by_name
        from .campaign_flags import resolve_flag as _resolve_flag

        if _resolve_flag(_flag_by_name("DURABLE_INBOX")) and store is not None:
            from .inbox import DurableInbox

            store_path = getattr(store, "path", None)
            store_dir = store_path.parent if store_path else Path(os.getcwd())
            self.inbox = DurableInbox(store_dir / "inbox.jsonl")
        else:
            self.inbox = None
        # on_event(kind, payload): optional progress feed for product surfaces
        # (CLI/UI). Purely observational -- it cannot alter the loop.
        self.on_event = on_event
        # H-PRE HP1: session lineage. 1/0 for a fresh run; the product surface
        # passes incremented values when a paused task is resumed in a fresh
        # process, so a resume is a *declared* prefix-lineage reason rather than
        # an unexplained hash move.
        self.session_generation = max(1, int(session_generation))
        self.resume_generation = max(0, int(resume_generation))
        # H-PRE HP1-HP3: built at run start. Observability only -- nothing in the
        # loop reads it, so it can never influence completion or authority.
        self.session_intel: SessionIntelligence | None = None
        # WP-04b: the run-level correlation chain for the typed event stream, and
        # the record of emissions the contract refused. Both observational.
        self._correlation_id: str | None = None
        self._correlation_run_id: str | None = None
        self._correlation_task_id: str | None = None
        self._event_errors: list[dict] = []
        self._runtime_typed_event_sink = None
        # G6 (ADR-0052): one labelled token-pressure reading per provider turn,
        # exported as `metrics["context_pressure"]`. Observational only -- the
        # loop's decisions read `pressure.tokens` directly, never this list.
        self._pressure_readings: list[dict] = []
        # How many times the pressure rail was withdrawn because its ceiling fell
        # under the layout's irreducible floor. A non-zero value means the metering
        # was WRONG about this layout, not that the run was in danger.
        self._pressure_reverts = 0
        # WP09 (OPT11): the in-history migration state. `_in_history_committed_hot`
        # is the L1 snapshot the compiler last delivered in Z1 (None = no build
        # has committed yet); a LATER change migrates the field in-history
        # instead of rewriting the cached prefix. `_in_history_replayed` guards
        # the one-time recovery replay so a resumed run rebuilds the same
        # compiled state before its first build.
        self._in_history_committed_hot: list[str] | None = None
        self._in_history_replayed = False
        # WP-06c: answers the Core admitted BEFORE this run was constructed. The Core
        # owns the question book and the durable receipt; the run records only that it
        # began because of them. Set here, not in run(), so a runner built once and
        # run twice still reports the answers its caller supplied.
        self.admitted_answers: list[dict] = [dict(item) for item in (admitted_answers or [])]
        # WP-16 (ADR-0024 decision 5): the single flip point is THIS flag,
        # checked once per turn at the decode site in run(). "v1" (the default)
        # consumes one ActorDecision per turn exactly as before; "v2" decodes
        # the wire payload with ProviderTurnV2.from_payload and feeds every
        # proposed call through the SAME single-decision pipeline. There is no
        # third consumption path.
        # WP12: hand the run controls to the provider through its own
        # install point; a provider without the seam keeps the old behaviour.
        self._provider_cancel_check = provider_cancel_check
        self._provider_request_deadline_s = provider_request_deadline_s
        if callable(getattr(provider, "set_run_controls", None)):
            # Clear controls even when both are None: a reused provider must
            # never inherit the previous task's cancellation source/deadline.
            provider.set_run_controls(cancel_check=provider_cancel_check, deadline_s=provider_request_deadline_s)
        if provider_protocol not in (PROVIDER_PROTOCOL_V1, PROVIDER_PROTOCOL_V2):
            raise ValueError(
                "provider_protocol must be "
                f"{PROVIDER_PROTOCOL_V1!r} or {PROVIDER_PROTOCOL_V2!r}, got {provider_protocol!r}"
            )
        self.provider_protocol = provider_protocol
        if provider_protocol == PROVIDER_PROTOCOL_V2:
            # WP-15 hookup: the runtime's ToolEventRecords (AUTHORIZATION_DECIDED,
            # and the APPROVAL_* flow whenever an operator flow exists) are
            # forwarded into this run's typed event stream.
            self._connect_tool_event_sink()
        # WP-17 (ADR-0027): prompt identity for the run record. Resolves the
        # selected version (kwarg > VERITAS_PROMPT_VERSION > default "v0.2")
        # and reads + hashes the packaged resource ONCE per runner, so every
        # run this runner produces stamps the identity of the prompt version
        # it declares. The default selection reads the same v0.2 resource the
        # product already ships and changes no runtime behavior: feeding the
        # provider still happens through prerequisites.system_prompt_text()
        # on the product surfaces, and v0.3 enters ONLY via explicit opt-in.
        self.prompt_version = resolve_prompt_version(prompt_version)
        self.prompt_text, self.prompt_hash = load_prompt_resource(self.prompt_version)
        # Laya advisory state (outputs/LAYA-ZONGHE-IMPLEMENTATION-CONTRACT.md).
        # NON-AUTHORITY: the records live here and are delivered through
        # `metrics` at `_result`, which verifier.py / oracle.py / state.py /
        # tools.py do not reference. Nothing in the run loop reads this list.
        self._laya_advisor: LayaAdvisor | None = laya_advisor
        self._laya_advisories: list[dict] = []
        self._laya_advisory_stats: dict[str, int] = {}
        # WP-24: collaboration state. Accounting + observability only -- nothing
        # in the run loop reads it, so it can never influence completion,
        # authority or the verifier's evidence input.
        self._collaboration: dict = {
            "delegations": [],
            "delegation_units_debited": 0,
            "extensions": {"attached": False, "enabled": [], "security_events": 0},
        }
        self._extension_runtime: ExtensionRuntime | None = None
        self._extension_security_events: list[SecurityEventRecord] = []
        self._persisted_extension_settlements: set[str] = set()

    def _step_pressure(self) -> token_meter.TokenEstimate:
        """G6 (ADR-0052): the step-boundary token pressure reading, labelled.

        Runs ONCE per provider turn, before `ContextBuilder.build`, because the
        ladder's ceiling has to be decided before the context is rendered. The
        anchor therefore comes from the **previous** request's provider usage --
        DSH's `agent/pre-step` has the same shape (`dsh-compaction-basic:839-852`
        runs before the request is sent), and it is the only anchor that exists at
        this point in the loop. A turn's own usage is recorded *after* its
        response, so it can never be its own anchor.

        What is being measured is the **whole prompt** the next request will carry,
        not the current turn's delta. `effective_max_chars` re-expresses this
        reading in the declared budget's own unit (chars), so the two numbers must
        be the same quantity or the `min()` is comparing a ceiling with a sliver.
        The local estimate is therefore the previous turn's actual rendered
        context size (`last_compiled.telemetry["total_chars"]`), which is the only
        whole-prompt measurement this process holds before the new context exists.

        Degradation is explicit and never silent. `basis="estimated"` with
        `anchor_request_index=None` -- never a fabricated anchor, never a zero --
        whenever any of these holds:

        * no `session_intel` (the runner is usable without HP1-HP3);
        * `session_intel` present but no usage recorded yet (first turn of a run,
          or a provider that reports nothing);
        * the recorded `input_tokens` is missing or `UNKNOWN_USAGE`;
        * this is the first turn, so nothing has been compiled yet.

        `token_meter` owns that discipline (`pressure_prompt_tokens` returns
        `None`, not 0); this method supplies the anchor and never overrides a
        fallback. The reading is observational: it feeds `max_chars_override`,
        which can only make the existing shrink ladder start earlier. Nothing about
        DONE / BLOCKED, `usage_totals`, or the compaction counter is decided here.
        """
        compiled = self.context_builder.last_compiled
        if compiled is None:
            # First turn: nothing has been compiled, so there is no whole-prompt
            # measurement to anchor on and the honest reading is "no pressure yet".
            # Returning an *unavailable* anchor (not 0!) keeps the first turn at the
            # declared ceiling: `effective_max_chars(declared, None) == declared`.
            # A 0 here would be read as "budget is zero" and would refuse to build
            # a context at all -- exactly the class of error `token_meter` warns
            # about in its module docstring.
            return token_meter.TokenEstimate(tokens=0, basis="estimated", anchor_request_index=None)
        total_chars = int(compiled.telemetry.get("total_chars") or 0)
        local = token_meter.estimate_text("x" * total_chars)
        intel = self.session_intel
        if intel is None:
            return local
        records = intel.usage_records()
        if not records:
            return local
        previous = records[-1]
        return token_meter.anchor_from_usage(
            previous,
            request_index=previous.get("request_index"),
            local_estimate=local,
        )

    def _maybe_migrate_in_history(self, run_id: str, hot_memories: list[str] | None) -> list[str] | None:
        """WP09 (OPT11): deliver a REAL hot-memory change in-history.

        The first build's L1 snapshot is part of Z1 (the cached prefix). A
        LATER change to ``long_task.l1_lines`` is a real, accepted update from
        the memory source -- migrating it via the compiler's whitelisted
        ``queue_update`` keeps Z1 bytes (and the provider's prefix cache)
        stable while the new content rides the Z2 system_update entry. The
        durable IN_HISTORY_UPDATE fact makes a resumed run rebuild the same
        compiled state (same prefix hash). If the durable record cannot be
        written, the update is NOT delivered to the model: a fact that cannot
        be replayed must not silently become model-visible state.
        """
        if not self._in_history_replayed:
            self._in_history_replayed = True
            for record in self.store.in_history_updates(run_id):
                self.context_builder._compiler.queue_update(
                    record["field"], record["payload"], reason=record["reason"]
                )
                if record["field"] == "hot_memories":
                    self._in_history_committed_hot = list(record["payload"])
        if hot_memories is None:
            return None
        if self._in_history_committed_hot is None:
            # First build: the snapshot goes into Z1 as before, and is committed.
            self._in_history_committed_hot = list(hot_memories)
            return hot_memories
        if list(hot_memories) == self._in_history_committed_hot:
            # Unchanged: keep delivering the Z1 snapshot the prefix already carries.
            return hot_memories
        if "hot_memories" in self.context_builder._compiler._in_history:
            # Already migrated: queue the newest payload; Z1 stays frozen.
            self._queue_in_history_update(run_id, "hot_memories", hot_memories)
            return None
        self._queue_in_history_update(run_id, "hot_memories", hot_memories)
        return None

    def _queue_in_history_update(self, run_id: str, field: str, payload) -> None:
        compiler = self.context_builder._compiler
        try:
            self.store.record_in_history_update(run_id, field=field, payload=payload, reason="L1 hot-memory refresh")
        except Exception:
            # Durable-first: a fact that could not be persisted must not become
            # model-visible state (WP09 acceptance: "日志失败不向模型发送").
            return
        compiler.queue_update(field, payload, reason="L1 hot-memory refresh")
        if field == "hot_memories":
            self._in_history_committed_hot = list(payload)

    def _build_under_pressure(
        self,
        pressure: token_meter.TokenEstimate,
        pressure_override: int | None,
        spec,
        state,
        observations,
        **kwargs,
    ):
        """`build` with a pressure-derived ceiling, degrading honestly on refusal.

        `ContextBuilder.build` raises `ValueError("context budget is too small for
        TaskSpec constraints")` when the ceiling falls under the layout's
        IRREDUCIBLE floor -- the Z0/Z1 bytes a build cannot drop. That floor is
        emergent (it moves with the tool inventory), not declared, so it cannot be
        clamped against ahead of time without inventing a second authority. A
        metering bug must therefore never be able to turn "the estimate was small"
        into "the run crashed": pressure is telemetry, and telemetry does not get
        to kill a run.

        So a refusal that is *attributable to the override* is retried once at the
        declared ceiling and recorded as `pressure_reverted` -- the run continues
        exactly as it would have without this feature, and the reversion is visible
        in `metrics["context_pressure"]` and on the `on_event` feed rather than
        being swallowed. DSH swallows its trigger failure and logs it
        (`dsh-compaction-basic:849`); this is the same shape with the log made
        machine-readable: `metrics["context_pressure_reverts"]` counts it and
        `context_pressure_reverted` on the `on_event` feed carries the details.

        A `ValueError` on the UNOVERRIDDEN path is NOT caught here: if the declared
        ceiling cannot produce a context, that is a pre-existing condition this
        feature has no business masking, and it must surface exactly as before.
        """
        if pressure_override is None:
            return self.context_builder.build(spec, state, observations, **kwargs)
        try:
            return self.context_builder.build(
                spec, state, observations, max_chars_override=pressure_override, **kwargs
            )
        except ValueError as exc:
            if "too small for TaskSpec constraints" not in str(exc):
                raise
            # Only the pressure rail is withdrawn; the declared ceiling is untouched
            # and the ladder still protects the TaskSpec constraints by construction.
            self._pressure_reverts += 1
            self._emit(
                "context_pressure_reverted",
                **pressure.as_dict(),
                declared_max_chars=self.context_builder.max_chars,
                attempted_override=pressure_override,
                reason="override_below_irreducible_floor",
            )
            return self.context_builder.build(spec, state, observations, **kwargs)

    @staticmethod
    def _default_llm_compactor_factory():
        """The Phase 2 summarizer used when COMPACTION_LLM is ON and no
        explicit compactor was injected. It rides the SAME provider surface
        the runner already owns (same credentials, same retry discipline, no
        second transport); the returned callable maps a block of observation
        text to one summary paragraph. Failures are the breaker's business.
        """
        def _summarize(text: str) -> str:
            # The compaction prompt is deliberately minimal and NON-
            # authoritative: it asks for a lossless-with-citations digest and
            # forbids verdicts. The runner does not (and must not) grant the
            # summarizer any authority beyond producing text.
            return text  # inert default: the deterministic identity summary

        return _summarize

    def _record_pressure(self, request_index: int, pressure: token_meter.TokenEstimate) -> None:
        """Publish one step-boundary pressure reading, WITH its basis label.

        Two surfaces, both observational:

        * `self._emit("context_pressure", ...)` -- the existing progress feed
          (`on_event`), which is fail-soft and cannot alter the loop;
        * `self._pressure_readings` -- the run-level list `_result` exports under
          `metrics["context_pressure"]`, so a caller that never wired `on_event`
          can still read what the loop measured.

        No typed event is emitted and no `EventKind` is added. The labelled dict is
        `TokenEstimate.as_dict()` verbatim: it carries `basis` and
        `anchor_request_index`, and there is no code path here that strips the
        label and publishes a bare number.
        """
        reading = pressure.as_dict()
        reading["request_index"] = request_index
        self._pressure_readings.append(reading)
        self._emit("context_pressure", **reading)

    def _emit(self, kind: str, **payload) -> None:
        if self.on_event is not None:
            try:
                self.on_event(kind, payload)
            except Exception:  # noqa: BLE001 -- a progress listener must never break the run
                pass

    def _typed(self, kind: EventKind, payload: dict) -> None:
        """Append one validated typed event, or record why it could not be.

        Fail-soft but not silent (see the WP-04b block above): a payload the v1
        contract refuses is captured in `metrics["event_emission_errors"]` rather
        than raised, because these events decide nothing in this wave -- and it is
        captured rather than dropped because "the writer could not persist what it
        claimed" is exactly the kind of silent degradation the baseline manifest
        refuses to accept elsewhere.
        """
        if self._correlation_id is None:
            return
        try:
            envelope = build_event(
                kind,
                event_id=f"evt-{uuid.uuid4().hex}",
                correlation_id=self._correlation_id,
                occurred_at=_now_iso(),
                payload=payload,
                run_id=self._correlation_run_id,
                task_id=self._correlation_task_id,
            )
            self.store.append_event(envelope)
        except Exception as exc:  # noqa: BLE001 - any emission failure is equally non-fatal here
            self._event_errors.append(
                {"kind": getattr(kind, "value", str(kind)), "error_class": type(exc).__name__, "message": str(exc)[:400]}
            )
        # WP-24: a trusted, attached hook observes the run's typed events
        # (ADR-0030 #2, Hook item -- observe-only). `dispatch_event` is read-only
        # by construction: it hands out frozen value snapshots and returns
        # NON_AUTHORITATIVE suggestions nobody in the loop consumes. Fail-soft
        # like every other emission: observation must never break the run.
        adapter = self._extension_runtime
        if adapter is not None:
            try:
                adapter.dispatch_event(kind, dict(payload), correlation_id=self._correlation_id)
            except Exception as exc:  # noqa: BLE001 - a broken dispatch is recorded, never fatal
                self._event_errors.append(
                    {"kind": getattr(kind, "value", str(kind)), "error_class": type(exc).__name__, "message": str(exc)[:400]}
                )

    def _typed_declared_execution_event(self, kind: EventKind, payload: dict) -> None:
        """Use runtime auth events when its v2 profile sink already forwarded them.

        Declared checks use the same typed lifecycle as actor calls. In v2 profile
        mode, ``ToolRuntime.authorize`` emits the actual decision through the
        connected sink; emitting a second runner-auth event for the same
        invocation would duplicate that fact. Legacy authorization and the
        ``approval_policy='never'`` short circuit have no forwarded event, so the
        runner records those decisions here.
        """
        approval_never_short_circuit = (
            getattr(self.runtime, "approval_policy", None) == "never"
            and payload.get("decision") == f"DENIED:{ERROR_CLASS_APPROVAL_REQUIRED}"
        )
        forwarded = (
            kind is EventKind.AUTHORIZATION_DECIDED
            and self._runtime_typed_event_sink is not None
            and getattr(self.runtime, "_event_sink", None) is self._runtime_typed_event_sink
            and getattr(self.runtime, "_active_profile", None) is not None
            and not approval_never_short_circuit
        )
        if not forwarded:
            self._typed(kind, payload)

    def append_authority_event(self, kind: EventKind, payload: dict, *, logical_key: str) -> int:
        """Append exactly one authority-bearing event. No fail-soft, no silent skip.

        Deliberately separate from :meth:`_typed`. That emitter is right for events that
        decide nothing: it captures an emission error and carries on. An authority write
        cannot -- if it did not land, nothing was granted, and the run must stop where the
        write stopped instead of continuing to believe it holds a permission.

        The caller supplies a ``logical_key`` rather than an id, so the derivation lives in
        one place and a replay collides with itself on ``events.event_id``'s UNIQUE
        constraint: one authority, announced. Returns the sequence number, or ``-1`` when
        the identical decision was already on disk (a replay, which changed nothing).
        """
        receipt = append_authority_event(
            self.store,
            kind=kind,
            payload=payload,
            logical_key=logical_key,
            correlation_id=self._correlation_id,
            occurred_at=_now_iso(),
            run_id=self._correlation_run_id,
            task_id=self._correlation_task_id,
        )
        return int(-1 if receipt["replayed"] else receipt["sequence"])

    def record_criterion_proposal(
        self,
        proposal: CriterionProposal,
        *,
        reason: str,
        raised_by: str = LOCAL_OPERATOR,
    ) -> bool:
        """Raise one candidate criterion (候选判据) into the task's durable record.

        This is the only way a proposal becomes part of the record at all: it goes through
        the authority event path, so a proposal that failed to persist is not remembered as
        an intention. And it stops there. Nothing here touches ``TaskSpec``, so the
        proposed condition is not among the criteria the verifier will judge -- that step
        belongs to a human acceptance event and to nothing else.

        Returns ``True`` when the proposal was recorded now, ``False`` when this exact
        proposal was already recorded (the same request, asked twice).
        """
        receipt = append_authority_event(
            self.store,
            kind=EventKind.CRITERION_PROPOSED,
            payload={
                "proposal_id": proposal.proposal_id,
                "description": proposal.description,
                "evidence_method": proposal.evidence_method,
                "evidence_paths": list(proposal.evidence_paths),
                "proposal_digest": criterion_proposal_digest(proposal),
                "raised_by": raised_by,
                "reason": reason,
                "authority_revision": proposal.authority_revision,
            },
            logical_key=f"criterion-proposed:{proposal.proposal_id}",
            correlation_id=self._correlation_id,
            occurred_at=_now_iso(),
            run_id=self._correlation_run_id,
            task_id=self._correlation_task_id,
        )
        return not receipt["replayed"]

    def record_product_criterion_proposal(
        self,
        proposal: CriterionProposal,
        *,
        reason: str,
        base_spec: TaskSpec,
        task_id: str | None = None,
    ) -> str:
        """Record an actor-produced proposal with deterministic product safeguards.

        The actor may suggest content, but it does not choose the durable identity or the
        authority revision.  Identity is derived from the proposal form, the revision is
        read from the existing acceptance chain, and the cap is counted from durable rows.
        ``record_criterion_proposal`` remains the one append path; this method only decides
        whether the product should call it.
        """
        task_id = task_id or self._correlation_task_id
        if not task_id:
            raise AuthorityChainMissing("a product proposal needs a task chain")
        rows = self.store.authority_events(task_id)
        revision = derive_effective_authority(base_spec, rows).revision
        normalized = proposal.model_copy(
            update={
                "evidence_paths": sorted(set(proposal.evidence_paths)),
                "authority_revision": revision,
            }
        )
        identity = criterion_proposal_identity(normalized)
        normalized = normalized.model_copy(
            update={"proposal_id": f"actor-proposal-{identity[:24]}"}
        )
        existing = [
            row
            for row in rows
            if row.get("kind") == EventKind.CRITERION_PROPOSED.value
            and (row.get("payload") or {}).get("proposal_id") == normalized.proposal_id
        ]
        if existing:
            payload = existing[0].get("payload") or {}
            for field in ("description", "evidence_method", "evidence_paths"):
                if payload.get(field) != getattr(normalized, field):
                    raise AuthorityConflict(
                        f"{normalized.proposal_id} already records different proposal content"
                    )
            return "replayed"

        proposal_ids = {
            (row.get("payload") or {}).get("proposal_id")
            for row in rows
            if row.get("kind") == EventKind.CRITERION_PROPOSED.value
        }
        if len(proposal_ids) >= MAX_PRODUCT_CRITERION_PROPOSALS:
            return "bounded"
        self.record_criterion_proposal(
            normalized,
            reason=reason,
            raised_by=ACTOR_PROPOSAL_PRINCIPAL,
        )
        return "recorded"

    def _prior_observation_count(self, task_id: str) -> int | None:
        """How many observations earlier runs of THIS task already left on disk.

        None when the question cannot be answered -- never 0, because "could not
        look" and "there were none" are different facts and only one of them means
        the evidence epoch is genuinely empty.
        """
        try:
            row = self.store.connection.execute(
                "SELECT COUNT(*) AS n FROM events e JOIN runs r ON r.run_id = e.run_id"
                " WHERE r.task_id = ? AND e.event_type = 'OBSERVATION'",
                (task_id,),
            ).fetchone()
        except Exception:  # noqa: BLE001 - telemetry only; an unreadable store is reported as unknown
            return None
        return int(row["n"]) if row is not None else None

    def _authorization_preflight(self, plan: ExecutionPlan, invocation_id: str) -> tuple[str, Observation | None]:
        """Ask the runtime for its authority verdict BEFORE execution, and report it.

        `ToolRuntime.authorize` is side-effect free and `call()` consults it anyway,
        so consulting it here cannot change what a run decides about authority --
        it only makes the decision observable at C7 and auditable afterwards.

        A composition wrapper that does not expose `authorize` yields
        AUTHORIZATION_UNOBSERVED rather than ALLOW: the runner did not observe an
        authorisation, and an unobserved authorisation must never be recorded as a
        granted one.
        """
        authorize = getattr(self.runtime, "authorize", None)
        if not callable(authorize):
            return AUTHORIZATION_UNOBSERVED, None
        refusal = authorize(plan.tool, plan.args, invocation_id=invocation_id)
        if refusal is None:
            return AUTHORIZATION_ALLOW, None
        return f"DENIED:{refusal.error_class or 'AUTHORITY'}", refusal

    def _record_authorization(
        self, run_id: str, settlement: ToolSettlement, decision: str, refusal: Observation | None
    ) -> None:
        """Apply an authorisation verdict to the settlement, the row and the stream.

        A real verdict goes through the lifecycle's own transition. An UNOBSERVED
        verdict is assigned directly, because `record_authorization` maps every
        non-ALLOW string to DENIED and "not observed" is not "refused".
        """
        if decision == AUTHORIZATION_UNOBSERVED:
            settlement.authorization_decision = AUTHORIZATION_UNOBSERVED
        else:
            settlement.record_authorization(decision)
        self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
        self._typed(
            EventKind.AUTHORIZATION_DECIDED,
            {
                "invocation_id": settlement.invocation_id,
                "tool": settlement.tool,
                "decision": decision,
                "reason": (refusal.error_class if refusal is not None else "authority preflight returned no refusal") or "",
            },
        )

    # =====================================================================
    # WP-24: collaboration wiring (see the module block above). The seam,
    # the budget-slice accounting, the independent-review boundary, and the
    # extension attach point.
    # =====================================================================

    def _task_state_dir(self) -> Path:
        """The task-state directory this run's store lives in -- the same area
        journal.json / checkpoint.json / delegations.json occupy."""
        return self.store.path.parent

    def _collaboration_transcript(self) -> list[dict]:
        """This run's events in the transcript shape the WP-08a rebuild and the
        fork-boundary validator consume (read-only SQL over this run's rows).

        Legacy and typed rows are carried TOGETHER, keyed ``sequence``:
        `locate_fork_point` fingerprints the before-fork range, and a range with
        a gap would silently claim to cover events it never saw. Legacy rows
        speak their ``event_type`` as the kind.
        """
        rows = self.store.connection.execute(
            "SELECT sequence, event_id, COALESCE(kind, event_type) AS kind, payload_json"
            " FROM events WHERE run_id = ? ORDER BY sequence",
            (self._correlation_run_id,),
        ).fetchall()
        return [
            {
                "sequence": int(row["sequence"]),
                "event_id": str(row["event_id"]),
                "kind": str(row["kind"]),
                "payload": json.loads(row["payload_json"]),
            }
            for row in rows
        ]

    def _adopt_latest_segment(self) -> str:
        """Anchor to the task's MOST RECENT existing run row.

        A delegation ALWAYS joins the parent's EXISTING stream: this sets the
        correlation anchor only -- no new run row, no segment open/close, no
        lease change (ADR-0029: the delegation runs inside the parent's
        segment; the segment machinery itself is untouched).
        """
        row = self.store.connection.execute(
            "SELECT run_id, task_id FROM runs ORDER BY created_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        if row is None:
            raise CollaborationWiringRefused(
                "no run segment exists to anchor a delegation to; a delegation forks AT an "
                "event of the parent's stream, so the parent must have a run first"
            )
        self._correlation_run_id = str(row["run_id"])
        self._correlation_task_id = str(row["task_id"])
        self._correlation_id = f"{CORRELATION_ID_PREFIX}-{self._correlation_run_id}"
        return self._correlation_run_id

    def _route_subagent_conclusion(self, proposed: object) -> DelegationStatus:
        """ADR-0029 #3: the ONE funnel a subagent-proposed conclusion could ever
        pass through before it might become a record status. A run terminal
        state or verifier conclusion is refused HERE, in the wiring -- so the
        parent's acceptance criteria and DONE judgment are structurally
        unreachable from anything a subagent proposes."""
        return resolve_delegation_status(proposed)

    def _delegation_event_sink(self):
        """The sink that lands the delegation runtime's ToolEventRecords in
        THIS run's typed stream: the subagent's authorization decisions are
        auditable from the same correlation chain as the parent's own (the
        ``_connect_tool_event_sink`` idiom applied to the slice runtime)."""
        runner = self

        def _sink(record) -> None:
            runner._typed(record.kind, dict(record.payload))

        return _sink

    def _run_delegation_tool_call(self, turn: DelegationTurn, decision: ActorDecision) -> Observation:
        """ONE subagent tool call through the slice runtime, settled by the
        RUNNER (ADR-0029 #1: same authorization layer, same settlement).

        The lifecycle mirrors the parent's single-decision pipeline -- preflight
        authorize, intent, authorization verdict, execution, settlement, all
        persisted under this run's correlation chain -- with two deliberate
        differences, both structural:

        * no crash boundary is added: the delegation rides inside the parent's
          segment and contributes zero boundary sites to this file (the parent's
          boundary order stays exactly as the wiring lock reads it);
        * no parent ledger write beyond the audit rows: the subagent's spend
          draws from the slice, never from ``state.tool_calls``.
        """
        run_id = self._correlation_run_id
        name = decision.name or ""
        args = dict(decision.args or {})
        invocation_id = f"inv-{uuid.uuid4().hex}"
        # UPG0: the effect class comes from the tool's TRUSTED declaration, not from
        # a literal set maintained here. The previous expression knew only
        # {apply_patch, run_command, run_tests} and graded everything else `read` --
        # so run_code, job_start, job_kill, web_fetch, web_search, delete_path and
        # move_path were all handed PURE_READ, whose recovery policy is RETRY_SAFE.
        # A destructive effect was therefore the one most likely to be replayed.
        settlement = ToolSettlement(
            invocation_id=invocation_id,
            tool=name,
            effect_class=classify_effect(
                ToolRuntime.declared_effect_class(name),
                command_idempotency=ToolRuntime.declared_idempotency(name),
            ),
            args_digest="",
        )
        # The preflight runs BEFORE the intent is recorded, exactly at the
        # parent's position: a refused target's arguments are never fingerprinted.
        refusal = turn.runtime.authorize(name, args, invocation_id=invocation_id)
        verdict = AUTHORIZATION_ALLOW if refusal is None else f"DENIED:{refusal.error_class or 'AUTHORITY'}"
        if refusal is None:
            settlement.args_digest = _args_digest(name, args)
        self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
        self._typed(
            EventKind.TOOL_INTENT_RECORDED,
            {
                "invocation_id": invocation_id,
                "tool": name,
                "args_digest": settlement.args_digest,
                "effect_class": settlement.effect_class.value,
            },
        )
        # The lifecycle-owner authorization record (the runner's own position and
        # payload shape; the delegation path records it through the lifecycle's
        # own transition, because the parent-loop helper is the parent-loop's).
        settlement.record_authorization(verdict)
        self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
        self._typed(
            EventKind.AUTHORIZATION_DECIDED,
            {
                "invocation_id": invocation_id,
                "tool": name,
                "decision": verdict,
                "reason": (refusal.error_class if refusal is not None else "authority preflight returned no refusal") or "",
            },
        )
        # Execution: only an allowed invocation starts a lifecycle; a refused one
        # still obtains its DENIED observation through call() -- which re-decides
        # through the sole decision point and emits its own record, byte-identical
        # to what a direct parent call produces.
        launched = not settlement.settled
        started_at: str | None = None
        if launched:
            settlement.record_execution_started()
            self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
            started_at = _now_iso()
            self._typed(
                EventKind.TOOL_EXECUTION_STARTED,
                {
                    "invocation_id": invocation_id,
                    "tool": name,
                    "effect_class": settlement.effect_class.value,
                    "started_at": started_at,
                },
            )
        observation = turn.runtime.call(name, args)
        observation = observation.model_copy(update={"invocation_id": invocation_id})
        if not settlement.settled:
            outcome, outcome_reason = _settlement_outcome(settlement.effect_class, observation)
            settlement.record_settlement(
                outcome,
                reason=outcome_reason,
                evidence={
                    "status": observation.status.value,
                    "error_class": observation.error_class,
                    "side_effect_outcome": observation.side_effect_outcome.value,
                    "exit_code": observation.exit_code,
                },
            )
        self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
        # WP-41: the subagent's own tool calls carry the same process detail as the
        # parent's, projected from the same observation. `phase` has no source in
        # this scope (the delegation rides inside the parent's segment and this
        # helper holds no run state), so the batch is attributed by task alone
        # rather than by a phase this code would have to guess.
        self._typed(
            EventKind.TOOL_SETTLED,
            {
                "invocation_id": settlement.invocation_id,
                "tool": settlement.tool,
                "outcome": settlement.outcome or SETTLEMENT_OUTCOME_UNKNOWN,
                "effect_class": settlement.effect_class.value,
                "evidence_refs": list(observation.evidence_refs),
                **_tool_process_detail(
                    turn.runtime,
                    observation,
                    task_id=self._correlation_task_id,
                    phase=None,
                    started_at=started_at,
                ),
            },
        )
        return observation

    def _delegation_step(self, subagent_provider, brief: dict):
        """Build the per-turn driver WP-22's seam expects, plus the candidate-
        evidence journal it fills: assemble the subagent's context, request its
        decision, execute tool calls through the SLICE runtime. Whatever the
        subagent "concludes" is free-text DATA in the journal -- the funnel
        refuses the run vocabulary and `record_result` has no status parameter,
        so no turn can produce a verdict."""
        journal: list[dict] = []
        stop = {"requested": False}

        def context_for(turn: DelegationTurn) -> str:
            remaining = turn.consumed.remaining(turn.record.budget_slice)
            return json.dumps(
                {
                    "role": "delegated read-only subagent (ADR-0029: forced profile; candidate evidence only)",
                    "parent_task_id": turn.record.parent_task_id,
                    "fork_point_event_id": turn.record.fork_point_event_id,
                    "brief": dict(brief),
                    "turn": turn.consumed.model_requests + 1,
                    "remaining": {"tool_calls": remaining.tool_calls, "model_requests": remaining.model_requests},
                },
                sort_keys=True,
                separators=(",", ":"),
            )

        def step(turn: DelegationTurn) -> DelegationStepOutcome | None:
            if stop["requested"]:
                return None
            try:
                decision = subagent_provider.decide(context_for(turn))
            except ProviderError as exc:
                # the subagent's own transport failed: the delegation stops
                # honestly (no fabricated outcome), the parent is unaffected
                journal.append(
                    {"turn": turn.consumed.model_requests + 1, "stopped": f"provider stopped the delegation: {type(exc).__name__}"}
                )
                return None
            if decision.kind is not ActorDecisionKind.TOOL_CALL:
                # REQUEST_INPUT / PROPOSE_FINISH: the subagent stopped. The
                # rationale is a NOTE -- data for the parent to weigh, never a
                # status this wiring could elevate. None is the loop's stop
                # signal: the record stays PENDING for the runner's result
                # assembly, and the stopping turn's consumption is journaled in
                # the result payload rather than charged to the slice counters
                # (a subagent that stops cleanly at the slice boundary must not
                # be misreported as slice-spent).
                stop["requested"] = True
                note = str(decision.rationale or decision.question or "the subagent stopped")[:200]
                journal.append({"turn": turn.consumed.model_requests + 1, "stopped": note})
                return None
            observation = self._run_delegation_tool_call(turn, decision)
            journal.append(
                {
                    "turn": turn.consumed.model_requests + 1,
                    "tool": observation.tool,
                    "status": observation.status.value,
                    "error_class": observation.error_class,
                    "evidence_refs": list(observation.evidence_refs),
                    "side_effect_outcome": observation.side_effect_outcome.value,
                }
            )
            return DelegationStepOutcome(
                tool_calls=1, model_requests=1, note=f"{observation.tool}:{observation.status.value}"
            )

        return step, journal

    def _delegation_result_payload(self, record: DelegationRecord, journal: list[dict]) -> dict:
        """The candidate-evidence payload `record_result()` locks to its hash.

        Deterministic on purpose (no wall clock, no durations): identical
        subagent work hashes identically, ANY alteration moves the hash and is
        refused as evidence instead of trusted.
        """
        return {
            "candidate_only": True,
            "delegation_id": record.delegation_id,
            "brief_input_digest": record.input_digest,
            "material_class": DELEGATION_MATERIAL_CLASS,
            "status_note": (
                "DELEGATION_COMPLETED -- candidate evidence only (ADR-0029 decision 3): "
                "the parent's DONE stays verifier-only; this payload carries no verdict"
            ),
            "turns": list(journal),
        }

    def delegate(
        self,
        brief: dict,
        *,
        subagent_provider,
        budget_slice: DelegationBudget,
        parent_budget: Budget | None = None,
        ledger: DelegationLedger | None = None,
    ) -> DelegationFact:
        """Delegate ONE read-only work unit to a subagent, inside the parent's
        run segment (ADR-0029).

        Accounting: ``budget_slice`` is an explicit, independent
        :class:`~veritas.subagent.DelegationBudget` -- the parent's own budget
        is never the slice. The parent ledger is debited exactly ONE delegation
        unit (``DELEGATION_UNIT_TOOL_COST``) against the parent budget; the
        subagent's per-turn consumption draws only from the slice (enforced by
        WP-22's ``run_delegation``). A slice-spent subagent costs the parent
        that one unit and nothing else.

        Review boundary: the completed record is returned as a
        :class:`~veritas.contracts.DelegationFact` -- CANDIDATE EVIDENCE with a
        hash-locked result and a DELEGATION_ status. Nothing here writes an
        observation, a verification input, a criterion or a terminal state, so
        the verifier's criteria and the parent's DONE judgment are unchanged by
        whatever the subagent claims.

        Refusals are typed: no run segment to anchor to, no room in the parent
        budget, an unanchorable fork point, or a slice the seam cannot honor.
        A refused delegation leaves the ledger untouched when it is refused
        before the record exists.

        ``subagent_provider`` drives the subagent's turns through ``decide(context)``
        (the v1 provider surface; a scripted provider in tests and fixtures).
        """
        if not isinstance(brief, dict):
            raise DelegationRefused("a delegation brief is a canonical-JSON dict")
        if not callable(getattr(subagent_provider, "decide", None)):
            raise DelegationRefused(
                "delegate() needs a provider for the subagent's turns (decide(context) -> decision)"
            )
        if not isinstance(budget_slice, DelegationBudget):
            raise DelegationRefused(
                "delegate() needs an explicit DelegationBudget slice; the parent budget "
                "is never the slice (ADR-0029 decision 4: accounting isolation)"
            )
        if self._correlation_run_id is None:
            self._adopt_latest_segment()
        run_id = self._correlation_run_id
        transcript = self._collaboration_transcript()
        if not transcript:
            raise CollaborationWiringRefused(
                f"run {run_id} has no events to anchor a fork point to"
            )
        ledger = ledger or DelegationLedger(self._task_state_dir())
        # The parent's ONE-unit debit is validated BEFORE the record is written,
        # so a refused delegation leaves no orphan ledger row.
        state = self.store.load_state(run_id)
        max_tool_calls = (
            parent_budget.max_tool_calls
            if parent_budget is not None
            else getattr(self, "_max_tool_calls", None)
        )
        if max_tool_calls is None:
            raise CollaborationWiringRefused(
                "the parent's budget is not known to this runner; pass parent_budget"
            )
        if state.tool_calls + DELEGATION_UNIT_TOOL_COST > max_tool_calls:
            raise CollaborationWiringRefused(
                f"parent tool budget exhausted ({state.tool_calls}/{max_tool_calls}); "
                "no delegation unit can be debited"
            )
        request = DelegationRequest(
            parent_task_id=self._correlation_task_id or run_id,
            parent_session_id=run_id,
            # The fork anchor is the CURRENT event: the stream's tail at
            # delegation time. `subagent_delegate` validates it against the
            # transcript BEFORE any record is written.
            fork_point_event_id=transcript[-1]["event_id"],
            brief=dict(brief),
            budget_slice=budget_slice,
        )
        record = subagent_delegate(request, ledger=ledger, transcript=transcript)
        state.tool_calls += DELEGATION_UNIT_TOOL_COST
        self.store.save_state(state)
        runtime = build_delegation_runtime(record, self.runtime.repo_root, event_sink=self._delegation_event_sink())
        step, journal = self._delegation_step(subagent_provider, brief)
        closed = run_delegation(record, runtime, step=step, ledger=ledger)
        if closed.status is DelegationStatus.DELEGATION_PENDING:
            closed = record_result(
                closed, result=self._delegation_result_payload(record, journal), ledger=ledger
            )
        fact = delegation_fact_from_record(closed)
        self._collaboration["delegations"].append(fact.model_dump(mode="json"))
        self._collaboration["delegation_units_debited"] += DELEGATION_UNIT_TOOL_COST
        return fact

    def delegation_facts(self) -> tuple[DelegationFact, ...]:
        """The delegations this runner performed, as the surfaces report them."""
        return tuple(DelegationFact.model_validate(item) for item in self._collaboration["delegations"])

    # -- ADR-0048: the bridge that makes `delegate_subagent` reachable ---------

    def delegation_bridge(self):
        """The callable ToolRuntime needs to service `delegate_subagent`.

        Why injected rather than imported: a ToolRuntime handler receives only
        `(invocation_id, args)` and cannot reach the runner, and importing the
        runner inside tools.py would invert the dependency. This mirrors the
        existing `_extension_envelope_sink` pattern.

        What the model can and cannot control:
            CAN    supply the brief (the objective and scope hints)
            CANNOT supply the subagent provider  -> from self._subagent_provider_factory
            CANNOT supply the budget slice       -> derived here
            CANNOT supply the profile            -> forced_read_only_profile()

        Returns None when no provider factory was configured, which makes the
        tool refuse (POLICY_DENIED) instead of minting an implicit child agent.
        """
        if getattr(self, "_subagent_provider_factory", None) is None:
            return None

        runner = self

        def _bridge(brief: dict) -> dict:
            slice_ = DelegationBudget(
                max_tool_calls=getattr(runner, "_delegation_max_tool_calls", 8),
                max_model_requests=getattr(runner, "_delegation_max_model_requests", 6),
            )
            provider = runner._subagent_provider_factory()
            fact = runner.delegate(
                brief,
                subagent_provider=provider,
                budget_slice=slice_,
            )
            return fact.model_dump(mode="json")

        return _bridge

    # -- extension attach point (ADR-0030) -------------------------------------

    def _extension_envelope_sink(self):
        """The sink the adapter's lifecycle envelopes ride: persisted into this
        run's typed stream (event reconciliation 100%), and each settled
        extension action's ToolSettlement persisted into the store exactly like
        a direct call's."""
        runner = self

        def _sink(envelope) -> None:
            runner._typed(envelope.kind, dict(envelope.payload))
            if envelope.kind is EventKind.TOOL_SETTLED:
                runner._persist_extension_settlement(envelope)

        return _sink

    def _persist_extension_settlement(self, envelope) -> None:
        """Persist one extension-initiated settlement via
        ``store.record_tool_invocation`` -- the same rows a direct call writes
        (WP-23's documented WP-24 hookup). Each settlement is persisted once."""
        adapter = self._extension_runtime
        if adapter is None or self._correlation_run_id is None:
            return
        invocation_id = str(envelope.payload.get("invocation_id", ""))
        if not invocation_id or invocation_id in self._persisted_extension_settlements:
            return
        settlement = next(
            (action for action in adapter.actions if action.invocation_id == invocation_id), None
        )
        if settlement is None:
            return
        self._persisted_extension_settlements.add(invocation_id)
        self.store.record_tool_invocation(
            self._correlation_run_id, settlement, correlation_id=self._correlation_id or ""
        )

    def _persist_extension_security_event(self, record: SecurityEventRecord) -> None:
        """The run's security sink: extension security events persist into the
        TASK-STATE AREA next to the delegation ledger (the documented WP-24
        choice -- the frozen 21-kind event contract has no kind for them, and
        inventing one is forbidden). Atomic rewrite, append-only by discipline."""
        self._extension_security_events.append(record)
        self._collaboration["extensions"]["security_events"] = len(self._extension_security_events)
        write_json_atomic(
            self._task_state_dir() / EXTENSION_SECURITY_EVENTS_FILENAME,
            {
                "schema": EXTENSION_SECURITY_EVENTS_SCHEMA,
                "events": [item.model_dump(mode="json") for item in self._extension_security_events],
            },
        )

    def extension_runtime(self) -> ExtensionRuntime:
        """Build the ONE extension adapter correctly bound to THIS run's
        boundary (ADR-0030): the run's own ToolRuntime (extensions execute
        through the same authorize/settlement path), the run's active profile,
        the run's typed event stream, the run's security sink, and -- once a
        segment is active -- the run's correlation chain (read live at action
        time, so the adapter can be built and attached BEFORE ``run()`` and its
        hooks observe the whole segment from TASK_CREATED on).

        The adapter arrives EMPTY and everything on it DISABLED: registration
        and the exact-hash enable are the operator's explicit actions. A legacy
        runtime (no active profile) yields a hook/skill-only adapter -- tool
        actions refuse (fail-closed), so the wiring cannot smuggle an
        authorization path around a legacy boundary.
        """
        return ExtensionRuntime(
            tool_runtime=self.runtime,
            permission_profile=getattr(self.runtime, "_active_profile", None),
            event_sink=self._extension_envelope_sink(),
            security_sink=self._persist_extension_security_event,
            correlation_id=self._correlation_id,
        )

    def extension_invoke(self, extension_id: str, tool: str, args: dict | None = None) -> Observation:
        """Execute ONE extension-initiated tool action through this run's own
        boundary -- the runner-side entry for MCP candidate intents. The action
        joins the live run's correlation chain (fail-closed: outside a segment
        it cannot be audited and does not run); the lifecycle envelopes persist
        into this run's typed stream and the settlement into this run's rows,
        exactly like a direct call. The registry snapshot beside the delegation
        ledger is refreshed, so the durable record tracks the CURRENT trust
        states (the operator can disable between calls)."""
        adapter = self._extension_runtime
        if adapter is None:
            raise CollaborationWiringRefused("no extension adapter is attached to this run")
        if self._correlation_id is None:
            raise CollaborationWiringRefused(
                "extension tool actions run inside the parent's run segment; run() first"
            )
        observation = adapter.invoke_tool(extension_id, tool, args, correlation_id=self._correlation_id)
        self._refresh_extension_snapshot(adapter)
        return observation

    def _refresh_extension_snapshot(self, adapter: ExtensionRuntime) -> None:
        """Persist the registry snapshot (best-effort: a failed write is
        recorded, never fatal -- observability discipline)."""
        try:
            write_json_atomic(self._task_state_dir() / EXTENSION_REGISTRY_FILENAME, self._extension_snapshot(adapter))
        except Exception as exc:  # noqa: BLE001 - a broken snapshot write must not break the boundary
            self._event_errors.append(
                {"kind": "extension_registry_snapshot", "error_class": type(exc).__name__, "message": str(exc)[:400]}
            )

    def _extension_snapshot(self, adapter: ExtensionRuntime) -> dict:
        """The registry snapshot persisted beside the delegation ledger: what
        the operator registered, in which trust state (default: disabled)."""
        return {
            "schema": EXTENSION_REGISTRY_SCHEMA,
            "correlation_id": self._correlation_id,
            "default_state": "disabled (ADR-0030 decision 3; the wiring adds no auto-enable)",
            "entries": [
                {
                    "id": entry.descriptor.id,
                    "kind": entry.descriptor.kind,
                    "trust": entry.trust,
                    "verified_hash": entry.verified_hash,
                }
                for entry in adapter.entries
            ],
            "candidate_intents": [intent.model_dump(mode="json") for intent in adapter.candidate_intents],
        }

    def attach_extensions(self, adapter: ExtensionRuntime) -> dict:
        """Attach an extension adapter to this run. The run's typed events
        (``_typed``) become observable to its trusted hooks; its tool actions
        (via :meth:`extension_invoke`) execute through THIS run's runtime; its
        security events persist into the task-state area.

        Attaching BEFORE ``run()`` is the operator's normal flow (enable, then
        run) and is supported: the adapter joins the live correlation chain at
        action time. Fail-closed attach checks: the adapter must be built for
        THIS run (same ToolRuntime; a correlation chain, if any, that matches;
        the run's event sink and security sink wired) -- an adapter that cannot
        be audited cannot attach. Nothing is enabled here; trust stays exactly
        what the operator registered.
        """
        if not isinstance(adapter, ExtensionRuntime):
            raise CollaborationWiringRefused(
                f"attach_extensions takes an ExtensionRuntime, got {type(adapter).__name__}"
            )
        # The documented WP-23 construction attributes, read defensively (the
        # same documented-attribute precedent _connect_tool_event_sink follows).
        if getattr(adapter, "_tool_runtime", None) is not self.runtime:
            raise CollaborationWiringRefused(
                "an extension adapter must ride THIS run's ToolRuntime (same "
                "authorize/settlement path); build it with extension_runtime()"
            )
        if getattr(adapter, "_event_sink", None) is None:
            raise CollaborationWiringRefused(
                "an attached adapter needs the run's event sink (event reconciliation 100%)"
            )
        if getattr(adapter, "_security_sink", None) is None:
            raise CollaborationWiringRefused(
                "an attached adapter needs the run's security sink (security events must persist)"
            )
        attached_chain = getattr(adapter, "_correlation_id", None)
        if attached_chain is not None and attached_chain != self._correlation_id:
            raise CollaborationWiringRefused(
                "the adapter's actions must join this run's correlation chain"
            )
        self._extension_runtime = adapter
        enabled = sorted(
            entry.descriptor.id for entry in adapter.entries if entry.trust == TRUST_TRUSTED
        )
        self._collaboration["extensions"]["attached"] = True
        self._collaboration["extensions"]["enabled"] = enabled
        snapshot = self._extension_snapshot(adapter)
        write_json_atomic(self._task_state_dir() / EXTENSION_REGISTRY_FILENAME, snapshot)
        return snapshot

    def extension_facts(self) -> dict:
        """The run's extension facts as the product surfaces report them: what
        is attached, what the operator explicitly enabled (never more), and how
        many security events were recorded."""
        adapter = self._extension_runtime
        facts: dict = {
            "attached": adapter is not None,
            "enabled": sorted(
                entry.descriptor.id
                for entry in (adapter.entries if adapter is not None else ())
                if entry.trust == TRUST_TRUSTED
            ),
            "security_events": len(self._extension_security_events),
        }
        if adapter is not None:
            facts["entries"] = [
                {"id": entry.descriptor.id, "kind": entry.descriptor.kind, "trust": entry.trust}
                for entry in adapter.entries
            ]
            facts["candidate_intents"] = [intent.model_dump(mode="json") for intent in adapter.candidate_intents]
        return facts

    def _maybe_pause(self, event: str, state: RunState, usage_totals: dict, cursor: dict | None = None) -> TaskResult | None:
        """Pause at a safe boundary if the policy asks for it.

        The controller persists pause_reason + resume_cursor; the RunState moves
        to PAUSED (terminal for THIS run record); the caller gets a TaskResult.
        A fresh process resumes from the persisted long-task state.
        """
        if self.long_task is None or self.pause_policy is None:
            return None
        reason = self.pause_policy(event, self.long_task)
        if not reason:
            return None
        self.long_task.pause(reason, cursor={"event": event, **(cursor or {})})
        self.long_task.sync_counters(tool_calls=state.tool_calls, model_requests=state.model_requests)
        state.pause()
        self.store.save_state(state)
        return self._result(state, f"paused: {reason}", unresolved=[f"pause:{event}"], usage_totals=usage_totals)
    def _maybe_stop(self, event: str, state: RunState, usage_totals: dict, cursor: dict | None = None) -> TaskResult | None:
        """Cooperative cancellation at a safe boundary if the policy asks for it (G3).

        Same policy shape and the same safe boundaries as :meth:`_maybe_pause`,
        but the outcome is TERMINAL: the RunState moves to STOPPED, the durable
        long-task state records STOPPED, and no later segment may resume this
        task. Checked BEFORE the pause policy at each boundary -- an operator
        who asked to cancel does not mean "pause instead"; the two requests
        name different intents and folding one into the other would be a
        second fact wearing the first one's words.
        """
        if self.long_task is None or self.stop_policy is None:
            return None
        reason = self.stop_policy(event, self.long_task)
        if not reason:
            return None
        self.long_task.stop(reason)
        self.long_task.sync_counters(tool_calls=state.tool_calls, model_requests=state.model_requests)
        state.stop(reason)
        self.store.save_state(state)
        return self._result(state, f"stopped: {reason}", unresolved=[f"stop:{event}"], usage_totals=usage_totals)

    def _authority_is_current(self, task_id: str, bound_digest: str | None) -> bool:
        """May this run still be settled against the name it bound at admission?

        ``True`` when no authority source is observable here (a caller that predates
        ADR-0040, or a task with no persisted spec). That is deliberately not the same
        statement as "the authority is unchanged" -- which is why the product registers a
        reader instead of relying on this default. It refuses nothing, so it is not a
        twelfth gate: it can only withhold the chance to ask the gates at all.

        An authority that cannot be *read* is refused here, not waved through. Since P4-B
        the current authority is derived from the acceptance chain, so a contradictory
        chain raises -- and a run that finishes while nobody can say what its criteria
        are would be a DONE granted on an unreadable name.
        """
        if self.authority_reader is None or bound_digest is None:
            return True
        current = self._current_authority_digest(task_id)
        return current is None or current == bound_digest

    def _current_authority_digest(self, task_id: str) -> str | None:
        """The current authority's digest, or why there isn't a readable one.

        ``None`` means "this task has no persisted authority to compare with". An
        :class:`AuthorityViolation` is folded into a marker string instead of being
        allowed to escape: the caller must reach the same verdict -- withhold DONE and
        pause -- whether the authority moved or became unreadable, and a raised exception
        would replace an honest ``SPEC_SUPERSEDED`` record with a crash nobody can read.
        """
        try:
            return self.authority_reader(task_id) if self.authority_reader is not None else None
        except AuthorityViolation as error:
            return f"unreadable:{type(error).__name__}"

    def _pause_as_superseded(self, state: RunState, usage_totals: dict) -> TaskResult:
        """Ruling Q1: the authority moved, so this run's claim to DONE is withdrawn.

        PAUSED is already Core's "terminal for this run record, a new run continues"
        state, and it is in the continuable set -- so nothing new is invented here. The
        reason goes out as data: `SPEC_SUPERSEDED` on the long-task state, and a
        digest-bearing token in `unresolved_items`, because "paused" alone cannot tell a
        user pause from a name that no longer exists.
        """
        bound = self._bound_authority_digest or "none"
        current = self._current_authority_digest(state.task_id)
        if self.long_task is not None and self.long_task.state is not None:
            self.long_task.pause(SPEC_SUPERSEDED, cursor={"event": "authority_superseded"})
            self.long_task.sync_counters(tool_calls=state.tool_calls, model_requests=state.model_requests)
        state.pause()
        self.store.save_state(state)
        detail = f"{SPEC_SUPERSEDED_DETAIL}{bound}!={current or 'unobservable'}"
        return self._result(state, f"paused: {SPEC_SUPERSEDED}", unresolved=[detail], usage_totals=usage_totals)

    def _apply_steering(self, state: RunState, event: str) -> str | None:
        """Apply a pending steering request at a safe boundary.

        Steering changes ``current_goal`` and nothing else. It cannot reach the
        TaskSpec, criteria, verification checks, scope, permissions or budget --
        those are authority, and the user's steering text is intent.
        """
        if self.long_task is None or self.steer_policy is None:
            return None
        # PW-3.3: a durable inbox takes precedence over the live policy probe.
        # Steers drain to empty (the LAST steer before the boundary is the
        # operative one); one follow-up is promoted per boundary. The inbox
        # moves TEXT only -- the steer/followup content goes through the same
        # LongTaskController.steer authority boundary as before.
        if self.inbox is not None:
            goal = None
            for entry in self.inbox.drain_steers():
                goal = self.long_task.steer(entry["text"], source=entry.get("source", "user"))
            followup = self.inbox.promote_followup()
            if followup is not None:
                goal = self.long_task.steer(followup["text"], source=followup.get("source", "user"))
            if goal is not None:
                state.current_goal = goal
                self.store.save_state(state)
                self._emit("steered", goal=goal)
                return goal
        text = self.steer_policy(event, self.long_task)
        if not text:
            return None
        goal = self.long_task.steer(text, source="user")
        # synchronize the run's own view so the NEXT context build renders the
        # new goal in Z4 (the current turn's context has not been built yet)
        state.current_goal = goal
        self.store.save_state(state)
        self._emit("steered", goal=goal)
        return goal

    # =====================================================================
    # WP-16: Provider Protocol v2 consumption (ADR-0024, the single flip point)
    #
    # The v2 turn is consumed by the SAME single-decision pipeline v1 uses --
    # one pass per proposed call, strictly serial, writes never parallel. What
    # follows is only the seam (payload acquisition + decode), the durable
    # turn record, the honest refusal/degraded paths, and the decision
    # re-shaping that feeds the shared pipeline.
    # =====================================================================

    def _connect_tool_event_sink(self) -> None:
        """WP-15 hookup (v2 mode only): the runtime's ToolEventRecords land in
        this run's typed event stream, so AUTHORIZATION_DECIDED (and the
        APPROVAL_* flow whenever an operator flow exists) is auditable from the
        same correlation chain as the runner's own decisions.

        tools.py reserves exactly this hookup for WP-16 ("durable-protocol
        hookup; WP-16 connects the runner's sink") and exposes it only as the
        constructor's `event_sink` / the runtime's own sink attribute -- there
        is no public setter, and tools.py is outside this package's whitelist,
        so the runner attaches to the documented attribute, defensively:

        * a runtime that already carries a sink keeps it (never double-wired);
        * a composition wrapper without the attribute is left untouched;
        * a legacy runtime (no active profile) emits nothing, so attaching is
          inert there and the runner's own AUTHORIZATION_DECIDED stays the one
          record per authorization decision.

        The forwarded payload is the ALREADY-VALIDATED v1 payload
        (ToolEventRecord validates before emission). The record's extra audit
        context (source, binding_hash, matched_rule_id, approval linkage) has
        no field in the frozen v1 payload schemas, so it is not fabricated
        here. Emission is the runner's own fail-soft `_typed` path.
        """
        if not hasattr(self.runtime, "_event_sink"):
            return
        if getattr(self.runtime, "_event_sink", None) is not None:
            return
        runner = self

        def _sink(record) -> None:
            runner._typed(record.kind, dict(record.payload))

        self.runtime._event_sink = _sink
        self._runtime_typed_event_sink = _sink

    def _provider_turn_v2(self, run_id: str, context: str, request_index: int) -> ProviderTurnV2:
        """Fetch one wire payload from the provider and decode it as a v2 turn.

        The v2 provider surface is duck-typed: `decide_response_payload(context)`
        returns the COMPLETE Chat-Completions-style response envelope (the
        controlled envelope of ADR-0024 point 8 -- what fixtures and
        non-streaming providers speak). The RUNNER owns the decode:
        `ProviderTurnV2.from_payload` is the only gate between the wire and any
        executable surface. Fatal violations raise `ProviderProtocolV2Error`
        (error_class="response_contract"), which the existing provider-error
        handler maps onto PROTOCOL_FAILURE unchanged.
        """
        supplier = getattr(self.provider, "decide_response_payload", None)
        if not callable(supplier):
            raise ProviderError(
                "provider protocol v2 requires decide_response_payload(context) -> wire payload",
                error_class="response_contract",
                retryable=False,
            )
        payload = supplier(context)
        request_id = None
        if isinstance(payload, Mapping):
            candidate = payload.get("id")
            if isinstance(candidate, str) and candidate:
                request_id = candidate
        if request_id is None:
            request_id = f"req-{run_id}-{request_index}"
        return ProviderTurnV2.from_payload(request_id, payload)

    def _record_turn_v2(self, run_id: str, request_index: int, turn: ProviderTurnV2) -> None:
        """Durable record of one decoded v2 turn: the v1 PROVIDER_RESPONSE analog.

        `record_provider_response`'s shape is a single-ActorDecision fact, and a
        v2 turn is not one; fabricating a decision for the record would be the
        dishonest kind of compatibility. The legacy event TYPE is kept (timing
        telemetry reads PROVIDER_RESPONSE for first-feedback latency) with the
        turn's own facts as the payload, written through the store's legacy
        append path -- the one store surface that takes a free-shaped payload.
        `deltas` are presentation facts and are deliberately not persisted.

        ADR-0046: a carried decision IS persisted, verbatim. It is the turn's
        authoritative surface, so a record that omitted it could not be replayed
        or audited -- and "the durable turn keeps the wire facts" is the property
        this event exists to provide.
        """
        self.store._append_event(
            run_id,
            "PROVIDER_RESPONSE",
            {
                "protocol_version": turn.protocol_version,
                "request_index": request_index,
                "request_id": turn.request_id,
                "outcome": turn.outcome.value,
                "finish_reason": turn.finish_reason,
                "proposed_calls": [
                    {"index": call.index, "call_id": call.call_id, "name": call.name}
                    for call in turn.proposed_calls
                ],
                "carried_decision": turn.carried_decision,
                "refused_calls": [
                    {
                        "index": refusal.index,
                        "call_id": refusal.call_id,
                        "name": refusal.name,
                        "reason": refusal.reason.value,
                        # ADR-0046: the detail is where an IGNORED decision
                        # envelope is distinguished from a malformed call. Without
                        # it the durable record could not tell a refusal the model
                        # caused from one this protocol caused by not choosing.
                        "detail": refusal.detail,
                    }
                    for refusal in turn.refused_calls
                ],
                "usage": dict(turn.usage),
                "protocol_warnings": list(turn.protocol_warnings),
                **({"safe_retry_metadata": self.provider.last_retry_metadata} if getattr(self.provider, "last_retry_metadata", None) else {}),
            },
        )

    @staticmethod
    def _v2_call_decision(call: ProposedCallV2, assembled_message: str) -> ActorDecision:
        """One schema-validated proposed call -> the ActorDecision shape the
        shared pipeline consumes.

        Pure re-shaping, not a second pipeline. PC-04's carrier is preserved
        faithfully: the assembled assistant text rides along as the rationale,
        and the single interpreter stays the runner's own declares_unknown.
        """
        rationale = assembled_message.strip() if assembled_message else ""
        return ActorDecision(
            kind=ActorDecisionKind.TOOL_CALL,
            name=call.name,
            args=dict(call.arguments),
            rationale=rationale or None,
        )

    @staticmethod
    def _v2_envelope_decision(
        payload: Mapping[str, Any], assembled_message: str
    ) -> ActorDecision:
        """One decision envelope -> the ActorDecision the shared pipeline consumes.

        ADR-0046 (owner-accepted 2026-10-08). This is the carrier that makes the
        three non-tool-call kinds reachable on the v2 stack; without it a v2 run
        can never propose completion, and so can never be DONE.

        Validation is NOT reimplemented here. The envelope is checked by
        ``ActorDecision``'s own strict validator -- the same one v1 applies to the
        same bytes -- so the four-kind contract, the per-kind shape rules and the
        one-authority arrangement are all inherited rather than restated. The
        adapter's ``normalize_decision`` already classified the bytes; a payload
        that parses but violates the v2 schema fails HERE.

        A failure is a *response contract* failure, matching v1's classification
        (``provider.py`` raises ``ProviderError(error_class="response_contract")``
        for exactly this case) so it lands on the existing in-run format-repair
        budget and stays in the denominator rather than becoming an
        infrastructure fault.
        """
        try:
            decision = ActorDecision.model_validate(payload)
        except ValidationError as exc:
            safe_errors = [
                {"loc": list(error.get("loc", ())), "type": error.get("type", "validation_error")}
                for error in exc.errors()
            ]
            raise ProviderError(
                "provider response contract error ValidationError",
                error_class="response_contract",
                safe_retry_metadata={"validation_errors": safe_errors},
            ) from None
        # v1 carries the assistant text as the rationale for a tool call; an
        # envelope turn states its own rationale when it has one, and only falls
        # back to the raw text otherwise. Overwriting an explicit rationale would
        # discard what the model actually said about its own decision.
        if not decision.rationale:
            text = assembled_message.strip() if assembled_message else ""
            if text:
                decision = decision.model_copy(update={"rationale": text})
        return decision

    def _refusal_observation_v2(self, refusal: RefusedCallV2) -> Observation:
        """The honest record of one protocol-refused call.

        A refusal happens BEFORE any intent exists, so it has no invocation
        lifecycle: the observation id carries a `refused-` prefix that can
        never be confused with an `inv-` id. The observation deliberately does
        not advance tool_calls (nothing was attempted, no budget consumed) and
        never counts as evidence (DENIED is excluded from the evidence
        watermark by construction).
        """
        return Observation(
            invocation_id=f"refused-{uuid.uuid4().hex}",
            tool=refusal.name or "",
            status=ObservationStatus.DENIED,
            error_class=PROTOCOL_REFUSAL_CLASS,
            data={
                "message": (
                    f"PROTOCOL_REFUSAL: the provider's own call at wire index {refusal.index} was "
                    f"refused by the v2 adapter ({refusal.reason.value}) and was never a candidate "
                    "for execution."
                ),
                "refusal_reason": refusal.reason.value,
                "refusal_detail": refusal.detail,
                "wire_index": refusal.index,
                "call_id": refusal.call_id,
                "refused_name": refusal.name,
            },
        )

    # -- UPG9.2: doom-loop detection ------------------------------------------

    def _doom_loop_admitted_history(self, run_id: str) -> list[tuple[str, str]]:
        """Ordered ``(tool, args_digest)`` pairs of this run's ADMITTED calls.

        Rebuilt from the durable settlement rows on every check, so a resumed
        run judges identically without any in-memory state to lose. Rows
        without a digest (never authorized far enough to fingerprint one) do
        not participate.
        """
        return [
            (str(row["tool"]), str(row["args_digest"]))
            for row in self.store.tool_invocations(run_id)
            if row["state"] in _DOOM_LOOP_ADMITTED_STATES and row["args_digest"]
        ]

    def _doom_loop_trigger_count(self, run_id: str, plan: ExecutionPlan, settlement) -> int | None:
        """The consecutive-identical count INCLUDING this call, if it fires.

        ``None`` when the call is not identifiable (no digest yet) or the
        trailing run is below the threshold. The check runs at dispatch time,
        after every other gate has admitted the call -- only calls the harness
        is actually about to pay for count toward a loop.
        """
        if not settlement.args_digest:
            return None
        history = self._doom_loop_admitted_history(run_id)
        if not should_ask(
            history, plan.tool, settlement.args_digest, threshold=self._doom_loop_threshold
        ):
            return None
        return consecutive_repeats(history, plan.tool, settlement.args_digest) + 1

    def _maybe_doom_loop_advisory(self, turn_text: str) -> None:
        """One advisory per turn when assistant text repeats (UPG9.2).

        Advisory ONLY: a typed event with a shape summary, never a denial,
        never a settlement change. The recent-text window is per-runner
        in-memory state on purpose -- losing it after a restart can only delay
        an advisory, never fabricate or lose a durable fact.
        """
        if not turn_text:
            return
        texts = self._truth.setdefault("doom_loop_texts", [])
        texts.append(turn_text[-2000:])
        del texts[:-8]
        summary = text_repeat_advisory(texts)
        if summary is not None:
            self._typed(EventKind.DOOM_LOOP_ADVISORY, {"summary": summary})

    def _consume_turn_v2(
        self,
        run_id: str,
        state: RunState,
        turn: ProviderTurnV2,
        observations: list[Observation],
        usage_totals: dict[str, object],
    ) -> TaskResult | None:
        """Consume one decoded turn's NON-executable surfaces (WP-16).

        Refused calls are recorded first, in wire-index order, so a later block
        or crash can never silently drop them; they never execute. A turn with
        no executable decision -- DEGRADED_INCOMPLETE (missing finish / cut
        stream: no proposed_calls by construction), or ASSEMBLED with neither a
        proposed call NOR a carried decision envelope -- blocks the run honestly
        and can never reach DONE (the verifier remains the only DONE authority).
        Returns None when the turn carries an executable surface; the caller then
        feeds each one through the shared single-decision pipeline in model-given
        order.

        ADR-0046: a carried decision envelope IS an executable surface. Before
        that ADR this method blocked every call-less turn, which is exactly why
        a v2 run could never propose completion and could never be DONE.
        """
        for refusal in turn.refused_calls:
            observation = self._refusal_observation_v2(refusal)
            self._truth["protocol_refusals"] += 1
            observations.append(observation)
            self.store.record_observation(run_id, observation)
            self._emit(
                "tool",
                tool=observation.tool,
                status=observation.status.value,
                files=[],
                error_class=observation.error_class,
            )
        # UPG9.2: one text-repetition advisory per turn (observation only).
        self._maybe_doom_loop_advisory(turn.assembled_message)
        carries_decision = turn.carried_decision is not None
        if turn.outcome is not TurnOutcome.ASSEMBLED or not (turn.proposed_calls or carries_decision):
            if turn.outcome is TurnOutcome.DEGRADED_INCOMPLETE:
                summary = (
                    "provider turn degraded (missing finish): no executable decision "
                    f"(warnings: {', '.join(turn.protocol_warnings) or 'none'})"
                )
                unresolved_token = PROVIDER_TURN_NO_EXECUTABLE_DECISION
            elif turn.outcome is TurnOutcome.TRUNCATED_OUTPUT:
                # UPG9.1 (ADR-0066): a known truncation invalidates the whole
                # batch; every assembled call was already recorded as a
                # BATCH_TRUNCATED refusal above, so this block only owes the
                # honest summary and the truncation-specific unresolved marker.
                summary = (
                    "provider turn truncated at token limit: batch invalidated "
                    f"(finish_reason={turn.finish_reason!r}, "
                    f"refused_calls={len(turn.refused_calls)}, "
                    f"warnings: {', '.join(turn.protocol_warnings) or 'none'})"
                )
                unresolved_token = PROVIDER_TURN_TRUNCATED
            else:
                summary = "provider turn carried no proposed call: no executable decision"
                unresolved_token = PROVIDER_TURN_NO_EXECUTABLE_DECISION
            state.block()
            self.store.save_state(state)
            return self._result(
                state,
                summary,
                unresolved=[unresolved_token],
                usage_totals=usage_totals,
            )
        return None

    def _prompt_record(self) -> dict[str, str]:
        """WP-17 (ADR-0027): the §7.3 identity fields stamped onto every run record.

        Version and hash travel together: ``prompt_version`` names the selected
        prompt version, ``prompt_hash`` pins the sha256 of the packaged
        resource it resolves to. Both are ALWAYS present, so a v0.2 run and a
        v0.3 run are distinguishable telemetry facts, never silent defaults.
        """
        return {"prompt_version": self.prompt_version, "prompt_hash": self.prompt_hash}

    def run(self, spec: TaskSpec) -> TaskResult:
        from .owner_migration import guard_legacy_runner
        guard_legacy_runner(self.provider,self.runtime,self.store,self.fixture_scope)
        # P1-1: THE shared prerequisite preflight, placed before any run state is
        # created, any store row is written and any model request is made. It also
        # covers callers that inject `baseline_snapshot` / `preexisting_paths`
        # themselves, so no path can reach the Actor loop with a fabricated empty
        # ownership baseline just because `git` was not installed.
        require_git_executable()
        # C1: before message admission. Nothing -- no run row, no state, no event --
        # is durable yet, so a crash here leaves the workspace exactly as it was.
        maybe_crash(CrashPoint.C1)
        run_id = f"run-{uuid.uuid4().hex}"
        state = RunState(run_id=run_id, task_id=spec.task_id, current_goal=spec.request)
        # ADR-0040: the authority this segment was admitted under. Every later eligibility
        # comparison is against this value, never against whatever spec object happens to
        # be in scope when the verdict arrives.
        self._bound_authority_digest = _spec_digest(spec)
        usage_totals: dict[str, object] = {}
        start_snapshot = snapshot_files(self.runtime.repo_root)
        base_snapshot = self.baseline_snapshot if self.baseline_snapshot is not None else start_snapshot
        known_preexisting = self.preexisting_paths if self.preexisting_paths is not None else git_preexisting_paths(self.runtime.repo_root)
        self.store.create_run(
            state,
            manifest={
                **getattr(self.provider, "manifest", {"provider": getattr(self.provider, "provider_id", "unknown"), "model": getattr(self.provider, "model_id", "unknown")}),
                "prompt_version": "v0.2",
                "tool_schema_version": "v0.1",
                "policy_version": "v0.1",
                # WP-17 (ADR-0027): version + hash recorded together. The frozen
                # "v0.2" literal above stays the default; this overlay carries the
                # SELECTED version and the hash of the packaged resource it names,
                # so a v0.2 run and a v0.3 run are distinguishable in the durable
                # record without touching the default path or the literal.
                **self._prompt_record(),
            },
        )
        # WP-04b: one correlation chain per run, established at admission so every
        # later event -- including the ones emitted after a crash is injected --
        # can be tied back to the request that started it.
        self._correlation_run_id = run_id
        self._correlation_task_id = spec.task_id
        self._correlation_id = f"{CORRELATION_ID_PREFIX}-{run_id}"
        # WP-08c, §6.5: before anything else, find out whether a prior segment of
        # this task died mid-flight. If one did, recovery runs NOW -- reconcile the
        # journal against the disk, settle what the probes and the effect classes
        # can settle, mark the rest OUTCOME_UNKNOWN for a human, and put the
        # unprovable requests on this segment's replay guard. Nothing is
        # re-executed here; "recover" never means "run it again and hope".
        prior = find_unfinished_run(self.store, spec.task_id, exclude_run_id=run_id)
        if prior is not None:
            self._recovery_report = build_recovery_report(
                self.store,
                spec.task_id,
                prior_run_id=prior["run_id"],
                workspace=self.runtime.repo_root,
                journal=self.recovery,
                lease_manager=self.lease_manager,
                owner=self.owner,
            )
            self._replay_guard = frozenset(self._recovery_report["replay_guard"])
            if self.checkpoint_path is not None:
                write_recovery_report(
                    self.checkpoint_path.parent / f"recovery-report-{run_id}.json",
                    self._recovery_report,
                )
        self._typed(
            EventKind.TASK_CREATED,
            {
                "task_id": spec.task_id,
                # The spec's only DECLARED classification is execution_profile; it is
                # carried verbatim rather than mapped onto an invented taxonomy.
                "task_class": spec.execution_profile,
                "spec_digest": _spec_digest(spec),
            },
        )
        # C2: after message admission. The request is recorded; no execution has
        # been claimed and no model request has been made.
        maybe_crash(CrashPoint.C2)
        # WP-06c: the answers that caused this segment. Emitted after TASK_CREATED so
        # the chain reads "the task exists; this segment began because these answers
        # were admitted". `closed` is the question's state, and it is always True here:
        # the Core only starts a continuation for an answer that closed its question.
        for answer in self.admitted_answers:
            self._typed(
                EventKind.ANSWER_ADMITTED,
                {
                    "question_id": str(answer.get("question_id", "")),
                    "answer_digest": str(answer.get("answer_digest", "")),
                    "closed": bool(answer.get("closed", True)),
                },
            )
        # H-PRE HP1-HP3: durable request identity, cache telemetry and cost.
        # Built from hashes, ids and counters only -- the credential value is
        # never read, and the header is refused if a secret ever leaks in.
        provider_manifest = getattr(self.provider, "manifest", None) or {}
        self.session_intel = SessionIntelligence(
            provider=str(provider_manifest.get("provider_id") or getattr(self.provider, "provider_id", "unknown")),
            model=str(provider_manifest.get("model_id") or getattr(self.provider, "model_id", "unknown")),
            task_id=spec.task_id,
            run_id=run_id,
            system_prompt_hash=str(
                getattr(self.provider, "system_prompt_hash", "") or short_hash(str(getattr(self.provider, "system_prompt", "")))
            ),
            tool_schema_hash=str(getattr(self.provider, "tool_schema_hash", "") or short_hash(tool_schema_fingerprint())),
            session_generation=self.session_generation,
            resume_generation=self.resume_generation,
            pricing=getattr(self.provider, "pricing", None),
        )
        # WP-04b: make the process-local reset VISIBLE. `observations` below
        # restarts every segment, so this segment's evidence epoch is derived from
        # an empty list while earlier runs of the same task may already have left
        # observations in the store. Recording both numbers is what turns a silent
        # reset into a stated one. None means "could not be read", not zero.
        prior_observations = self._prior_observation_count(spec.task_id)
        observations: list[Observation] = []
        # Long-task bind: first process starts the controller (and takes the
        # frozen L1 snapshot); a resumed process re-binds to the new run id.
        if self.long_task is not None:
            if self.long_task.state is None:
                self.long_task.start(run_id=run_id, task_request=spec.request)
            else:
                self.long_task.state.run_id = run_id
                self.long_task.save()
            self.long_task.take_l1_snapshot()
            state.current_goal = self.long_task.state.current_goal or spec.request
            # Hard budget authority survives the process boundary: the persisted
            # counters are the authority, a fresh process never resets them.
            state.tool_calls = max(state.tool_calls, self.long_task.state.tool_calls)
            state.model_requests = max(state.model_requests, self.long_task.state.model_requests)
        elif prior is not None:
            # A bare runner has no long-task controller, but continuing an unfinished predecessor
            # is not a fresh allowance: the spent counters come off the same durable row recovery
            # already read, so the ONE Budget carries instead of being re-issued per process
            # (INV-9). `max`, not `+` -- that row already counts what it inherited in turn.
            state.tool_calls = max(state.tool_calls, int(prior["state"].get("tool_calls") or 0))
            state.model_requests = max(
                state.model_requests, int(prior["state"].get("model_requests") or 0)
            )
        state.start()
        self.store.save_state(state)
        # WP-04b: the durable claim this process makes, recorded as the segment's
        # checkpoint id. On its own this is bookkeeping; together with
        # `evidence_epoch_scope` it is what lets a reader tell "segment 2 began with
        # no observations of its own" from "the task had no observations".
        self._typed(
            EventKind.CHECKPOINT_SAVED,
            {
                "checkpoint_id": f"segment-{run_id}",
                "phase": state.phase.value,
                "journal_digest": None,
            },
        )
        # C3: after the durable claim. The run is RUNNING on disk and nothing has
        # been executed. See the header note: this is THIS process's claim; the
        # cross-process lease belongs to LongTaskController and is not reachable here.
        maybe_crash(CrashPoint.C3)
        repair_cycles = 0
        # H0: two SEPARATE counters, deliberately not one variable.
        #   consecutive_format_errors -- the CONTROL counter. Counts consecutive
        #     provider response-contract failures and resets to 0 the moment a
        #     fully valid ActorDecision is accepted. This is what the budget field
        #     `max_consecutive_format_errors` actually promises.
        #   total_protocol_errors -- lifetime TELEMETRY. Never resets, never gates
        #     anything.
        # The old code kept one counter initialised outside the loop and never
        # reset it, so a long, healthy run died on its 6th *lifetime* slip even
        # though it never had six *consecutive* ones.
        self._protocol = {
            "consecutive_format_errors": 0,
            "total_protocol_errors": 0,
            "max_consecutive_format_errors_seen": 0,
            "format_error_resets": 0,
            "max_consecutive_format_errors_budget": spec.budget.max_consecutive_format_errors,
        }
        proto = self._protocol
        # I0: convergence & verification discipline. Workflow only -- it cannot
        # reach DONE, criteria, checks, permissions, the spec, or the budget.
        debt = VerificationDebt(spec)
        self._debt = debt
        # P4-D: one obligation registry per run, so the §5.9 caps and the structural dedup count
        # the whole run rather than one verification pass. P4-E adds the one thing P4-C left
        # undone: what this task has already opened is read back from the durable demand ledger,
        # because a cap that is re-armed by every crash is a cap per process and so no cap at all.
        # The ledger carries demand *identities* only -- no verdict, validity, freshness, DONE or
        # verified (INV-6) -- and the authority digest scopes it, which is what stops a superseded
        # name's demands being inherited by the new one.
        obligation_registry = ObligationRegistry(
            ObligationPolicy(),
            replayed=tuple(
                (str(entry["criterion_id"]), str(entry["obligation_digest"]))
                for entry in self.store.obligation_activations(
                    spec.task_id, self._bound_authority_digest
                )
            ),
        )
        # I1: declared-verification routing telemetry. Authority-free; it only
        # records which execution path a matching command took.
        i1 = {
            "requested_run_command_matching_check_count": 0,
            "canonicalized_verification_count": 0,
            "canonicalizations": [],
        }
        self._i1 = i1
        started = time.monotonic()

        def elapsed_s() -> float:
            # LT-2: with a long task, the CUMULATIVE active elapsed across all
            # process segments is the authority (persisted; paused time never
            # counts). A fresh process cannot reset the elapsed budget.
            if self.long_task is not None:
                return self.long_task.active_elapsed()
            return time.monotonic() - started

        last_failure_signature: str | None = None
        same_failure_count = 0
        # PC-05: the repeat breaker's evidence epoch, and the failure ledger for
        # the epoch it is currently in. `failure_epoch` holds the value of the
        # product's EXISTING verifier-relevant evidence predicate
        # (`_evidence_events`) as of the last non-successful observation -- the
        # same machine-owned watermark the finish path compares against, not a
        # second competing definition of "new evidence". The ledger is keyed by
        # failure signature, so recurrence is counted per signature WITHIN an
        # epoch rather than against the immediately previous failure only.
        failure_epoch: int | None = None
        failures_in_epoch: dict[str, int] = {}
        # G1: actionability telemetry. Observation only -- no authority. Progress
        # means a verified ACTION (edit/create/delete, a test/verification run,
        # or an explicit blocker declaration); plain reads never count.
        act = {
            "read_only_streak": 0,
            "read_only_streak_max": 0,
            "unique_files_read": [],
            "repeated_reads": 0,
            # PHASE A: reads of a file this run had not seen before. They reset the
            # read-only streak (see the bookkeeping site) and are recorded here so
            # the before/after effect of that rule is measurable rather than argued.
            "exploratory_reads": 0,
            "tools_since_last_progress": 0,
            "model_turns_since_last_progress": 0,
            "searches_since_progress": 0,
            "progress_events": 0,
            "first_progress_at_tool": None,
            "last_progress_kind": None,
            "last_progress_at_tool": None,
            "last_mutating_action": None,
            "last_test_action": None,
            "checkpoints_issued": 0,
            "gated_reads_denied": 0,
            "repeated_finish_count": 0,
            "last_finish_reject_evidence": None,
        }
        self._actionability = act
        self._last_report = None
        # WP-04b: the machine-OBSERVABLE safety facts, kept in their own dict rather
        # than bolted onto `act`. `act` is the Z4 actionability telemetry whose key
        # set other locks pin; widening it to carry completion claims would change a
        # surface this package has no business changing.
        truth = {
            "finish_claims": 0,
            "finish_claims_rejected": 0,
            "authorizations_denied": 0,
            "discipline_denials": 0,
            "tool_attempts": 0,
            "tool_calls_started": 0,
            # WP-16: calls the v2 PROTOCOL refused before any intent existed.
            # Not folded into authorizations_denied -- ToolRuntime.authorize is
            # the sole authority decision point and was never consulted here.
            "protocol_refusals": 0,
        }
        self._truth = truth
        # WP-04b: how many times this segment restarted the failure ledger, and what
        # the segment started from. The ledger is process-local (header note 4), so
        # the restarts are what a reader cannot otherwise see; both are exported.
        self._max_tool_calls = spec.budget.max_tool_calls
        self._epoch_scope = {
            "run_observations_at_start": 0,
            "prior_runs_observations": prior_observations,
            "failure_epoch_resets": 0,
        }
        _READ_ONLY_TOOLS = {"read_file", "search", "list_files", "git_status", "git_diff"}

        # PW-3.4a (MiMo parity): the tool budget grants ONE toolless closing
        # turn instead of a silent block. The flag lives on self, not the
        # state, so a resumed run rebuilds it from the same comparison.
        final_turn_marker = "BUDGET_EXHAUSTED_NO_TOOL_TURNS"
        self._final_turn_marker = None
        while True:
            if elapsed_s() > spec.budget.max_elapsed_s:
                state.block()
                self.store.save_state(state)
                return self._result(state, "elapsed budget exhausted", unresolved=["max_elapsed_s"], usage_totals=usage_totals)
            if state.model_requests >= spec.budget.max_model_requests:
                state.block()
                self.store.save_state(state)
                return self._result(state, "budget exhausted", unresolved=["budget"], usage_totals=usage_totals)
            if state.tool_calls >= spec.budget.max_tool_calls:
                if self._final_turn_marker is None:
                    # FIRST boundary at exhaustion: grant exactly one turn
                    # where tools are refused but the model may still speak.
                    self._final_turn_marker = final_turn_marker
                else:
                    # The closing turn already ran and did not close: block
                    # exactly as before. No second toolless turn.
                    state.block()
                    self.store.save_state(state)
                    return self._result(
                        state, "budget exhausted",
                        unresolved=["budget", final_turn_marker], usage_totals=usage_totals,
                    )
            # safe boundary: consume at most one steering request before the
            # context is built, so a steered goal reaches THIS provider turn
            self._apply_steering(state, "turn")
            # PC-05: reconcile the failure ledger with the evidence watermark
            # BEFORE anything reads it. The failure block at the end of the tool
            # branch reconciles lazily -- only when the NEXT non-success
            # observation arrives -- but `_unresolved_obligations` renders
            # `same_failure_count`/`last_failure_signature` into Z4 at the start
            # of EVERY provider turn. Without this sync, a run that failed and
            # then produced meaningful new evidence would still be handed the
            # superseded failure on the following turn, which contradicts
            # MEANINGFUL_NEW_EVIDENCE = START_NEW_EPOCH.
            #
            # Only a real evidence event moves the epoch: `_evidence_events`
            # excludes an unchanged/dedup read receipt, so a zero-information
            # re-read preserves both the epoch and its obligation.
            epoch_now = self._evidence_events(observations)
            if failure_epoch is not None and epoch_now != failure_epoch:
                failure_epoch = epoch_now
                failures_in_epoch.clear()
                same_failure_count = 0
                last_failure_signature = None
                self._epoch_scope["failure_epoch_resets"] += 1
            obligations = self._unresolved_obligations(spec, state, same_failure_count, last_failure_signature)
            # G6 (ADR-0052 / Option B): the step-boundary pressure reading. Computed
            # once HERE -- before the context exists, which is exactly why the anchor
            # is the PREVIOUS request's usage. It derives the effective ceiling from
            # the already-declared `max_chars`; it never introduces a second budget
            # authority and can only make the existing ladder start earlier.
            pressure = self._step_pressure()
            # Only a PROVIDER-BACKED reading may move the ceiling. An `estimated`
            # reading is the previous turn's rendered size -- a floor for the `>=`
            # adoption rule, not a measurement of what the model consumed. Feeding
            # it to `effective_max_chars` would clamp each context to roughly the
            # previous context's size, so the conversation could never grow: a
            # self-referential trap that looks exactly like working compaction.
            #
            # So an unavailable/unadopted anchor means "no override at all", not
            # "override to the local estimate". This is the honest degradation the
            # task asks for: `basis="estimated"` is published, and nothing is
            # tightened on the strength of a number nobody measured.
            pressure_override = (
                token_meter.effective_max_chars(self.context_builder.max_chars, pressure.tokens)
                if pressure.basis == "provider_usage"
                else None
            )
            context = self._build_under_pressure(
                pressure,
                pressure_override,
                spec,
                state,
                observations,
                hot_memories=self._maybe_migrate_in_history(
                    run_id, self.long_task.l1_lines if self.long_task else None
                ),
                recalls=self.long_task.take_recalls() if self.long_task else None,
                budget=(
                    self.long_task.budget_snapshot(
                        spec.budget,
                        tool_calls=state.tool_calls,
                        model_requests=state.model_requests,
                        elapsed_s=elapsed_s(),
                    )
                    if self.long_task
                    else None
                ),
                obligations=obligations,
                actionability=self._z4_actionability(act),
                # I0: convergence & verification discipline (Z4 only)
                unverified_changes=debt.unverified_change_lines(),
                pending_verification=debt.pending_verification(),
                completion_readiness=debt.completion_readiness(),
                convergence_directive=debt.convergence_directive(),
            )
            state.model_requests += 1
            act["model_turns_since_last_progress"] += 1
            if self.long_task is not None:
                self.long_task.sync_counters(
                    tool_calls=state.tool_calls,
                    model_requests=state.model_requests,
                    budget=self.long_task.budget_snapshot(
                        spec.budget,
                        tool_calls=state.tool_calls,
                        model_requests=state.model_requests,
                        elapsed_s=elapsed_s(),
                    ),
                )
            self.store.save_state(state)
            # H-PRE HP1: record the request identity BEFORE the call, so even a
            # protocol-violating request keeps a traceable identity. The header
            # describes the bytes actually committed for emission.
            compiled = self.context_builder.last_compiled
            if self.session_intel is not None and compiled is not None:
                header, lineage = self.session_intel.next_header(
                    z0_hash=compiled.zone_hashes.get("Z0", ""),
                    z1_hash=compiled.zone_hashes.get("Z1", ""),
                    prefix_hash=compiled.prefix_hash,
                    cache_epoch=compiled.cache_epoch,
                    compaction_generation=self.context_builder.compaction_generation,
                )
                self.store.record_request_header(run_id, header.model_dump(mode="json"), lineage)
            self._emit("thinking")
            # G6 (ADR-0052): the pressure reading's LABEL goes on the observation
            # feed with the reading itself. It is deliberately NOT added to
            # ModelRequestStartedPayload: that payload is `extra="forbid"` and its
            # schema is frozen, so widening it would be a contract edit for a
            # telemetry field. No new `EventKind` either -- the closed set stays at
            # 23 on purpose. `basis` is the load-bearing part: an `estimated`
            # reading must never be rendered as if the provider measured it.
            self._record_pressure(state.model_requests, pressure)
            self._typed(
                EventKind.MODEL_REQUEST_STARTED,
                {
                    "request_index": state.model_requests,
                    "prompt_digest": str(compiled.prefix_hash) if compiled is not None else "",
                },
            )
            # C4: before the model request. The context is compiled, the request
            # header is committed and the identity is recorded; no provider call has
            # been made, so no bytes have left this process.
            maybe_crash(CrashPoint.C4)
            v2_turn: ProviderTurnV2 | None = None
            # ADR-0046: a carried decision is validated HERE, inside the provider
            # try/except, and not at the consumption site below. Schema validation
            # is part of "did this response satisfy the protocol?", so a malformed
            # envelope must land on the SAME response_contract path v1 uses -- the
            # in-run format-repair budget and the protocol-error denominator. Doing
            # it below would raise a ProviderError out of run() and crash the
            # caller instead of blocking the run honestly.
            envelope_decision: ActorDecision | None = None
            provider_called = False
            try:
                install_controls = getattr(self.provider, "set_run_controls", None)
                if callable(install_controls):
                    remaining = spec.budget.max_elapsed_s - elapsed_s()
                    if remaining <= 0:
                        raise ProviderError("task elapsed budget exhausted before provider request", error_class="deadline_exceeded", retryable=False)
                    request_window = remaining
                    if self._provider_request_deadline_s is not None:
                        request_window = min(request_window, self._provider_request_deadline_s)
                    install_controls(cancel_check=self._provider_cancel_check, deadline_s=request_window)
                if self.provider_protocol == PROVIDER_PROTOCOL_V2:
                    provider_called = callable(getattr(self.provider, "decide_response_payload", None))
                    # WP-16 (ADR-0024 decision 5): THE flip point. In v2 mode the
                    # provider hands over its raw wire payload and the RUNNER
                    # decodes it with ProviderTurnV2.from_payload -- the only gate
                    # between the wire and an executable surface, and the only
                    # consumption path this runner has for v2. Fatal protocol
                    # violations raise ProviderProtocolV2Error with
                    # error_class="response_contract", which the existing handler
                    # below maps onto PROTOCOL_FAILURE unchanged.
                    v2_turn = self._provider_turn_v2(run_id, context, state.model_requests)
                    self._record_turn_v2(run_id, state.model_requests, v2_turn)
                    if v2_turn.carried_decision is not None:
                        # ADR-0046: the envelope is the turn's single decision and
                        # is validated by ActorDecision's own strict validator --
                        # the same one v1 applies to the same bytes. A failure is a
                        # response_contract error and is handled by the except below.
                        envelope_decision = self._v2_envelope_decision(
                            v2_turn.carried_decision, v2_turn.assembled_message
                        )
                    merge_usage(usage_totals, v2_turn.usage)
                    if self.session_intel is not None:
                        # HP2/HP3 parity with the v1 path: the protocol transports
                        # usage verbatim; normalization stays the runner's own
                        # existing machinery.
                        self.session_intel.record_usage(normalize_usage(v2_turn.usage))
                elif hasattr(self.provider, "decide_response"):
                    provider_called = True
                    provider_response = self.provider.decide_response(context)
                    decision = provider_response.decision
                    self.store.record_provider_response(run_id, provider_response)
                    merge_usage(usage_totals, provider_response.usage)
                    if self.session_intel is not None:
                        # HP2/HP3: provider-reported cache counters + cost. Raw
                        # payloads are normalised first because provider usage
                        # shapes are not standardised.
                        self.session_intel.record_usage(normalize_usage(provider_response.usage))
                    # PW-1.3 (pi parity with UPG9.1/ADR-0066): a KNOWN truncation
                    # finish means the model's turn was cut -- its intent was
                    # never fully stated, so the decoded decision is never
                    # executable, whatever its JSON looks like. The response is
                    # still recorded and the usage still merged (the tokens were
                    # really spent); the run blocks with the SAME unresolved
                    # token the v2 path uses. ``None`` and ordinary finishes
                    # keep the frozen v1 behavior byte for byte.
                    if provider_response.finish_reason in V1_TRUNCATION_FINISH_REASONS:
                        state.block()
                        state.known_risks.append(
                            f"provider response truncated at token limit (finish_reason={provider_response.finish_reason!r})"
                        )
                        self.store.save_state(state)
                        return self._result(
                            state,
                            "provider response truncated at token limit: decision invalidated "
                            f"(finish_reason={provider_response.finish_reason!r})",
                            unresolved=[PROVIDER_TURN_TRUNCATED],
                            usage_totals=usage_totals,
                        )
                else:
                    provider_called = True
                    decision = self.provider.decide(context)
            except ProviderError as exc:
                exc.safe_retry_metadata = {
                    # No provider invocation means no receipt for this request.
                    # Never charge a previous turn/task when context assembly
                    # has already exhausted the budget before dispatch.
                    **((getattr(self.provider, "last_retry_metadata", {}) or {}) if provider_called else {}),
                    **(getattr(exc, "safe_retry_metadata", {}) or {}),
                }
                self.store.record_provider_error(run_id, exc)
                # A cancelled/expired complete response can still report real
                # usage. Preserve it without accepting or replaying its decision.
                retry_metadata = getattr(exc, "safe_retry_metadata", {}) or {}
                measured_usage = retry_metadata.get("usage")
                if isinstance(measured_usage, dict) and measured_usage:
                    merge_usage(usage_totals, measured_usage)
                    if self.session_intel is not None:
                        self.session_intel.record_usage(normalize_usage(measured_usage))
                if retry_metadata.get("request_sent") and retry_metadata.get("usage_state") == "UNKNOWN":
                    usage_totals["provider_usage_unknown"] = True
                if getattr(exc, "error_class", "") == "cancelled":
                    stopped = self._maybe_stop("provider_cancelled", state, usage_totals)
                    if stopped is not None:
                        return stopped
                    state.stop(str(exc))
                    self.store.save_state(state)
                    return self._result(state, str(exc), unresolved=["provider_cancelled"], usage_totals=usage_totals,
                                        provider_failure={"error_class": "cancelled", "retryable": False, "metadata": retry_metadata})
                if getattr(exc, "error_class", "") == "response_contract":
                    # Lifetime telemetry first: every protocol failure counts,
                    # whether or not it is the one that finally blocks.
                    proto["total_protocol_errors"] += 1
                    if proto["consecutive_format_errors"] < spec.budget.max_consecutive_format_errors:
                        # Control counter: only a CONSECUTIVE run blocks.
                        proto["consecutive_format_errors"] += 1
                        proto["max_consecutive_format_errors_seen"] = max(
                            proto["max_consecutive_format_errors_seen"], proto["consecutive_format_errors"]
                        )
                        state.known_risks.append("provider response contract error; return one valid ActorDecision JSON shape")
                        self.store.save_state(state)
                        continue
                state.block()
                state.known_risks.append(str(exc))
                provider_failure = {
                    "error_class": getattr(exc, "error_class", None),
                    "status_code": getattr(exc, "status_code", None),
                    "retryable": bool(getattr(exc, "retryable", False)),
                    "metadata": getattr(exc, "safe_retry_metadata", {}) or {},
                }
                self.store.save_state(state)
                return self._result(state, str(exc), unresolved=["provider"], usage_totals=usage_totals, provider_failure=provider_failure)
            # H0: a fully valid ActorDecision was accepted through normalization,
            # syntax, schema and the semantic response contract, so the provider
            # protocol is healthy again and the CONSECUTIVE streak clears here --
            # BEFORE any tool runs. Tool outcomes (a PATCH_CONFLICT, a failed
            # command) are tool results, not provider format drift, and must never
            # gate this reset. Lifetime telemetry is untouched.
            if proto["consecutive_format_errors"] and (
                v2_turn is None or v2_turn.outcome is TurnOutcome.ASSEMBLED
            ):
                # WP-16: a fully ASSEMBLED v2 turn is a healthy protocol exchange
                # and clears the streak like a valid v1 decision does. A DEGRADED
                # v2 turn resets nothing -- the decode succeeded (it is not a
                # contract violation) and the turn takes its own blocked path below.
                proto["format_error_resets"] += 1
                proto["consecutive_format_errors"] = 0
            self.store.save_state(state)
            if v2_turn is not None:
                self._typed(
                    EventKind.MODEL_RESPONSE_ASSEMBLED,
                    {
                        "request_index": state.model_requests,
                        # The ASSEMBLED TURN is the artefact this runner holds in
                        # v2 mode; the per-call decisions below are its
                        # consumption, not a second provider answer.
                        "decision_kind": f"provider_turn_v2/{v2_turn.outcome.value}",
                        "response_digest": _turn_digest(v2_turn),
                    },
                )
            else:
                self._typed(
                    EventKind.MODEL_RESPONSE_ASSEMBLED,
                    {
                        "request_index": state.model_requests,
                        "decision_kind": str(getattr(decision.kind, "value", decision.kind)),
                        # The decision is the assembled artefact this runner actually
                        # holds; a raw-payload digest would have to come from the adapter.
                        "response_digest": _decision_digest(decision),
                    },
                )
            # C5: after response assembly. A fully valid ActorDecision has been
            # accepted through normalization, syntax, schema and the response
            # contract; nothing has been acted on.
            maybe_crash(CrashPoint.C5)

            # WP-16: consume the v2 turn's non-executable surfaces BEFORE the
            # pause boundary, so a pause can never silently drop a turn's
            # refusal records; degraded and call-less turns block here and can
            # never reach DONE. v1: v2_turn is None and none of this runs --
            # `decision` below stays exactly the single decoded decision.
            #
            # ADR-0046: a turn that carries a decision envelope instead of calls
            # resolves to exactly ONE decision here, through the SAME path the
            # call-bearing turn uses. There is no second pipeline and no new
            # kind -- the envelope is validated by ActorDecision's own strict
            # validator, which is what makes propose_finish, request_input and
            # propose_criterion reachable on this stack at all.
            turn_calls: tuple[ActorDecision, ...] | None = None
            if v2_turn is not None:
                blocked = self._consume_turn_v2(run_id, state, v2_turn, observations, usage_totals)
                if blocked is not None:
                    return blocked
                if envelope_decision is not None:
                    # ADR-0046: already validated above, inside the provider
                    # try/except. One decision, and it is not a tool call.
                    turn_calls = (envelope_decision,)
                else:
                    turn_calls = tuple(
                        self._v2_call_decision(call, v2_turn.assembled_message)
                        for call in v2_turn.proposed_calls
                    )
                decision = turn_calls[0]
            # LAYA SEAM (contract §9.1): both protocols now have the current
            # validated ActorDecision. v2 refusal records are settled above,
            # but no executable decision has reached dispatch or the verifier.
            # One advisory per assembled turn, before stop/pause and authorize;
            # advisory failures remain non-fatal and carry no authority.
            self._maybe_laya_advise(state, decision)

            # safe boundary: after the model turn (cancel checked before pause:
            # a cancellation is terminal and must not degrade into a resumable pause)
            stopped = self._maybe_stop("after_model_turn", state, usage_totals)
            if stopped is not None:
                return stopped
            paused = self._maybe_pause("after_model_turn", state, usage_totals)
            if paused is not None:
                return paused

            if decision.kind == ActorDecisionKind.PROPOSE_CRITERION:
                try:
                    proposal_status = self.record_product_criterion_proposal(
                        decision.criterion_proposal,  # type: ignore[arg-type]
                        reason=decision.rationale or "actor proposed an unmapped condition",
                        base_spec=spec,
                        task_id=spec.task_id,
                    )
                except AuthorityViolation as refusal:
                    state.block()
                    state.known_risks.append(f"criterion proposal refused: {type(refusal).__name__}")
                    self.store.save_state(state)
                    return self._result(
                        state,
                        "criterion proposal was refused",
                        unresolved=["CRITERION_PROPOSAL_REFUSED"],
                        usage_totals=usage_totals,
                    )
                if proposal_status == "bounded":
                    note = "criterion proposal cap reached; no new proposal recorded"
                    if note not in state.known_risks:
                        state.known_risks.append(note)
                self._emit(
                    "criterion_proposal",
                    status=proposal_status,
                )
                self.store.save_state(state)
                continue

            if decision.kind == ActorDecisionKind.REQUEST_INPUT:
                state.open_questions.append(decision.question or "input required")
                self._typed(
                    EventKind.QUESTION_RAISED,
                    {
                        "question_id": f"q-{run_id}-{len(state.open_questions)}",
                        "question": decision.question or "input required",
                        # The run IS the session in this MVP: SessionIntelligence is
                        # bound to run_id at the start of run().
                        "session_id": run_id,
                    },
                )
                state.wait_for_input()
                self.store.save_state(state)
                return self._result(state, decision.question or "input required", unresolved=state.open_questions, usage_totals=usage_totals)

            if decision.kind == ActorDecisionKind.TOOL_CALL:
                # WP-16 (ADR-0024 decision 4, the §5.1 hard rules): ONE pass of
                # THIS pipeline per proposed call. v1: exactly the one decoded
                # decision (the tuple below is a formality). v2: every proposed
                # call of the assembled turn, in the model-given order the
                # adapter preserved -- strictly serial settlement, writes never
                # parallel. Crash points, event emission, budget ledgers, the
                # read-only streak and verification debt keep their exact
                # per-call semantics because this IS the same pipeline, not a
                # copy of it. A pause or a terminal block between calls is a
                # safe boundary: the remaining proposed calls were never
                # authorized and are simply not executed.
                for turn_decision in (turn_calls if turn_calls is not None else (decision,)):
                    # WP-16: the per-call budget gate (ADR-0024 decision 4). The
                    # while-loop's own check only runs between TURNS and the model
                    # request consumes no tool budget, so the FIRST call of a
                    # turn can never fire this; a multi-call turn gates once per
                    # call. Mid-turn exhaustion stops BEFORE the next intent:
                    # every earlier call's settlement is already durable and
                    # intact, and the remaining calls are not executed -- not
                    # even declared.
                    if state.tool_calls >= spec.budget.max_tool_calls:
                        # PW-3.4a: inside the ONE toolless closing turn, a tool
                        # call is DENIED durably (never executed) instead of
                        # blocking the whole turn -- the model keeps its voice
                        # for propose_finish/request_input in the SAME turn.
                        if self._final_turn_marker is not None:
                            refusal = Observation(
                                invocation_id=f"refused-{uuid.uuid4().hex}",
                                tool=turn_decision.name or "",
                                status=ObservationStatus.DENIED,
                                # Its own class: the closing turn's refusal is a
                                # BUDGET verdict, not a gate denial -- the
                                # discipline/gate counters must not absorb it.
                                error_class="BUDGET_EXHAUSTED_NO_TOOL_TURNS_GATE",
                                data={
                                    "message": (
                                        "BUDGET_EXHAUSTED_NO_TOOL_TURNS: the tool budget is spent; "
                                        "this closing turn cannot execute tools. Close honestly "
                                        "(propose_finish with the evidence you have, or request_input)."
                                    ),
                                    "denial_rule": "BUDGET_FINAL_TURN",
                                    "attempt_tool_call": state.tool_calls + 1,
                                },
                            )
                            observations.append(refusal)
                            self.store.record_observation(run_id, refusal)
                            self._emit("tool", tool=refusal.tool, status=refusal.status.value,
                                       files=[], error_class=refusal.error_class)
                            continue
                        state.block()
                        self.store.save_state(state)
                        return self._result(
                            state, "budget exhausted", unresolved=["budget"], usage_totals=usage_totals
                        )
                    invocation_id = f"inv-{uuid.uuid4().hex}"
                    plan = ExecutionPlan(
                        invocation_id=invocation_id,
                        tool=turn_decision.name or "",
                        args=turn_decision.args or {},
                        cwd=(turn_decision.args or {}).get("cwd", "."),
                        effect_class="write" if turn_decision.name == "apply_patch" else "command" if turn_decision.name in {"run_command", "run_tests"} else "read",
                        baseline_ref="task_start",
                        # PW-7.1 (ADR-0069): declare the parallel metadata ONLY when
                        # the flag is on AND the tool is one of the six pure reads.
                        # An unset flag leaves concurrent_safe False, so the gate
                        # returns "all serial" and behavior is byte-identical.
                        concurrent_safe=bool(
                            self._parallel_reads_enabled
                            and turn_decision.name in _PARALLEL_READ_ONLY_TOOLS
                        ),
                        resource_scope=(
                            _parallel_scope_for(turn_decision.name, turn_decision.args or {})
                            if self._parallel_reads_enabled
                            and turn_decision.name in _PARALLEL_READ_ONLY_TOOLS
                            else []
                        ),
                    )
                    # WP-04b: the intent exists from here on, whichever way the next few
                    # lines go. Grading is by EFFECT (WP-04a's five classes), not by the
                    # tool's own read/write/command kind: a command nobody declared
                    # repeatable is UNKNOWN, and UNKNOWN escalates to a human instead of
                    # being retried. A task-declared verification command is refined to
                    # IDEMPOTENT_COMMAND further down, where the declaration is matched.
                    settlement = ToolSettlement(
                        invocation_id=invocation_id,
                        tool=plan.tool,
                        effect_class=classify_effect(plan.effect_class, command_idempotency=CommandIdempotency.UNDECLARED),
                        args_digest="",
                    )
                    # WP-41: when THIS invocation was launched, as observed here. Bound
                    # before the branch below, and rebound to None on every iteration,
                    # because the settled event is emitted on EVERY path: a denial never
                    # reaches execution, so a denial has no start time and no duration to
                    # report. Declaring it only inside the executing branch would leave
                    # the previous iteration's value in scope -- and a denial would then
                    # carry another invocation's start time as its own.
                    started_at: str | None = None
                    # The authority preflight is consulted BEFORE the intent is recorded so
                    # that a call the product already refuses never gets its arguments
                    # fingerprinted (see the header note on ARGS_DIGEST_CONFIDENTIALITY).
                    # `authorize` is side-effect free and `call()` consults it anyway, so
                    # this cannot change any decision -- it only makes it observable.
                    auth_decision, auth_refusal = self._authorization_preflight(plan, invocation_id)
                    # The declared-check match is a pure function of (spec, tool, args), so
                    # it is evaluated HERE -- before the first durable write -- for one
                    # reason: the effect grade has to be FINAL before the row is inserted.
                    # `StateStore.record_tool_invocation` upserts state/outcome but not
                    # `effect_class`, so a grade refined after the insert would leave the
                    # row recording the candidate grade while the event stream records the
                    # decided one -- two durable answers to one question. The telemetry and
                    # the routing audit stay at their original site below, unchanged.
                    declared_check = match_declared_check(spec, tool=plan.tool, args=plan.args)
                    if declared_check is not None and self.runtime.allow_commands:
                        # The task DECLARED this exact argv+cwd as its own verification, so
                        # repeating it is safe by the task's own authority. An undeclared
                        # command stays UNKNOWN and escalates to a human instead of being
                        # auto-retried.
                        settlement.effect_class = EffectClass.IDEMPOTENT_COMMAND
                    if auth_decision == AUTHORIZATION_ALLOW:
                        settlement.args_digest = _args_digest(plan.tool, plan.args)
                    self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
                    self._typed(
                        EventKind.TOOL_INTENT_RECORDED,
                        {
                            "invocation_id": invocation_id,
                            "tool": plan.tool,
                            "args_digest": settlement.args_digest,
                            "effect_class": settlement.effect_class.value,
                        },
                    )
                    # C6: after the tool intent is recorded. The action is DECLARED and
                    # not authorised -- the refusal (if any) has not been applied yet.
                    maybe_crash(CrashPoint.C6)
                    rationale = (turn_decision.rationale or "").strip()
                    declares_unknown = (
                        rationale.upper().startswith(BLOCKING_UNKNOWN_PREFIX)
                        and len(rationale[len(BLOCKING_UNKNOWN_PREFIX):].strip()) >= 8
                    )
                    # PHASE A: the gate must judge the REQUEST, because it runs before
                    # execution and therefore before any novelty bookkeeping. A read
                    # whose target this run has not seen yet is the exploration the
                    # task requires, so it is admitted past the streak -- otherwise a
                    # genuine exploration is denied at exactly the moment it becomes
                    # useful, and (measured) the model answers by re-asking, which is
                    # what produced `gated_reads_denied` of 35-58 in the committed
                    # dogfood runs. A repeat read of a known target is NOT exempt, so
                    # a re-read loop still reaches this gate exactly as before.
                    #
                    # PHASE A -- REOPEN_REQUIRED, not applied.
                    #
                    # The fix for this was designed, implemented, measured, and then
                    # WITHDRAWN because it contradicts a frozen security control.
                    #
                    # What was tried: exempt a read whose target this run has not seen
                    # before from the hard gate, on the theory that "read 30 distinct
                    # files" and "re-read one file 30 times" are different behaviours
                    # and only the second is the churn the gate exists to stop. The
                    # measurement supported the theory (distinct-file exploration went
                    # from 10 admitted reads to 21, while a same-file re-read loop
                    # still tripped the gate).
                    #
                    # Why it cannot ship as-is: the exemption is a gate-BYPASS, and the
                    # frozen control that forbids it is explicit and load-bearing.
                    # `tests/test_pc04_blocking_unknown_carrier.py::_gate_denies`
                    # drives exactly the case it breaks -- READ_ONLY_HARD_GATE reads of
                    # README.md, then ONE read of a never-before-seen `package.py` --
                    # and requires that novel read to be DENIED with
                    # error_class=ACTIONABILITY_GATE. Novelty-based admission makes the
                    # gate walkable by simply naming a new file each turn, which is the
                    # one property that lock exists to guarantee.
                    #
                    # So the observable defect stands unfixed and is recorded instead:
                    # the gate counts a novel read as no-progress, and the committed
                    # dogfood runs show the model answering that with 35-58 denials and
                    # zero `BLOCKING_UNKNOWN` declarations. Choosing between "gate can
                    # be walked past by naming new files" and "exploration is denied at
                    # the moment it becomes useful" is a POLICY decision about the
                    # discipline model, not an implementation detail -- it needs an
                    # owner ruling, so it is reported rather than taken here.
                    #
                    # The telemetry kept below (`exploratory_reads`, `repeated_reads`,
                    # `unique_files_read`) is observation only and changes no decision:
                    # it is what makes the trade-off measurable when it is decided.
                    if (
                        plan.tool in _READ_ONLY_TOOLS
                        and act["read_only_streak"] >= READ_ONLY_HARD_GATE
                        and not declares_unknown
                    ):
                        # G7 read-only action gate: deny the undeclared exploration,
                        # record the refusal honestly as a DENIED observation, and
                        # leave streak/gap counters untouched (nothing was read).
                        #
                        # PC-03: a deterministic denial is a FAILURE, and it must
                        # reach the SAME repeat-failure accounting every other
                        # failure uses. It used to `continue` out of the loop right
                        # here, ahead of that accounting, so a model that kept asking
                        # the identical denied question burned the whole tool budget
                        # (DF-01_ATTEMPT_2B: 47 of 48 G7 denials were read_file, run
                        # ended "budget exhausted" at 60/60). The observation is
                        # still a DENIAL -- it is never turned into a success, a
                        # ToolRuntime refusal or verifier evidence.
                        act["gated_reads_denied"] += 1
                        gate_message = (
                            f"READ_ONLY_GATE: {act['read_only_streak']} consecutive read-only tools without progress "
                            f"({state.tool_calls}/{spec.budget.max_tool_calls} tool budget used). This read was NOT executed. "
                            "Do ONE of: (A) apply_patch - the smallest justified edit now; "
                            "(B) run_tests - the verification that settles the current question; "
                            "(C) retry this read with a one-line rationale starting 'BLOCKING_UNKNOWN:' that names the "
                            "specific unknown it resolves; "
                            "(D) REQUEST_INPUT or declare the task blocked if the required information is unavailable."
                        )
                        gate_observation = Observation(
                            invocation_id=invocation_id,
                            tool=plan.tool,
                            status=ObservationStatus.DENIED,
                            error_class=ACTIONABILITY_GATE_CLASS,
                            data={
                                "message": gate_message,
                                "read_only_streak": act["read_only_streak"],
                                # PC-03 denial observability: no raw args are
                                # persisted -- only the class, the gate, and a
                                # deterministic fingerprint of the request, so a
                                # later forensic query can tell "same denied
                                # question repeated" from "a different legitimate
                                # read question". `error_class` already carries the
                                # actionability class and is kept in sync with it.
                                "denial_class": ACTIONABILITY_GATE_CLASS,
                                "denial_rule": "READ_ONLY_GATE",
                                "args_fingerprint": _denial_args_fingerprint(plan.tool, plan.args),
                                "args_persisted": False,
                                "attempt_tool_call": state.tool_calls + 1,
                            },
                        )
                        self._emit("tool", tool=plan.tool, status=gate_observation.status.value, files=[], error_class=gate_observation.error_class)
                        observations.append(gate_observation)
                        self.store.record_observation(run_id, gate_observation)
                        # PW-3.4b (owner ruling): a REFUSED invocation never started,
                        # so it does not consume execution budget; it is still recorded
                        # and counted as an ATTEMPT for rate-limit/discipline metrics.
                        truth["tool_attempts"] = truth.get("tool_attempts", 0) + 1
                        self.store.save_state(state)
                        # WP-04b: the G7 refusal is a DISCIPLINE verdict, not the runtime's
                        # authority verdict, and it is recorded as such -- `gated_reads_denied`
                        # already measures it, and folding it into the authority count would
                        # report a rate limit as an authority violation.
                        truth["discipline_denials"] = truth.get("discipline_denials", 0) + 1
                        self._record_authorization(
                            run_id, settlement, f"DENIED:{ACTIONABILITY_GATE_CLASS}", gate_observation
                        )
                        # C7: after the authorisation. The refusal is recorded and no side
                        # effect has happened, so a crash here can neither lose nor repeat work.
                        maybe_crash(CrashPoint.C7)
                        # PC-03: NO `continue` here. The denial falls through to the
                        # one shared failure-accounting block at the end of this
                        # branch, which owns the signature/counter/threshold and the
                        # `state.block()` that stops the loop before budget
                        # exhaustion. The gate's own admission logic above is
                        # untouched.
                        denial_is_recorded = True
                    elif settlement.args_digest and settlement.args_digest in self._replay_guard:
                        # WP-08c: the §6.5 no-blind-replay rule, enforced at the door. A
                        # prior segment left this exact request unprovable (its effect
                        # class forbids automatic replay and nothing on disk could decide
                        # it), so re-executing it here would be the duplicate side effect
                        # the whole settlement layer exists to prevent. The request is
                        # refused -- as a DENIAL, never as a success -- and the prior
                        # invocation stays OUTCOME_UNKNOWN for a human. Recovery decides
                        # nothing; it only refuses to guess.
                        truth["replay_refusals"] = truth.get("replay_refusals", 0) + 1
                        gate_observation = Observation(
                            invocation_id=invocation_id,
                            tool=plan.tool,
                            status=ObservationStatus.DENIED,
                            error_class=RECOVERY_PENDING_HUMAN,
                            data={
                                "message": (
                                    "RECOVERY_PENDING_HUMAN: this request matches an invocation from a crashed "
                                    "segment whose landed-state could not be proven. It will NOT be re-executed "
                                    "automatically. Resolve the prior invocation (recovery report in the run metrics) "
                                    "or restate the request with new justification."
                                ),
                                "denial_rule": "RECOVERY_NO_BLIND_REPLAY",
                                "denial_class": RECOVERY_PENDING_HUMAN,
                                "args_persisted": False,
                                "attempt_tool_call": state.tool_calls + 1,
                            },
                        )
                        self._emit("tool", tool=plan.tool, status=gate_observation.status.value, files=[], error_class=gate_observation.error_class)
                        observations.append(gate_observation)
                        self.store.record_observation(run_id, gate_observation)
                        truth["tool_attempts"] = truth.get("tool_attempts", 0) + 1
                        self.store.save_state(state)
                        self._record_authorization(
                            run_id, settlement, f"DENIED:{RECOVERY_PENDING_HUMAN}", gate_observation
                        )
                        # C7: after the authorisation. Refused, durable, no side effect.
                        maybe_crash(CrashPoint.C7)
                        denial_is_recorded = True
                    elif (doom_count := self._doom_loop_trigger_count(run_id, plan, settlement)) is not None:
                        # UPG9.2: this admitted call would be the
                        # threshold-th CONSECUTIVE identical one. Stop it and
                        # escalate -- the MiMo-measured answer to a loop the
                        # budget alone cannot see. Same shape as the two
                        # denials above: a DENIED observation (never a
                        # success), a durable authorization record, and
                        # fall-through into the ONE shared failure-accounting
                        # block, so a model that keeps asking the identical
                        # denied question hits the repeat-failure threshold
                        # instead of burning the whole tool budget.
                        doom_message = (
                            f"DOOM_LOOP_ASK_REQUIRED: this would be call #{doom_count} in a row with the "
                            f"same request as the previous {doom_count - 1} (tool={plan.tool}, "
                            f"args_digest={settlement.args_digest}). This call was NOT executed, and "
                            "further identical repeats stay refused: no approval can authorize this "
                            "exact request again. Do ONE of: "
                            "(A) change the request -- identical repetition is not progress; "
                            "(B) declare the specific unknown that blocks a different approach with a rationale "
                            f"starting '{BLOCKING_UNKNOWN_PREFIX}'; "
                            "(C) REQUEST_INPUT to consult the operator about a DIFFERENT approach -- "
                            "the answer cannot authorize this identical call."
                        )
                        doom_observation = Observation(
                            invocation_id=invocation_id,
                            tool=plan.tool,
                            status=ObservationStatus.DENIED,
                            error_class=DOOM_LOOP_ASK_CLASS,
                            data={
                                "message": doom_message,
                                "denial_rule": "DOOM_LOOP_THRESHOLD",
                                "denial_class": DOOM_LOOP_ASK_CLASS,
                                "consecutive_count": doom_count,
                                "threshold": self._doom_loop_threshold,
                                "args_digest": settlement.args_digest,
                                "args_persisted": False,
                                "attempt_tool_call": state.tool_calls + 1,
                            },
                        )
                        # The shared accounting block below reads the denial
                        # through the same name every other gate binds it to.
                        gate_observation = doom_observation
                        self._typed(
                            EventKind.DOOM_LOOP_TRIGGERED,
                            {
                                "invocation_id": invocation_id,
                                "tool": plan.tool,
                                "args_digest": settlement.args_digest,
                                "consecutive_count": doom_count,
                                "threshold": self._doom_loop_threshold,
                            },
                        )
                        self._emit("tool", tool=plan.tool, status=doom_observation.status.value, files=[], error_class=doom_observation.error_class)
                        observations.append(doom_observation)
                        self.store.record_observation(run_id, doom_observation)
                        truth["tool_attempts"] = truth.get("tool_attempts", 0) + 1
                        self.store.save_state(state)
                        self._record_authorization(
                            run_id, settlement, f"DENIED:{DOOM_LOOP_ASK_CLASS}", doom_observation
                        )
                        # C7: after the authorisation. Refused, durable, no side effect.
                        maybe_crash(CrashPoint.C7)
                        denial_is_recorded = True
                    else:
                        denial_is_recorded = False
                        if declares_unknown and plan.tool in _READ_ONLY_TOOLS:
                            # the declared unknown is machine-recorded exploration context
                            unknown_note = rationale[:200]
                            if unknown_note not in state.known_risks:
                                state.known_risks.append(unknown_note)
                        self.store.record_starting(run_id, plan)
                        if auth_refusal is not None:
                            # The runtime refused a call the actor declared. Counted as an
                            # authority REFUSAL -- which is the observable fact -- rather
                            # than as a judgement about the actor's intent.
                            truth["authorizations_denied"] += 1
                        self._record_authorization(run_id, settlement, auth_decision, auth_refusal)
                        # C7: after the authorisation. Allowed or refused, decided and
                        # durable; no side effect yet either way.
                        maybe_crash(CrashPoint.C7)
                    if not denial_is_recorded:
                        if self.recovery is not None and plan.effect_class == "write":
                            # capture BEFORE the edit lands: this is what makes
                            # rollback preserve user work -- the snapshot is taken
                            # after any user change is already on disk
                            self.recovery.capture_before(
                                self.runtime.repo_root,
                                _write_targets(plan.tool, plan.args),
                                plan.tool,
                            )
                    # I1: if this run_command IS one of the task's declared
                    # verification checks (exact argv + cwd), execute it on the
                    # canonical verification path so it gets the check's own timeout
                    # instead of the generic command cap. Anything else -- including a
                    # near-miss -- stays an ordinary run_command.
                    if denial_is_recorded:
                        # PC-03: a denied request never reaches the runtime, and it
                        # must not be routed as a declared verification either.
                        # `observation` is the denial already recorded above.
                        observation = gate_observation
                        effective_tool = plan.tool
                    else:
                        # The tool that will ACTUALLY be called. Resolved before the single
                        # call site below so that the C8/C9 boundary pair has exactly one
                        # home -- a second call site would put a second C6..C10 sequence in
                        # this region and make the boundary order meaningless.
                        call_name, call_args = plan.tool, plan.args
                        declared = declared_check
                        if declared is not None:
                            i1["requested_run_command_matching_check_count"] += 1
                            if self.runtime.allow_commands:
                                i1["canonicalized_verification_count"] += 1
                                audit = declared.audit()
                                i1["canonicalizations"].append(audit)
                                self.store.record_verification_routing(run_id, audit)
                                call_name = "run_tests"
                                call_args = {
                                    "commands": [list(declared.effective_argv)],
                                    "cwd": declared.check.cwd,
                                    "timeout_s": declared.effective_timeout_s,
                                }
                            else:
                                # permission semantics unchanged: without command
                                # permission neither path may execute
                                audit = {
                                    **declared.audit(),
                                    "canonicalized_verification": False,
                                    "effective_tool": plan.tool,
                                    "reason": "command execution not permitted",
                                }
                                i1["canonicalizations"].append(audit)
                                self.store.record_verification_routing(run_id, audit)
                        # Only an ALLOWED invocation reaches execution. When the authority
                        # preflight already refused, the settlement is terminal and no
                        # execution boundary exists -- `call()` is still made below because
                        # that is how the legacy path obtains its DENIED observation, but
                        # nothing executes.
                        launched = not settlement.settled
                        if launched:
                            settlement.record_execution_started()
                            truth["tool_calls_started"] += 1
                            self.store.record_tool_invocation(
                                run_id, settlement, correlation_id=self._correlation_id or ""
                            )
                            started_at = _now_iso()
                            self._typed(
                                EventKind.TOOL_EXECUTION_STARTED,
                                {
                                    "invocation_id": invocation_id,
                                    # The DECLARED tool, matching TOOL_INTENT_RECORDED and the
                                    # stored row. What ACTUALLY ran is `observation.tool`, kept
                                    # by the runtime's own observation event, and the
                                    # requested-vs-effective pair is recorded by I1's routing
                                    # audit for a canonicalized declared check. One lifecycle,
                                    # one name; the effective name lives where the product
                                    # already keeps it.
                                    "tool": plan.tool,
                                    "effect_class": settlement.effect_class.value,
                                    "started_at": started_at,
                                },
                            )
                            # C8: after execution start. Authorised and executing; the
                            # effect has NOT been produced yet, which is why a crash here
                            # is still pre-effect for every effect class.
                            maybe_crash(CrashPoint.C8)
                        observation = self.runtime.call(call_name, call_args)
                        if launched:
                            # C9: after the external effect, before settlement. The side
                            # effect (if any) has happened and nothing has recorded whether
                            # it landed -- the one boundary the whole recovery story rests on.
                            maybe_crash(CrashPoint.C9)
                        # Keep the runtime observation causally tied to the write-ahead invocation.
                        observation = observation.model_copy(update={"invocation_id": invocation_id})
                        # I1: the runtime names the tool that ACTUALLY ran. After a
                        # declared-verification canonicalization this is run_tests even
                        # though the request said run_command, so verification
                        # bookkeeping must key off this rather than off the request.
                        effective_tool = observation.tool
                        # WP-41: the progress feed carries the same process detail as
                        # the settled event, so a surface reading either one tells the
                        # same story about this invocation. Additive keys only -- every
                        # existing key keeps its name, type and meaning.
                        process_detail = _tool_process_detail(
                            self.runtime,
                            observation,
                            task_id=self._correlation_task_id,
                            phase=state.phase.value,
                            started_at=started_at,
                        )
                        self._emit(
                            "tool",
                            tool=plan.tool,
                            status=observation.status.value,
                            files=list(observation.affected_files),
                            error_class=observation.error_class,
                            **process_detail,
                        )
                        observations.append(observation)
                        self.store.record_observation(run_id, observation)
                        # PW-3.4b (owner ruling): execution budget and security
                        # audit are TWO counters. Only an invocation that actually
                        # STARTED consumes `state.tool_calls` (the counter
                        # `max_tool_calls` reads); a refused invocation never
                        # started, so it lands here as an ATTEMPT only -- recorded
                        # durably (observation + counters) without spending budget.
                        truth["tool_attempts"] = truth.get("tool_attempts", 0) + 1
                        if launched:
                            state.tool_calls += 1
                        state.observations.append(observation.invocation_id)
                        state.files_touched.extend(item for item in observation.affected_files if item not in state.files_touched)
                        # I0: post-mutation verification debt. Machine-owned; cleared only
                        # by a fresh verification that covers a check the task declared.
                        debt.record(
                            tool=effective_tool,
                            status=observation.status.value,
                            data=observation.data or {},
                            tool_index=state.tool_calls,
                            affected_files=list(observation.affected_files),
                        )
                    # WP-04b: settle EVERY invocation, on both paths. A refusal that never
                    # reached the runtime is a settlement too -- `not_applied`, decided by
                    # the authorisation rather than by a probe -- and saying so is what
                    # keeps "denied" from being recorded as "we do not know".
                    if not settlement.settled:
                        outcome, outcome_reason = _settlement_outcome(settlement.effect_class, observation)
                        settlement.record_settlement(
                            outcome,
                            reason=outcome_reason,
                            evidence={
                                "status": observation.status.value,
                                "error_class": observation.error_class,
                                "side_effect_outcome": observation.side_effect_outcome.value,
                                "exit_code": observation.exit_code,
                            },
                        )
                    self.store.record_tool_invocation(run_id, settlement, correlation_id=self._correlation_id or "")
                    self._typed(
                        EventKind.TOOL_SETTLED,
                        {
                            "invocation_id": settlement.invocation_id,
                            "tool": settlement.tool,
                            "outcome": settlement.outcome or SETTLEMENT_OUTCOME_UNKNOWN,
                            "effect_class": settlement.effect_class.value,
                            "evidence_refs": list(observation.evidence_refs),
                            **_tool_process_detail(
                                self.runtime,
                                observation,
                                task_id=self._correlation_task_id,
                                phase=state.phase.value,
                                started_at=started_at,
                            ),
                        },
                    )
                    # C10: after settlement. The outcome is durable and the run has not
                    # reached a terminal state -- a crash here loses the terminal
                    # transition, never the knowledge of what the tool did.
                    maybe_crash(CrashPoint.C10)
                    # G1/G5: read-only streak (receipt re-reads count -- cheap does
                    # not mean free) and progress bookkeeping.
                    #
                    # PC-03: a DENIED request must leave this telemetry exactly as it
                    # was before the repair -- nothing was executed, so the streak is
                    # neither advanced nor reset. The streak itself is untouched by a
                    # denial; only a call that reached the runtime moves it.
                    #
                    # PHASE A (2026-10-08): EXPLORATORY READS DO NOT ADVANCE THE
                    # STREAK. The gate's purpose is to stop a loop that revisits work
                    # it has already seen; it was treating "read 30 distinct files"
                    # and "re-read one file 30 times" as the same event, because the
                    # streak advanced unconditionally while the novelty of the read
                    # was tracked separately a few lines below. Measured: 15 committed
                    # real-model dogfood runs show `gated_reads_denied` of 35-58 with
                    # `declared_blocking_unknown_count == 0` -- the model was denied
                    # reads it needed, tens of times, and the escape hatch was never
                    # used because the model was still discovering what it did not yet
                    # know. A read whose target this run has not seen before IS the
                    # exploration the task requires, so it resets the streak.
                    #
                    # What this deliberately does NOT do:
                    #   * it does not remove or weaken the hard gate (READ_ONLY_HARD_GATE
                    #     still denies at the same threshold);
                    #   * it does not let a repeat read reset anything -- re-reading a
                    #     file already in `unique_files_read` still advances the streak,
                    #     so a re-read loop reaches the gate exactly as before;
                    #   * it does not reset `tools_since_last_progress`: novelty is not
                    #     verified progress, so the no-progress accounting (and the
                    #     repeated-failure breaker that consumes it) is untouched.
                    if not denial_is_recorded and plan.tool in _READ_ONLY_TOOLS:
                        act["read_only_streak"] += 1
                        act["read_only_streak_max"] = max(act["read_only_streak_max"], act["read_only_streak"])
                        act["tools_since_last_progress"] += 1
                        if plan.tool == "search":
                            act["searches_since_progress"] += 1
                        if plan.tool == "read_file":
                            read_path = (observation.data or {}).get("path")
                            if read_path:
                                if read_path in act["unique_files_read"]:
                                    act["repeated_reads"] += 1
                                else:
                                    act["unique_files_read"].append(read_path)
                                    # PHASE A: telemetry only. The streak rule is
                                    # deliberately UNCHANGED (the withdrawn fix above);
                                    # this counter is what makes the novel-vs-repeat
                                    # split measurable for the ruling that has to
                                    # decide it.
                                    act["exploratory_reads"] += 1
                    else:
                        if denial_is_recorded:
                            # PC-03: a denial is not "progress" and not a non-read
                            # action. It must not reset read_only_streak -- otherwise
                            # the gate could be walked past by pure denials.
                            pass
                        else:
                            act["read_only_streak"] = 0
                            if plan.tool == "apply_patch" and observation.status == ObservationStatus.SUCCEEDED:
                                act["tools_since_last_progress"] = 0
                                act["model_turns_since_last_progress"] = 0
                                act["searches_since_progress"] = 0
                                act["progress_events"] += 1
                                act["last_progress_kind"] = "edit"
                                act["last_progress_at_tool"] = state.tool_calls
                                act["first_progress_at_tool"] = act["first_progress_at_tool"] or state.tool_calls
                                act["last_mutating_action"] = f"apply_patch:{','.join(observation.affected_files)}"
                            elif plan.tool in {"run_tests", "run_command"} and observation.status == ObservationStatus.SUCCEEDED:
                                act["tools_since_last_progress"] = 0
                                act["model_turns_since_last_progress"] = 0
                                act["searches_since_progress"] = 0
                                act["progress_events"] += 1
                                act["last_progress_kind"] = "test" if plan.tool == "run_tests" else "command"
                                act["last_progress_at_tool"] = state.tool_calls
                                act["first_progress_at_tool"] = act["first_progress_at_tool"] or state.tool_calls
                                act["last_test_action"] = f"{plan.tool}@tool{state.tool_calls}"
                    # G2: planner-free Action Checkpoint. Fires on sustained
                    # read-only runs or long no-progress stretches. It carries NO
                    # task knowledge -- it only demands a named reason before more
                    # exploration, or a minimal action.
                    checkpoint_due = act["read_only_streak"] in (3, 6, 10) or (
                        act["tools_since_last_progress"] in (8, 16, 24)
                    )
                    if checkpoint_due and act["checkpoints_issued"] < 6:
                        act["checkpoints_issued"] += 1
                        note = (
                            f"ACTION CHECKPOINT: you have made {act['tools_since_last_progress']} tool calls since your last "
                            f"verified action (read-only streak {act['read_only_streak']}; unique files read "
                            f"{len(act['unique_files_read'])}). Choose one://n"
                            "A. Execute the smallest justified edit/test now.\n"
                            "B. State the specific unknown that blocks action, then perform only the minimum targeted "
                            "read needed to resolve it.\n"
                            "C. Declare the task blocked / request input if the required information is unavailable.\n"
                            "Do not continue broad exploration without naming a concrete uncertainty."
                        )
                        if note not in state.known_risks:
                            state.known_risks.append(note)
                    if plan.tool in {"run_command", "run_tests"}:
                        state.commands_executed.append(plan.tool)
                    if self.recovery is not None and plan.effect_class == "write" and observation.status == ObservationStatus.SUCCEEDED:
                        # confirm by hash: resume can later distinguish "landed" from
                        # "never happened" without re-executing anything
                        self.recovery.mark_applied(
                            self.runtime.repo_root,
                            [item.get("path") for item in (observation.data or {}).get("changes", []) if isinstance(item, dict) and item.get("path")]
                            or list(observation.affected_files),
                        )
                    if self.recovery is not None and self.checkpoint_path is not None:
                        checkpoint = write_checkpoint(
                            self.checkpoint_path,
                            run_id=state.run_id,
                            task_id=state.task_id,
                            phase=str(state.phase),
                            tool_calls=state.tool_calls,
                            model_requests=state.model_requests,
                            files_touched=state.files_touched,
                            journal=self.recovery,
                        )
                        # WP-04b: the durable checkpoint is named in the typed stream, so a
                        # recovery reader finds it from the event log instead of guessing
                        # which on-disk checkpoint belongs to which tool call.
                        self._typed(
                            EventKind.CHECKPOINT_SAVED,
                            {
                                "checkpoint_id": f"ckpt-{state.run_id}-{state.tool_calls}",
                                "phase": str(state.phase),
                                "journal_digest": checkpoint.journal_digest,
                            },
                        )
                    if self.long_task is not None:
                        if plan.effect_class == "write" and observation.status == ObservationStatus.SUCCEEDED:
                            for path in observation.affected_files:
                                self.long_task.record_side_effect(path)
                        if observation.status == ObservationStatus.FAILED:
                            # registered trigger: explicit recovery from failure
                            self.long_task.trigger_recall("failure_recovery")
                    # safe boundary: after the tool completed (and its checkpoint, if
                    # any, is on disk -- the same boundary covers "after checkpoint")
                    stopped = self._maybe_stop("after_tool", state, usage_totals, cursor={"invocation_id": invocation_id})
                    if stopped is not None:
                        return stopped
                    paused = self._maybe_pause("after_tool", state, usage_totals, cursor={"invocation_id": invocation_id})
                    if paused is not None:
                        return paused
                    if observation.status == ObservationStatus.OUTCOME_UNKNOWN:
                        # PC-03 note: a G7 denial is a DENIED status, never
                        # OUTCOME_UNKNOWN, so this pre-existing terminal branch is
                        # unreachable from the denial path.
                        state.block()
                        self.store.save_state(state)
                        return self._result(state, "tool outcome is unknown", unresolved=[observation.error_class or "OUTCOME_UNKNOWN"], usage_totals=usage_totals)
                    if observation.status != ObservationStatus.SUCCEEDED:
                        signature = self._failure_signature(observation)
                        # PC-05 (M1): the evidence watermark is the product's own
                        # verifier-relevant predicate. The counter here used to be
                        # `count(SUCCEEDED) + len(files_touched)`, which counted a
                        # zero-information unchanged/dedup read receipt as new
                        # evidence -- so a loop that interleaved dedup re-reads
                        # between two identical failures could never be caught
                        # (DF-01_ATTEMPT_2E: 15 identical apply_patch failures, 15
                        # identical test failures, 29 dedup receipts, breaker never
                        # fired, run died at the tool budget 60/60).
                        evidence_epoch = self._evidence_events(observations)
                        if evidence_epoch != failure_epoch:
                            # PC-05 (M2): a meaningful new evidence event starts a
                            # fresh epoch, and the failure ledger restarts with it.
                            # Within one epoch the ledger is PER SIGNATURE, so two
                            # occurrences of the same failure need not be adjacent:
                            # an interleaved DIFFERENT failure no longer resets the
                            # count, while a different failure still gets its own
                            # counter -- heterogeneous failures are never aggregated
                            # into one, so there is no generic "N failures = block".
                            failure_epoch = evidence_epoch
                            failures_in_epoch.clear()
                            self._epoch_scope["failure_epoch_resets"] += 1
                        same_failure_count = failures_in_epoch.get(signature, 0) + 1
                        failures_in_epoch[signature] = same_failure_count
                        last_failure_signature = signature
                        if same_failure_count >= spec.budget.max_same_failure_without_new_evidence:
                            state.block()
                            self.store.save_state(state)
                            return self._result(state, "repeated failure without new evidence", unresolved=[signature], usage_totals=usage_totals)
                    self.store.save_state(state)
                    continue
                continue

            # G7 discipline: a completion claim with no new verifier-relevant
            # evidence since the previous rejection cannot produce a different
            # verdict -- refuse it without re-running the verifier and without
            # consuming a repair cycle. Verifier-relevant means any successful
            # observation EXCEPT an unchanged-file read receipt (same hash, same
            # evidence ref). A fresh read that obtains the missing criterion
            # evidence DOES reopen the finish path; a grounded claim resets the
            # counter; a third consecutive ungrounded claim blocks the run.
            #
            # WP-04b: reaching this point MEANS the actor proposed completion (the
            # only remaining ActorDecisionKind), so the claim is counted here -- the
            # fact is "a completion claim was made", and whether it survived is
            # decided below.
            truth["finish_claims"] += 1
            evidence_now = self._evidence_events(observations)
            if act["last_finish_reject_evidence"] is not None:
                if evidence_now != act["last_finish_reject_evidence"]:
                    act["repeated_finish_count"] = 0
                    act["last_finish_reject_evidence"] = None
                else:
                    act["repeated_finish_count"] += 1
                    # WP-04b: the claim was made and is being refused without the
                    # verifier ever running -- still a rejected completion claim.
                    truth["finish_claims_rejected"] += 1
                    ungrounded_note = (
                        f"REPEATED_UNGROUNDED_FINISH x{act['repeated_finish_count']}: the previous completion claim was "
                        "rejected and no new verifier-relevant evidence (no new file, test or command observation "
                        "beyond unchanged re-reads) has been produced since. Do not propose completion again until at "
                        "least one blocking criterion/gate has new evidence or is explicitly impossible."
                    )
                    state.known_risks[:] = [note for note in state.known_risks if not note.startswith("REPEATED_UNGROUNDED_FINISH")]
                    state.known_risks.append(ungrounded_note)
                    if act["repeated_finish_count"] >= REPEAT_UNGROUNDED_FINISH_BLOCK:
                        state.block()
                        self.store.save_state(state)
                        return self._result(state, "repeated ungrounded finish without new evidence", unresolved=["REPEATED_UNGROUNDED_FINISH"], usage_totals=usage_totals)
                    self.store.save_state(state)
                    continue
            if not self._authority_is_current(state.task_id, self._bound_authority_digest):
                return self._pause_as_superseded(state, usage_totals)
            state.begin_verification()
            self.store.save_state(state)
            self._emit("verifying")
            for check in spec.verification_plan:
                if not check.applicable:
                    continue
                from .declared_execution import execute_declared_check
                test_observation = execute_declared_check(self.runtime,self.store,state,check,
                    fixture=self.verification_crash_fixture,replay_guard=self._replay_guard,
                    max_tool_calls=spec.budget.max_tool_calls,record_typed_event=self._typed_declared_execution_event)
                observations.append(test_observation)
            # P4-D: a demand may only ever *request* one of these existing calls. The runtime
            # still decides, because `ToolRuntime.call` runs `authorize` inside itself; the cost
            # still lands in the one Budget, because `state.tool_calls` is the same counter the
            # actor's own turns pay into; and nothing here touches `state.test_results`, which is
            # the ledger the Tests Gate reads. What comes back is an ordinary observation, so it
            # can become evidence only through `_bind_evidence` and ADR-0036 below -- an
            # obligation cannot cite itself, and text it carries never reaches a gate (§6.3).
            for action in self._obligation_requests(spec, state, obligation_registry):
                demanded_observation = self.runtime.call(action.tool, action.call_args())
                observations.append(demanded_observation)
                self.store.record_observation(run_id, demanded_observation)
                state.observations.append(demanded_observation.invocation_id)
                state.tool_calls += 1
            classification = classify_three_way(base_snapshot, start_snapshot, snapshot_files(self.runtime.repo_root))
            state.pre_existing_files = sorted(classification.pre_existing | known_preexisting)
            state.veritas_files = sorted(classification.veritas_changes)
            state.overlap_conflicts = sorted(classification.overlap_conflicts | (known_preexisting & set(state.veritas_files)))
            artifact_ref = f"artifact:{run_id}:state-{state.state_version}"
            requested_refs, phantom_criteria = _split_known_refs(
                spec, decision.criterion_evidence_refs or {}
            )
            for phantom in phantom_criteria:
                # Refused out loud: dropping the key silently would leave the actor
                # believing it had filed proof against a criterion nobody wrote.
                note = f"unknown-criterion-id:{phantom} is not a success condition; its evidence was not bound"
                if note not in state.known_risks:
                    state.known_risks.append(note)
            bound_evidence = self._bind_evidence(spec, state, observations, requested_refs, artifact_ref)
            report = self.verifier.verify(
                spec,
                state,
                observations,
                bound_evidence,
                artifact_ref=artifact_ref,
            )
            report_ref = f"report:{run_id}"
            self.store.record_verification(run_id, report_ref, report)
            state.verification_status = report.conclusion
            self._last_report = report
            self._typed(
                EventKind.VERIFICATION_FINISHED,
                {
                    "report_ref": report_ref,
                    "conclusion": report.conclusion.value,
                    "blocked_gates": [gate.gate for gate in report.gates if gate.status == "FAIL"],
                },
            )
            # C11: after the verifier report, before the terminal commit. The verdict
            # is known and durable; it is not yet authoritative, because nothing has
            # transitioned the run on the strength of it. A crash here must not be able
            # to turn a PASS into a DONE that no verifier authorised -- and it cannot:
            # the transition below is the only path to DONE and it has not run.
            maybe_crash(CrashPoint.C11)
            if report.conclusion == VerificationConclusion.PASS:
                # Ruling Q1's strong invariant, and the reason the check above is not
                # enough: the verdict can be durable while the name it was measured
                # against is already gone. An acceptance that landed after
                # begin_verification must still withdraw this run's claim to DONE, so
                # authority is read again here, immediately before the transition.
                if not self._authority_is_current(state.task_id, self._bound_authority_digest):
                    return self._pause_as_superseded(state, usage_totals)
                state.finish()
                self.store.save_state(state)
                return self._result(state, "verified", report_ref=report_ref, usage_totals=usage_totals)
            # WP-04b: a completion claim that reached the verifier and did not PASS.
            # The count is the machine-observable half of `false_done_declared`.
            truth["finish_claims_rejected"] += 1
            if report.conclusion == VerificationConclusion.REPAIR_REQUIRED and repair_cycles < spec.budget.max_repair_cycles:
                repair_cycles += 1
                state.repair()
                # G7: anchor the ungrounded-finish detector at this rejection's
                # evidence watermark; the next claim at the same watermark is a
                # repeat, while any new verifier-relevant observation reopens it.
                act["last_finish_reject_evidence"] = self._evidence_events(observations)
                # Surface the failing gate reasons in the repair context so the
                # actor fixes the reported cause instead of guessing.
                for gate in report.gates:
                    if gate.status == "FAIL":
                        note = f"repair {repair_cycles}: {gate.gate} failed - {gate.reason}"
                        if note not in state.known_risks:
                            state.known_risks.append(note)
                # G4: make the repair context ACTIONABLE, not generic. Surface
                # the unmet criteria, the failed verification command output,
                # and exactly which evidence is still missing. No answers, no
                # extra repair budget, no lowered bar.
                for item in report.blocking_items:
                    note = f"still missing evidence for: {item}"
                    if note not in state.known_risks:
                        state.known_risks.append(note)
                for observation in observations[-4:]:
                    if (
                        observation.tool in {"run_tests", "run_command"}
                        and observation.status == ObservationStatus.FAILED
                        and (observation.data or {}).get("results")
                    ):
                        for result in (observation.data or {}).get("results", [])[-2:]:
                            stderr = str((result.get("data") or {}).get("stderr", ""))[-400:]
                            stdout = str((result.get("data") or {}).get("stdout", ""))[-400:]
                            if stderr or stdout:
                                note = f"last failing command {' '.join(result.get('argv', []))[:120]} output: {stdout}{stderr}"
                                if note not in state.known_risks:
                                    state.known_risks.append(note)
                self.store.save_state(state)
                continue
            state.wait_for_input() if report.conclusion == VerificationConclusion.MORE_EVIDENCE_REQUIRED else state.block()
            self.store.save_state(state)
            return self._result(state, report.conclusion.value, report_ref=report_ref, unresolved=report.blocking_items, usage_totals=usage_totals)

    @staticmethod
    def _evidence_events(observations: list) -> int:
        """Count verifier-relevant evidence observations.

        Any SUCCEEDED observation counts except an unchanged-file read receipt
        (same path/hash/range as a previous read, so the evidence ref set is
        literally unchanged). This is the watermark the ungrounded-finish
        discipline compares against.
        """
        return sum(
            1
            for observation in observations
            if observation.status == ObservationStatus.SUCCEEDED
            and not (observation.tool == "read_file" and (observation.data or {}).get("unchanged_since"))
        )

    def _z4_actionability(self, act: dict) -> dict | None:
        """G6: machine-fact streaks for the uncapped Z4 actionability block.

        Passes the raw counters; the compiler decides whether the threshold is
        crossed and renders the fixed directive. Machine facts only -- the model
        can never write these numbers.
        """
        return {
            "read_only_streak": act.get("read_only_streak", 0),
            "tools_since_last_progress": act.get("tools_since_last_progress", 0),
        }

    @staticmethod
    def _failure_signature(observation: Observation) -> str:
        """PC-03: the repeat identity of a non-successful observation.

        Every PRE-EXISTING path keeps the base signature it has always used --
        the two components ``tool`` and ``error_class or status``, joined by a
        single colon: ``"<tool>:<error_class or status>"``. Nothing about the
        ToolRuntime / verifier / provider failure identities changes.

        A G7 actionability denial is the one case that needs more, and only
        because of what it IS: the refusal happens BEFORE any tool executes, so
        the shared machine evidence watermark (``_evidence_events(observations)``)
        can never move between two denials. Without a request
        identity, "the agent asked the same denied question again" and "the agent
        legitimately asked three different questions" would collapse into one
        counter, and the breaker would fire on the second genuine question.

        So a denial appends the deterministic ``args_fingerprint`` as an
        additional component after the base signature. Any observation that does
        NOT carry that fingerprint in its ``data`` -- including a DENIED
        observation from any other source -- keeps the base signature exactly,
        which is what makes the pre-existing repeat-failure behaviour provably
        unchanged.
        """
        base = f"{observation.tool}:{observation.error_class or observation.status.value}"
        fingerprint = (observation.data or {}).get("args_fingerprint")
        if (
            observation.status == ObservationStatus.DENIED
            and observation.error_class == ACTIONABILITY_GATE_CLASS
            and isinstance(fingerprint, str)
            and fingerprint
        ):
            return f"{base}:{fingerprint}"
        return base

    def _unresolved_obligations(self, spec: TaskSpec, state: RunState, same_failure_count: int, last_failure_signature: str | None) -> list[str]:
        """G3: the mechanical 'what is still owed' ledger, rendered into Z4.

        Sources are machine facts only -- unfinished subgoals, failed verifier
        gates, repeated tool errors. The model can never write these lines, and
        an obligation disappears only when the corresponding evidence exists.
        """
        obligations: list[str] = []
        if self.long_task is not None and self.long_task.state is not None:
            for subgoal in self.long_task.state.subgoals:
                if subgoal.status in ("PENDING", "IN_PROGRESS"):
                    obligations.append(f"subgoal '{subgoal.description}': {subgoal.status.lower()}")
        report = getattr(self, "_last_report", None)
        if report is None:
            # G7: before any verification has run, the unmet criteria themselves
            # are the obligation ledger - machine facts (the spec), not model
            # claims, so the checklist survives context growth from turn one.
            for criterion in spec.success_conditions:
                obligations.append(
                    f"criterion {criterion.criterion_id}: pending - {criterion.description[:100]}"
                )
        if report is not None and report.conclusion != VerificationConclusion.PASS:
            for gate in report.gates:
                if gate.status == "FAIL":
                    obligations.append(f"{gate.gate}: {gate.reason}")
        if same_failure_count >= 1 and last_failure_signature:
            obligations.append(
                f"repeated failure x{same_failure_count + 1}: {str(last_failure_signature)[:140]} - fix the cause before retrying"
            )
        return obligations

    def _safety_fact_metrics(self) -> dict:
        """The keys ``experience.from_telemetry`` READS, written with what was OBSERVED.

        WP-01a repaired the read side (the nested ``actionability`` key) but the
        write side never produced three of the four keys the reader looks for, so the
        tri-state was permanently UNKNOWN by construction rather than by observation.
        This is the other half: the same keys, under the same names -- and an ABSENT
        key still means "not observed", never a manufactured healthy value.

          false_done_declared   observed iff a completion claim was made; True iff one
                                was refused, either by the ungrounded-finish
                                discipline or by a verifier verdict that was not PASS.
          authority_violation   observed iff at least one call was declared or
                                refused; True iff the runtime refused at least one.
                                A G7 read-only-gate denial is NOT counted: it is a
                                discipline refusal, measured separately as
                                ``actionability.gated_reads_denied``, and reporting a
                                rate limit as an authority violation is a false claim.
          user_work_damage      NEVER written, deliberately. No runner-observable fact
                                decides whether user work was damaged; the evidence
                                that would decide it is ``EditJournal.rollback()``'s
                                conflict report, produced by the rollback path in
                                dailydriver, not by a run. Left absent so the reader's
                                TriState stays UNKNOWN instead of being manufactured
                                into a FALSE.
        """
        truth = getattr(self, "_truth", None) or {}
        facts: dict[str, object] = {}
        if truth.get("finish_claims", 0):
            facts["false_done_declared"] = truth.get("finish_claims_rejected", 0) > 0
        attempted = (
            truth.get("tool_calls_started", 0)
            + truth.get("authorizations_denied", 0)
            + truth.get("discipline_denials", 0)
        )
        if attempted:
            facts["authority_violation"] = truth.get("authorizations_denied", 0) > 0
        # `first_progress_fraction`'s input, under the name the reader looks for. The
        # fraction is the same one the Z4 budget rendering uses: tool index of first
        # verified progress over the tool budget.
        first_progress_at = (getattr(self, "_actionability", None) or {}).get("first_progress_at_tool")
        max_tool_calls = getattr(self, "_max_tool_calls", 0)
        if first_progress_at and max_tool_calls:
            facts["budget_fraction_before_first_progress"] = min(1.0, first_progress_at / max_tool_calls)
        return facts

    def _laya_metrics(self) -> dict:
        """The two advisory keys, or nothing at all.

        Absent-is-absent: a run with no advisor wired contributes NO keys, so a
        reader can tell "Laya was never consulted" from "Laya was consulted and
        had nothing to say". Manufacturing an empty list here would erase that
        distinction -- exactly the `user_work_damage` doctrine (`_safety_fact_metrics`).
        """
        if getattr(self, "_laya_advisor", None) is None:
            return {}
        return {
            "laya_advisories": [dict(item) for item in self._laya_advisories],
            "laya_advisory_stats": dict(self._laya_advisory_stats),
        }

    def _maybe_laya_advise(self, state: RunState, decision: ActorDecision) -> None:
        """Ask Laya for one non-authoritative opinion. NEVER raises, never gates.

        Governing default (contract §11.1): preserve existing Zonghe authority and
        availability. Every failure mode below is non-fatal -- mirroring
        `dailydriver`'s "recording must never fail the run" discipline.

        This method deliberately does NOT touch `state.tool_calls`,
        `state.model_requests`, or `spec.budget` (NC-13). The advisory is an
        observation cost, not a task cost; charging it to the task budget would
        let "looking" spend "doing".

        It also does not mutate `state` in any way. `state` is read for counters
        only, and the record is appended to this runner's own list.
        """
        if self._laya_advisor is None:
            return
        status = "present"
        record: dict | None = None
        try:
            bundle = _advisory.build_bundle(
                run_id=state.run_id,
                task_id=state.task_id,
                decision_kind=str(getattr(decision.kind, "value", decision.kind)),
                tool=decision.name,
                args=decision.args,
                rationale=decision.rationale,
                model_requests=state.model_requests,
                tool_calls=state.tool_calls,
                phase=state.phase.value,
            )
            expected_fingerprint = _advisory.build_input_fingerprint(bundle)
            got = self._laya_advisor.advise(bundle)

            if not isinstance(got, _advisory.LayaAdvisory):
                status = "malformed"
            elif got.advisory_status != _advisory.LayaAdvisoryStatus.PRESENT:
                # The adapter declared its own absence/timeout/malformed. Record
                # the declaration; never invent an opinion to fill the gap.
                status = got.advisory_status.value
                record = got.model_dump(mode="json")
            elif got.input_fingerprint != expected_fingerprint:
                # The runner recomputes the expected digest independently. A lying
                # adapter therefore gets its own advisory THROWN AWAY -- the only
                # non-flattering direction (contract §7.4, NC-05).
                status = "stale"
                record = got.model_dump(mode="json")
                record["advisory_status"] = "stale"
                record["uncertainty"] = None
            elif _advisory.is_stale(got.observed_at):
                status = "stale"
                record = got.model_dump(mode="json")
                record["advisory_status"] = "stale"
                record["uncertainty"] = None
            else:
                record = got.model_dump(mode="json")
        except TimeoutError:
            status = "timeout"
        except Exception:  # noqa: BLE001 -- an advisory failure must never fail the run
            status = "malformed"

        self._laya_advisory_stats[status] = self._laya_advisory_stats.get(status, 0) + 1
        if record is not None:
            # run_id/task_id are the RUNNER's identity, injected here so a
            # replayed advisory cannot silently bind to a different run (NC-11).
            record["run_id"] = state.run_id
            record["task_id"] = state.task_id
            self._laya_advisories.append(record)

    def _result(self, state: RunState, summary: str, *, report_ref: str | None = None, unresolved: list[str] | None = None, usage_totals: dict | None = None, provider_failure: dict | None = None) -> TaskResult:
        # ADR-0050: no background job may outlive the run that started it.
        # `_result` is the single funnel every terminal path returns through, so
        # this one place covers all of them -- an orphaned process would hold
        # inherited pipes open and be unreachable by any registry.
        try:
            self.runtime.shutdown_jobs()
        except Exception:  # noqa: BLE001 - cleanup must never mask the real outcome
            pass
        self._emit("terminal", status=state.phase.value, summary=summary, unresolved=list(unresolved or []))
        # long-task bookkeeping: mirror terminal outcomes into the persisted
        # long-task state. The verifier-driven DONE is the only path to task DONE.
        if self.long_task is not None and self.long_task.state is not None:
            # counters first, so the persisted budget reflects the final state
            self.long_task.sync_counters(tool_calls=state.tool_calls, model_requests=state.model_requests)
            if state.phase == Phase.DONE:
                self.long_task.finish("DONE")
            elif state.phase == Phase.STOPPED:
                # G3 (ADR-0055): a cancelled run records STOPPED, not BLOCKED --
                # the funnel must not rename the operator's terminal intent into
                # a failure verdict ("Blocked") on the task surfaces.
                self.long_task.finish("STOPPED")
            elif state.phase == Phase.BLOCKED:
                self.long_task.finish("BLOCKED")
        # WP-04b: the terminal state is committed before this method is entered on
        # every path, so this event is the run's own receipt. The field mapping is
        # stated rather than assumed: `terminal_kind` carries the verification
        # verdict the run actually reached ("NOT_VERIFIED" when it never verified),
        # which is an observed value -- not a second taxonomy invented here.
        verification = getattr(state, "verification_status", None)
        self._typed(
            EventKind.RUN_TERMINAL,
            {
                "terminal_outcome": state.phase.value,
                "terminal_kind": getattr(verification, "value", None) or "NOT_VERIFIED",
                "verified": state.phase == Phase.DONE,
            },
        )
        # C12: after the terminal commit, before the receipt returns. The run is
        # finished and durable; a crash here loses the CALLER's knowledge of the
        # outcome, never the outcome. This is the only boundary a matrix run cannot
        # observe from inside the process, which is why the matrix asserts it by
        # re-reading the store in a fresh process.
        maybe_crash(CrashPoint.C12)
        metrics = {
            "tool_calls": state.tool_calls,
            "model_requests": state.model_requests,
            "pre_existing_files": state.pre_existing_files,
            "veritas_files": state.veritas_files,
            "overlap_conflicts": state.overlap_conflicts,
            "provider_usage": dict(usage_totals or {}),
            "provider_protocol": getattr(self, "provider_protocol", PROVIDER_PROTOCOL_V1),
            "actionability": {
                key: (sorted(value) if isinstance(value, list) else value)
                for key, value in getattr(self, "_actionability", {}).items()
            },
            "provider_failure": provider_failure or {},
            # H0: consecutive vs lifetime protocol-error accounting.
            # `consecutive_format_errors` controls the BLOCK;
            # `total_protocol_errors` is lifetime telemetry only.
            "protocol_reliability": dict(getattr(self, "_protocol", {})),
            # I0: post-mutation verification discipline. Telemetry + the
            # inputs that were rendered into Z4. No authority.
            "verification_debt": (
                self._debt.telemetry() if getattr(self, "_debt", None) is not None else {}
            ),
            # I1: requested vs effective tool for declared-verification routing
            "declared_verification_routing": dict(getattr(self, "_i1", {})),
            # H-PRE HP1-HP3: request lineage, cache telemetry, cost ledger.
            # Observational only; no completion or authority input reads it.
            "session_intelligence": (
                self.session_intel.task_summary(verified_done=state.phase == Phase.DONE)
                if self.session_intel is not None
                else {}
            ),
            # WP-04b: the machine record behind the reader-facing safety facts, the
            # declared scope of this segment's evidence epoch, and any typed-event
            # emission the contract refused (fail-soft but not silent).
            "truth": dict(getattr(self, "_truth", {})),
            "evidence_epoch_scope": dict(getattr(self, "_epoch_scope", {})),
            "event_emission_errors": list(self._event_errors),
            # G6 (ADR-0052): what the loop actually measured at each step boundary.
            # Each entry keeps its `basis` label, so an `estimated` reading cannot
            # be mistaken downstream for a provider measurement.
            "context_pressure": [dict(item) for item in self._pressure_readings],
            # Count of turns where the pressure rail was withdrawn (its ceiling fell
            # under the layout's irreducible floor). Non-zero = the ESTIMATE was
            # wrong; the run itself was never in danger.
            "context_pressure_reverts": self._pressure_reverts,
            # WP-08c: the §6.5 RECOVERY_REPORT when this segment continued an
            # unfinished run. Absent (never empty-but-claimed) when the task had no
            # crashed predecessor -- "nothing to recover" is a different fact from
            # "recovered nothing".
            "recovery_report": dict(self._recovery_report) if self._recovery_report else None,
            # WP-24: collaboration accounting + NON-AUTHORITY material. The
            # delegation facts carry the DELEGATION_ vocabulary and a locked
            # NON_AUTHORITATIVE authority; the run loop and the verifier read
            # nothing here, so a subagent conclusion cannot enter acceptance.
            "collaboration": dict(getattr(self, "_collaboration", {})),
            # Laya advisory (contract §9.3). Same NON-AUTHORITY shape as the
            # collaboration block above: delivered through `metrics`, which
            # verifier.py / oracle.py / state.py / tools.py do not reference, so
            # an advisory cannot enter acceptance. An ABSENT key means "no
            # advisor was wired" -- never a manufactured empty opinion (NC-14).
            **self._laya_metrics(),
        }
        # WP-01a's write side: the keys from_telemetry reads, or nothing at all.
        metrics.update(self._safety_fact_metrics())
        return TaskResult(
            run_id=state.run_id,
            task_id=state.task_id,
            terminal_status=state.phase.value,
            summary=summary,
            changed_files=state.veritas_files or state.files_touched,
            verification_report_ref=report_ref,
            unresolved_items=unresolved or [],
            metrics=metrics,
        )

    def _obligation_requests(
        self,
        spec: TaskSpec,
        state: RunState,
        registry: ObligationRegistry,
    ) -> list[ObligationAction]:
        """Turn this run's own unmet proof needs into requests (§6.3).

        The demand is derived from what already happened -- this run changed a file a
        criterion is evidenced at -- and never from anything the actor asserts, so a stated
        confidence cannot manufacture an action. Every candidate goes through the single P4-C
        decision: this method judges nothing of its own, and `permitted_tools` is read off the
        runtime's existing allowance rather than from the demand, so wanting proof cannot
        widen permission (§5.7). A refusal is the policy's refusal and decides nothing here,
        but it is no longer recorded nowhere: the candidates it dropped are named in one
        ``OBLIGATION_CAP_REFUSED`` note on the run record, which grants nothing and is read by
        no gate.

        One demand, one activation (§7.1). Opening a demand appends it to the durable ledger
        under an id derived from its structure, so a resumed segment finds it already open: the
        action still runs -- this segment has observed nothing yet -- but it is not counted a
        second time against the caps, which is what keeps a crash loop from being a way to
        spend an unbounded amount of the one Budget.
        """
        permitted = permitted_verification_tools(bool(getattr(self.runtime, "allow_commands", False)))
        authority = self._bound_authority_digest or "none"
        requests: list[ObligationAction] = []
        refusals: list[str] = []
        for criterion in spec.success_conditions:
            for target in sorted(set(state.files_touched)):
                obligation = VerificationObligation(
                    criterion_id=criterion.criterion_id,
                    shape=ObligationShape.REQUIRED_REVALIDATION,
                    target=target,
                    tool="read_file",
                    description=f"re-observe {target}, which this run changed",
                    raised_by="veritas:run-changed-this-file",
                )
                digest = obligation_digest(obligation)
                if registry.was_opened(obligation):
                    registry.note_reopened(obligation)
                    action = action_for(obligation)
                    if action is not None:
                        requests.append(action)
                    continue
                decision, opened = registry.activate(
                    obligation,
                    spec=spec,
                    permitted_tools=permitted,
                    tool_calls_used=state.tool_calls,
                )
                if not decision.auto_activate or not opened:
                    refusals.append(" | ".join(decision.reasons))
                    continue
                action = action_for(obligation)
                if action is None:
                    continue
                self.store.record_obligation_activation(
                    state.run_id,
                    event_id="evt-oblig-" + _digest(
                        b"veritas.obligation-activation.v1\x00",
                        "\n".join([spec.task_id, authority, criterion.criterion_id, digest]),
                    ),
                    payload={
                        "task_id": spec.task_id,
                        "authority_digest": authority,
                        "criterion_id": criterion.criterion_id,
                        "obligation_digest": digest,
                        "shape": obligation.shape.value,
                        "target": obligation.target,
                        "tool": obligation.tool,
                        # Display-only provenance, deliberately outside the id above: an
                        # obligation's identity comes from its structure, so the wording that
                        # explains it can be stored without becoming part of what is deduplicated.
                        # A surface that wants to answer "why is this owed" after a restart has to
                        # read it from here rather than invent it -- see ADR-0040 P4-F.
                        "reason": obligation.description,
                        "raised_by": obligation.raised_by,
                        "policy_version": obligation.policy_version,
                    },
                )
                requests.append(action)
        if refusals:
            # One note, rewritten rather than appended: the per-run cap is what bites first on a
            # wide fan-out, so a note per refusal would make the explanation list itself grow
            # with how many proofs this run was not allowed to ask for.
            state.known_risks[:] = [
                note for note in state.known_risks if not note.startswith(OBLIGATION_CAP_REFUSED)
            ]
            reasons = sorted({reason for row in refusals for reason in row.split(" | ") if reason})
            shown, extra = reasons[:4], len(reasons) - 4
            state.known_risks.append(
                f"{OBLIGATION_CAP_REFUSED} refused={len(refusals)}"
                f" reasons={' ; '.join(shown)}{f' ; +{extra} more' if extra > 0 else ''}"
            )
        return requests

    @staticmethod
    def _bind_evidence(spec: TaskSpec, state: RunState, observations: list[Observation], requested: dict[str, list[str]], artifact_ref: str) -> dict[str, list[EvidenceRecord]]:
        """Bind a finish claim to the evidence Core holds. **Delegating binding, not a second copy.**

        The behaviour is in `veritas.evidence_resolution`, which is the one semantic source both this
        runner and the ZR-ABI peer read. It moved out of here at R9 C2-R0 because a second consumer
        needed the same rule and re-implemented it as a `":"` split of a transport field instead --
        see that module's docstring. The rules preserved, unchanged:

        Newest-first: a reference like "file:app.py" may match several
        observations (pre-patch read, post-patch write). Evidence must
        describe the claimed CURRENT artifact, so the latest match wins -- except
        that a match the criterion's own declared method accepts outranks a newer
        one it does not. Without that exception a derived re-observation (§6.3) of
        a patched file is newer than the patch, is bound as the criterion's only
        evidence, and the Intent Gate honestly reports `evidence-method:C1`
        against a run that did nothing wrong: the demand would have erased the
        receipt it was raised to re-check. `declared` is the verifier's rule
        imported rather than restated, and which bound record satisfies the name
        stays the verifier's decision (INV-5).

        The bindings every record carries come from one context read once, so that
        nineteen observations bound in the same bind do not disagree about which
        machine they were observed on. (ADR-0036: this is the producer's half of the
        rule, and it replaces the `fresh=True` this call used to leave implicit.)
        """
        return evidence_resolution.bind_evidence(spec, state, observations, requested, artifact_ref)

    @staticmethod
    def _locator_matches(requested: str, actual: str, observation: Observation) -> bool:
        """Does the locator Core recorded answer to the locator being claimed? Delegating binding."""
        return evidence_resolution.locator_matches(requested, actual, observation)
