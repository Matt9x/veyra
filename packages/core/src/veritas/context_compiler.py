"""Cache-Aware Context Compiler (MVP).

Layered context assembly for provider prefix caches. The idea is simple and the
whole design serves it: **bytes that stay the same must sit in front of bytes that
change.**

Zones, in wire order:

    Z0  immutable prefix       decision protocol + tool inventory (stable per revision)
    Z1  project snapshot       TaskSpec constraints + repo digest (stable per task)
    Z2  append-only convo      observations, oldest first, appended per turn
    Z3  dynamic references     known risks, open questions
    Z4  current turn           phase, current goal, closing instruction

Guarantees:

- Deterministic: the same inputs produce byte-identical output (sorted JSON keys,
  fixed zone order, no timestamps, no iteration over sets).
- Dynamic content (Z2-Z4) can never alter the bytes of Z0 or Z1 -- not by ordering,
  not by compaction, not by budget pressure.
- Budget pressure shrinks Z2/Z3 first; the last resort drops the repo digest, which
  is a *declared* Z1 change: the cache epoch explains it instead of hiding it.
- The Cache Epoch counts deliberate prefix invalidations and records why, per zone.
  Compaction inside Z2 does not bump the epoch: it changes bytes after Z1, which is
  exactly the region a prefix cache re-reads anyway.

This module does not talk to providers and does not change authority semantics: the
consumer (ContextBuilder) keeps returning a single string, and every fact that the
verifier or oracle uses is untouched.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field

from .contracts import Observation, TaskSpec
from .reminders import escape_model_content
from .state import RunState

ZONES = ("Z0", "Z1", "Z2", "Z3", "Z4")

# UPG10.1: the fields that may be delivered IN-HISTORY instead of rewritten
# into the cached Z1 prefix. A queued update keeps Z1 bytes (and therefore the
# provider's prefix cache) stable: the new content renders as a Z2
# system_update entry, which lives after the cacheable prefix anyway. The
# whitelist is a contract: any other field must keep taking the explicit
# Z1-rewrite path with its declared cache-epoch bump.
IN_HISTORY_FIELDS = frozenset({"hot_memories", "skills_index", "instruction_snapshot"})

_DECISION_PROTOCOL = (
    "Return exactly one JSON ActorDecision object. One tool call per turn. "
    "propose_criterion only for an unmappable candidate condition; it never changes what counts as done. "
    "propose_finish only when every success condition actually holds."
)

_CLOSING_INSTRUCTION = (
    "Decide the next action. Preserve user work; stay inside allowed_paths; "
    "never modify must_not_modify paths."
)

# G6: rendered into Z4 whenever the read-only / no-progress streak crosses this
# threshold. Unlike the G2 history checkpoints this restatement is uncapped: it
# is recomputed from machine facts every turn and can never be exhausted.
_ACTIONABILITY_THRESHOLD = 3
# The two facts below are owned by `runner.py` (READ_ONLY_HARD_GATE,
# BLOCKING_UNKNOWN_PREFIX), and this module CANNOT import them: `runner.py`
# imports `tool_schema_fingerprint` from here, so the dependency runs one way.
# They are therefore restated as literals, following the precedent in
# `settlement.py` ("Kept as literals rather than imported so this module does not
# depend on the runtime it is meant to judge"), and
# `tests/test_phase_a_actionability_directive.py` pins each literal to the
# runner's own constant so the restatement cannot drift from the rule it describes.
_READ_ONLY_HARD_GATE_MIRROR = 10
_BLOCKING_UNKNOWN_PREFIX_MIRROR = "BLOCKING_UNKNOWN:"
# PHASE A: the escape hatch this directive refers to already existed and was never
# named here. Measured consequence, from the committed real-model dogfood runs
# (runtime/beta/g6-metrics/): `gated_reads_denied` of 35-58 per run with
# `declared_blocking_unknown_count == 0` in every run -- the gate denied reads tens
# of times and the sanctioned way past it was used zero times. The literal token and
# the read-only clause existed in the system prompt and in the denial message, but a
# model that is mid-exploration reads the current-turn directive, not the prompt it
# was given 40 turns ago. So the directive now states the exact contract: the spelling
# of the declaration, and the fact that reads stop being served without it.
#
# This changes NO gate behaviour: the threshold, the denial, and the admission path
# are untouched. It only makes the existing contract legible at the moment it applies.
_ACTIONABILITY_DIRECTIVE = (
    "You are in a sustained read-only/no-progress stretch. "
    f"Undeclared reads stop being served at {_READ_ONLY_HARD_GATE_MIRROR} consecutive read-only calls. "
    "Choose one: "
    "(A) execute the smallest justified edit or verification now; "
    "(B) name the specific unknown that blocks action in the next tool call's rationale, written exactly as "
    f"'{_BLOCKING_UNKNOWN_PREFIX_MIRROR} <the specific unknown>', and perform only the minimum targeted read to resolve it; "
    "(C) declare the task blocked if the required information is unavailable. "
    "Do not continue broad exploration."
)


def _intent_line(request: str) -> str:
    """Collapse the TaskSpec request into a single bounded recency-side line."""
    collapsed = " ".join(str(request).split())
    return collapsed[:200]


def _dumps(payload: object) -> str:
    """Deterministic serialization: sorted keys, no whitespace surprises."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _escape_deep(value: object) -> object:
    """WP01 (OPT02): walk a JSON-shaped structure and neutralize reminder-tag
    literals in EVERY string -- keys and values.

    The compiler's zones are dicts of nested dicts/lists; real observations
    arrive as structured records whose untrusted strings sit one or more
    levels down. A top-level-only escape leaves those reachable by an
    injection. The escape is a no-op unless the literal is present, so clean
    inputs stay byte-identical. Trusted harness literals (protocol text,
    directives) contain no tag and pass through unchanged.
    """
    if isinstance(value, str):
        return escape_model_content(value)
    if isinstance(value, dict):
        return {escape_model_content(key) if isinstance(key, str) else key: _escape_deep(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_escape_deep(item) for item in value]
    return value


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


@dataclass
class ZoneState:
    """Per-zone content hash, for explaining epoch changes zone by zone."""

    hashes: dict[str, str] = field(default_factory=dict)


@dataclass
class CompiledContext:
    """A compiled context plus everything a cache-aware caller needs.

    A compiled context is a *candidate* until :meth:`ContextCompiler.commit` is
    called on it. Compiling is side-effect free: speculative compilations (budget
    shrink passes, dry runs) must never advance the epoch, because the provider
    never saw them.
    """

    text: str
    prefix_hash: str
    cache_epoch: int
    epoch_reasons: list[str]
    telemetry: dict
    zone_hashes: dict[str, str] = field(default_factory=dict)

    def telemetry_block(self) -> dict:
        """Machine-readable telemetry, safe to log (no content, only shapes)."""
        return dict(self.telemetry)


class ContextCompiler:
    """Compiles Z0-Z4 for one task session and tracks its cache epoch.

    One instance per task run: the epoch is a session-local counter over prefix
    changes, which is the granularity at which "why did my prefix cache break" has an
    answer.
    """

    def __init__(self) -> None:
        self._epoch = 0
        self._last_prefix_hash: str | None = None
        self._last_zone_hashes: ZoneState = ZoneState()
        # UPG10.1: field -> {"content", "reason"}. Set by queue_update; once a
        # field is active here it renders as a Z2 system_update entry every
        # compile and never re-enters Z1, so the prefix stays stable.
        self._in_history: dict[str, dict[str, str]] = {}

    def queue_update(self, field: str, payload: object, reason: str) -> None:
        """Deliver ``field`` in-history from the next compile onward.

        The deepseek ``in-history`` pattern, adapted to the zone model: a
        prompt-ish input changed, but rewriting the cached prefix would
        invalidate the provider's prefix cache for a one-line change. Instead
        the new content rides as a Z2 entry (post-prefix, cache-re-readable)
        with its content hash and the reason. The field must be whitelisted;
        anything else keeps the explicit Z1-rewrite path.
        """
        if field not in IN_HISTORY_FIELDS:
            raise ValueError(
                f"field {field!r} is not in the in-history whitelist {sorted(IN_HISTORY_FIELDS)}; "
                "rewrite Z1 explicitly and let the cache epoch record the change"
            )
        self._in_history[field] = {"content": payload, "reason": reason}

    def compile(
        self,
        spec: TaskSpec,
        state: RunState,
        observations: Iterable[Observation | str],
        *,
        repo_digest: dict | None = None,
        rendered_observations: list | None = None,
        shrink_notes: list[str] | None = None,
        hot_memories: list[str] | None = None,
        recalls: list[str] | None = None,
        budget: dict | None = None,
        obligations: list[str] | None = None,
        actionability: dict | None = None,
        unverified_changes: list[str] | None = None,
        pending_verification: list[dict] | None = None,
        completion_readiness: dict | None = None,
        convergence_directive: str | None = None,
        agents_md: dict | None = None,
    ) -> CompiledContext:
        zones = self._build_zones(
            spec, state, observations,
            repo_digest=repo_digest,
            rendered_observations=rendered_observations,
            hot_memories=hot_memories,
            recalls=recalls,
            budget=budget,
            obligations=obligations,
            actionability=actionability,
            unverified_changes=unverified_changes,
            pending_verification=pending_verification,
            completion_readiness=completion_readiness,
            convergence_directive=convergence_directive,
            agents_md=agents_md,
        )
        text = "\n".join(f"⟦{name}:{label}⟧ {content}" for name, label, content in _WIRES(zones))

        zone_hashes = {name: _hash(content) for name, content in zones.items()}
        prefix_hash = _hash(zones["Z0"] + "\n" + zones["Z1"])

        reasons: list[str] = []
        if self._last_prefix_hash is None:
            hypothetical_epoch = 1
            reasons.append("initial compilation")
        elif prefix_hash != self._last_prefix_hash:
            # purely hypothetical until commit(): a discarded candidate computes the
            # epoch it *would* have, without moving the timeline
            hypothetical_epoch = self._epoch + 1
            for zone in ("Z0", "Z1"):
                if zone_hashes[zone] != self._last_zone_hashes.hashes.get(zone):
                    reasons.append(f"{zone} content changed")
            if shrink_notes:
                reasons.extend(shrink_notes)
        else:
            hypothetical_epoch = self._epoch
        # Z2/Z3/Z4 changes do not bump the epoch: they live after the cacheable
        # prefix, so a provider re-reads them anyway. Only Z0/Z1 changes invalidate.

        total_chars = len(text)
        telemetry = {
            "zones": {name: {"chars": len(content), "hash": zone_hashes[name]} for name, content in zones.items()},
            "total_chars": total_chars,
            "prefix_chars": len(zones["Z0"]) + len(zones["Z1"]) + 1,
            "prefix_hash": prefix_hash,
            # must equal CompiledContext.cache_epoch: both are the *hypothetical*
            # epoch of this candidate; only commit() moves the timeline
            "cache_epoch": hypothetical_epoch,
            "epoch_reasons": reasons,
            "prefix_share_of_context": round((len(zones["Z0"]) + len(zones["Z1"])) / total_chars, 4) if total_chars else 0.0,
            # UPG10.1: what this compile delivered in-history instead of
            # rewriting into the cached prefix.
            "system_updates": {"count": len(self._in_history), "fields": sorted(self._in_history)},
        }

        # NOTE: intentionally no state mutation here. compile() is side-effect free;
        # commit() below is the only thing that advances the epoch.
        return CompiledContext(
            text=text,
            prefix_hash=prefix_hash,
            cache_epoch=hypothetical_epoch,
            epoch_reasons=reasons,
            telemetry=telemetry,
            zone_hashes=zone_hashes,
        )

    def commit(self, compiled: CompiledContext) -> None:
        """Advance the epoch timeline to this compiled context, exactly once.

        Call this when the context is actually emitted to the provider. Speculative
        compilations (budget shrink passes, dry runs) are never committed, so a
        candidate that was tried and discarded leaves no false invalidation behind.
        """
        self._epoch = compiled.cache_epoch
        self._last_prefix_hash = compiled.prefix_hash
        self._last_zone_hashes = ZoneState(hashes=dict(compiled.zone_hashes))

    # -- zone construction ----------------------------------------------------

    def _build_zones(
        self,
        spec: TaskSpec,
        state: RunState,
        observations: Iterable[Observation | str],
        *,
        repo_digest: dict | None,
        rendered_observations: list | None,
        hot_memories: list[str] | None,
        recalls: list[str] | None,
        budget: dict | None = None,
        obligations: list[str] | None = None,
        actionability: dict | None = None,
        unverified_changes: list[str] | None = None,
        pending_verification: list[dict] | None = None,
        completion_readiness: dict | None = None,
        convergence_directive: str | None = None,
        agents_md: dict | None = None,
    ) -> dict[str, str]:
        # UPG9.4 (ADR-0067): everything below that did not originate in this
        # module is untrusted model-visible content -- tool output, user
        # messages, memory, model-influenced state. One escape at this single
        # entry point is the whole contract: no call site scatters its own
        # escaping. The escape is a no-op unless a literal reminder tag is
        # present, so unchanged inputs stay byte-identical.
        request_text = escape_model_content(spec.request)
        tool_inventory = [{"name": name, "kind": kind} for name, kind in sorted(_TOOL_INVENTORY)]
        z0 = {
            "zone": "Z0",
            "role": "immutable-prefix",
            "protocol": _DECISION_PROTOCOL,
            # sorted by name: the wire order of the inventory is part of the cached
            # bytes, so it must never depend on dict or insertion order
            "tool_inventory": tool_inventory,
        }
        z1: dict = {
            "zone": "Z1",
            "role": "project-snapshot",
            "task": request_text,
            "allowed_paths": list(spec.allowed_paths),
            "must_not_modify": list(spec.must_not_modify),
            "success_conditions": [criterion.model_dump(mode="json") for criterion in spec.success_conditions],
        }
        if repo_digest is not None:
            z1["repo_digest"] = repo_digest
        # UPG10.1: once hot_memories is queued in-history it NEVER re-enters
        # Z1 -- the queued content rides in Z2 instead, keeping the cached
        # prefix bytes stable across the update.
        if hot_memories and "hot_memories" not in self._in_history:
            # L1 hot project memory: part of the stable session snapshot. Changing
            # L1 changes Z1 bytes, which is a *declared* cache-epoch reason -- it
            # must never reach into Z0.
            z1["hot_memories"] = [escape_model_content(str(memory)) for memory in hot_memories]
        # PW-2.2 (AGENTS_MD): the caller (ContextBuilder) resolves the flag,
        # collects and escapes the material; this zone only RENDERS the payload
        # it is handed. A change in it is a DECLARED Z1 change -- the cache
        # epoch records "Z1 content changed", never a silent rewrite and never
        # a Z0 touch. The payload already carries TaskSpec-won constraints.
        if agents_md is not None:
            z1["agents_md"] = agents_md
        z3 = {
            "zone": "Z3",
            "role": "dynamic-references",
            "known_risks": [escape_model_content(str(risk)) for risk in state.known_risks],
            "open_questions": [escape_model_content(str(question)) for question in state.open_questions],
        }
        if recalls:
            # L2 episodic recall: dynamic by definition, lives after the prefix
            z3["recalls"] = [escape_model_content(str(recall)) for recall in recalls]
        z4 = {
            "zone": "Z4",
            "role": "current-turn",
            "phase": state.phase,
            "current_goal": state.current_goal,
            "instruction": _CLOSING_INSTRUCTION,
            # G6: the task intent is restated at the recency end of the context on
            # every turn. Z1 also carries it, but Z1 lives in the cached prefix --
            # hundreds of tokens away once Z2 grows -- and the beta read-only spin
            # (75 read-only tools, checkpoints ignored) showed distant goals lose
            # to recency. Machine fact from TaskSpec; the model can never write it.
            "task_intent": _intent_line(request_text),
        }
        if budget is not None:
            # budget awareness is current-turn information by definition: it
            # changes every turn, so it must live AFTER the cacheable prefix
            z4["budget"] = dict(budget)
        if obligations:
            # G3: mechanical unresolved-obligations ledger (unmet criteria,
            # failed gates/commands, unfinished subgoals). Rendered into Z4 so
            # it survives compaction of the dynamic history. Computed from
            # machine facts only; the model can never write these lines.
            # Criteria text originates in the TaskSpec, so it is still escaped
            # like every other untrusted string.
            z4["unresolved_obligations"] = [escape_model_content(str(item)) for item in obligations]
        if actionability and (
            int(actionability.get("read_only_streak", 0)) >= _ACTIONABILITY_THRESHOLD
            or int(actionability.get("tools_since_last_progress", 0)) >= _ACTIONABILITY_THRESHOLD
        ):
            # G6: uncapped current-turn actionability restatement. The G2 ACTION
            # CHECKPOINT notes live in history and were issued at most 6 times, so
            # a model that ignores them (beta read-only spin, streak 75) eventually
            # stops being reminded at all. This block is re-rendered every turn
            # from machine facts, cannot be exhausted, and lives in Z4 so it
            # survives history compaction.
            z4["actionability"] = {
                "read_only_streak": int(actionability.get("read_only_streak", 0)),
                "tools_since_last_progress": int(actionability.get("tools_since_last_progress", 0)),
                "directive": _ACTIONABILITY_DIRECTIVE,
            }
        if unverified_changes:
            # I0.1: machine-owned post-mutation obligation. Rendered while it holds,
            # gone the moment a fresh post-mutation verification lands. The model
            # can never write or clear this.
            z4["unverified_changes"] = [escape_model_content(str(change)) for change in unverified_changes]
        if pending_verification:
            # I0.3: the TaskSpec's OWN verification plan, rendered mechanically.
            # No second testing semantics are introduced here.
            z4["pending_verification"] = [dict(item) for item in pending_verification]
        if completion_readiness:
            # I0.4: what is proven and what is still owed. Never auto-finishes.
            z4["completion_readiness"] = dict(completion_readiness)
        if convergence_directive:
            # I0.5: directive only -- there is no hard gate behind it.
            z4["convergence_directive"] = convergence_directive
        # UPG10.1: in-history system_update entries ride AFTER the conversation
        # entries -- same cache-re-readable region, newest last.
        update_entries = [
            {
                "type": "system_update",
                "field": field,
                "reason": self._in_history[field]["reason"],
                "content_hash": _hash(_dumps(self._in_history[field]["content"])),
                "content": self._in_history[field]["content"],
            }
            for field in sorted(self._in_history)
        ]
        raw_entries = (
            rendered_observations if rendered_observations is not None else [str(o) for o in observations]
        )
        escaped_entries = [escape_model_content(entry) if isinstance(entry, str) else entry for entry in raw_entries]
        # WP01 (OPT02): the deep pass is the CLOSURE of the escape contract --
        # it covers structured observation records, in-history update payloads,
        # pending-verification items, goals and every other nested string the
        # per-call-site escapes above cannot reach. Idempotent, so strings the
        # sites above already escaped are unchanged.
        zones = {
            "Z0": _dumps(z0),
            "Z1": _dumps(_escape_deep(z1)),
            "Z2": _dumps(
                {
                    "zone": "Z2",
                    "role": "append-only-conversation",
                    "entries": _escape_deep(escaped_entries + update_entries),
                }
            ),
            "Z3": _dumps(_escape_deep(z3)),
            "Z4": _dumps(_escape_deep(z4)),
        }
        return zones


_WIRE_LABELS = {
    "Z0": "immutable-prefix",
    "Z1": "project-snapshot",
    "Z2": "append-only-conversation",
    "Z3": "dynamic-references",
    "Z4": "current-turn",
}


def _WIRES(zones: dict[str, str]):
    for name in ZONES:
        yield name, _WIRE_LABELS[name], zones[name]


# The model-facing words for each authority Capability (PW-1.8 single source).
# Kind is not authority -- TOOL_POLICY.capability is -- but a lie shown to the
# model is still a lie, so the bridge between the two registers is itself a
# frozen constant (pinned by test_adr0047 and test_pw18).
CAPABILITY_MODEL_WORDS = {
    "READ": "read-only",
    "WRITE": "mutating",
    "COMMAND": "executing",
    "NETWORK": "network",
}


def model_tool_inventory() -> tuple[tuple[str, str], ...]:
    """The tools the model is SHOWN, DERIVED from the frozen tables (PW-1.8).

    Source of truth: ``tools.TOOL_POLICY`` (whose agreement with the
    ``ToolRuntime`` definitions and ``tool_catalog.TOOL_PARAMETERS`` is
    import-time-guarded there), mapped through ``CAPABILITY_MODEL_WORDS`` and
    sorted so the Z0 wire order is stable and derived, never incidental. A new
    tool with a policy row shows up here automatically; a tool without one
    cannot reach the model at all.
    """
    from .tools import TOOL_CAPABILITY

    return tuple(
        sorted(
            (name, CAPABILITY_MODEL_WORDS[capability.name])
            for name, capability in TOOL_CAPABILITY.items()
        )
    )


_TOOL_INVENTORY = model_tool_inventory()


def tool_schema_fingerprint() -> str:
    """Deterministic fingerprint of the tool inventory the model is shown.

    H-PRE HP1: the durable request header records whether the tool schema moved
    between requests, so a tool-inventory change is reported as
    TOOL_SCHEMA_CHANGED rather than being folded into a generic prefix change.
    """
    return _dumps([{"name": name, "kind": kind} for name, kind in sorted(_TOOL_INVENTORY)])
