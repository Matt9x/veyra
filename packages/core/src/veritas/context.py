"""Bounded context assembly for the agent loop (P4 Context Engine v1).

Guarantees carried over from V0.1:
- TaskSpec constraints (request, allowed_paths, must_not_modify, success
  conditions) are never dropped, even under a tiny budget.
- The rendered context is a single JSON string bounded by ``max_chars``.

New in P4:
- Optional ``repo_digest`` section (repo tree + git orientation + Python
  symbols) supplied by :class:`veritas.repomap.RepoMap`.
- Observation compaction policy: the most recent observations stay in full,
  older ones are summarized, and failures keep their error payload for repair.

G6 (ADR-0052, Option B): ``build`` accepts an optional ``max_chars_override``. It replaces
*only* the effective ceiling the four-step shrink ladder compares against, deriving
it from the already-declared ``max_chars`` via :mod:`veritas.token_meter`. The ladder itself,
the compiler, and ``compaction_generation`` are unchanged: a lower ceiling can only make
the ladder start **earlier**. It can never shrink Z0/Z1 by itself and it can never
suppress the terminal ``ValueError`` -- constraint conservation is guaranteed by
construction, not by a test.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from pathlib import Path

from .agents_md import AgentsMdCollection, collect_agents_md
from .compaction import CompactionBreaker
from .context_compiler import CompiledContext, ContextCompiler
from .contracts import Observation, ObservationStatus, TaskSpec
from .repomap import RepoMap
from .state import RunState

DEFAULT_MAX_CHARS = 30_000
DEFAULT_RECENT_FULL = 12
# Per-record cap on any single string field inside observation data, so one
# huge tool output cannot consume the whole context budget.
_MAX_FIELD_CHARS = 2_000

# WP01 (OPT03): a string that already carries the tool layer's UPG9.3
# head/tail truncation marker is a STRUCTURED truncation -- the tool layer
# spent its one display budget putting the pointer (artifact clause) in the
# marker and the newest diagnostics in the tail. A later layer that clips
# such a string to its first N chars destroys exactly the recovery protocol
# and the tail error. The regex recognizes the marker tools.py emits so the
# clip can preserve head + marker + tail and keep the kept/total counts true
# for the text the model finally sees.
_TRUNCATION_MARKER_RE = re.compile(
    r"\n\.\.\.\[truncated: showing head/tail; kept (?P<kept>\d+) of (?P<total>\d+) bytes(?P<clause>[^\]]*)\]\n"
)


def _utf8_len(value: str) -> int:
    return len(value.encode("utf-8", errors="replace"))


def _clip_string(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    matches = list(_TRUNCATION_MARKER_RE.finditer(value))
    if matches:
        # Structured: re-clip around the LAST marker, keeping the pointer and
        # the tail, and re-state kept bytes for the text actually shown.
        match = matches[-1]
        marker = match.group(0)
        if limit > len(marker) + 2:
            side = (limit - len(marker)) // 2
            head, tail = value[: match.start()], value[match.end() :]
            new_head, new_tail = head[:side], tail[-side:] if side else ""
            kept = _utf8_len(new_head) + _utf8_len(new_tail)
            total = match.group("total")
            rebuilt = f"\n...[truncated: showing head/tail; kept {kept} of {total} bytes{match.group('clause')}]\n"
            return new_head + rebuilt + new_tail
    # Unstructured: keep head AND tail -- the newest error/summary line lives
    # at the tail, and a head-only cut is what loses it.
    half = max(1, limit // 2)
    kept = _utf8_len(value[:half]) + _utf8_len(value[-half:])
    total = _utf8_len(value)
    return f"{value[:half]}\n...[clipped: showing head/tail; kept {kept} of {total} bytes]\n{value[-half:]}"


def _clip(value: object, limit: int = _MAX_FIELD_CHARS) -> object:
    if isinstance(value, str):
        return _clip_string(value, limit)
    if isinstance(value, dict):
        return {key: _clip(item, limit) for key, item in value.items()}
    if isinstance(value, list):
        return [_clip(item, limit) for item in value]
    return value


def _full_record(observation: Observation) -> dict:
    record = {
        "invocation_id": observation.invocation_id,
        "tool": observation.tool,
        "status": observation.status,
        "data": _clip(observation.data),
        "evidence_refs": observation.evidence_refs,
    }
    if observation.error_class:
        record["error_class"] = observation.error_class
    return record


def _summary_record(observation: Observation) -> dict:
    record = {
        "invocation_id": observation.invocation_id,
        "tool": observation.tool,
        "status": observation.status,
        "evidence_refs": observation.evidence_refs,
        "summarized": True,
    }
    if observation.affected_files:
        record["affected_files"] = observation.affected_files
    # Failed observations keep their error payload: repair depends on it.
    if observation.status != ObservationStatus.SUCCEEDED:
        if observation.error_class:
            record["error_class"] = observation.error_class
        if observation.data:
            record["data"] = _clip(observation.data)
    return record


# WP11 (OPT13): the deterministic working set the extreme-shrink pass keeps.
# Collapsing the conversation to a bare truncation marker threw away exactly
# the facts a repair task needs mid-run: what recently FAILED, which files the
# run touched, and the evidence pointers that survive. The record below is
# machine-derived from the observations themselves -- no LLM summary, no new
# cost, sorted and capped so the same inputs give byte-identical output.
_WORKING_SET_MAX_FILES = 20
_WORKING_SET_MAX_FAILURES = 3
_WORKING_SET_MAX_REFS = 5


def _working_set_record(records: list[Observation | str], *, count: int) -> dict:
    """The collapse record: the truncation facts plus the durable working set."""
    observations = [item for item in records if isinstance(item, Observation)]
    failures = [
        {
            "tool": observation.tool,
            "error_class": observation.error_class or "",
            "invocation_id": observation.invocation_id,
        }
        for observation in observations
        if observation.status != ObservationStatus.SUCCEEDED
    ][-_WORKING_SET_MAX_FAILURES:]
    touched = sorted(
        {file for observation in observations for file in (observation.affected_files or ())}
    )[:_WORKING_SET_MAX_FILES]
    refs: list[str] = []
    for observation in reversed(observations):
        for ref in observation.evidence_refs or ():
            if ref not in refs:
                refs.append(ref)
            if len(refs) >= _WORKING_SET_MAX_REFS:
                break
        if len(refs) >= _WORKING_SET_MAX_REFS:
            break
    working_set: dict = {
        "recent_failures": failures,
        "touched_files": touched,
        "evidence_refs": refs,
    }
    return {"truncated": True, "count": count, "working_set": working_set}


class ContextBuilder:
    def __init__(
        self,
        *,
        max_chars: int = DEFAULT_MAX_CHARS,
        workspace_root: Path | str | None = None,
        recent_full: int = DEFAULT_RECENT_FULL,
        repo_map: RepoMap | None = None,
        # PW-2.1 (COMPACTION_LLM): the caller (the runner) resolves the flag and
        # injects a summarizer callable. None (the default) means the LLM pass
        # NEVER runs and the four-step ladder behaves byte for byte as before.
        llm_compactor: Callable[[str], str] | None = None,
        # PW-2.2 (AGENTS_MD): same shape -- the runner resolves the flag; the
        # builder only renders when told to.
        agents_md_enabled: bool = False,
        # PW-4.5 (progressive disclosure): the caller (runner) resolves discovery
        # and hands the INDEX here. None = no index is rendered at all.
        skills_index: list[dict[str, str]] | None = None,
    ):
        if max_chars <= 0:
            raise ValueError("max_chars must be positive")
        if recent_full <= 0:
            raise ValueError("recent_full must be positive")
        self.max_chars = max_chars
        self.recent_full = recent_full
        self._repo_map: RepoMap | None = None
        if repo_map is not None:
            self._repo_map = repo_map
        elif workspace_root is not None:
            self._repo_map = RepoMap(Path(workspace_root))
        self._workspace_root = Path(workspace_root) if workspace_root is not None else None
        # One compiler per builder = one cache-epoch timeline per task run.
        self._compiler = ContextCompiler()
        # H-PRE HP1: the caller needs the *committed* CompiledContext (zone
        # hashes, prefix hash, cache epoch) to build the durable request header.
        # Only committed candidates land here, so the header always describes
        # bytes the provider actually saw -- speculative shrink passes never do.
        self.last_compiled: CompiledContext | None = None
        # H-PRE HP1: how many times budget pressure compacted Z2. A declared,
        # locally-decidable lineage reason; it never touches Z0/Z1 bytes.
        self.compaction_generation = 0
        # PW-2.1/PW-2.2 state (inert until the runner injects both).
        self._llm_compactor = llm_compactor
        self._llm_breaker = CompactionBreaker()
        self._agents_md_enabled = bool(agents_md_enabled)
        self._agents_md_cache: AgentsMdCollection | None = None
        self._skills_index = list(skills_index) if skills_index else None
        self.llm_compactions = 0
        self.llm_compaction_reverts = 0

    def _commit(self, candidate: CompiledContext, *, compacted: bool) -> str:
        """Commit exactly the context that will be emitted, and remember it."""
        if compacted:
            self.compaction_generation += 1
        self._compiler.commit(candidate)
        self.last_compiled = candidate
        return candidate.text

    def build(
        self,
        spec: TaskSpec,
        state: RunState,
        observations: Iterable[Observation | str],
        *,
        hot_memories: list[str] | None = None,
        recalls: list[str] | None = None,
        budget: dict | None = None,
        obligations: list[str] | None = None,
        actionability: dict | None = None,
        unverified_changes: list[str] | None = None,
        pending_verification: list[dict] | None = None,
        completion_readiness: dict | None = None,
        convergence_directive: str | None = None,
        max_chars_override: int | None = None,
    ) -> str:
        """Compile the context as ordered zones Z0-Z4.

        Same guarantees as before, same shrink ladder -- but the zones make the
        shrink policy cache-aware: budget pressure shrinks Z2/Z3 (which a provider
        re-reads anyway) and never rewrites Z0/Z1 bytes. Dropping the repo digest
        under extreme pressure is the one operation that touches Z1, and the compiler
        records it as a cache-epoch reason instead of letting it pass silently.

        Long-task inputs:
        - ``hot_memories``: the FROZEN L1 snapshot (task-start), rendered into Z1;
        - ``recalls``: L2 recall lines from a registered trigger, rendered into Z3;
        - ``budget``: the observable budget snapshot, rendered into Z4.
        - ``actionability``: G6 machine-fact streaks, rendered into Z4 (uncapped).
        - ``max_chars_override``: G6 early-shrink ceiling. When supplied, the ladder
          compares against it instead of ``self.max_chars``. It is *not* validated against
          a second authority and it is never persisted: the declared ``max_chars``
          remains the only product-level budget. A value at or above ``self.max_chars``
          is inert by construction, because the ladder condition stays ``<= ceiling`` and
          the ceiling only ever decreases.
        """
        records = list(observations)
        if self._skills_index and "skills_index" not in self._compiler._in_history:
            # PW-4.5: the INDEX rides the in-history channel (cache-readable Z2),
            # never Z0/Z1. The bodies are fetched through the `skill` tool.
            self._compiler.queue_update(
                "skills_index", self._skills_index, "skill index discovery (bodies on demand)"
            )
        repo_digest = self._repo_map.digest() if self._repo_map is not None else None
        shrink_notes: list[str] = []
        # G6: the one place the effective ceiling is decided. An override can only
        # lower it (min), so every comparison below is at least as strict as the
        # declared budget it replaces.
        effective_max_chars = self.max_chars
        if max_chars_override is not None:
            if max_chars_override <= 0:
                raise ValueError("max_chars_override must be positive")
            effective_max_chars = min(self.max_chars, max_chars_override)

        agents_md_payload = self._agents_md_payload(spec)
        def _compile_with(rendered: list, digest: dict | None, notes: list[str]):
            return self._compiler.compile(
                spec,
                state,
                [],
                repo_digest=digest,
                rendered_observations=rendered,
                shrink_notes=notes if notes else None,
                agents_md=agents_md_payload,
                hot_memories=hot_memories,
                recalls=recalls,
                budget=budget,
                obligations=obligations,
                actionability=actionability,
                unverified_changes=unverified_changes,
                pending_verification=pending_verification,
                completion_readiness=completion_readiness,
                convergence_directive=convergence_directive,
            )

        # Shrink candidates are speculative compilations: side-effect free. Only the
        # context actually emitted to the provider is committed to the epoch
        # timeline, exactly once -- a candidate that was tried and discarded must not
        # leave a false invalidation behind. The ValueError path commits nothing,
        # because nothing was emitted.
        candidate = _compile_with(self._render_observations(records), repo_digest, shrink_notes)
        if candidate.telemetry["total_chars"] <= effective_max_chars:
            return self._commit(candidate, compacted=False)

        # PW-2.1 pass 0.5: the LLM summarizer, ABOVE the deterministic ladder and
        # BELOW it in preference order -- it runs only when plain pressure already
        # exists, and the deterministic passes remain the fallback. Gate: an
        # injected compactor AND an untripped breaker. Any failure here counts
        # toward the breaker and leaves the ORIGINAL candidate standing: a
        # failing LLM never replaces history with a worse summary.
        if self._llm_compactor is not None and not self._llm_breaker.tripped:
            try:
                from .compaction import summarize_records

                rendered = self._render_observations(records)
                # The LLM pass may keep at most half the rendered records full:
                # a keep_full at or above the record count would summarize
                # nothing, and the deterministic pass 1 (keep_full=3) is a
                # STRICTER fallback than an LLM pass that keeps more than it.
                keep = min(self.recent_full, max(0, len(rendered) // 2))
                summarized = summarize_records(
                    rendered,
                    summarize=self._llm_compactor,
                    keep_full=keep,
                )
                if summarized != rendered:
                    shrink_notes.append("Z2 LLM-compacted (pair-aligned, NON_AUTHORITATIVE) under budget pressure")
                    llm_candidate = _compile_with(summarized, repo_digest, shrink_notes)
                    if llm_candidate.telemetry["total_chars"] <= effective_max_chars:
                        self.llm_compactions += 1
                        self._llm_breaker.record_success()
                        return self._commit(llm_candidate, compacted=True)
                    # The LLM pass did not fit either: fall through to the
                    # deterministic ladder with the ORIGINAL records.
                else:
                    self._llm_breaker.record_success()
            except Exception:  # noqa: BLE001 - the LLM is the optional path
                self._llm_breaker.record_failure()
                self.llm_compaction_reverts += 1
                shrink_notes.clear()

        # Shrink pass 1: summarize everything except the last few observations.
        shrink_notes.append("Z2 compacted to the last 3 entries under budget pressure")
        candidate = _compile_with(self._render_observations(records, keep_full=3), repo_digest, shrink_notes)
        if candidate.telemetry["total_chars"] <= effective_max_chars:
            return self._commit(candidate, compacted=True)

        # Shrink pass 2: collapse the conversation entirely, but keep the
        # deterministic working set (WP11) -- recent failures, touched files
        # and evidence refs survive even this pressure.
        shrink_notes.append("Z2 collapsed to the working-set summary under budget pressure")
        candidate = _compile_with(
            [_working_set_record(records, count=len(records))], repo_digest, shrink_notes
        )
        if candidate.telemetry["total_chars"] <= effective_max_chars:
            return self._commit(candidate, compacted=True)

        # Shrink pass 3 (last resort, declared): drop the repo digest. This is the
        # only shrink that touches Z1, so it is recorded as a cache-epoch reason.
        shrink_notes.append("Z1 repo_digest dropped under extreme budget pressure")
        candidate = _compile_with(
            [_working_set_record(records, count=len(records))], None, shrink_notes
        )
        if candidate.telemetry["total_chars"] > effective_max_chars:
            raise ValueError("context budget is too small for TaskSpec constraints")
        return self._commit(candidate, compacted=True)

    def _agents_md_payload(self, spec: TaskSpec) -> dict | None:
        """The Z1 agents_md payload for this build (PW-2.2).

        Inert unless the runner enabled the flag at construction. Collection
        is cached behind the fingerprint, so a rebuild with no file change
        costs nothing; an edited AGENTS.md is picked up on the next build as
        a DECLARED Z1 change. TaskSpec constraints always win.
        """
        if not self._agents_md_enabled or self._workspace_root is None:
            return None
        self._agents_md_cache = collect_agents_md(self._workspace_root, cache=self._agents_md_cache)
        from .agents_md import render_agents_md_z1

        return render_agents_md_z1(
            self._agents_md_cache,
            spec_allowed_paths=list(spec.allowed_paths),
            spec_must_not_modify=list(spec.must_not_modify),
        )

    def _compile(self, spec: TaskSpec, state: RunState, rendered_observations: list, repo_digest: dict | None, shrink_notes: list[str]):
        return self._compiler.compile(
            spec,
            state,
            [],
            repo_digest=repo_digest,
            rendered_observations=rendered_observations,
            shrink_notes=shrink_notes if shrink_notes else None,
        )

    @staticmethod
    def _base_payload(spec: TaskSpec, state: RunState) -> dict:
        return {
            "task": spec.request,
            "allowed_paths": spec.allowed_paths,
            "must_not_modify": spec.must_not_modify,
            "success_conditions": [criterion.model_dump(mode="json") for criterion in spec.success_conditions],
            "phase": state.phase,
            "current_goal": state.current_goal,
            "known_risks": state.known_risks,
            "open_questions": state.open_questions,
        }

    def _render_observations(self, records: list[Observation | str], *, keep_full: int | None = None) -> list[dict | str]:
        keep = self.recent_full if keep_full is None else keep_full
        rendered: list[dict | str] = []
        for index, item in enumerate(records):
            offset_from_end = len(records) - index
            if isinstance(item, Observation):
                rendered.append(_full_record(item) if offset_from_end <= keep else _summary_record(item))
            else:
                text = str(item)
                rendered.append(text if offset_from_end <= keep else _clip(text, 200))
        return rendered
