"""M6A -- read-only MemoryGraph v0.1 -> Z3 recall adapter.

Read-only integration contract; mechanically verified by M6A.

MEMORY_HAS_NO_TRUTH_AUTHORITY. This module contributes CONTEXT, never truth:

* it never decides which claim is true, never resolves a conflict, never picks a
  winner, never seeds or mutates the graph;
* it never touches TaskSpec, permissions, allowed_paths, allow_commands, budget,
  the Verifier or DONE authority;
* when anything is wrong it contributes ``[]`` and reports a diagnostic.

READ-ONLY, STATED PRECISELY
    This adapter does not claim to *prevent* filesystem or database writes. It
    never issues a write, never opens the graph for writing, and refuses to open
    a store that does not already exist (``MemoryGraph(path)`` creates the file
    when absent, so existence is checked BEFORE construction). The stronger
    property -- that the on-disk bytes and the claim/relation counts are
    unchanged across a full integration run -- is established by EVIDENCE in
    M6A (§15 direct-read probe, §18 probe around treatment), not asserted from
    method intent.

Optional by construction: the external package is imported lazily and ONLY when
the feature flag is on. With the flag off, importing this module must not import
``veritas_memory_graph`` at all.

Feature flag: ``VERITAS_MEMORY_GRAPH`` (default OFF).

Everything here works on MemoryGraph's frozen ``to_dict()`` serialisation, so the
adapter depends on the public shape rather than on attribute internals:

    Claim.to_dict()         -> id, content, scope, source, source_ref, ...
    RetrievalResult.to_dict() -> claim, fts_rank, scope_match, temporal_status,
                                 relation_context, conflicts, reason_codes,
                                 attached_via
    ConflictSet.to_dict()   -> conflict_id, claims, evidence, scope_relation,
                               temporal_overlap, resolution_status,
                               explanation_codes
"""

from __future__ import annotations

import os
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

FEATURE_FLAG = "VERITAS_MEMORY_GRAPH"
REQUIRED_VERSION = "0.1.0"
GRAPH_FILENAME = "graph.sqlite3"

_SQLITE_MAGIC = b"SQLite format 3\x00"

RETRIEVAL_LIMIT_PER_SCOPE = 3
MAX_PRIMARY_CLUSTERS = 3
MAX_CHARS_PER_CLAIM = 512
TRUNCATION_MARKER = " [TRUNCATED]"

UNRESOLVED = "UNRESOLVED"

# --- diagnostics (telemetry only; never model-visible except via MG_OK lines) --
MG_DISABLED = "MG_DISABLED"
MG_PACKAGE_UNAVAILABLE = "MG_PACKAGE_UNAVAILABLE"
MG_STORE_ABSENT = "MG_STORE_ABSENT"
MG_SCOPE_REJECTED = "MG_SCOPE_REJECTED"
MG_STORE_CORRUPT = "MG_STORE_CORRUPT"
MG_VERSION_MISMATCH = "MG_VERSION_MISMATCH"
MG_RETRIEVAL_ERROR = "MG_RETRIEVAL_ERROR"
MG_OK = "MG_OK"

# Words that would smuggle a truth decision into the projected memory. The
# projector is representational only.
#
# §5H: the guard is enforced against ADAPTER-GENERATED control/metadata syntax,
# never against arbitrary raw claim text. Raw memory content is DATA: a claim
# whose text quotes ``winner=...`` must not be rewritten and must not crash the
# adapter. The projector itself never invents such a field.
_FORBIDDEN_TOKENS = ("winner=", "truth=", "selected=", "preferred=", "authoritative=")


def feature_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """OFF unless explicitly enabled. Any value other than a truthy token = OFF."""
    env = os.environ if environ is None else environ
    return str(env.get(FEATURE_FLAG, "")).strip().lower() in ("1", "true", "yes", "on")


def graph_path_for(repo_root: Path, meta_root: Path | None = None) -> Path:
    """<meta_root>/project-memory/graph.sqlite3 -- the SAME metadata-root
    discipline the app already uses for l1.sqlite3 / l2.sqlite3. Never inside the
    user's repository.

    H2: the naming rule is asked for, not re-derived. This module used to spell
    ``f".{repo.name}.veritas"`` a second time; the app passes an explicit ``meta_root``
    today, so the fallback only ever ran in isolation -- which is exactly how a duplicated
    rule survives until the day it disagrees.
    """
    from . import environment  # lazy: the location authority owns the environment contract

    repo = Path(repo_root)
    meta = Path(meta_root) if meta_root is not None else environment.meta_root_for(repo)
    return meta / "project-memory" / GRAPH_FILENAME


@dataclass
class RecallOutcome:
    """What one recall attempt produced. ``lines`` is the ONLY model-visible part."""

    diagnostic: str
    lines: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def contributed(self) -> bool:
        return bool(self.lines)


# ---------------------------------------------------------------------------
# projection
# ---------------------------------------------------------------------------


def _clip(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_CHARS_PER_CLAIM:
        return text, False
    return text[: MAX_CHARS_PER_CLAIM - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER, True


def _reason_codes(entry: Mapping[str, Any]) -> list[str]:
    """Real ``RetrievalResult.reason_codes`` shape: [{"code":..., "params":{...}}].

    ``Reason.code`` is annotated ``str`` but is in practice a ``ReasonCode``
    member -- a ``str``-mixin Enum whose ``str()`` is ``"ReasonCode.X"``. Only
    the frozen CODE is model-visible here, so the enum VALUE is used whenever the
    member exposes one; a plain string passes through unchanged.
    """
    out: list[str] = []
    for reason in entry.get("reason_codes") or []:
        code = reason.get("code") if isinstance(reason, Mapping) else reason
        if not code:
            continue
        value = getattr(code, "value", code)
        text = value if isinstance(value, str) else str(value)
        if text not in out:
            out.append(text)
    return out


def _relation_identity(evidence: Mapping[str, Any]) -> str:
    """The identity available from the PUBLIC ``Relation.to_dict()`` shape.

    v0.1's public serialisation exposes ``kind``/``src_id``/``dst_id`` but NOT a
    relation id (``Relation.rowid`` exists on the dataclass and is deliberately
    not part of ``to_dict()``), so the relation is identified by that triple.
    """
    kind = evidence.get("kind")
    src = evidence.get("src_id")
    dst = evidence.get("dst_id")
    return f"relation={kind} src={src} dst={dst}"


class MemoryContextProjector:
    """Deterministic representation of merged MemoryGraph material.

    Preserves, per rendered claim: claim id, text, scope, scope_match,
    provenance, temporal status, reason codes, conflict ids, relation identity
    and kind, relation context, and attached_via. It never emits a winner/truth
    selection and never truncates an identity field (only claim text is clipped).

    BOUNDING (§5F): ``max_primary_clusters`` limits CONFLICT-AWARE CLUSTERS, not
    naive primary rows. A cluster is a set of primary claims linked by an
    unresolved conflict set, plus the rival-only claims that unresolved conflict
    requires. A selected unresolved conflict is therefore ATOMIC: it may render
    more physical claim entries than ``max_primary_clusters``.
    """

    def __init__(self, *, max_primary_clusters: int = MAX_PRIMARY_CLUSTERS) -> None:
        self.max_primary_clusters = max_primary_clusters

    def project(
        self,
        clusters: Sequence[Mapping[str, Any]],
        conflict_sets: Mapping[str, Mapping[str, Any]],
    ) -> list[str]:
        lines: list[str] = []
        # metadata segments are collected separately so the authority guard can
        # be enforced on adapter-generated syntax only (§5H)
        metadata: list[str] = []

        for cluster in list(clusters)[: self.max_primary_clusters]:
            primaries = list(cluster.get("primaries") or [])
            if not primaries:
                continue
            for entry in primaries:
                out, meta = self._render_primary(entry, conflict_sets)
                lines.extend(out)
                metadata.extend(meta)
            for rival in cluster.get("rivals") or []:
                out, meta = self._render_rival(primaries[0], rival, conflict_sets)
                lines.extend(out)
                metadata.extend(meta)

        joined = "\n".join(metadata)
        for token in _FORBIDDEN_TOKENS:
            if token in joined:
                raise AssertionError(f"projector emitted forbidden token {token!r}")
        return lines

    # -- rendering ---------------------------------------------------------

    @staticmethod
    def _render_primary(
        entry: Mapping[str, Any], conflict_sets: Mapping[str, Mapping[str, Any]]
    ) -> tuple[list[str], list[str]]:
        text, truncated = _clip(str(entry.get("text") or ""))
        head = (
            f"[MG claim={entry['claim_id']} scope={entry.get('scope')} "
            f"match={entry.get('scope_match')} source={entry.get('provenance')} "
            f"status={entry.get('temporal_status')}]"
        )
        meta: list[str] = [head]
        out: list[str] = [head, text]

        reasons = entry.get("reason_codes") or []
        if reasons:
            line = "reason=" + ",".join(reasons)
            out.append(line)
            meta.append(line)

        for cid in entry.get("conflicts") or []:
            line = _conflict_line(cid, conflict_sets)
            out.append(line)
            meta.append(line)

        for rc in entry.get("relation_context") or []:
            line = (
                f"context={rc.get('kind')} dir={rc.get('direction')} "
                f"claim={rc.get('claim_id')} scope={rc.get('claim_scope')} "
                f"source={rc.get('claim_provenance')}"
            )
            out.append(line)
            meta.append(line)

        if truncated:
            line = f"note=TRUNCATED_AT_{MAX_CHARS_PER_CLAIM}"
            out.append(line)
            meta.append(line)
        return out, meta

    @staticmethod
    def _render_rival(
        primary: Mapping[str, Any],
        rival: Mapping[str, Any],
        conflict_sets: Mapping[str, Mapping[str, Any]],
    ) -> tuple[list[str], list[str]]:
        text, truncated = _clip(str(rival.get("text") or ""))
        head = (
            f"[MG rival-of={primary['claim_id']} claim={rival['claim_id']} "
            f"scope={rival.get('scope')} match={rival.get('scope_match')} "
            f"source={rival.get('provenance')} status={rival.get('temporal_status')} "
            f"via={rival.get('attached_via')}]"
        )
        meta: list[str] = [head]
        out: list[str] = [head, text]

        for cid in rival.get("conflicts") or []:
            line = _conflict_line(cid, conflict_sets)
            out.append(line)
            meta.append(line)

        if truncated:
            line = f"note=TRUNCATED_AT_{MAX_CHARS_PER_CLAIM}"
            out.append(line)
            meta.append(line)
        return out, meta


def _conflict_line(
    conflict_id: str, conflict_sets: Mapping[str, Mapping[str, Any]]
) -> str:
    """One conflict line, rendered from the ACTUAL serialized ConflictSet.

    Nothing is hardcoded: the relation kind and the resolution status come from
    ``ConflictSet.to_dict()``. A resolved conflict is therefore never rendered as
    UNRESOLVED, and an attached claim that is not in a contradiction is never
    turned into one.
    """
    cs = conflict_sets.get(conflict_id) or {}
    evidence = cs.get("evidence") or {}
    status = cs.get("resolution_status")
    return (
        f"conflict={conflict_id} {_relation_identity(evidence)} "
        f"state={status} scope_relation={cs.get('scope_relation')} "
        f"temporal_overlap={cs.get('temporal_overlap')}"
    )


# ---------------------------------------------------------------------------
# backend
# ---------------------------------------------------------------------------


class MemoryGraphBackend:
    """One MemoryGraph instance PER THREAD.

    The constructor does NOT open anything; ``recall`` lazily imports, validates
    and opens. A missing database is reported, never created.
    """

    def __init__(
        self,
        *,
        graph_path: Path,
        scopes: Sequence[str],
        limit: int = RETRIEVAL_LIMIT_PER_SCOPE,
        enabled: bool | None = None,
        projector: MemoryContextProjector | None = None,
    ) -> None:
        self.graph_path = Path(graph_path)
        self.scopes = [str(s) for s in scopes]
        self.limit = int(limit)
        self.enabled = feature_enabled() if enabled is None else bool(enabled)
        self.projector = projector or MemoryContextProjector()
        self._local = threading.local()
        self.diagnostics: list[dict] = []

    # -- thread-local graph ownership --------------------------------------

    def _thread_graph(self):
        return getattr(self._local, "graph", None)

    def _set_thread_graph(self, graph) -> None:
        self._local.graph = graph

    def close(self) -> None:
        """Close ONLY this thread's instance."""
        graph = self._thread_graph()
        if graph is not None:
            try:
                graph.close()
            finally:
                self._local.graph = None

    # -- recall -------------------------------------------------------------

    def recall(self, query: str) -> RecallOutcome:
        if not self.enabled:
            return self._diag(MG_DISABLED)

        # 1. lazy import -- only ever reached when the flag is ON
        try:
            import veritas_memory_graph as mg  # noqa: PLC0415
        except Exception as exc:  # noqa: BLE001
            return self._diag(MG_PACKAGE_UNAVAILABLE, {"error": f"{type(exc).__name__}: {exc}"})

        # 2. frozen version check
        version = getattr(mg, "__version__", None)
        if version != REQUIRED_VERSION:
            return self._diag(MG_VERSION_MISMATCH, {"found": version, "required": REQUIRED_VERSION})

        # 3. scope validation -- reject, never broaden.
        #    `validate_scope` is NOT re-exported from the package root (it lives in
        #    veritas_memory_graph.contracts), so import it from there. Catching only
        #    ScopeSyntaxError keeps a genuine adapter bug from being mislabelled as a
        #    scope rejection.
        try:
            from veritas_memory_graph.contracts import (  # noqa: PLC0415
                ScopeSyntaxError,
                validate_scope,
            )
        except Exception as exc:  # noqa: BLE001
            return self._diag(MG_PACKAGE_UNAVAILABLE, {"error": f"{type(exc).__name__}: {exc}"})
        for scope in self.scopes:
            try:
                validate_scope(scope)
            except ScopeSyntaxError as exc:
                return self._diag(MG_SCOPE_REJECTED, {"error": str(exc), "scope": scope})

        # 4. EXISTENCE CHECK BEFORE CONSTRUCTION -- MemoryGraph(path) CREATES the
        #    file when absent, which would violate the read-only contract.
        if not self.graph_path.is_file():
            return self._diag(MG_STORE_ABSENT, {"path": str(self.graph_path)})

        # 4b. READ-ONLY PRE-FLIGHT. MemoryGraph's Store.__init__ opens a
        #     connection and THEN runs its schema statements; when those fail the
        #     connection is never closed, so the handle (and the file lock) leaks
        #     for the life of the process. Worse, a zero-byte or non-SQLite file
        #     would be silently initialised into a brand-new schema -- a WRITE.
        #     A read-only header + probe detects exactly that class without
        #     leaving a writable handle behind.
        try:
            with open(self.graph_path, "rb") as handle:
                header = handle.read(16)
        except OSError as exc:
            return self._diag(MG_STORE_ABSENT, {"path": str(self.graph_path), "error": str(exc)})
        if header != _SQLITE_MAGIC:
            return self._diag(
                MG_STORE_CORRUPT,
                {"error": "not a SQLite database (bad header)", "path": str(self.graph_path)},
            )
        try:
            probe = sqlite3.connect(
                self.graph_path.resolve().as_uri() + "?mode=ro", uri=True
            )
            try:
                tables = {
                    row[0]
                    for row in probe.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
            finally:
                probe.close()
        except sqlite3.Error as exc:
            return self._diag(MG_STORE_CORRUPT, {"error": f"{type(exc).__name__}: {exc}"})
        if "claims" not in tables:
            # A present-but-uninitialised (or foreign) SQLite file would be
            # silently initialised into a fresh MemoryGraph schema by the
            # constructor -- a WRITE. Refuse instead.
            return self._diag(
                MG_STORE_CORRUPT,
                {"error": "not a MemoryGraph v0.1 store (no 'claims' table)", "path": str(self.graph_path)},
            )

        # 5. open (thread-local), retrieve, merge, project.
        #    Containment boundary for the whole retrieval pipeline: any failure
        #    here contributes [] plus a diagnostic and leaves the legacy path
        #    untouched. The projector's forbidden-token guard is a deliberate
        #    invariant and is NOT swallowed.
        try:
            graph = self._thread_graph()
            if graph is None:
                graph = mg.MemoryGraph(str(self.graph_path))
                self._set_thread_graph(graph)
            bundles = [
                graph.retrieve(query, scope=scope, limit=self.limit).to_dict()
                for scope in self.scopes
            ]
            clusters, conflict_sets = self._aggregate(bundles)
            lines = self.projector.project(clusters, conflict_sets)
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001
            name = type(exc).__name__
            if "Integrity" in name or "Database" in name or "corrupt" in str(exc).lower():
                return self._diag(MG_STORE_CORRUPT, {"error": f"{name}: {exc}"})
            return self._diag(MG_RETRIEVAL_ERROR, {"error": f"{name}: {exc}"})

        return RecallOutcome(
            diagnostic=MG_OK,
            lines=lines,
            detail={"bundles": bundles, "clusters": clusters, "conflict_sets": conflict_sets},
        )

    # -- occurrence-aware aggregation --------------------------------------

    def _aggregate(
        self, bundles: Sequence[Mapping[str, Any]]
    ) -> tuple[list[dict], dict[str, dict]]:
        """Occurrence-aware merge over the frozen three-call retrieval.

        ALL occurrences are retained until cluster assembly. A claim id is
        PRIMARY iff ANY occurrence has ``attached_via is None``; its canonical
        primary occurrence is the earliest PRIMARY occurrence in the frozen scope
        order, so an earlier ATTACHED occurrence can never suppress a later
        PRIMARY one. Metadata from the other occurrences is unioned by stable id
        onto the cluster (never onto the canonical primary's real scope fields).
        """
        occurrences: dict[str, list[dict]] = {}
        order: list[str] = []
        conflict_sets: dict[str, dict] = {}

        for scope_rank, bundle in enumerate(bundles):
            for cs in bundle.get("conflict_sets") or []:
                cid = cs.get("conflict_id")
                if cid and cid not in conflict_sets:
                    conflict_sets[cid] = cs
            for call_order, result in enumerate(bundle.get("results") or []):
                claim = result.get("claim") or {}
                cid = claim.get("id")
                if not cid:
                    continue
                entry = {
                    "claim_id": cid,
                    "text": claim.get("content"),          # Claim.to_dict key is `content`
                    "scope": claim.get("scope"),           # the claim's REAL scope
                    "provenance": _provenance_ref(claim),
                    "temporal_status": result.get("temporal_status"),
                    "scope_match": result.get("scope_match"),
                    "attached_via": result.get("attached_via"),
                    "reason_codes": _reason_codes(result),
                    "conflicts": list(result.get("conflicts") or []),
                    "relation_context": _relation_context(result),
                    "scope_rank": scope_rank,
                    "call_order": call_order,
                }
                occurrences.setdefault(cid, []).append(entry)
                if cid not in order:
                    order.append(cid)

        # canonical primary occurrence per claim id (PRIMARY occurrences only)
        primaries: dict[str, dict] = {}
        for cid, occs in occurrences.items():
            prim = [o for o in occs if o["attached_via"] is None]
            if not prim:
                continue
            primaries[cid] = min(prim, key=_occ_key)

        # §5C: stable, deterministic union of occurrence metadata, ordered by
        # first appearance under the frozen scope-call order.
        for cid, canonical in primaries.items():
            merged_reasons: list[str] = []
            merged_conflicts: list[str] = []
            merged_context: list[dict] = []
            for occ in sorted(occurrences[cid], key=_occ_key):
                for code in occ["reason_codes"]:
                    if code not in merged_reasons:
                        merged_reasons.append(code)
                for cf in occ["conflicts"]:
                    if cf not in merged_conflicts:
                        merged_conflicts.append(cf)
                for rc in occ["relation_context"]:
                    if rc not in merged_context:
                        merged_context.append(rc)
            canonical = dict(canonical)
            canonical["reason_codes"] = merged_reasons
            canonical["conflicts"] = merged_conflicts
            canonical["relation_context"] = merged_context
            primaries[cid] = canonical

        # §5E/§5F: conflict-aware clustering. Primaries linked by an UNRESOLVED
        # conflict set are ONE atomic cluster, so a both-sides-primary
        # contradiction can neither disappear nor be split by the bound.
        parent = {cid: cid for cid in primaries}

        def find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

        for cs in conflict_sets.values():
            if cs.get("resolution_status") != UNRESOLVED:
                continue
            members = [m.get("id") for m in cs.get("claims") or [] if isinstance(m, Mapping)]
            linked = [m for m in members if m in primaries]
            for other in linked[1:]:
                union(linked[0], other)

        groups: dict[str, list[str]] = {}
        for cid in primaries:
            groups.setdefault(find(cid), []).append(cid)

        # rival-only claims: rendered ONLY when a selected unresolved conflict
        # requires them, and NEVER for a claim that has any primary occurrence
        # (that claim stays primary -- no downgrade).
        rivals_by_cluster: dict[str, list[dict]] = {}
        assigned: set[str] = set()
        for cid in order:
            if cid in primaries or cid in assigned:
                continue
            rival = min(occurrences[cid], key=_occ_key)
            for cf in rival["conflicts"]:
                cs = conflict_sets.get(cf)
                if not cs or cs.get("resolution_status") != UNRESOLVED:
                    continue
                for member in cs.get("claims") or []:
                    other = member.get("id") if isinstance(member, Mapping) else None
                    if other and other != cid and other in primaries:
                        rivals_by_cluster.setdefault(find(other), []).append(rival)
                        assigned.add(cid)
                        break
                if cid in assigned:
                    break

        clusters: list[dict] = []
        for root, members in groups.items():
            members.sort(key=lambda c: _occ_key(primaries[c]))
            cluster_conflicts: list[str] = []
            for c in members:
                for cf in primaries[c]["conflicts"]:
                    if cf not in cluster_conflicts:
                        cluster_conflicts.append(cf)
            clusters.append(
                {
                    "cluster_id": root,
                    "primaries": [primaries[c] for c in members],
                    "rivals": sorted(rivals_by_cluster.get(root, []), key=_occ_key),
                    "conflict_ids": cluster_conflicts,
                    "order_key": _occ_key(primaries[members[0]]),
                }
            )
        clusters.sort(key=lambda c: c["order_key"])
        return clusters, conflict_sets

    def _diag(self, diagnostic: str, detail: dict | None = None) -> RecallOutcome:
        record = {"diagnostic": diagnostic, "detail": detail or {}}
        self.diagnostics.append(record)
        return RecallOutcome(diagnostic=diagnostic, lines=[], detail=record["detail"])


def _occ_key(entry: Mapping[str, Any]) -> tuple:
    """Deterministic occurrence order: frozen scope-call order, then MemoryGraph's
    own returned order within the call."""
    return (entry.get("scope_rank", 0), entry.get("call_order", 0))


def _provenance_ref(claim: Mapping[str, Any]) -> str:
    """Compact provenance identity from the REAL Claim.to_dict keys
    (`source` / `source_ref`). Never invented -- absent becomes 'unknown'."""
    source = claim.get("source")
    source_ref = claim.get("source_ref")
    if source and source_ref:
        return f"{source}:{source_ref}"
    if source:
        return str(source)
    if source_ref:
        return str(source_ref)
    return "unknown"


def _relation_context(result: Mapping[str, Any]) -> list[dict]:
    """Flatten the real ``relation_context`` shape
    ([{kind, direction, claim:{...}}]) into identity-only entries."""
    out: list[dict] = []
    for rc in result.get("relation_context") or []:
        if not isinstance(rc, Mapping):
            continue
        claim = rc.get("claim") or {}
        out.append(
            {
                "kind": rc.get("kind"),
                "direction": rc.get("direction"),
                "claim_id": claim.get("id"),
                "claim_scope": claim.get("scope"),
                "claim_provenance": _provenance_ref(claim),
            }
        )
    return out
