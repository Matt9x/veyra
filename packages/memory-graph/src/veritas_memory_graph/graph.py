"""MemoryGraph — the public facade.

Connection contract (frozen): one instance owns one sqlite3.Connection for its
entire lifetime; explicit close(); context-manager supported; single-threaded
(check_same_thread=True); no pool. After close(), every operation raises
MemoryGraphClosedError. ':memory:' survives arbitrarily many operations on one
instance.
"""

from __future__ import annotations

from veritas_memory_graph import contracts as C
from veritas_memory_graph.conflicts import ConflictService
from veritas_memory_graph.explain import ExplainService
from veritas_memory_graph.lifecycle import LifecycleService
from veritas_memory_graph.relations import RelationService
from veritas_memory_graph.retrieval import RetrievalService
from veritas_memory_graph.store import Store


class MemoryGraph:
    def __init__(self, path: str = ":memory:", *, clock: C.Clock | None = None):
        self._store = Store(path)
        self._clock = clock or C.default_clock
        self._closed = False
        self.lifecycle = LifecycleService(self._store, self._clock)
        self.relations = RelationService(self._store, self._clock)
        self.conflicts_svc = ConflictService(self._store, self._clock)
        self._retrieval = RetrievalService(self._store, self._clock,
                                           self.conflicts_svc)
        self._explain = ExplainService()

    # -- connection lifecycle --------------------------------------------------

    def close(self) -> None:
        if not self._closed:
            self._store.close()
            self._closed = True

    def __enter__(self) -> "MemoryGraph":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def json1_available(self) -> bool:
        return self._store.json1_available

    def _require_open(self) -> None:
        if self._closed:
            raise C.MemoryGraphClosedError(
                "MemoryGraph is closed; operations are not permitted"
            )

    # -- lifecycle API (M1) ------------------------------------------------------

    def remember(self, *args, **kwargs) -> C.Claim:
        self._require_open()
        return self.lifecycle.remember(*args, **kwargs)

    def get_claim(self, claim_id: str) -> C.Claim | None:
        self._require_open()
        return self.lifecycle.get_claim(claim_id)

    def supersede(self, old_id: str, new, *, provenance) -> tuple:
        self._require_open()
        return self.lifecycle.supersede(old_id, new, provenance=provenance)

    def retract(self, claim_id: str, *, provenance) -> C.Claim:
        self._require_open()
        return self.lifecycle.retract(claim_id, provenance=provenance)

    def expire(self, claim_id: str, at: str, *, provenance) -> C.Claim:
        self._require_open()
        return self.lifecycle.expire(claim_id, at, provenance=provenance)

    def confirm(self, claim_id: str, at: str, *, provenance) -> C.Claim:
        self._require_open()
        return self.lifecycle.confirm(claim_id, at, provenance=provenance)

    def lineage(self, claim_id: str) -> C.LineageView:
        self._require_open()
        return self.lifecycle.lineage(claim_id)

    # -- relations API (M2) ------------------------------------------------------

    def relate(self, src_id: str, kind, dst_id: str, *, provenance,
               confidence: float | None = None) -> C.Relation:
        self._require_open()
        return self.relations.relate(src_id, kind, dst_id, provenance=provenance,
                                     confidence=confidence)

    def conflicts(self, *, active_only: bool = True, scope: str | None = None,
                  at_time: str | None = None) -> list:
        self._require_open()
        return self.conflicts_svc.conflicts(active_only=active_only, scope=scope,
                                            at_time=at_time)

    def conflicts_for_claim(self, claim_id: str,
                            at_time: str | None = None) -> list:
        self._require_open()
        return self.conflicts_svc.conflicts_for_claim(claim_id, at_time=at_time)

    def provenance_chain(self, claim_id: str) -> tuple:
        self._require_open()
        return self.relations.provenance_chain(claim_id)

    # -- retrieval API (M3) ------------------------------------------------------

    def retrieve(self, query: str, *, scope: str | None = None,
                 at_time: str | None = None, limit: int = 10,
                 include_inactive: bool = False) -> C.RetrievalBundle:
        self._require_open()
        return self._retrieval.retrieve(query, scope=scope, at_time=at_time,
                                        limit=limit,
                                        include_inactive=include_inactive)

    def explain(self, target) -> C.Explanation:
        self._require_open()
        return self._explain.explain(target)

    # -- invariants ---------------------------------------------------------------

    def verify_invariants(self) -> C.InvariantReport:
        """Re-derives stored state from first principles and checks every
        frozen invariant. Defensive; used by tests, the benchmark runner and
        the relation_consistency metric."""
        self._require_open()
        checks: list[C.InvariantCheck] = []

        def add(name: str, ok: bool, detail: str = "") -> None:
            checks.append(C.InvariantCheck(name=name, ok=ok, detail=detail))

        claims = [self._store.row_to_claim(r) for r in self._store.all_claim_rows()]
        by_id = {c.id: c for c in claims}
        relations = [
            self._store.row_to_relation(r) for r in self._store.all_relations()
        ]

        # 1. provenance completeness (G1/G14)
        bad = [
            c.id for c in claims
            if not c.source_ref or c.source not in C.Source
        ]
        bad_rel = []
        for rel in relations:
            if not rel.provenance.source_ref or rel.provenance.source not in C.Source:
                bad_rel.append(f"{rel.kind.value}:{rel.src_id}->{rel.dst_id}")
        add(
            "provenance_complete",
            not bad and not bad_rel,
            f"claims={bad} relations={bad_rel}",
        )

        # 2. status vs derived-from-relations (relation_consistency)
        superseder_edges = {r.dst_id: r.src_id for r in relations
                            if r.kind == C.RelationKind.SUPERSEDES}
        status_bad = []
        for c in claims:
            edge_superseder = superseder_edges.get(c.id)
            if c.status == C.Status.SUPERSEDED:
                if edge_superseder is None:
                    status_bad.append(f"{c.id}: SUPERSEDED without SUPERSEDES edge")
                elif edge_superseder != c.superseded_by or not c.superseded_at:
                    status_bad.append(f"{c.id}: superseded_by cache mismatch")
            elif c.status == C.Status.ACTIVE and edge_superseder is not None:
                status_bad.append(f"{c.id}: ACTIVE but has SUPERSEDES edge")
            elif c.status == C.Status.RETRACTED and not c.retracted_at:
                status_bad.append(f"{c.id}: RETRACTED without retracted_at")
        add("status_consistent_with_relations", not status_bad, "; ".join(status_bad))

        # 3. max one superseder per target
        counts: dict[str, int] = {}
        for r in relations:
            if r.kind == C.RelationKind.SUPERSEDES:
                counts[r.dst_id] = counts.get(r.dst_id, 0) + 1
        branched = [t for t, n in counts.items() if n > 1]
        add("single_superseder_per_target", not branched, f"targets={branched}")

        # 4. no CONTRADICTS + SUPERSEDES on the same pair; no self edges;
        #    no duplicate canonical edges
        pairs: dict[tuple, set] = {}
        structural_bad = []
        seen_edges: set = set()
        for r in relations:
            lo, hi = C.canonical_pair(r.src_id, r.dst_id)
            if r.src_id == r.dst_id:
                structural_bad.append(f"self edge {r.kind.value}:{r.src_id}")
            key = (r.kind.value, lo, hi)
            if key in seen_edges:
                structural_bad.append(f"duplicate edge {key}")
            seen_edges.add(key)
            pairs.setdefault((lo, hi), set()).add(r.kind)
        for (lo, hi), kinds in pairs.items():
            if (C.RelationKind.CONTRADICTS in kinds
                    and C.RelationKind.SUPERSEDES in kinds):
                structural_bad.append(f"CONTRADICTS+SUPERSEDES on ({lo},{hi})")
        add("relation_structure_valid", not structural_bad, "; ".join(structural_bad))

        # 5. DERIVED_FROM / CAUSED_BY acyclicity
        for kind in (C.RelationKind.DERIVED_FROM, C.RelationKind.CAUSED_BY):
            adj: dict[str, set] = {}
            for r in relations:
                if r.kind == kind:
                    adj.setdefault(r.dst_id, set()).add(r.src_id)
            cyclic = _find_cycle(adj)
            add(
                f"{kind.value}_acyclic",
                cyclic is None,
                f"cycle={sorted(cyclic)}" if cyclic else "",
            )

        # 6. validity intervals
        interval_bad = [
            c.id for c in claims
            if c.valid_from and c.valid_until and c.valid_from >= c.valid_until
        ]
        add("validity_intervals_ordered", not interval_bad, f"claims={interval_bad}")

        # 7. FTS synchronization (external content).
        # A plain scan of claims_fts routes through the CONTENT table, so it
        # cannot detect index drift; each claim is probed against the index
        # via a MATCH on its first token instead (M5 invariant-probe finding).
        # Residual gap (documented): a phantom index-only rowid whose claim
        # row was removed is not detectable without a full index walk.
        import re as _re
        claim_rowids = set()
        drifted = []
        for c in claims:
            rid = self._store.rowid_of(c.id)
            if rid is None:  # pragma: no cover - id came from the claims table
                continue
            claim_rowids.add(rid)
            tokens = _re.findall(r"\w+", c.content)
            if not tokens:
                continue  # punctuation-only content has no probeable token
            if not self._store.fts_row_in_index(rid, tokens[0]):
                drifted.append(c.id)
        add(
            "fts_synchronized",
            not drifted,
            f"missing_from_index={sorted(drifted)}",
        )

        return C.InvariantReport(
            ok=all(ch.ok for ch in checks), checks=tuple(checks)
        )


def _find_cycle(adj: dict) -> list | None:
    """Returns a cycle's node list or None (iterative DFS, deterministic)."""
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {n: WHITE for n in adj}
    for all_n in list(adj):
        for r in list(adj[all_n]):
            color.setdefault(r, WHITE)
    for start in sorted(color):
        if color[start] != WHITE:
            continue
        stack = [(start, iter(sorted(adj.get(start, ()))))]
        color[start] = GRAY
        path = [start]
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if color.get(nxt, WHITE) == GRAY:
                    idx = path.index(nxt)
                    return path[idx:]
                if color.get(nxt, WHITE) == WHITE:
                    color[nxt] = GRAY
                    stack.append((nxt, iter(sorted(adj.get(nxt, ())))))
                    path.append(nxt)
                    advanced = True
                    break
            if not advanced:
                color[node] = BLACK
                stack.pop()
                path.pop()
    return None
