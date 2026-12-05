"""Relations service — the five frozen typed edges and every frozen constraint.

Edges are created ONLY by explicit API calls with provenance. No inference, no
transitivity, no text mining, no LLM — ever.
"""

from __future__ import annotations

from veritas_memory_graph import contracts as C
from veritas_memory_graph.lifecycle import apply_supersession
from veritas_memory_graph.store import Store


class RelationService:
    def __init__(self, store: Store, clock: C.Clock):
        self._store = store
        self._clock = clock

    def _now(self) -> str:
        return C.normalize_time(self._clock())

    def relate(
        self,
        src_id: str,
        kind: C.RelationKind | str,
        dst_id: str,
        *,
        provenance,
        confidence: float | None = None,
    ) -> C.Relation:
        prov = C.validate_provenance(provenance)
        if not isinstance(kind, C.RelationKind):
            try:
                kind = C.RelationKind(kind)
            except ValueError:
                raise C.RelationConflictError(
                    f"unknown relation kind {kind!r}; frozen taxonomy: "
                    + ", ".join(k.value for k in C.RelationKind)
                ) from None
        if confidence is not None and not (0.0 <= float(confidence) <= 1.0):
            raise C.MemoryGraphError("relation confidence must be within [0, 1]")

        with self._store.transaction():
            src_row = self._store.get_claim_row(src_id)
            dst_row = self._store.get_claim_row(dst_id)
            if src_row is None:
                raise C.UnknownClaimError(src_id)
            if dst_row is None:
                raise C.UnknownClaimError(dst_id)
            src = self._store.row_to_claim(src_row)
            dst = self._store.row_to_claim(dst_row)

            self._validate_common(src, kind, dst)

            if kind == C.RelationKind.SUPERSEDES:
                apply_supersession(self._store, prov, src, dst, self._now())
            elif kind == C.RelationKind.CONTRADICTS:
                self._validate_no_supersedes_pair(src.id, dst.id)
                c_src, c_dst = C.canonical_pair(src.id, dst.id)
                self._insert(kind, src.id, dst.id, c_src, c_dst, prov, confidence)
            elif kind in (C.RelationKind.DERIVED_FROM, C.RelationKind.CAUSED_BY):
                self._validate_acyclic(kind, src.id, dst.id)
                self._insert(kind, src.id, dst_id, src.id, dst_id, prov, confidence)
            else:  # SUPPORTS
                self._insert(kind, src.id, dst.id, src.id, dst.id, prov, confidence)

        if kind == C.RelationKind.CONTRADICTS:
            lookup = C.canonical_pair(src_id, dst_id)
        else:  # directed kinds store c_src/c_dst in actual direction
            lookup = (src_id, dst_id)
        row = self._store.get_relation_by_pair(kind.value, *lookup)
        return self._store.row_to_relation(row)

    # -- validation helpers ---------------------------------------------------

    def _validate_common(self, src: C.Claim, kind: C.RelationKind,
                         dst: C.Claim) -> None:
        if src.id == dst.id:
            raise C.RelationConflictError("self edges are forbidden")
        if (src.status == C.Status.RETRACTED
                or dst.status == C.Status.RETRACTED):
            raise C.RelationConflictError(
                "relations touching RETRACTED claims are forbidden"
            )
        if kind == C.RelationKind.CONTRADICTS:
            # symmetric: canonical lookup catches both directions
            c_src, c_dst = C.canonical_pair(src.id, dst.id)
        else:
            # directed: only the exact direction is a duplicate
            c_src, c_dst = src.id, dst.id
        dup = self._store.get_relation_by_pair(kind.value, c_src, c_dst)
        if dup is not None:
            raise C.RelationConflictError(
                f"{kind.value} edge already exists between {c_src} and {c_dst}"
            )

    def _validate_no_supersedes_pair(self, a: str, b: str) -> None:
        # SUPERSEDES is directional: check both directions for an existing edge.
        for possible_dst in (a, b):
            edge = self._store.superseder_of(possible_dst)
            if edge is not None and edge["src_id"] in (a, b):
                raise C.RelationConflictError(
                    f"SUPERSEDES already asserted between {a} and {b}; "
                    "CONTRADICTS and SUPERSEDES are mutually exclusive on a pair"
                )

    def _validate_acyclic(self, kind: C.RelationKind, src_id: str,
                          dst_id: str) -> None:
        """New edge src->dst of `kind` (src derived from / caused by dst):
        walking dst's ancestor closure (following src->dst edges of the same
        kind, since dst_id names the ancestor) must never reach src_id."""
        seen: set = set()
        frontier = [dst_id]
        while frontier:
            nxt = []
            for cid in frontier:
                for row in self._store.relations_for(cid, kind.value):
                    if row["src_id"] != cid:
                        continue  # only follow "this node -> its ancestor"
                    parent = row["dst_id"]
                    if parent == src_id:
                        raise C.CycleError(
                            f"{kind.value} edge {src_id}->{dst_id} would create "
                            "a cycle (forbidden)"
                        )
                    if parent not in seen:
                        seen.add(parent)
                        nxt.append(parent)
            frontier = nxt

    def _insert(self, kind, src_id, dst_id, c_src, c_dst, prov, confidence) -> None:
        rel = C.Relation(
            kind=kind, src_id=src_id, dst_id=dst_id, confidence=confidence,
            provenance=prov, created_at=self._now(),
        )
        self._store.insert_relation(rel, c_src, c_dst)

    # -- lineage / provenance chain queries -------------------------------------

    def provenance_chain(self, claim_id: str) -> tuple:
        """DERIVED_FROM lineage: the claim itself followed by its transitive
        sources (oldest last). Raises UnknownClaimError for missing ids."""
        row = self._store.get_claim_row(claim_id)
        if row is None:
            raise C.UnknownClaimError(claim_id)
        chain = [self._store.row_to_claim(row)]
        seen = {claim_id}
        frontier = [claim_id]
        while frontier:
            nxt = []
            for cid in frontier:
                for edge in self._store.relations_for(
                    cid, C.RelationKind.DERIVED_FROM.value
                ):
                    if edge["src_id"] == cid:  # cid derived from edge dst
                        src_id = edge["dst_id"]
                        if src_id not in seen:
                            seen.add(src_id)
                            src_row = self._store.get_claim_row(src_id)
                            if src_row is not None:
                                chain.append(self._store.row_to_claim(src_row))
                                nxt.append(src_id)
            frontier = nxt
        return tuple(chain)
