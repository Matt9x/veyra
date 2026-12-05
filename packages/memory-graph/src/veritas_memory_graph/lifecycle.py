"""Lifecycle service — remember / get / supersede / retract / expire / confirm
/ lineage, and the frozen effective-status rule.

No automatic supersession by recency. No generic update/upsert. Every
lifecycle mutation that requires provenance validates it at the domain layer
before touching the store.
"""

from __future__ import annotations

from veritas_memory_graph import contracts as C
from veritas_memory_graph.store import Store

_LIFECYCLE_MUTATIONS_REQUIRE_PROVENANCE = True  # documentation anchor


def apply_supersession(
    store: Store, prov: C.Provenance, new_claim: C.Claim, old_claim: C.Claim,
    now: str,
) -> C.Relation:
    """Shared SUPERSEDES transition: inserts the edge and moves the target to
    SUPERSEDED with its cache fields. Caller owns the transaction and the
    clock. Used by both lifecycle.supersede() and relations.relate(SUPERSEDES)
    so both paths share every frozen invariant."""
    if old_claim.status == C.Status.SUPERSEDED:
        raise C.SupersessionBranchError(
            f"claim {old_claim.id} is already superseded by {old_claim.superseded_by}"
        )
    if old_claim.status == C.Status.RETRACTED:
        raise C.RelationConflictError(
            f"claim {old_claim.id} is RETRACTED; cannot be superseded"
        )
    if new_claim.status == C.Status.RETRACTED:
        raise C.RelationConflictError(
            f"claim {new_claim.id} is RETRACTED; cannot supersede"
        )
    if new_claim.id == old_claim.id:
        raise C.RelationConflictError("a claim cannot supersede itself")
    lo, hi = C.canonical_pair(new_claim.id, old_claim.id)
    contradicts = store.get_relation_by_pair(C.RelationKind.CONTRADICTS.value, lo, hi)
    if contradicts is not None:
        raise C.RelationConflictError(
            f"CONTRADICTS already asserted between {lo} and {hi}; "
            "SUPERSEDES and CONTRADICTS are mutually exclusive on a pair"
        )
    edge = C.Relation(
        kind=C.RelationKind.SUPERSEDES,
        src_id=new_claim.id,
        dst_id=old_claim.id,
        confidence=None,
        provenance=prov,
        created_at=now,
    )
    store.insert_relation(edge, new_claim.id, old_claim.id)
    store.update_claim(
        old_claim.id,
        status=C.Status.SUPERSEDED.value,
        superseded_by=new_claim.id,
        superseded_at=now,
    )
    return edge


class LifecycleService:
    def __init__(self, store: Store, clock: C.Clock):
        self._store = store
        self._clock = clock

    # -- helpers -------------------------------------------------------------

    def _now(self) -> str:
        return C.normalize_time(self._clock())

    def _claim(self, claim_id: str) -> C.Claim:
        row = self._store.get_claim_row(claim_id)
        if row is None:
            raise C.UnknownClaimError(claim_id)
        return self._store.row_to_claim(row)

    def _require_active_claim(self, claim_id: str) -> C.Claim:
        claim = self._claim(claim_id)
        if claim.status == C.Status.RETRACTED:
            raise C.RelationConflictError(
                f"claim {claim_id} is RETRACTED; operation not permitted"
            )
        return claim

    # -- remember ------------------------------------------------------------

    def remember(
        self,
        content: str,
        scope: str,
        source,
        source_ref: str,
        *,
        confidence: float = 0.5,
        observed_at: str | None = None,
        valid_from: str | None = None,
        valid_until: str | None = None,
        metadata: dict | None = None,
        claim_id: str | None = None,
    ) -> C.Claim:
        if not isinstance(content, str) or not content.strip():
            raise C.MemoryGraphError("content must be a non-empty string")
        C.validate_scope(scope)
        source = self._coerce_source(source)
        if not isinstance(source_ref, str) or not source_ref.strip():
            raise C.ProvenanceRequiredError("source_ref is required and must be non-empty")
        if not isinstance(confidence, (int, float)) or not (0.0 <= float(confidence) <= 1.0):
            raise C.MemoryGraphError("confidence must be a number within [0, 1]")
        now = self._now()
        observed = C.normalize_time(observed_at) if observed_at is not None else now
        v_from = C.normalize_time(valid_from) if valid_from is not None else None
        v_until = C.normalize_time(valid_until) if valid_until is not None else None
        if v_from is not None and v_until is not None and v_from >= v_until:
            raise C.InvalidTimeError(
                f"valid_from {v_from} must be earlier than valid_until {v_until}"
            )
        meta = C.validate_metadata_keys(metadata)
        cid = claim_id if claim_id is not None else C.new_claim_id()
        if not isinstance(cid, str) or not cid:
            raise C.MemoryGraphError("claim_id must be a non-empty string")
        if self._store.get_claim_row(cid) is not None:
            raise C.MemoryGraphError(f"claim id already exists: {cid}")
        claim = C.Claim(
            id=cid,
            content=content,
            scope=scope,
            source=source,
            source_ref=source_ref,
            confidence=float(confidence),
            status=C.Status.ACTIVE,
            created_at=now,
            observed_at=observed,
            valid_from=v_from,
            valid_until=v_until,
            metadata=meta,
        )
        self._store.insert_claim(claim)
        return claim

    @staticmethod
    def _coerce_source(source) -> C.Source:
        if isinstance(source, C.Source):
            return source
        if isinstance(source, str):
            try:
                return C.Source(source)
            except ValueError:
                raise C.ProvenanceRequiredError(
                    f"unknown source {source!r}; allowed: "
                    + ", ".join(s.value for s in C.Source)
                ) from None
        raise C.ProvenanceRequiredError(
            f"source must be a Source or string, got {type(source).__name__}"
        )

    # -- get / lineage ---------------------------------------------------------

    def get_claim(self, claim_id: str) -> C.Claim | None:
        row = self._store.get_claim_row(claim_id)
        return self._store.row_to_claim(row) if row is not None else None

    def lineage(self, claim_id: str) -> C.LineageView:
        claim = self._claim(claim_id)
        predecessors = self._walk_supersession(claim_id, forward=False)
        successors = self._walk_supersession(claim_id, forward=True)
        return C.LineageView(
            claim=claim, predecessors=predecessors, successors=successors
        )

    def _walk_supersession(self, claim_id: str, *, forward: bool) -> tuple:
        """Transitive SUPERSEDES chain. forward=True -> newer claims that
        supersede claim_id; False -> older claims it supersedes. Ordered
        chronologically by the supersession edge time, then claim id."""
        found: dict[str, tuple] = {}  # claim_id -> (edge_created_at, claim)
        frontier = [claim_id]
        while frontier:
            nxt: list[str] = []
            for cid in frontier:
                edges = self._store.relations_for(cid, C.RelationKind.SUPERSEDES.value)
                for row in edges:
                    if forward and row["dst_id"] == cid:
                        other = row["src_id"]  # other supersedes this claim (newer)
                    elif not forward and row["src_id"] == cid:
                        other = row["dst_id"]  # this claim supersedes other (older)
                    else:
                        continue
                    if other not in found:
                        row_claim = self._store.get_claim_row(other)
                        if row_claim is not None:
                            found[other] = (row["created_at"],
                                            self._store.row_to_claim(row_claim))
                            nxt.append(other)
            frontier = nxt
        ordered = [c for _, c in sorted(found.values(),
                                        key=lambda t: (t[0], t[1].id))]
        return tuple(ordered)

    # -- supersede -------------------------------------------------------------

    def supersede(self, old_id: str, new, *, provenance) -> tuple:
        """new is an existing claim id (str) or a remember()-kwargs dict; the
        new claim is created in the same transaction when a dict is given.
        Returns (new_claim, old_claim)."""
        prov = C.validate_provenance(provenance)
        with self._store.transaction():
            old = self._require_active_claim(old_id)
            if isinstance(new, dict):
                new_claim = self.remember(**new)
            elif isinstance(new, str):
                new_claim = self._require_active_claim(new)
            else:
                raise C.MemoryGraphError(
                    "new must be a claim id (str) or a remember()-kwargs dict"
                )
            apply_supersession(self._store, prov, new_claim, old, self._now())
        return new_claim, self._claim(old_id)

    # -- retract / expire / confirm --------------------------------------------

    def retract(self, claim_id: str, *, provenance) -> C.Claim:
        C.validate_provenance(provenance)
        with self._store.transaction():
            claim = self._claim(claim_id)
            if claim.status == C.Status.RETRACTED:
                raise C.RelationConflictError(
                    f"claim {claim_id} is already RETRACTED (terminal)"
                )
            now = self._now()
            self._store.update_claim(
                claim_id, status=C.Status.RETRACTED.value, retracted_at=now
            )
        return self._claim(claim_id)

    def expire(self, claim_id: str, at: str, *, provenance) -> C.Claim:
        C.validate_provenance(provenance)
        at = C.normalize_time(at)
        with self._store.transaction():
            claim = self._claim(claim_id)
            if claim.status == C.Status.RETRACTED:
                raise C.RelationConflictError(
                    f"claim {claim_id} is RETRACTED; expire() not permitted"
                )
            if claim.status == C.Status.SUPERSEDED:
                # Frozen local decision A (MEMORY-SEMANTICS §4.1): no-op.
                # Lifecycle dominates the interval in effective_status, so a
                # valid_until change would be unobservable while SUPERSEDED.
                return claim
            if claim.valid_until is not None and claim.valid_until <= at:
                return claim  # already expired at or before `at`; idempotent
            self._store.update_claim(claim_id, valid_until=at)
        return self._claim(claim_id)

    def confirm(self, claim_id: str, at: str, *, provenance) -> C.Claim:
        C.validate_provenance(provenance)
        at = C.normalize_time(at)
        with self._store.transaction():
            claim = self._claim(claim_id)
            if C.effective_status(claim, at) != C.EffectiveStatus.ACTIVE:
                raise C.RelationConflictError(
                    f"claim {claim_id} is not ACTIVE at {at}; "
                    "only active claims can be confirmed"
                )
            self._store.update_claim(claim_id, last_confirmed_at=at)
        return self._claim(claim_id)
