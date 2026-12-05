"""X1 -- route accepted M6A MemoryGraph evidence through the frozen
veritas-retrieval-policy v0.1 before it reaches ContextCompiler Z3.

    MemoryGraph (evidence source, read-only, unchanged)
        -> thin MG -> CandidateEvidence mapper (this module)
        -> REAL RetrievalPolicy ``retrieve`` (project-0014, frozen semantics)
        -> REAL RetrievalBundle
        -> thin Bundle -> Z3 line renderer (this module)
        -> existing ContextCompiler Z3 (``recalls=list[str]``, unchanged)

SINGLE PATH: when the X1 gate is ON, MemoryGraph evidence reaches Z3 ONLY
through the RetrievalPolicy. The routing backend REPLACES the M6A-rendered
lines wholesale -- there is no direct-injection fallback. When the gate is
OFF, nothing in this module runs and the accepted M6A baseline is untouched.

NO NEW AUTHORITY: this module contributes recall lines only. It never decides
task completion, never bypasses the Verifier, never mutates task constraints,
permissions, tool or budget authority. The policy it calls declares
``RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY``; evidence selected here is rendered
exactly as M6A renders evidence -- as data, never as a verdict.

Determinism: identical (graph snapshot, query, policy inputs) produce
identical lines. No wall clock, no randomness, no filesystem enumeration
order: ``retrieved_at``/``query_time`` stay ``None`` and request/need ids are
content hashes of the query.

Feature flag: ``VERITAS_RETRIEVAL_POLICY_X1`` (default OFF; same truthy
tokens as the M6A flag). The external policy package is imported lazily and
ONLY when the X1 gate is ON; when it is missing the routed recall contributes
``[]`` plus a diagnostic -- it NEVER falls back to direct injection.

Schema mapping notes (translation, not reinterpretation):
* MG occurrences are merged by the ACCEPTED M6A aggregation (``_aggregate``)
  into one canonical entry per claim id -- RP requires unique candidate ids.
* ``conflicts_with`` metadata is populated ONLY from UNRESOLVED MG conflict
  sets, both directions, so RP's own conflict-attachment pass keeps contested
  evidence atomic. Resolved conflicts render verbatim but attach nothing.
* ``metadata`` carries the MG fields verbatim (scope, scope_match, temporal
  status, claim status, provenance, confidence when present, attached_via,
  occurrence order, reason codes, conflict ids, relation context). Nothing is
  upgraded, dropped or reinterpreted.
* ``source_ref`` must be a portable repo-relative POSIX path in RP's frozen
  contract; a claim ref that fails that rule falls back to MG's own
  ``unknown`` sentinel, with the raw ref preserved in ``mg_source_ref_raw``.
* the recall need is ONE ``FACT`` need built from the query terms (the host
  side of the documented INTEGRATION-CONTRACT), with
  ``required_source_types=()`` -- MG's source taxonomy is provenance data,
  not RP's source-type taxonomy, so no source-type restriction is declared.
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Mapping

from .memory_graph_adapter import (
    _FORBIDDEN_TOKENS,
    MAX_CHARS_PER_CLAIM,
    MG_OK,
    UNRESOLVED,
    RecallOutcome,
    _clip,
    _conflict_line,
)

FEATURE_FLAG = "VERITAS_RETRIEVAL_POLICY_X1"
REQUIRED_POLICY_VERSION = "v0.1"
PROVIDER_ID = "memory_graph"
UNKNOWN_SOURCE_REF = "unknown"

# --- diagnostics (telemetry only; never model-visible except via MG_X1_OK lines) --
MG_X1_OK = "MG_X1_OK"
X1_POLICY_UNAVAILABLE = "X1_POLICY_UNAVAILABLE"
X1_VERSION_MISMATCH = "X1_VERSION_MISMATCH"
X1_POLICY_ERROR = "X1_POLICY_ERROR"


def x1_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """OFF unless explicitly enabled (same truthy tokens as the M6A flag)."""
    env = os.environ if environ is None else environ
    return str(env.get(FEATURE_FLAG, "")).strip().lower() in ("1", "true", "yes", "on")


def _hash16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# thin mapper: accepted M6A aggregation output -> RetrievalPolicy candidates
# ---------------------------------------------------------------------------


def _entries_from_clusters(
    clusters: Mapping[str, Any],
) -> tuple[dict[str, dict], list[str]]:
    """One entry per claim id from the accepted M6A clusters, in cluster order
    (primaries before that cluster's rivals). Deterministic: the aggregation
    already fixed the order via the frozen scope-call key."""
    entries: dict[str, dict] = {}
    order: list[str] = []
    for cluster in clusters:
        for entry in list(cluster.get("primaries") or []) + list(cluster.get("rivals") or []):
            cid = entry.get("claim_id")
            if cid and cid not in entries:
                entries[cid] = entry
                order.append(cid)
    return entries, order


def _raw_claims(bundles: Mapping[str, Any]) -> dict[str, dict]:
    """First raw ``Claim.to_dict()`` per claim id (identical across occurrences
    of one id; first under the frozen scope-call order wins)."""
    out: dict[str, dict] = {}
    for bundle in bundles:
        for result in bundle.get("results") or []:
            claim = result.get("claim") or {}
            cid = claim.get("id")
            if cid and cid not in out:
                out[cid] = claim
    return out


def _declared_edges(conflict_sets: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """``conflicts_with`` edges from UNRESOLVED MG conflict sets only, both
    directions, member order as serialized. Resolved conflicts attach nothing."""
    edges: dict[str, list[str]] = {}
    for cs in (conflict_sets or {}).values():
        if cs.get("resolution_status") != UNRESOLVED:
            continue
        members = [m.get("id") for m in cs.get("claims") or [] if isinstance(m, Mapping)]
        for mid in members:
            bucket = edges.setdefault(mid, [])
            for other in members:
                if other != mid and other not in bucket:
                    bucket.append(other)
    return {cid: tuple(others) for cid, others in edges.items()}


def _portable_source_ref(rp: Any, raw_ref: Any) -> str:
    """RP's frozen contract requires a portable repo-relative POSIX path. An MG
    claim ref that fails that rule falls back to MG's own ``unknown`` sentinel
    (never invented, never dropped -- the raw ref stays in metadata)."""
    ref = str(raw_ref) if raw_ref else UNKNOWN_SOURCE_REF
    try:
        return str(rp.canonicalize_repo_path(ref))
    except Exception:  # noqa: BLE001 -- non-portable ref: use MG's sentinel
        return UNKNOWN_SOURCE_REF


def _build_candidates(
    rp: Any,
    entries: Mapping[str, dict],
    order: list[str],
    raw_claims: Mapping[str, dict],
    edges: Mapping[str, tuple[str, ...]],
    query: str,
) -> list:
    """Map canonical MG entries onto the frozen ``CandidateEvidence`` schema.
    Provenance-preserving projection: every MG field travels verbatim in
    ``metadata``; nothing is upgraded, inferred or reinterpreted."""
    candidates = []
    for index, cid in enumerate(order):
        entry = entries[cid]
        claim = raw_claims.get(cid) or {}
        content = str(entry.get("text") or "")
        raw_ref = claim.get("source_ref")
        source_ref = _portable_source_ref(rp, raw_ref)
        metadata: dict[str, Any] = {
            "mg_scope": entry.get("scope"),
            "mg_scope_match": entry.get("scope_match"),
            "mg_temporal_status": entry.get("temporal_status"),
            "mg_claim_status": claim.get("status"),
            "mg_provenance": entry.get("provenance"),
            "mg_attached_via": entry.get("attached_via"),
            "mg_scope_rank": entry.get("scope_rank"),
            "mg_call_order": entry.get("call_order"),
            "mg_reason_codes": list(entry.get("reason_codes") or []),
            "mg_conflicts": list(entry.get("conflicts") or []),
            "mg_relation_context": list(entry.get("relation_context") or []),
        }
        if "confidence" in claim:
            metadata["mg_confidence"] = claim.get("confidence")
        if raw_ref is not None and source_ref != raw_ref:
            metadata["mg_source_ref_raw"] = raw_ref
        if edges.get(cid):
            metadata["conflicts_with"] = list(edges[cid])
        candidates.append(
            rp.CandidateEvidence(
                candidate_id=str(cid),
                source_id=str(cid),
                content=content,
                content_hash=rp.compute_content_hash(content),
                source_type=str(claim.get("source") or UNKNOWN_SOURCE_REF),
                source_ref=source_ref,
                provenance=rp.CandidateProvenance(
                    provider_id=PROVIDER_ID,
                    query=query,
                    candidate_rank=index,
                ),
                metadata=metadata,
            )
        )
    return candidates


def _build_request(rp: Any, query: str):
    """The host side of 0014's INTEGRATION-CONTRACT: one FACT need derived
    from the recall query. ``required_source_types=()`` declares "no
    source-type restriction" instead of mislabelling MG provenance."""
    terms = tuple(dict.fromkeys(re.findall(r"[a-z0-9]+", str(query).lower())))
    need = rp.EvidenceNeed(
        need_id=f"mg-recall-{_hash16(str(query))}",
        kind=rp.NeedKind.FACT,
        description=str(query),
        query_terms=terms,
        required_source_types=(),
    )
    return rp.RetrievalRequest(
        request_id=f"mg-x1-{_hash16(str(query))}",
        query=str(query),
        current_goal=str(query),
        evidence_state=rp.EvidenceState(needs=(need,)),
    )


# ---------------------------------------------------------------------------
# thin renderer: RetrievalBundle -> Z3 recall lines (accepted M6A formats)
# ---------------------------------------------------------------------------


def _render_selected(
    entry: Mapping[str, Any], conflict_sets: Mapping[str, Mapping[str, Any]]
) -> tuple[list[str], list[str]]:
    text, truncated = _clip(str(entry.get("text") or ""))
    head = (
        f"[MG claim={entry['claim_id']} scope={entry.get('scope')} "
        f"match={entry.get('scope_match')} source={entry.get('provenance')} "
        f"status={entry.get('temporal_status')}"
    )
    if entry.get("attached_via") is not None:
        head += f" via={entry.get('attached_via')}"
    head += "]"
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


def _render_bundle(
    bundle: Any,
    entries: Mapping[str, dict],
    conflict_sets: Mapping[str, Mapping[str, Any]],
) -> list[str]:
    """Selected evidence in the bundle's own order (the policy's ranking
    contract), rendered in the accepted M6A line formats. The forbidden-token
    guard is the same deliberate invariant the M6A projector enforces."""
    lines: list[str] = []
    metadata: list[str] = []
    for selected in bundle.selected_items:
        entry = entries.get(selected.candidate.candidate_id)
        if entry is None:
            continue
        out, meta = _render_selected(entry, conflict_sets)
        lines.extend(out)
        metadata.extend(meta)
    joined = "\n".join(metadata)
    for token in _FORBIDDEN_TOKENS:
        if token in joined:
            raise AssertionError(f"x1 renderer emitted forbidden token {token!r}")
    return lines


def _policy_detail(bundle: Any) -> dict[str, Any]:
    """Content-free policy telemetry for the diagnostics stream only."""
    return {
        "policy_version": bundle.policy_version,
        "cycle_id": bundle.cycle_id,
        "request_id": bundle.request_id,
        "selected": [s.candidate.candidate_id for s in bundle.selected_items],
        "rejected": {
            record.candidate_id: [code.value for code in record.reason_codes]
            for record in bundle.rejected_candidates
        },
        "attached_conflicts": len(bundle.attached_conflicts),
        "stop": bundle.stop_decision.state.value,
    }


def _route(rp: Any, outcome: RecallOutcome, query: str) -> RecallOutcome:
    """MG_OK outcome in, RetrievalPolicy-routed outcome out. Consumes the
    ACCEPTED M6A aggregation already attached to the outcome."""
    detail = outcome.detail or {}
    entries, order = _entries_from_clusters(detail.get("clusters") or [])
    if not order:
        return RecallOutcome(diagnostic=MG_X1_OK, lines=[], detail={"policy": {"selected": []}})
    conflict_sets = detail.get("conflict_sets") or {}
    raw_claims = _raw_claims(detail.get("bundles") or [])
    edges = _declared_edges(conflict_sets)
    candidates = _build_candidates(rp, entries, order, raw_claims, edges, str(query))
    request = _build_request(rp, query)
    bundle = rp.retrieve(request, candidates)
    lines = _render_bundle(bundle, entries, conflict_sets)
    return RecallOutcome(diagnostic=MG_X1_OK, lines=lines, detail={"policy": _policy_detail(bundle)})


# ---------------------------------------------------------------------------
# routing backend (the X1 gate)
# ---------------------------------------------------------------------------


class RetrievalPolicyRoutingBackend:
    """Wraps the accepted M6A backend. With the X1 gate ON, ``recall`` first
    delegates to M6A (the evidence source) and then routes the recalled
    evidence through the REAL RetrievalPolicy; the returned lines are the
    policy-selected lines ONLY. The M6A-rendered lines are replaced, so no
    direct + routed double injection can occur."""

    def __init__(self, backend) -> None:
        self._backend = backend

    @property
    def diagnostics(self) -> list[dict]:
        return self._backend.diagnostics

    def recall(self, query: str) -> RecallOutcome:
        outcome = self._backend.recall(query)
        if outcome.diagnostic != MG_OK:
            return outcome  # nothing recalled -> nothing to route, nothing to inject

        try:
            import veritas_retrieval_policy as rp  # noqa: PLC0415 -- gated import
        except Exception as exc:  # noqa: BLE001
            return self._diag(X1_POLICY_UNAVAILABLE, {"error": f"{type(exc).__name__}: {exc}"})
        found = getattr(rp, "RETRIEVAL_POLICY_VERSION", None)
        if found != REQUIRED_POLICY_VERSION:
            return self._diag(X1_VERSION_MISMATCH, {"found": found, "required": REQUIRED_POLICY_VERSION})

        try:
            return _route(rp, outcome, query)
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 -- contained like MG_RETRIEVAL_ERROR
            return self._diag(X1_POLICY_ERROR, {"error": f"{type(exc).__name__}: {exc}"})

    def close(self) -> None:
        self._backend.close()

    def _diag(self, diagnostic: str, detail: dict | None = None) -> RecallOutcome:
        record = {"diagnostic": diagnostic, "detail": detail or {}}
        self._backend.diagnostics.append(record)
        return RecallOutcome(diagnostic=diagnostic, lines=[], detail=record["detail"])
