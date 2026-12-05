"""H-PRE Session Intelligence Foundation -- HP1 / HP2 / HP3.

**Observability only.** Nothing in this module holds authority over completion,
permissions, budgets, the Verifier, or the model's context. It answers one
question that was previously unanswerable from the artifacts:

    What exactly changed in this request's identity relative to the last one?

Three bounded capabilities:

- **HP1 -- durable request header / prefix lineage.** One machine-readable,
  secret-free header per provider request, plus a local, deterministic
  classification of *why* the cacheable prefix moved.
- **HP2 -- cache telemetry.** Records the provider-reported cache counters we
  already receive. It never claims that prefix stability *implies* a provider
  cache hit: provider caches are opaque and this module only records what the
  provider actually reported.
- **HP3 -- cost ledger.** ``estimated_cost`` derived from pricing supplied by the
  provider profile. If a needed rate is absent, the cost is ``None`` -- never a
  guess.

Secrets: the header carries only identifiers, hashes and integers. This module
never reads a credential value; :func:`guard_no_secrets` additionally refuses to
emit a payload that happens to contain a known secret value.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections import Counter

from pydantic import StrictInt, StrictStr

from .contracts import ProviderPricing, StrictModel

# --- HP1 lineage vocabulary --------------------------------------------------

# Deterministic, locally-decidable reasons. Provider-side cache state is never
# guessed -- only facts this process can see are used.
LINEAGE_INITIAL = "initial"
LINEAGE_Z0_CHANGED = "Z0_CHANGED"
LINEAGE_Z1_CHANGED = "Z1_CHANGED"
LINEAGE_TOOL_SCHEMA_CHANGED = "TOOL_SCHEMA_CHANGED"
LINEAGE_MODEL_CHANGED = "MODEL_CHANGED"
LINEAGE_PROVIDER_CHANGED = "PROVIDER_CHANGED"
LINEAGE_COMPACTION = "COMPACTION"
LINEAGE_RESUME = "RESUME"
LINEAGE_UNKNOWN = "UNKNOWN"

# Checked in this order; the first match wins so the reason is deterministic.
# More specific causes (a changed model, a changed tool schema) are reported
# ahead of the coarser "the Z0/Z1 bytes moved" explanation they also imply.
LINEAGE_PRECEDENCE = (
    LINEAGE_PROVIDER_CHANGED,
    LINEAGE_MODEL_CHANGED,
    LINEAGE_TOOL_SCHEMA_CHANGED,
    LINEAGE_Z0_CHANGED,
    LINEAGE_Z1_CHANGED,
    LINEAGE_RESUME,
    LINEAGE_COMPACTION,
    LINEAGE_UNKNOWN,
)


class SecretLeakError(RuntimeError):
    """A payload that must be secret-free contained a known credential value."""


def _secret_values() -> list[str]:
    """Values of environment variables that look like credentials.

    Used only for an equality scan; the values are never stored or returned.
    """
    names = {
        name
        for name in os.environ
        if re.search(r"(?i)(api[_-]?key|access[_-]?token|secret|password|credential|private[_-]?key)", name)
    }
    return [value for name in sorted(names) if (value := os.environ.get(name)) and len(value) >= 6]


def guard_no_secrets(payload: object) -> dict:
    """Return ``payload`` as a dict, raising if a known secret value is present.

    Defense in depth: the header is built from hashes and counters, so this can
    only fire on a programming error -- which is exactly when it should.
    """
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    for secret in _secret_values():
        if secret in text:
            raise SecretLeakError("payload contained a credential value; refusing to record it")
    return json.loads(text)


def short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _known_int(value: object) -> int | None:
    """Provider usage reports UNKNOWN as a string; only real ints are data."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# --- HP1: request header ----------------------------------------------------


class RequestHeader(StrictModel):
    """Per-request identity. Contains no content and no credential material."""

    request_id: StrictStr
    task_id: StrictStr
    run_id: StrictStr

    provider: StrictStr
    model: StrictStr

    request_index: StrictInt
    session_generation: StrictInt
    resume_generation: StrictInt

    system_prompt_hash: StrictStr
    tool_schema_hash: StrictStr

    z0_hash: StrictStr
    z1_hash: StrictStr
    prefix_hash: StrictStr
    cache_epoch: StrictInt

    compaction_generation: StrictInt


def classify_prefix_lineage(previous: RequestHeader | None, current: RequestHeader) -> dict:
    """Compare two headers and name the reason locally, without guessing.

    ``changed`` is true when the cacheable prefix bytes moved *or* when the
    request identity (provider/model/tool schema/system prompt) moved -- both
    invalidate a provider cache, and neither is inferred from provider state.
    """
    if previous is None:
        return {"previous_prefix_hash": None, "current_prefix_hash": current.prefix_hash, "changed": True, "reason": LINEAGE_INITIAL}

    reasons: list[str] = []
    if current.provider != previous.provider:
        reasons.append(LINEAGE_PROVIDER_CHANGED)
    if current.model != previous.model:
        reasons.append(LINEAGE_MODEL_CHANGED)
    if current.tool_schema_hash != previous.tool_schema_hash:
        reasons.append(LINEAGE_TOOL_SCHEMA_CHANGED)
    if current.z0_hash != previous.z0_hash:
        reasons.append(LINEAGE_Z0_CHANGED)
    if current.z1_hash != previous.z1_hash:
        reasons.append(LINEAGE_Z1_CHANGED)
    if current.resume_generation > previous.resume_generation:
        reasons.append(LINEAGE_RESUME)
    if current.compaction_generation > previous.compaction_generation:
        reasons.append(LINEAGE_COMPACTION)

    prefix_moved = current.prefix_hash != previous.prefix_hash
    if not reasons and prefix_moved:
        reasons.append(LINEAGE_UNKNOWN)

    reason = next((candidate for candidate in LINEAGE_PRECEDENCE if candidate in reasons), None)
    return {
        "previous_prefix_hash": previous.prefix_hash,
        "current_prefix_hash": current.prefix_hash,
        "changed": bool(reasons),
        "reason": reason,
        "reasons": reasons,
    }


# --- HP2 / HP3: telemetry ---------------------------------------------------


class SessionIntelligence:
    """Accumulates HP1 headers, HP2 cache telemetry and HP3 cost for one run."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        task_id: str,
        run_id: str,
        system_prompt_hash: str,
        tool_schema_hash: str,
        session_generation: int = 1,
        resume_generation: int = 0,
        pricing: ProviderPricing | None = None,
    ) -> None:
        self.provider = provider
        self.model = model
        self.task_id = task_id
        self.run_id = run_id
        self.system_prompt_hash = system_prompt_hash
        self.tool_schema_hash = tool_schema_hash
        self.session_generation = session_generation
        self.resume_generation = resume_generation
        self.pricing = pricing

        self._headers: list[RequestHeader] = []
        self._lineage: list[dict] = []
        self._usage: list[dict] = []
        self._pending: RequestHeader | None = None

    # -- HP1 -----------------------------------------------------------------

    def next_header(
        self,
        *,
        z0_hash: str,
        z1_hash: str,
        prefix_hash: str,
        cache_epoch: int,
        compaction_generation: int,
    ) -> tuple[RequestHeader, dict]:
        header = RequestHeader(
            request_id=f"req-{uuid.uuid4().hex}",
            task_id=self.task_id,
            run_id=self.run_id,
            provider=self.provider,
            model=self.model,
            request_index=len(self._headers),
            session_generation=self.session_generation,
            resume_generation=self.resume_generation,
            system_prompt_hash=self.system_prompt_hash,
            tool_schema_hash=self.tool_schema_hash,
            z0_hash=z0_hash,
            z1_hash=z1_hash,
            prefix_hash=prefix_hash,
            cache_epoch=cache_epoch,
            compaction_generation=compaction_generation,
        )
        lineage = classify_prefix_lineage(self._headers[-1] if self._headers else None, header)
        guard_no_secrets(header.model_dump(mode="json"))
        self._headers.append(header)
        self._lineage.append(lineage)
        self._pending = header
        return header, lineage

    # -- HP2 -----------------------------------------------------------------

    def record_usage(self, usage: dict | None) -> dict:
        """Record one provider usage payload. Purely observational."""
        header = self._pending
        gross = _known_int((usage or {}).get("input_tokens"))
        cached = _known_int((usage or {}).get("cached_input_tokens"))
        uncached = _known_int((usage or {}).get("input_tokens_net"))
        output = _known_int((usage or {}).get("output_tokens"))
        reasoning = _known_int((usage or {}).get("reasoning_tokens"))

        if gross is not None and gross > 0 and cached is not None:
            hit_ratio: float | None = round(cached / gross, 6)
        else:
            hit_ratio = None

        record = {
            "request_id": header.request_id if header else None,
            "request_index": header.request_index if header else len(self._usage),
            "prefix_hash": header.prefix_hash if header else None,
            "cache_epoch": header.cache_epoch if header else None,
            "input_tokens": gross,
            "cached_input_tokens": cached,
            "net_uncached_input": uncached,
            "output_tokens": output,
            "reasoning_tokens": reasoning,
            "cache_hit_ratio": hit_ratio,
        }
        record["estimated_cost"] = self._estimate_cost(record)
        guard_no_secrets(record)
        self._usage.append(record)
        return record

    # -- HP3 -----------------------------------------------------------------

    def _estimate_cost(self, record: dict) -> float | None:
        """Cost from profile-supplied pricing; ``None`` when it cannot be known."""
        pricing = self.pricing
        if pricing is None:
            return None
        gross = record.get("input_tokens")
        cached = record.get("cached_input_tokens")
        uncached = record.get("net_uncached_input")
        output = record.get("output_tokens")
        if gross is None or output is None or uncached is None:
            return None
        if pricing.input_per_million is None or pricing.output_per_million is None:
            return None
        if cached is None or (cached > 0 and pricing.cached_input_per_million is None):
            return None
        cached_rate = pricing.cached_input_per_million or 0.0
        cost = (
            (uncached / 1_000_000) * pricing.input_per_million
            + (cached / 1_000_000) * cached_rate
            + (output / 1_000_000) * pricing.output_per_million
        )
        return round(cost, 8)

    # -- summaries -----------------------------------------------------------

    def task_summary(self, *, verified_done: bool = False) -> dict:
        """HP2 aggregate + HP3 cost statistics for the task so far."""
        ratios = [item["cache_hit_ratio"] for item in self._usage if item["cache_hit_ratio"] is not None]

        def _sum(field: str) -> int | None:
            values = [item[field] for item in self._usage if item[field] is not None]
            return sum(values) if values else None

        invalidation_reasons = Counter(
            lineage["reason"] for lineage in self._lineage if lineage.get("changed") and lineage.get("reason")
        )
        costs = [item["estimated_cost"] for item in self._usage if item["estimated_cost"] is not None]
        cost_per_task = round(sum(costs), 8) if len(costs) == len(self._usage) and costs else None
        return {
            "requests": len(self._usage),
            "gross_input_tokens": _sum("input_tokens"),
            "cached_input_tokens": _sum("cached_input_tokens"),
            "uncached_input_tokens": _sum("net_uncached_input"),
            "output_tokens": _sum("output_tokens"),
            "reasoning_tokens": _sum("reasoning_tokens"),
            "mean_cache_hit_ratio": round(sum(ratios) / len(ratios), 6) if ratios else None,
            "min_cache_hit_ratio": min(ratios) if ratios else None,
            "prefix_invalidations": sum(1 for lineage in self._lineage if lineage.get("changed")),
            "invalidation_reasons": dict(sorted(invalidation_reasons.items())),
            # HP2 honesty: this is observed provider behaviour, not a promise.
            "prefix_stability_implies_cache_hit": False,
            "estimated_cost_total": cost_per_task,
            "cost_currency": self.pricing.currency if self.pricing else None,
            "cost_per_task": cost_per_task,
            "cost_per_verified_done": cost_per_task if (cost_per_task is not None and verified_done) else None,
            "cached_vs_uncached_input": {
                "cached": _sum("cached_input_tokens"),
                "uncached": _sum("net_uncached_input"),
            },
        }

    def headers(self) -> list[dict]:
        return [header.model_dump(mode="json") for header in self._headers]

    def lineage(self) -> list[dict]:
        return [dict(item) for item in self._lineage]

    def usage_records(self) -> list[dict]:
        return [dict(item) for item in self._usage]
