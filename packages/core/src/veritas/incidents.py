"""H-PRE HP4 -- Protocol Incident Corpus.

Real protocol failures, frozen as replayable data.

The corpus exists so that any future parser / recovery change can be checked
against the *actual* bytes DeepSeek produced, with **zero provider calls and zero
paid tokens**. It is deliberately conservative:

- ``CONFLICT`` stays ``CONFLICT``. A valid envelope followed by prose and a
  second, contradictory envelope is a contradiction, and §21 says a contradiction
  is rejected. Success-rate pressure must never turn it into ``ACCEPT``.
- ``NO_ENVELOPE`` stays ``NO_ENVELOPE`` unless a future, versioned normalisation
  rule says otherwise.
- Incidents whose raw bytes were never captured (e.g. a schema violation that
  only recorded the validation error) are kept for provenance but marked
  ``replayable=False`` -- they are never replayed against a synthesised payload,
  because a synthesised payload is not evidence.

Redaction: snippets are model output. Every snippet is passed through
:func:`redact` before it is written to disk, and ``redacted`` records that.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import StrictBool, StrictInt, StrictStr

from .contracts import StrictModel

# Observed failure classes (what the runtime saw) and the normalizer outcomes
# (what the parser must keep deciding).
FAILURE_NO_ENVELOPE = "NO_ENVELOPE"
FAILURE_CONFLICT = "CONFLICT"
FAILURE_SCHEMA_VIOLATION = "SCHEMA_VIOLATION"
FAILURE_KINDS = (FAILURE_NO_ENVELOPE, FAILURE_CONFLICT, FAILURE_SCHEMA_VIOLATION)

RESULT_ACCEPT = "ACCEPT"
RESULT_KINDS = (RESULT_ACCEPT, *FAILURE_KINDS)

CORPUS_DIRNAME = "protocol-incidents"


class Incident(StrictModel):
    incident_id: StrictStr
    provider: StrictStr
    model: StrictStr
    source_task: StrictStr
    request_index: StrictInt | None = None
    raw_snippet: StrictStr
    redacted: StrictBool
    observed_failure: StrictStr
    expected_normalizer_result: StrictStr
    # False when the original bytes were never captured. Such an incident is
    # provenance only; replaying a synthesised stand-in would be fabricating
    # evidence.
    replayable: StrictBool = True
    # True when the capture hit the provider's snippet cap, i.e. the stored text
    # is a PREFIX of what the model actually returned. A prefix cannot be held to
    # the full response's classification, so such incidents are replayed as
    # advisory warnings rather than as hard regressions.
    truncated: StrictBool = False
    replay_note: StrictStr = ""


_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]{8,}"), r"\1 <REDACTED>"),
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_\-]{12,}\b"), "<REDACTED>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED>"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|secret|password)\b\s*[:=]\s*[\"']?[^\s\"',}]{6,}"), r"\1=<REDACTED>"),
    (re.compile(r"(?i)\b(authorization)\b\s*[:=]\s*[\"']?[^\s\"',}]{6,}"), r"\1=<REDACTED>"),
)


def redact(text: str) -> tuple[str, int]:
    """Remove credential-shaped substrings. Returns (text, replacements)."""
    import os

    count = 0
    result = text
    # 1) exact environment credential values (the strongest signal)
    names = {
        name
        for name in os.environ
        if re.search(r"(?i)(api[_-]?key|access[_-]?token|secret|password|credential|private[_-]?key)", name)
    }
    for name in sorted(names):
        value = os.environ.get(name)
        if value and len(value) >= 6 and value in result:
            result = result.replace(value, "<REDACTED>")
            count += 1
    # 2) generic credential shapes
    for pattern, replacement in _SECRET_PATTERNS:
        result, hits = pattern.subn(replacement, result)
        count += hits
    return result, count


def corpus_root(repo_root: Path) -> Path:
    return Path(repo_root) / "runtime" / CORPUS_DIRNAME


def load_corpus(root: Path) -> list[Incident]:
    """Load every incident JSON under ``root``, sorted by incident_id."""
    directory = Path(root)
    if not directory.is_dir():
        return []
    incidents: list[Incident] = []
    for path in sorted(directory.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        incidents.append(Incident.model_validate(payload))
    return incidents


def replay_incident(incident: Incident) -> str:
    """Feed the stored bytes to the CURRENT response-contract parser.

    Pure local computation: no network, no provider adapter instance, no tokens.
    """
    from .provider import OpenAICompatibleProvider, ProviderError

    payload = {"choices": [{"message": {"content": incident.raw_snippet}}]}
    try:
        OpenAICompatibleProvider._decode_payload(payload)
        return RESULT_ACCEPT
    except ProviderError as exc:
        metadata = getattr(exc, "safe_retry_metadata", {}) or {}
        if metadata.get("validation_errors"):
            return FAILURE_SCHEMA_VIOLATION
        outcome = metadata.get("protocol_outcome")
        if outcome in (FAILURE_NO_ENVELOPE, FAILURE_CONFLICT):
            return outcome
        if "ValidationError" in str(exc):
            return FAILURE_SCHEMA_VIOLATION
        return "UNKNOWN"


def replay_corpus(incidents: list[Incident]) -> dict:
    """Replay every replayable incident and compare against expectation.

    A mismatch on a *complete* capture is a hard regression: a parser change
    altered a historical verdict. A mismatch on a truncated capture is reported
    as an advisory warning -- the stored bytes are only a prefix of the model
    output, so they are not evidence that the verdict changed.
    """
    results: list[dict] = []
    mismatches: list[dict] = []
    truncated_mismatches: list[dict] = []
    skipped: list[str] = []
    for incident in incidents:
        if not incident.replayable:
            skipped.append(incident.incident_id)
            continue
        actual = replay_incident(incident)
        matched = actual == incident.expected_normalizer_result
        entry = {
            "incident_id": incident.incident_id,
            "observed_failure": incident.observed_failure,
            "expected": incident.expected_normalizer_result,
            "actual": actual,
            "matched": matched,
            "truncated": incident.truncated,
        }
        results.append(entry)
        if not matched:
            (truncated_mismatches if incident.truncated else mismatches).append(entry)
    return {
        "total": len(incidents),
        "replayed": len(results),
        "skipped_not_replayable": skipped,
        "matched": sum(1 for item in results if item["matched"]),
        "mismatches": mismatches,
        "truncated_mismatches": truncated_mismatches,
        "provider_calls": 0,
        "paid_tokens": 0,
        "results": results,
    }
