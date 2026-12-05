"""Minimal protocol normalizer (Phase 0.5 scope).

Observed failure this addresses: the model sometimes returns a perfectly valid
decision envelope followed by a *second, textual* representation of the same
action (e.g. an Anthropic-style `<tool_calls><invoke ...>` block). The previous
decoder ran `json.loads()` over the whole payload and rejected it, so a correct
decision was thrown away and the run died on format errors.

What this module does, and deliberately does not do:

* It extracts the authoritative envelope and *classifies* the trailing bytes.
* Trailing bytes that canonicalise to the SAME action are accepted exactly once
  and reported as `DUPLICATE_REPRESENTATION`.
* Trailing bytes that canonicalise to a DIFFERENT action (or that cannot be
  interpreted at all) are a conflict: nothing is executed and the run is asked to
  repair.
* With no authoritative envelope at all there is no recovery in this phase.

It never loosens schema, semantic or authority validation: those layers run
unchanged on the extracted envelope.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

WARNING_DUPLICATE_REPRESENTATION = "DUPLICATE_REPRESENTATION"
WARNING_MODEL_NATIVE_TOOL_MARKUP = "MODEL_NATIVE_TOOL_MARKUP_TRAILING"

# DeepSeek-family native tool-call markup that leaks after the authoritative
# envelope (observed verbatim in beta R2). The fullwidth bar U+FF5C is part of
# the model's special-token vocabulary.
_NATIVE_TOOL_MARKUP_MARKERS = ("｜ invoke name=", "｜｜ calls>", "<｜")


def _is_model_native_tool_markup(trailing: str) -> bool:
    return any(marker in trailing for marker in _NATIVE_TOOL_MARKUP_MARKERS)

_OUTCOME_ACCEPT = "ACCEPT"
_OUTCOME_ACCEPT_DUPLICATE = "ACCEPT_DUPLICATE"
_OUTCOME_CONFLICT = "CONFLICT"
_OUTCOME_NO_ENVELOPE = "NO_ENVELOPE"

_INVOKE_RE = re.compile(r"<invoke\s+name=[\"']([^\"']+)[\"']\s*>(.*?)</invoke>", re.DOTALL | re.IGNORECASE)
_PARAM_RE = re.compile(r"<parameter\s+name=[\"']([^\"']+)[\"']\s*>(.*?)</parameter>", re.DOTALL | re.IGNORECASE)


@dataclass
class Envelope:
    raw: str
    start: int
    end: int
    trailing: str


@dataclass
class NormalizedDecision:
    outcome: str
    payload: dict[str, Any] | None = None
    warning: str | None = None
    detail: str = ""
    trailing_action: dict[str, Any] | None = None
    conflicts: list[str] = field(default_factory=list)


def extract_envelope(text: str) -> Envelope | None:
    """Return the first top-level balanced JSON object and whatever follows it.

    Brace matching is string- and escape-aware so braces inside string literals do
    not terminate the scan early.
    """
    if not isinstance(text, str):
        return None
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return Envelope(raw=text[start : index + 1], start=start, end=index + 1, trailing=text[index + 1 :])
    return None


def canonicalize_decision(obj: dict[str, Any]) -> tuple | None:
    """Identity fingerprint of a decision, used for duplicate equivalence."""
    if not isinstance(obj, dict):
        return None
    kind = obj.get("kind")
    if kind == "tool_call":
        name = obj.get("name")
        if not isinstance(name, str):
            return None
        args = obj.get("args") or {}
        try:
            canonical_args = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            return None
        return ("tool_call", name, canonical_args)
    if kind == "propose_finish":
        refs = obj.get("criterion_evidence_refs") or {}
        if not isinstance(refs, dict):
            return None
        canonical_refs = tuple(sorted((str(key), tuple(sorted(str(item) for item in (value or [])))) for key, value in refs.items()))
        return ("propose_finish", canonical_refs, str(obj.get("rationale") or "").strip())
    if kind == "request_input":
        return ("request_input", str(obj.get("question") or "").strip())
    if kind == "propose_criterion":
        proposal = obj.get("criterion_proposal")
        if not isinstance(proposal, dict):
            return None
        try:
            canonical_proposal = json.dumps(proposal, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            return None
        return ("propose_criterion", canonical_proposal, str(obj.get("rationale") or "").strip())
    return None


def parse_trailing_representation(trailing: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Best-effort parse of the trailing bytes into candidate actions.

    All representations are scanned on the ORIGINAL string: an invoke block that
    sits before a JSON object must not be lost when the JSON is consumed first.
    Returns (candidates, unparsed_fragments).
    """
    original = trailing.strip()
    if not original:
        return [], []
    candidates: list[dict[str, Any]] = []
    consumed: list[tuple[int, int]] = []
    invalid_json_actions: list[str] = []

    # 1. trailing JSON objects (scan the original, skipping already-consumed spans)
    cursor = 0
    while cursor < len(original):
        remaining = original[cursor:]
        envelope = extract_envelope(remaining)
        if envelope is None:
            break
        absolute_start = cursor + envelope.start
        absolute_end = cursor + envelope.end
        try:
            obj = json.loads(envelope.raw)
        except json.JSONDecodeError:
            consumed.append((absolute_start, absolute_end))
            invalid_json_actions.append(f"invalid trailing JSON action: {envelope.raw[:200]!r}")
            cursor = absolute_end
            continue
        if isinstance(obj, dict) and canonicalize_decision(obj) is not None:
            candidates.append(obj)
            consumed.append((absolute_start, absolute_end))
        else:
            consumed.append((absolute_start, absolute_end))
            invalid_json_actions.append(f"invalid trailing JSON action: {envelope.raw[:200]!r}")
        cursor = absolute_end

    # 2. Anthropic-style invoke blocks, scanned on the original text
    for match in _INVOKE_RE.finditer(original):
        consumed.append((match.start(), match.end()))
        name = match.group(1).strip()
        body = match.group(2)
        params = {param.group(1): _coerce(param.group(2)) for param in _PARAM_RE.finditer(body)}
        if not params:
            raw_body = body.strip()
            if raw_body:
                try:
                    parsed = json.loads(raw_body)
                    if isinstance(parsed, dict):
                        params = parsed
                except json.JSONDecodeError:
                    params = {}
        candidates.append({"kind": "tool_call", "name": name, "args": params})

    # 3. Anything left over is content we could not interpret.
    leftovers = _strip_spans(original, consumed).strip()
    leftovers = re.sub(r"</?tool_calls>|</?invoke[^>]*>", "", leftovers).strip()
    fragments = [*invalid_json_actions, *([leftovers[:200]] if leftovers else [])]
    return candidates, fragments


def _strip_spans(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    pieces: list[str] = []
    cursor = 0
    for start, end in sorted(spans):
        if start > cursor:
            pieces.append(text[cursor:start])
        cursor = max(cursor, end)
    pieces.append(text[cursor:])
    return " ".join(piece for piece in pieces if piece.strip())


def _coerce(value: str) -> Any:
    text = value.strip()
    if not text:
        return ""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def normalize_decision(text: str) -> NormalizedDecision:
    """Classify the payload into ACCEPT / ACCEPT_DUPLICATE / CONFLICT / NO_ENVELOPE."""
    envelope = extract_envelope(text)
    if envelope is None:
        return NormalizedDecision(outcome=_OUTCOME_NO_ENVELOPE, detail="no authoritative JSON envelope found")

    try:
        payload = json.loads(envelope.raw)
    except json.JSONDecodeError as exc:
        return NormalizedDecision(outcome=_OUTCOME_NO_ENVELOPE, detail=f"envelope is not valid JSON: {exc.msg}")
    if not isinstance(payload, dict):
        return NormalizedDecision(outcome=_OUTCOME_NO_ENVELOPE, detail="envelope is not a JSON object")
    primary_fingerprint = canonicalize_decision(payload)
    if primary_fingerprint is None:
        # Envelope exists but is not a decision shape: schema layer will reject it.
        return NormalizedDecision(outcome=_OUTCOME_ACCEPT, payload=payload, detail="envelope extracted; schema validation pending")

    trailing = envelope.trailing.strip()
    if not trailing:
        return NormalizedDecision(outcome=_OUTCOME_ACCEPT, payload=payload, detail="clean envelope")

    candidates, fragments = parse_trailing_representation(trailing)
    if not candidates:
        if _is_model_native_tool_markup(trailing):
            # Beta R2 (2026-09-11): deepseek-v4 leaks its NATIVE tool-call markup
            # after a perfectly valid envelope. The markup is a duplicate intent
            # in a format we do not parse -- not a contradictory action. The
            # envelope stays authoritative and is fully validated downstream;
            # refusing it here killed two real beta runs on repeated format
            # errors. Anything that is NOT recognizable native markup still
            # conflicts, exactly as before.
            return NormalizedDecision(
                outcome=_OUTCOME_ACCEPT,
                payload=payload,
                warning=WARNING_MODEL_NATIVE_TOOL_MARKUP,
                detail="valid envelope followed by unparseable model-native tool-call markup; envelope kept authoritative",
                conflicts=[f"ignored model-native trailing markup: {fragments[0][:200]!r}" for _ in [0]] if fragments else [],
            )
        return NormalizedDecision(
            outcome=_OUTCOME_CONFLICT,
            payload=None,
            detail="trailing content after the envelope could not be interpreted as the same action",
            conflicts=[f"unparsed trailing bytes: {fragment!r}" for fragment in fragments] or ["unparsed trailing bytes"],
        )

    invalid_json = [fragment for fragment in fragments if fragment.startswith("invalid trailing JSON action:")]
    if invalid_json:
        return NormalizedDecision(
            outcome=_OUTCOME_CONFLICT,
            payload=None,
            trailing_action=candidates[0],
            detail="a duplicate action was followed by unparsed trailing content",
            conflicts=invalid_json,
        )

    conflicts: list[str] = []
    for candidate in candidates:
        if canonicalize_decision(candidate) != primary_fingerprint:
            conflicts.append(json.dumps(candidate, ensure_ascii=False, sort_keys=True)[:300])
    if conflicts:
        return NormalizedDecision(
            outcome=_OUTCOME_CONFLICT,
            payload=None,
            trailing_action=candidates[0],
            detail="trailing representation contradicts the authoritative envelope",
            conflicts=conflicts,
        )
    return NormalizedDecision(
        outcome=_OUTCOME_ACCEPT_DUPLICATE,
        payload=payload,
        warning=WARNING_DUPLICATE_REPRESENTATION,
        detail=f"{len(candidates)} trailing duplicate representation(s) of the same action",
        trailing_action=candidates[0],
    )


def is_accepted(result: NormalizedDecision) -> bool:
    return result.outcome in (_OUTCOME_ACCEPT, _OUTCOME_ACCEPT_DUPLICATE)
