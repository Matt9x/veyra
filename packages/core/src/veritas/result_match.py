"""ResultMatchV1 — the executable subset of `result_match`, per plan §5.1.1.

The plan defines exactly three matchers and nothing else. This module is the one
implementation of them; `evaluate_check` consumes it, so the Tests Gate, the Final
Goal Gate and the feedback path cannot disagree about whether a check matched.

**Why the rules are this literal.** The plan is unusually specific because each
specificity was chosen against a way a matcher could silently lie:

  * `stdout_contains` is a case-sensitive, raw substring search over the strict
    UTF-8 decoding -- no trim, no NFC, no newline normalisation. A matcher that
    normalised would report a match for output the provider never produced.
  * `stdout_json_equals` compares a JSON Pointer target by exact decimal value.
    Floating-point tolerance is deliberately absent: `0.1+0.2` printing as
    `0.30000000000000004` is not equal to `0.3`, and pretending otherwise is how a
    numeric check passes for the wrong reason.
  * `true` is not `1`, and `false` is not `0`. JSON booleans and JSON numbers are
    different types, and a matcher that coerced them would let a program return a
    number where the contract asked for a boolean.

**A stream that is not fully known is never matched.** timeout, cancel, an unknown
outcome and a bounded capture that clipped the stream are each returned as an
unproven reason rather than a False. The distinction matters: "we looked and it did
not match" and "we could not look" call for different repairs.

**Reasons are data, not prose.** `MatchOutcome.unproven_reason` names the specific
cause so a caller can report it verbatim. Nothing here guesses an encoding, and
nothing uses a replacement decoder: a mismatch produced by a lossy decode would be
indistinguishable from a genuine one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

#: §5.1.1 caps, enforced at admission and re-checked at evaluation.
MAX_NEEDLES = 8
MAX_NEEDLE_BYTES = 4096
MAX_JSON_POINTERS = 8
MAX_POINTER_BYTES = 512
MAX_JSON_VALUE_BYTES = 4096
#: A target stream larger than this is refused rather than searched: the plan treats
#: "the output was too large to be sure" as an unproven reason, not a mismatch.
MAX_STREAM_BYTES = 8 * 1024 * 1024

#: The only keys ResultMatchV1 defines. Anything else is refused at admission, so a
#: typo cannot silently become "no conditions" and pass everything.
ALLOWED_KEYS = frozenset({"stdout_contains", "stderr_contains", "stdout_json_equals"})

#: RFC 6901 pointer, with the escapes the spec defines. An empty pointer is the whole
#: document and is legal; a pointer not matching this is refused as malformed.
_POINTER_RE = re.compile(r"^(?:/(?:[^~/]|~0|~1)*)*$")


class ResultMatchSpecError(ValueError):
    """The declared `result_match` is not a valid ResultMatchV1 document."""


@dataclass(frozen=True)
class JsonPointerEquals:
    pointer: str
    value: Any


@dataclass(frozen=True)
class ResultMatchSpec:
    """A validated ResultMatchV1 document."""

    stdout_contains: tuple[str, ...] = ()
    stderr_contains: tuple[str, ...] = ()
    stdout_json_equals: tuple[JsonPointerEquals, ...] = ()
    #: True when the caller declared no conditions at all (`{}` or a null document).
    #: Such a check is satisfied by the complete-exit fact alone (§5.1.1) -- but only
    #: when the document was genuinely empty and VALID, never when it was rejected.
    empty: bool = True

    @property
    def has_stream_conditions(self) -> bool:
        return bool(self.stdout_contains or self.stderr_contains or self.stdout_json_equals)


@dataclass(frozen=True)
class MatchOutcome:
    """The result of evaluating a ResultMatchV1 document against real output.

    Exactly one of `matched is True`, `matched is False` and `unproven_reason` is
    meaningful. `unproven_reason` is set only when the question could not be
    answered, and it always names the cause.
    """

    matched: bool
    unproven_reason: str | None = None
    #: Which condition failed, for a report that has to be actionable.
    failed_condition: str | None = None


def _utf8_size(value: str) -> int:
    return len(value.encode("utf-8"))


def _require_needle_list(raw: Any, *, key: str) -> tuple[str, ...]:
    """1..8 non-empty strings, each at most 4096 UTF-8 bytes."""
    if not isinstance(raw, list):
        raise ResultMatchSpecError(f"{key} must be a list of strings")
    if not raw:
        raise ResultMatchSpecError(f"{key} must not be empty; omit the key to declare no condition")
    if len(raw) > MAX_NEEDLES:
        raise ResultMatchSpecError(f"{key} must declare at most {MAX_NEEDLES} needles, got {len(raw)}")
    needles: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ResultMatchSpecError(f"{key} entries must be strings, got {type(item).__name__}")
        if not item:
            raise ResultMatchSpecError(f"{key} entries must be non-empty; an empty needle matches everything")
        if _utf8_size(item) > MAX_NEEDLE_BYTES:
            raise ResultMatchSpecError(f"{key} entry exceeds {MAX_NEEDLE_BYTES} UTF-8 bytes")
        needles.append(item)
    return tuple(needles)


def _require_json_equal_list(raw: Any) -> tuple[JsonPointerEquals, ...]:
    """1..8 {pointer, value} objects, with the size caps §5.1.1 states."""
    if not isinstance(raw, list):
        raise ResultMatchSpecError("stdout_json_equals must be a list of objects")
    if not raw:
        raise ResultMatchSpecError("stdout_json_equals must not be empty; omit the key instead")
    if len(raw) > MAX_JSON_POINTERS:
        raise ResultMatchSpecError(
            f"stdout_json_equals must declare at most {MAX_JSON_POINTERS} pointers, got {len(raw)}"
        )
    entries: list[JsonPointerEquals] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ResultMatchSpecError("stdout_json_equals entries must be objects")
        extra = set(item) - {"pointer", "value"}
        if extra:
            raise ResultMatchSpecError(f"stdout_json_equals entry has unknown field(s): {sorted(extra)}")
        if "pointer" not in item or "value" not in item:
            raise ResultMatchSpecError("stdout_json_equals entry needs both pointer and value")
        pointer = item["pointer"]
        if not isinstance(pointer, str):
            raise ResultMatchSpecError("stdout_json_equals pointer must be a string")
        if not _POINTER_RE.match(pointer):
            raise ResultMatchSpecError(f"stdout_json_equals pointer is not a valid RFC 6901 pointer: {pointer!r}")
        if _utf8_size(pointer) > MAX_POINTER_BYTES:
            raise ResultMatchSpecError(f"pointer exceeds {MAX_POINTER_BYTES} UTF-8 bytes")
        value = item["value"]
        try:
            encoded = json.dumps(value, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ResultMatchSpecError(f"stdout_json_equals value is not valid JSON: {exc}") from None
        if _utf8_size(encoded) > MAX_JSON_VALUE_BYTES:
            raise ResultMatchSpecError(f"stdout_json_equals value exceeds {MAX_JSON_VALUE_BYTES} UTF-8 bytes")
        entries.append(JsonPointerEquals(pointer=pointer, value=value))
    return tuple(entries)


def parse_result_match(raw: Any) -> ResultMatchSpec:
    """Validate a declared `result_match`. Raises rather than guessing.

    An absent, empty or null document means "no extra conditions" and is the
    legacy-compatible reading §5.1.1 permits. Anything else must be a valid
    ResultMatchV1 document: unknown keys are refused, never ignored, because a
    silently-ignored typo turns a strict check into a no-op.
    """
    if raw is None:
        return ResultMatchSpec()
    if isinstance(raw, Mapping) and not raw:
        return ResultMatchSpec()
    if not isinstance(raw, Mapping):
        raise ResultMatchSpecError(f"result_match must be an object, got {type(raw).__name__}")
    unknown = set(raw) - ALLOWED_KEYS
    if unknown:
        raise ResultMatchSpecError(f"result_match has unknown field(s): {sorted(unknown)}")
    stdout_contains = _require_needle_list(raw["stdout_contains"], key="stdout_contains") if "stdout_contains" in raw else ()
    stderr_contains = _require_needle_list(raw["stderr_contains"], key="stderr_contains") if "stderr_contains" in raw else ()
    json_equals = _require_json_equal_list(raw["stdout_json_equals"]) if "stdout_json_equals" in raw else ()
    return ResultMatchSpec(
        stdout_contains=stdout_contains,
        stderr_contains=stderr_contains,
        stdout_json_equals=json_equals,
        empty=not (stdout_contains or stderr_contains or json_equals),
    )


def _decode_stream(raw: bytes | str | None, *, name: str) -> tuple[str | None, str | None]:
    """Strict UTF-8 decode of a target stream, or an unproven reason.

    Strict on purpose: §5.1.1 forbids replacement decoding, because a lossy decode
    can manufacture a match the real bytes do not contain.
    """
    if raw is None:
        return None, f"the {name} stream was not captured"
    if isinstance(raw, str):
        payload = raw.encode("utf-8")
    else:
        payload = raw
    if len(payload) > MAX_STREAM_BYTES:
        return None, f"the {name} stream exceeds {MAX_STREAM_BYTES} bytes and was not searched"
    try:
        return payload.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, f"the {name} stream is not valid UTF-8"


def _resolve_pointer(document: Any, pointer: str) -> tuple[bool, Any]:
    """RFC 6901 resolution. Returns (found, value)."""
    if pointer == "":
        return True, document
    current = document
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            if token not in current:
                return False, None
            current = current[token]
        elif isinstance(current, list):
            # RFC 6901 array index: digits, no leading zeros except "0", no "-".
            if token == "-" or not token.isdigit() or (len(token) > 1 and token[0] == "0"):
                return False, None
            index = int(token)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _json_values_equal(left: Any, right: Any) -> bool:
    """JSON equality: exact, type-aware, order-sensitive for arrays only on values.

    Object key order is irrelevant, array order is significant, booleans are never
    equal to numbers, and numbers compare by exact value (no float tolerance).
    """
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return False
        return all(_json_values_equal(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return False
        return all(_json_values_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        # `1` and `1.0` are the same JSON number; `0.1 + 0.2` is not `0.3`.
        return left == right
    return type(left) is type(right) and left == right


def evaluate_result_match(
    spec: ResultMatchSpec | Mapping[str, Any] | None,
    *,
    stdout: bytes | str | None,
    stderr: bytes | str | None,
    complete: bool,
    incomplete_reason: str | None = None,
) -> MatchOutcome:
    """Evaluate a validated document against the RAW streams of a completed check.

    `complete` is the caller's statement that the streams are the whole output of a
    command that reached its terminal exit. When it is false, every condition is
    reported as unproven -- a prefix of a stream can contain the needle by accident,
    and §5.1.1 refuses to let that become proof.
    """
    if spec is None:
        spec = ResultMatchSpec()
    elif isinstance(spec, Mapping):
        spec = parse_result_match(spec)
    if not spec.has_stream_conditions:
        # No conditions: the complete-exit fact was already checked by the caller.
        return MatchOutcome(matched=True)
    if not complete:
        return MatchOutcome(
            matched=False,
            unproven_reason=incomplete_reason or "the check did not complete, so its output is not proof",
        )
    stdout_text, stdout_problem = _decode_stream(stdout, name="stdout")
    if stdout_problem is not None:
        return MatchOutcome(matched=False, unproven_reason=stdout_problem)
    assert stdout_text is not None
    if spec.stdout_contains or spec.stderr_contains:
        stderr_text, stderr_problem = _decode_stream(stderr, name="stderr")
        if stderr_problem is not None:
            return MatchOutcome(matched=False, unproven_reason=stderr_problem)
    else:
        stderr_text = ""
    for needle in spec.stdout_contains:
        if needle not in stdout_text:
            return MatchOutcome(matched=False, failed_condition=f"stdout_contains:{needle}")
    for needle in spec.stderr_contains:
        assert stderr_text is not None
        if needle not in stderr_text:
            return MatchOutcome(matched=False, failed_condition=f"stderr_contains:{needle}")
    if spec.stdout_json_equals:
        # Duplicate keys make "what is at this pointer?" ambiguous, and the plan
        # refuses the document rather than picking the first or the last.
        try:
            document = json.loads(stdout_text, object_pairs_hook=_reject_duplicate_keys)
        except _DuplicateKey as exc:
            return MatchOutcome(matched=False, unproven_reason=f"stdout has a duplicate JSON key: {exc}")
        except json.JSONDecodeError as exc:
            return MatchOutcome(matched=False, failed_condition=f"stdout_json_equals:not-a-json-value:{exc.msg}")
        for entry in spec.stdout_json_equals:
            found, actual = _resolve_pointer(document, entry.pointer)
            if not found:
                return MatchOutcome(matched=False, failed_condition=f"stdout_json_equals:{entry.pointer}:missing")
            if not _json_values_equal(actual, entry.value):
                return MatchOutcome(
                    matched=False,
                    failed_condition=f"stdout_json_equals:{entry.pointer}:value-mismatch",
                )
    return MatchOutcome(matched=True)


class _DuplicateKey(ValueError):
    pass


def _reject_duplicate_keys(pairs: Sequence[tuple[str, Any]]) -> dict:
    """`object_pairs_hook` that refuses a document with a repeated key."""
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen[key] = value
    return seen
