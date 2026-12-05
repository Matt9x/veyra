"""`zonghe-canonical-json/1` -- the frozen canonical serialization profile.

The profile is defined by `docs/MC0-MODEL-CACHE-CONTRACT.md` §3 and
`contracts/CACHE-KEY-MATERIAL-v1.json` (`x-zonghe-digest-domain.serialization`). This module
is the ONE implementation of it in this repository. There is deliberately no second serializer.

Frozen rules implemented here, verbatim from the contract:

* UTF-8 output. The canonical result is always **bytes**.
* Object keys sorted by Unicode codepoint.
* No insignificant whitespace (separators `,` and `:`).
* Array order preserved -- never sorted, never de-duplicated.
* Booleans are `true` / `false`; null is `null`.
* v1 numeric domain is **integers only**. The schema already rejects non-integer numbers in the
  tool value domain (R1-G); this module refuses them too rather than inventing a float format.
* Minimal JSON string escaping; non-ASCII preserved as UTF-8 characters, never `\\uXXXX`-escaped.
* Duplicate keys are impossible: validation is a strict parse into a Python mapping before this
  module ever runs.

Explicitly NOT used, per the contract: `repr()`, `pickle`, `hash()`, provider wire JSON, dict
insertion order as a contract, platform locale.

Note on why this is not `json.dumps(sort_keys=True)`: that would be correct for the value space
v1 uses today, but the contract makes the profile text the authority, and an explicit walker
makes each frozen rule independently testable and independent of CPython `json` internals
(`ensure_ascii`, float repr, key-collision `sort_keys` behaviour). The walker below is the
implementation of record.
"""

from __future__ import annotations

from typing import Any

from .errors import CanonicalSerializationError

__all__ = ["canonical_json_bytes", "canonical_json_text", "PROFILE"]

#: The frozen profile identity. Appears in documentation and evidence artifacts.
PROFILE = "zonghe-canonical-json/1"

#: The characters JSON requires to be escaped. Everything else is emitted literally, which is
#: what "minimal escaping" means here: `"` and `\\` always; the C0 controls below use their
#: two-character short forms; all other C0 controls use `\\u00XX`. `\\b`, `\\f`, `\\n`, `\\r`, `\\t`
#: are the short forms. `/` is never escaped (escaping it would not be minimal).
_SHORT_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
}


def _escape_string(value: str) -> str:
    """Emit a JSON string literal with minimal escaping.

    No Unicode normalization, no case folding, no stripping. Two strings that differ in any
    codepoint produce different literals -- which is exactly the byte-sensitivity the frozen
    contract requires for model-visible text.
    """
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code < 0x20:
            short = _SHORT_ESCAPES.get(code)
            out.append(short if short is not None else "\\u%04x" % code)
        else:
            # Includes DEL (0x7F) and everything above: emitted literally, then encoded UTF-8.
            # Non-ASCII is preserved as UTF-8 characters, never escaped.
            out.append(ch)
    out.append('"')
    return "".join(out)


def _render(value: Any, path: str, out: list[str]) -> None:
    """Recursively render `value` into `out`, appending to the frozen profile."""
    if value is None:
        out.append("null")
        return
    if value is True:
        out.append("true")
        return
    if value is False:
        out.append("false")
        return
    # `bool` is a subclass of `int` in Python, so the identity checks above must come first.
    if isinstance(value, int):
        out.append(str(value))
        return
    if isinstance(value, float):
        # v1 is integers-only. A float is a contract violation, never a formatting question.
        raise CanonicalSerializationError(
            "float is outside the zonghe-canonical-json/1 integer-only numeric domain",
            field_path=path,
        )
    if isinstance(value, str):
        out.append(_escape_string(value))
        return
    if isinstance(value, (list, tuple)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _render(item, f"{path}[{index}]", out)
        out.append("]")
        return
    if isinstance(value, dict):
        out.append("{")
        # Sort by Unicode codepoint. Python's `str` ordering is codepoint ordering, so a plain
        # `sorted()` is exactly the frozen rule -- no locale, no casefold, no platform collation.
        keys = list(value.keys())
        for key in keys:
            if not isinstance(key, str):
                raise CanonicalSerializationError(
                    "object keys must be strings under zonghe-canonical-json/1",
                    field_path=path,
                )
        keys.sort()
        for index, key in enumerate(keys):
            if index:
                out.append(",")
            out.append(_escape_string(key))
            out.append(":")
            _render(value[key], f"{path}.{key}", out)
        out.append("}")
        return
    raise CanonicalSerializationError(
        f"value of type {type(value).__name__!r} has no zonghe-canonical-json/1 representation",
        field_path=path,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize `value` to canonical UTF-8 bytes. The contract's canonical output form.

    A lone surrogate is refused as a typed `CANONICAL_SERIALIZATION_ERROR` rather than allowed to
    escape as a bare `UnicodeEncodeError`. A Python `str` may hold an unpaired surrogate, but UTF-8
    cannot encode one, so such a value has no `zonghe-canonical-json/1` representation at all.
    This is a real reachable case -- the frozen schema sees a surrogate-bearing string as an
    ordinary `string`, so validation alone would let it through.
    """
    out: list[str] = []
    try:
        _render(value, "$", out)
    except RecursionError as exc:
        # The walker is recursive and the frozen tool value domain is unbounded in depth, so a
        # sufficiently deep document exhausts the stack. Translated into the canonical failure
        # vocabulary rather than escaping as a bare RecursionError.
        raise CanonicalSerializationError(
            "value is nested too deeply to serialize under zonghe-canonical-json/1",
            field_path="$",
        ) from exc
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalSerializationError(
            "value contains a lone surrogate and has no UTF-8 canonical representation",
            field_path="$",
        ) from exc


def canonical_json_text(value: Any) -> str:
    """The same serialization as `str`, for round-trip convenience and fixtures.

    Kept deliberately thin so there is still exactly one rendering path.
    """
    return canonical_json_bytes(value).decode("utf-8")
