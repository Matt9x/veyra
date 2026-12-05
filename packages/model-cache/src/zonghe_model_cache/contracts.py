"""Frozen-contract access: the MC0 artifacts, located and loaded, never restated.

The MC0 contract is the authority. This module deliberately contains **no** hand-written field
checker and **no** copied schema text: it locates the frozen artifacts on disk and hands them to
a real Draft 2020-12 validator. A weaker local reimplementation would drift from the frozen
`contracts/CANONICAL-MODEL-REQUEST-v1.json` the moment either side changed.

Artifacts are read from the repository, resolved relative to this file, so the contract cannot be
silently shadowed by a copy elsewhere on the path.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

__all__ = [
    "contracts_dir",
    "load_contract_json",
    "canonical_request_schema",
    "cache_key_material_schema",
    "EPOCH",
    "EPOCH_IDENTITY",
    "REQUEST_SCHEMA_ID",
    "KEY_SCHEMA_ID",
    "ABSENT_BY_CONTRACT_FIELDS",
    "MODEL_VISIBLE_FIELDS_V1",
    "KNOWN_KIND_CHANGES",
    "absent_field_in",
    "describe_error",
    "failing_keyword",
    "field_path_of",
    "is_namespace_pattern_shared",
    "digest_pattern",
]

#: Frozen epoch value (R1-H: `const 1` in every binding artifact).
EPOCH = 1
#: Frozen epoch identity string.
EPOCH_IDENTITY = "zonghe-model-cache/epoch-1"
#: Frozen schema identity strings.
REQUEST_SCHEMA_ID = "zonghe-model-request/1"
KEY_SCHEMA_ID = "zonghe-model-cache-key/1"

#: The five model-visible fields the Runtime is measured to send at the pinned HEAD.
#: Source in the Runtime: `ALLOWED_REQUEST_FIELDS` (openai_compatible.py:170-172);
#: the same five are the frozen MC0 model-visible vocabulary.
MODEL_VISIBLE_FIELDS_V1 = ("model", "messages", "tools", "tool_choice", "stream")

#: Frozen epoch-boundary conditions (MC0-CONTRACT-EPOCH-v1.md, EPOCH BUMP REQUIRED section).
#: Data only: this module classifies nothing, and MC1 has no authority to bump an epoch.
KNOWN_KIND_CHANGES = (
    "canonical request schema change",
    "canonical response schema change",
    "MODEL_GUIDANCE integration semantics change",
    "tool serialization semantics change",
    "message construction semantics change",
    "response decode semantics change",
    "stream-equivalence ruling change",
    "provider disposition change altering stored/replayed responses",
    "attachment identity support introduced",
    "key-material disposition change",
    "canonical serialization profile change",
)


def contracts_dir() -> Path:
    """Absolute path of the bundled or repository contracts directory."""
    bundled = Path(__file__).resolve().parent / "_contracts"
    if bundled.is_dir():
        return bundled
    return Path(__file__).resolve().parents[2] / "contracts"


@lru_cache(maxsize=None)
def load_contract_json(filename: str) -> Any:
    """Load a frozen contract artifact by file name.

    Cached: the artifacts are immutable during a process (MC0 is FROZEN).
    """
    path = contracts_dir() / filename
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def canonical_request_schema() -> dict[str, Any]:
    """The frozen `zonghe-model-request/1` Draft 2020-12 schema."""
    return load_contract_json("CANONICAL-MODEL-REQUEST-v1.json")


def cache_key_material_schema() -> dict[str, Any]:
    """The frozen `zonghe-model-cache-key/1` Draft 2020-12 schema."""
    return load_contract_json("CACHE-KEY-MATERIAL-v1.json")


def _absent_by_contract() -> tuple[str, ...]:
    """The frozen x-zonghe-absent-by-contract field list, read from the schema itself."""
    extension = canonical_request_schema().get("x-zonghe-absent-by-contract", {})
    return tuple(str(f) for f in extension.get("fields", []))


#: Fields the frozen contract declares deliberately absent from V1. Read from the frozen schema
#: rather than retyped, so this list cannot drift from the contract.
ABSENT_BY_CONTRACT_FIELDS = _absent_by_contract()


def absent_field_in(candidate: object) -> str:
    """Return the first contract-absent field name present in `candidate`, else empty string.

    Used only to produce a *better* refusal message. It never softens the refusal: the schema
    already rejects every unknown key, and this function only names the reason.
    """
    if not isinstance(candidate, dict):
        return ""
    for field in ABSENT_BY_CONTRACT_FIELDS:
        if field in candidate:
            return field
    return ""


def _escape_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def field_path_of(error: Any) -> str:
    """Convert a jsonschema error into a compact JSON-pointer-ish field path.

    Returns a *path*, never the offending value: failure output must not leak prompt bytes.
    """
    parts = [str(p) for p in getattr(error, "absolute_path", [])]
    return "".join("/" + _escape_pointer_token(p) for p in parts) or "/"


def failing_keyword(error: Any) -> str:
    """The schema keyword that refused, under either attribute name jsonschema uses.

    jsonschema exposes the failing keyword on a ValidationError as `.validator`; `.keyword`
    exists only on some subclasses. Reading the wrong one silently degrades every refusal
    message to the useless string "invalid", so both are checked rather than assumed.
    """
    for attribute in ("validator", "keyword"):
        value = getattr(error, attribute, None)
        if isinstance(value, str) and value:
            return value
    return "invalid"


def describe_error(error: Any) -> str:
    """A privacy-safe one-line description of a validation failure.

    Reports the failing keyword and field path. Deliberately does **not** interpolate the
    offending value, so a refusal can never be the place prompt bytes leak into a log.
    """
    return f"{failing_keyword(error)} violation at {field_path_of(error)}"


def is_namespace_pattern_shared() -> bool:
    """True iff the request and key schemas carry the identical namespace pattern.

    A25 asserts this in MC0; MC1 re-checks it rather than assuming it, because a divergence
    here would silently split 128-bit and 64-bit derivations across artifacts.
    """
    request_pattern = canonical_request_schema()["properties"]["workspace_namespace"]["pattern"]
    key_pattern = cache_key_material_schema()["properties"]["workspace_namespace"]["pattern"]
    return request_pattern == key_pattern == "^ws-[0-9a-f]{32}$"


def digest_pattern() -> re.Pattern[str]:
    """The frozen request_digest pattern from the key schema (64 lowercase hex chars)."""
    return re.compile(cache_key_material_schema()["properties"]["request_digest"]["pattern"])
