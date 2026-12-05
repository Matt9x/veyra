"""Independent read-only verifier for an MC2 store database.

This module exists so the store does not get to vouch for itself. It opens the SQLite file
**directly**, reads rows with its own SQL, and recomputes every digest with its own implementation of
the frozen domain-concatenation recipes.

It imports nothing from `zonghe_model_cache`. In particular it does not use the production entry
builder, the production canonicalizer, or the production digest helpers -- if it did, a shared bug
would cancel out and the verification would be vacuous.

It reimplements canonical JSON with `json.dumps(sort_keys=True, separators=(",",":"),
ensure_ascii=False)`, an independent implementation of the same profile over the v1 value space. The
one thing it will not do is call the code under test.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sqlite3
from pathlib import Path

#: Frozen domains, restated so a change in production source is a mismatch rather than a shared
#: constant that silently moves on both sides.
ENTRY_DOMAIN = "zonghe.cache-entry/v1"
KEY_LOCATOR_DOMAIN = "zonghe.cache-key-index/v1"
RESPONSE_DOMAIN = "zonghe.model-response/v1"

#: A hard-coded FIPS 180-4 vector, so a wholly wrong recipe on both sides is still caught.
KNOWN_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

NAMESPACE_RE = re.compile(r"^ws-[0-9a-f]{32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

FROZEN_KEY_FIELDS = {
    "cache_contract_epoch",
    "workspace_namespace",
    "provider_id",
    "model_id",
    "request_digest",
}

FROZEN_USAGE_SLOTS = {
    "provider_uncached_input_tokens",
    "provider_cache_read_tokens",
    "provider_cache_write_tokens",
    "provider_output_tokens",
    "provider_reasoning_tokens",
}

CACHEABLE_KINDS = {"PROPOSE_FINISH", "REQUEST_INPUT"}


def _canonical(value: object) -> bytes:
    """An independent canonical serialization of the frozen profile."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _digest(domain: str, payload: bytes) -> str:
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + payload).hexdigest()


def check_known_sha256_vector() -> None:
    assert hashlib.sha256(b"abc").hexdigest() == KNOWN_SHA256_ABC, "hard-coded SHA-256 vector failed"


def verify_store(path: str | Path) -> dict:
    """Verify a store directly. Returns a report; `problems` is empty for a sound store."""
    path = Path(path)
    problems: list[str] = []
    checked = {"entries": 0, "mappings": 0}

    check_known_sha256_vector()

    if not path.exists():
        return {"problems": [f"store file missing: {path.name}"], "checked": checked}

    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.DatabaseError as exc:
        return {"problems": [f"store unreadable: {type(exc).__name__}"], "checked": checked}

    try:
        connection.row_factory = sqlite3.Row
        try:
            meta = {r["key"]: r["value"] for r in connection.execute("SELECT key, value FROM store_meta")}
        except sqlite3.DatabaseError as exc:
            return {"problems": [f"store_meta unreadable: {type(exc).__name__}"], "checked": checked}

        if meta.get("store_format_version") != "1":
            problems.append(f"unexpected store_format_version: {meta.get(chr(115)+chr(116)+chr(111)+chr(114)+chr(101)+chr(95)+chr(102)+chr(111)+chr(114)+chr(109)+chr(97)+chr(116)+chr(95)+chr(118)+chr(101)+chr(114)+chr(115)+chr(105)+chr(111)+chr(110))!r}")

        try:
            entries = {
                r["entry_digest"]: bytes(r["entry_bytes"])
                for r in connection.execute("SELECT entry_digest, entry_bytes FROM cas_entries")
            }
            mappings = list(
                connection.execute(
                    "SELECT key_locator_digest, key_bytes, entry_digest, invalidated, invalidated_reason "
                    "FROM request_map"
                )
            )
        except sqlite3.DatabaseError as exc:
            return {"problems": [f"tables unreadable: {type(exc).__name__}"], "checked": checked}

        for digest, blob in entries.items():
            checked["entries"] += 1
            try:
                document = json.loads(blob.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                problems.append(f"entry {digest[:16]}: bytes are not UTF-8 JSON")
                continue
            if _digest(ENTRY_DOMAIN, _canonical(document)) != digest:
                problems.append(f"entry {digest[:16]}: bytes do not hash to the recorded digest")
            if not DIGEST_RE.match(digest):
                problems.append(f"entry {digest[:16]}: digest is not 64 lowercase hex chars")
            semantic = document.get("semantic") or {}
            if "kind" in semantic and "rationale" in semantic:
                payload = {"kind": semantic["kind"], "rationale": semantic["rationale"]}
                if _digest(RESPONSE_DOMAIN, _canonical(payload)) != document.get("response_digest"):
                    problems.append(f"entry {digest[:16]}: response_digest does not match its payload")
            else:
                problems.append(f"entry {digest[:16]}: semantic payload is not kind+rationale")
            if semantic.get("kind") not in CACHEABLE_KINDS:
                problems.append(f"entry {digest[:16]}: non-cacheable kind stored")
            if set(document.get("origin_provider_usage") or {}) != FROZEN_USAGE_SLOTS:
                problems.append(f"entry {digest[:16]}: usage slots are not the frozen five")
            if not NAMESPACE_RE.match(str(document.get("workspace_namespace", ""))):
                problems.append(f"entry {digest[:16]}: malformed workspace_namespace")

        for row in mappings:
            checked["mappings"] += 1
            locator = row["key_locator_digest"]
            try:
                key = json.loads(bytes(row["key_bytes"]).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                problems.append(f"mapping {locator[:16]}: key bytes are not decodable JSON")
                continue
            if set(key) != FROZEN_KEY_FIELDS:
                problems.append(f"mapping {locator[:16]}: key is not the frozen five fields")
                continue
            if _digest(KEY_LOCATOR_DOMAIN, _canonical(key)) != locator:
                problems.append(f"mapping {locator[:16]}: key bytes do not match their locator")
            if row["entry_digest"] not in entries:
                problems.append(f"mapping {locator[:16]}: references a missing entry")
                continue
            document = json.loads(entries[row["entry_digest"]].decode("utf-8"))
            for field in (
                "cache_contract_epoch",
                "workspace_namespace",
                "provider_id",
                "model_id",
                "request_digest",
            ):
                if key[field] != document[field]:
                    problems.append(f"mapping {locator[:16]}: entry {field} disagrees with the key")
            if row["invalidated"] not in (0, 1):
                problems.append(f"mapping {locator[:16]}: invalidated flag is not boolean")

        # Orphans are INFORMATION, not corruption: MC2 has no eviction policy, so an orphan can
        # legitimately exist. Reporting it as a fault would be a false alarm.
        orphans = sum(1 for digest in entries if not any(m["entry_digest"] == digest for m in mappings))

        return {
            "problems": problems,
            "checked": checked,
            "orphan_entries": orphans,
            "known_sha256_vector_ok": True,
        }
    finally:
        connection.close()


def imported_module_names(source: str | None = None) -> set[str]:
    """Module names this file imports, parsed from its own AST.

    Used by the independence test. Inspecting imports rather than text matters because this module
    documents its independence in prose.
    """
    if source is None:
        source = Path(__file__).read_text(encoding="utf-8")
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def referenced_names(source: str | None = None) -> set[str]:
    """Attribute and name identifiers used in this file, with docstrings excluded."""
    if source is None:
        source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    skip.add(id(body[0].value))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) in skip:
            continue
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names
