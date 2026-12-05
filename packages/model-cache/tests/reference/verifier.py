"""Independent reference verifier for the frozen MC1 identity vectors.

This module exists to satisfy one requirement: **the implementation must not be the only thing
that agrees with itself.** It therefore imports nothing from `zonghe_model_cache`. It re-derives
the canonical bytes with its own serializer, re-derives the digest with its own recipe, and
checks the namespace shape with its own regex. If the production implementation were subtly
wrong, these checks would fail even though production agrees with itself.

It is deliberately NOT a copy of the production code. Where it can be simpler, it is: the
canonical rendering below leans on `json.dumps(..., sort_keys=True, separators=(",",":"))`, an
independent implementation of the same profile over the v1 value space, rather than
reimplementing a walker. The one thing it will not do is call the production functions.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
from pathlib import Path

#: The frozen domain string and separator, restated here so a change in production source is a
#: mismatch rather than a silently shared constant.
DOMAIN = "zonghe.model-request/v1"
SEPARATOR = b"\x00"

#: The frozen namespace shape (R1-E).
NAMESPACE_RE = re.compile(r"^ws-[0-9a-f]{32}$")
#: The frozen digest shape. 64 lowercase hex chars, no truncation.
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

#: A hard-coded known SHA-256 vector, so even a wholly wrong recipe on both sides is caught.
#: SHA-256 of the ASCII string "abc" -- the classic FIPS 180-4 test vector.
KNOWN_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class VerificationFailure(AssertionError):
    """Raised when an independent recomputation disagrees with a frozen vector."""


def reference_canonical_text(value: object) -> str:
    """The canonical serialization, computed independently of the production implementation."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def reference_digest(canonical_text: str) -> str:
    """The frozen digest recipe, computed independently."""
    payload = canonical_text.encode("utf-8")
    return hashlib.sha256(DOMAIN.encode("ascii") + SEPARATOR + payload).hexdigest()


def imported_module_names(source: str | None = None) -> set[str]:
    """Module names this file imports, parsed from its own AST.

    Used by the independence test. Inspecting imports rather than text matters because this
    module *documents* its independence in prose, and a substring check would confuse the
    explanation with the violation.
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
    """Attribute and call names used in this file, from the AST (docstrings excluded).

    A production function could be reached without an import statement only via some dynamic
    trick; this catches the ordinary case of a name appearing in code.
    """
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


def check_known_sha256_vector() -> None:
    """The hard-coded control: a knowingly-correct SHA-256 must reproduce exactly."""
    actual = hashlib.sha256(b"abc").hexdigest()
    if actual != KNOWN_SHA256_ABC:
        raise VerificationFailure(f"hard-coded SHA-256 vector mismatch: {actual}")


def verify_vector(vector: dict) -> list[str]:
    """Return a list of problems for one vector. Empty list means the vector verified."""
    problems: list[str] = []
    vid = vector.get("id", "?")

    request = vector["canonical_request"]

    # 1. Schema-shaped checks, done here rather than by importing the production validator.
    if request.get("cache_contract_epoch") != 1:
        problems.append(f"{vid}: cache_contract_epoch is not the integer 1")
    if not NAMESPACE_RE.match(str(request.get("workspace_namespace", ""))):
        problems.append(f"{vid}: workspace_namespace is not ws- + 32 lowercase hex chars")
    messages = request.get("messages")
    if not isinstance(messages, list) or len(messages) != 2:
        problems.append(f"{vid}: messages is not exactly two entries")
    else:
        if messages[0].get("role") != "system":
            problems.append(f"{vid}: messages[0].role is not system")
        if messages[1].get("role") != "user":
            problems.append(f"{vid}: messages[1].role is not user")
    if "stream" not in request or not isinstance(request["stream"], bool):
        problems.append(f"{vid}: stream is missing or not a boolean")
    if ("tools" in request) != ("tool_choice" in request):
        problems.append(f"{vid}: tools and tool_choice are not present together")

    # 2. Canonical bytes, recomputed independently.
    expected_text = reference_canonical_text(request)
    recorded_text = vector["canonical_bytes_utf8"]
    if expected_text != recorded_text:
        problems.append(f"{vid}: canonical bytes disagree with the independent serializer")

    # 3. The recorded base64 must decode to the recorded text.
    decoded = base64.b64decode(vector["canonical_bytes_base64"]).decode("utf-8")
    if decoded != recorded_text:
        problems.append(f"{vid}: base64 field does not decode to the recorded canonical bytes")

    # 4. The recorded canonical-bytes hash must match.
    if hashlib.sha256(recorded_text.encode("utf-8")).hexdigest() != vector["canonical_bytes_sha256"]:
        problems.append(f"{vid}: canonical_bytes_sha256 does not match the recorded bytes")

    # 5. The digest, recomputed with the independent recipe.
    expected_digest = reference_digest(recorded_text)
    if expected_digest != vector["request_digest"]:
        problems.append(f"{vid}: request_digest disagrees with the independent recipe")
    if not DIGEST_RE.match(vector["request_digest"]):
        problems.append(f"{vid}: request_digest is not 64 lowercase hex characters")

    # 6. The recorded canonical bytes must hash to the recorded bytes-hash, AND that hash must
    #    be sealed into the vector. Step 4 checks the first. The seal below is what makes a
    #    post-freeze edit to canonical_bytes_utf8 detectable even when the editor also moves the
    #    digest with it: the seal covers the exact recorded strings.
    seal_payload = "\n".join(
        [
            str(request.get("cache_contract_epoch")),
            str(request.get("workspace_namespace")),
            str(request.get("provider_id")),
            str(request.get("model_id")),
            recorded_text,
            vector["request_digest"],
            vector["canonical_bytes_sha256"],
            vector["canonical_bytes_base64"],
        ]
    )
    expected_seal = hashlib.sha256(seal_payload.encode("utf-8")).hexdigest()
    if vector.get("vector_seal") != expected_seal:
        problems.append(f"{vid}: vector_seal does not match the recorded fields")

    # 7. Key material must carry exactly the five frozen fields and agree with the request.
    key = vector["key_material"]
    if set(key) != {
        "cache_contract_epoch",
        "workspace_namespace",
        "provider_id",
        "model_id",
        "request_digest",
    }:
        problems.append(f"{vid}: key material fields are not exactly the frozen five")
    if key.get("request_digest") != vector["request_digest"]:
        problems.append(f"{vid}: key request_digest disagrees with the vector digest")
    if key.get("workspace_namespace") != request.get("workspace_namespace"):
        problems.append(f"{vid}: key namespace disagrees with the request namespace")
    if key.get("provider_id") != request.get("provider_id"):
        problems.append(f"{vid}: key provider_id disagrees with the request")
    if key.get("model_id") != request.get("model_id"):
        problems.append(f"{vid}: key model_id disagrees with the request")
    if key.get("cache_contract_epoch") != 1:
        problems.append(f"{vid}: key epoch is not 1")

    return problems


def verify_artifact(artifact: dict) -> dict:
    """Verify every vector. Returns a summary; raises only on the hard-coded control."""
    check_known_sha256_vector()
    all_problems: list[str] = []
    for vector in artifact["vectors"]:
        all_problems.extend(verify_vector(vector))

    by_id = {v["id"]: v for v in artifact["vectors"]}

    # Cross-vector relationships the frozen contract predicts. These are the discriminating
    # properties: without them, a verifier that always said "fine" would also pass.
    relations: list[tuple[str, bool, str]] = []
    if "V7" in by_id and "V8" in by_id:
        relations.append(
            (
                "V7 == V8 (object key insertion order is NOT identity)",
                by_id["V7"]["canonical_bytes_utf8"] == by_id["V8"]["canonical_bytes_utf8"]
                and by_id["V7"]["request_digest"] == by_id["V8"]["request_digest"],
                "byte and digest equality",
            )
        )
    if "V9" in by_id and "V10" in by_id:
        relations.append(
            (
                "V9 != V10 (tool array order IS identity)",
                by_id["V9"]["request_digest"] != by_id["V10"]["request_digest"],
                "digest inequality",
            )
        )
    if "V5" in by_id and "V6" in by_id:
        relations.append(
            (
                "V5 != V6 (NFC and NFD are different bytes)",
                by_id["V5"]["request_digest"] != by_id["V6"]["request_digest"],
                "digest inequality",
            )
        )
    if "V1" in by_id and "V2" in by_id:
        relations.append(
            (
                "V1 != V2 (stream is key-relevant in V1)",
                by_id["V1"]["request_digest"] != by_id["V2"]["request_digest"],
                "digest inequality",
            )
        )
    if "V1" in by_id and "V11" in by_id:
        relations.append(
            (
                "V1 != V11 (provider identity is key-relevant)",
                by_id["V1"]["request_digest"] != by_id["V11"]["request_digest"],
                "digest inequality",
            )
        )
    if "V1" in by_id and "V12" in by_id:
        relations.append(
            (
                "V1 != V12 (model identity is key-relevant)",
                by_id["V1"]["request_digest"] != by_id["V12"]["request_digest"],
                "digest inequality",
            )
        )
    if "V14" in by_id and "V15" in by_id:
        relations.append(
            (
                "V14 != V15 (R2: distinct composed/decomposed roots keep distinct namespaces)",
                by_id["V14"]["request_digest"] != by_id["V15"]["request_digest"]
                and by_id["V14"]["key_material"]["workspace_namespace"]
                != by_id["V15"]["key_material"]["workspace_namespace"],
                "digest and namespace inequality",
            )
        )
    if "V1" in by_id and "V13" in by_id:
        relations.append(
            (
                "V1 != V13 (namespace is key material)",
                by_id["V1"]["key_material"]["workspace_namespace"]
                != by_id["V13"]["key_material"]["workspace_namespace"],
                "key inequality",
            )
        )

    for label, ok, _kind in relations:
        if not ok:
            all_problems.append(f"cross-vector relation failed: {label}")

    # Every distinct request must have a distinct digest, except the known V7/V8 pair.
    digests: dict[str, list[str]] = {}
    for vector in artifact["vectors"]:
        digests.setdefault(vector["request_digest"], []).append(vector["id"])
    for digest, ids in digests.items():
        if len(ids) > 1 and set(ids) != {"V7", "V8"}:
            all_problems.append(f"unexpected digest collision among {ids}")

    return {
        "vectors": len(artifact["vectors"]),
        "problems": all_problems,
        "relations": [{"label": label, "passed": ok} for label, ok, _ in relations],
        "distinct_digests": len(digests),
        "known_sha256_vector_ok": True,
    }
