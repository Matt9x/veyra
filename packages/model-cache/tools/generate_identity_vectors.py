"""Generate the frozen MC1 golden identity vectors (V1-V13).

The vectors are produced by the **production** implementation and then frozen into
`outputs/MC1-IDENTITY-VECTORS.json`. A separate reference verifier
(`tests/reference/verifier.py`) re-checks them WITHOUT calling the production serializer or
digest, so the fixture is not merely the implementation agreeing with itself.

Content is entirely synthetic: no credentials, no personal file contents, no real API responses.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (  # noqa: E402
    build_key_material,
    derive_identity,
    workspace_namespace,
)

#: Synthetic namespaces. Derived from synthetic paths, never from this machine.
NS_A = "ws-" + hashlib.sha256(b"C:/ws/alpha").hexdigest()[:32]
NS_B = "ws-" + hashlib.sha256(b"C:/ws/beta").hexdigest()[:32]

PROVIDER = "sensenova"
MODEL = "deepseek-flash"

SYSTEM_BASE = (
    "You supply the content for exactly one step this turn. "
    "Reply with exactly one JSON object and nothing else."
)
USER_BASE = "Summarise the current frontier for the operator."

TOOL_ALPHA = {
    "type": "function",
    "function": {
        "name": "submit_tool_call",
        "description": "Propose exactly one tool call for this turn.",
        "parameters": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "The tool id to call."},
                "arguments": {"type": "object", "description": "The arguments for the tool."},
            },
            "required": ["tool"],
        },
    },
}

TOOL_BETA = {
    "type": "function",
    "function": {
        "name": "submit_propose_finish",
        "description": "State that you believe the work is complete. Core decides, not you.",
        "parameters": {
            "type": "object",
            "properties": {"rationale": {"type": "string"}},
            "required": [],
        },
    },
}


def _request(
    *,
    system: str | None = None,
    user: str | None = None,
    **overrides: object,
) -> dict:
    """Build a vector request.

    `system`/`user` override *message content*; every other keyword overrides a top-level field.
    Keeping those two apart matters: a top-level key literally named `user` is a contract-absent
    field, so passing content through `**overrides` would silently build an invalid request.
    """
    request = {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS_A,
        "provider_id": PROVIDER,
        "model_id": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_BASE if system is None else system},
            {"role": "user", "content": USER_BASE if user is None else user},
        ],
        "stream": False,
    }
    request.update(overrides)
    return request


def _shuffled_tool() -> dict:
    """The same tool declaration with every object insertion order reversed.

    Semantically identical; must produce identical canonical bytes (MC1-N13 / vector V8).
    """
    return {
        "function": {
            "parameters": {
                "required": ["tool"],
                "properties": {
                    "arguments": {
                        "description": "The arguments for the tool.",
                        "type": "object",
                    },
                    "tool": {"description": "The tool id to call.", "type": "string"},
                },
                "type": "object",
            },
            "description": "Propose exactly one tool call for this turn.",
            "name": "submit_tool_call",
        },
        "type": "function",
    }


def vector_definitions() -> list[dict]:
    """The frozen vector set. Each entry is (id, description, canonical request)."""
    return [
        {
            "id": "V1",
            "label": "basic non-stream PROPOSE_FINISH-style request",
            "why": "The ordinary case: two messages, no tools, stream false.",
            "request": _request(),
        },
        {
            "id": "V2",
            "label": "same request, stream=true",
            "why": "D6: stream is KEY_RELEVANT in V1, so this is a different identity.",
            "request": _request(stream=True),
        },
        {
            "id": "V3",
            "label": "Chinese / non-ASCII content",
            "why": "Non-ASCII is preserved as UTF-8 characters and never escaped.",
            "request": _request(
                system=SYSTEM_BASE + "\n\n\u4f60\u597d\uff0c\u7efc\u6838\u3002",
                user="\u8bf7\u603b\u7ed3\u5f53\u524d\u8fb9\u754c\u3002",
            ),
        },
        {
            "id": "V4",
            "label": "CRLF content",
            "why": "No newline normalization: CRLF is a different byte string from LF.",
            "request": _request(system=SYSTEM_BASE + "\r\nline two"),
        },
        {
            "id": "V5",
            "label": "NFC Unicode",
            "why": "Composed form. Pairs with V6 to prove no normalization happens.",
            "request": _request(user="caf\u00e9 \u00e9t\u00e9"),
        },
        {
            "id": "V6",
            "label": "NFD Unicode",
            "why": "Decomposed form; visually identical to V5, different identity.",
            "request": _request(user="cafe\u0301 e\u0301te\u0301"),
        },
        {
            "id": "V7",
            "label": "tools present",
            "why": "Tools and tool_choice are present together and enter the digest.",
            "request": _request(tools=[TOOL_ALPHA], tool_choice="auto"),
        },
        {
            "id": "V8",
            "label": "same tool schema, altered object insertion order",
            "why": "Object key order is NOT identity: bytes and digest must equal V7.",
            "request": _request(tools=[_shuffled_tool()], tool_choice="auto"),
        },
        {
            "id": "V9",
            "label": "two tools A,B",
            "why": "Array order is preserved. Pairs with V10.",
            "request": _request(tools=[TOOL_ALPHA, TOOL_BETA], tool_choice="auto"),
        },
        {
            "id": "V10",
            "label": "same tools B,A",
            "why": "Array order IS identity: a different digest from V9.",
            "request": _request(tools=[TOOL_BETA, TOOL_ALPHA], tool_choice="auto"),
        },
        {
            "id": "V11",
            "label": "different provider",
            "why": "D7: provider identity is key-relevant, exact string.",
            "request": _request(provider_id="aliyun-qwen", model_id="qwen3.8-flash"),
        },
        {
            "id": "V12",
            "label": "different model",
            "why": "D7: model identity is key-relevant, no aliasing.",
            "request": _request(model_id="agnes-3.0-flash"),
        },
        {
            "id": "V13",
            "label": "different workspace namespace",
            "why": "D4: namespace is key material; cross-workspace cache is OFF.",
            "request": _request(workspace_namespace=NS_B),
        },
        # V14/V15 exercise the namespace DERIVATION, not just the field. They exist because R2
        # changed that algorithm while V1-V13 pass a pre-computed namespace, so V1-V13 cannot
        # show the change. The pair is the decisive R2 control: two distinct composed/decomposed
        # logical roots must produce two distinct namespaces. The rejected R1 algorithm
        # normalized with NFC and collapsed them into one.
        {
            "id": "V14",
            "label": "NFC workspace root (caf\u00e9), namespace DERIVED",
            "why": "R2: namespace identity is the lexical path, with no Unicode normalization.",
            "request": _request(workspace_namespace=workspace_namespace("C:/ws/caf\u00e9")),
        },
        {
            "id": "V15",
            "label": "NFD workspace root (cafe\u0301), namespace DERIVED",
            "why": (
                "R2: distinct code points stay distinct bytes, so this differs from V14. "
                "Under the REJECTED R1 algorithm both produced one namespace."
            ),
            "request": _request(workspace_namespace=workspace_namespace("C:/ws/cafe\u0301")),
        },
    ]


def build() -> dict:
    vectors = []
    for definition in vector_definitions():
        request = definition["request"]
        identity = derive_identity(request)
        key = build_key_material(identity)
        text = identity.canonical_text
        digest = identity.request_digest
        bytes_sha = hashlib.sha256(identity.canonical_bytes).hexdigest()
        b64 = base64.b64encode(identity.canonical_bytes).decode("ascii")
        #: A seal over the recorded fields. The reference verifier recomputes it, so a
        #: post-freeze edit to any recorded string is detectable even if the editor also moves
        #: the digest along with it. Computed with an independent recipe from the verifier.
        seal = hashlib.sha256(
            "\n".join(
                [
                    str(identity.canonical_request["cache_contract_epoch"]),
                    str(identity.canonical_request["workspace_namespace"]),
                    str(identity.canonical_request["provider_id"]),
                    str(identity.canonical_request["model_id"]),
                    text,
                    digest,
                    bytes_sha,
                    b64,
                ]
            ).encode("utf-8")
        ).hexdigest()
        vectors.append(
            {
                "id": definition["id"],
                "label": definition["label"],
                "why": definition["why"],
                "canonical_request": identity.canonical_request,
                "canonical_bytes_utf8": text,
                "canonical_bytes_base64": b64,
                "canonical_bytes_sha256": bytes_sha,
                "request_digest": digest,
                "key_material": key.as_dict(),
                "vector_seal": seal,
            }
        )
    return {
        "artifact": "MC1-IDENTITY-VECTORS",
        "phase": "MC1",
        "profile": "zonghe-canonical-json/1",
        "request_schema": "zonghe-model-request/1",
        "key_schema": "zonghe-model-cache-key/1",
        "cache_contract_epoch": 1,
        "digest_domain": "zonghe.model-request/v1",
        "note": (
            "Frozen golden identity vectors. Synthetic content only: no credentials, no personal",
            "file contents, no real provider responses. Each vector records the canonical",
            "structured request, the canonical bytes (UTF-8 and base64), the full 256-bit request",
            "digest, and the five-field key material."
        ),
        "vectors": vectors,
    }


def main() -> int:
    artifact = build()
    out = REPO_ROOT / "outputs" / "MC1-IDENTITY-VECTORS.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(artifact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out} with {len(artifact['vectors'])} vectors")
    for vector in artifact["vectors"]:
        # Vector labels intentionally contain composed/decomposed Unicode: V14/V15 exist precisely
        # to show that R2 keeps such names distinct. This host's console codec is GBK, so printing
        # one can raise UnicodeEncodeError even though the artifact on disk is correct. Encode the
        # report defensively -- a reporting failure must never masquerade as a generation failure.
        label = vector["label"]
        try:
            rendered = label
            print(f"  {vector['id']:4s} {vector['request_digest'][:16]}  {rendered}")
        except UnicodeEncodeError:
            safe = label.encode("ascii", "backslashreplace").decode("ascii")
            print(f"  {vector['id']:4s} {vector['request_digest'][:16]}  {safe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
