"""The narrow Runtime request-boundary bridge and its compatibility guard.

MC1 needs one seam between the **actual** Runtime request boundary and `CanonicalModelRequest`.
The pinned Runtime builds the provider body once, in
`src/zonghe_runtime/runtime/openai_compatible.py::_request_body` (measured at HEAD
`9b69e8d312e1dc48a971b031f011ceabfe5edc21`), as a dict with the closed key set
`{model, messages, tools, tool_choice, stream}` (declared as `ALLOWED_REQUEST_FIELDS`).

This module does **not** import the Runtime, does not monkey-patch it, and does not modify it.
It accepts the body the Runtime already produced, as plain data, and translates it. The Runtime
remains read-only; this is a consumer of its output, never a hook into it.

Two design points the frozen contract requires:

* **Final model-visible bytes are authoritative.** The bridge takes the messages the Runtime
  compiled. It never re-derives a prompt from a TaskSpec or any other source, and there is no
  second prompt compiler here. `MODEL_GUIDANCE` has exactly one identity authority -- the final
  system-message bytes -- so guidance changes flow through automatically and need no key field.
* **The bridge needs two things the body does not carry.** The provider id is not in the body at
  all (the Runtime keeps it out deliberately), and the workspace namespace is a host fact. Both
  are passed in as trusted out-of-band inputs; neither is inferred from the body.
"""

from __future__ import annotations

from typing import Any, Mapping

from .contracts import EPOCH, MODEL_VISIBLE_FIELDS_V1, absent_field_in
from .errors import RuntimeContractDrift, UnsupportedModelVisibleField
from .workspace_namespace import is_valid_namespace

__all__ = [
    "MODEL_VISIBLE_FIELDS_V1",
    "assert_runtime_body_compatible",
    "canonical_request_from_runtime_body",
    "runtime_body_field_report",
]

#: The report banner. Every drift report carries it, per the frozen contract.
REVIEW_BANNER = "CACHE_EPOCH_REVIEW_REQUIRED"


def runtime_body_field_report(body: Mapping[str, Any]) -> dict[str, Any]:
    """Describe a measured Runtime request body against the frozen model-visible vocabulary.

    Returns data rather than raising, so a qualification artifact can record *what* was seen.
    Never includes message content -- only field names and counts, which are safe to publish.
    """
    if not isinstance(body, Mapping):
        raise RuntimeContractDrift(
            f"runtime request body must be a mapping, got {type(body).__name__}", field_path="$"
        )
    present = tuple(sorted(str(k) for k in body.keys()))
    # `tools` and `tool_choice` are CONDITIONAL in the Runtime: it emits them together or not at
    # all, gated on measured capability. Only the unconditional three are demanded, so a body
    # without tools is compatible rather than "missing" them.
    required = tuple(sorted(f for f in MODEL_VISIBLE_FIELDS_V1 if f not in {"tools", "tool_choice"}))
    unexpected = tuple(f for f in present if f not in MODEL_VISIBLE_FIELDS_V1)
    missing = tuple(f for f in required if f not in present)
    messages = body.get("messages")
    return {
        "present_fields": list(present),
        "allowed_fields": list(sorted(MODEL_VISIBLE_FIELDS_V1)),
        "required_fields": list(required),
        "unexpected_fields": list(unexpected),
        "missing_required_fields": list(missing),
        "tools_present": "tools" in present,
        "tools_and_tool_choice_paired": ("tools" in present) == ("tool_choice" in present),
        "message_count": len(messages) if isinstance(messages, list) else None,
        "message_roles": (
            [m.get("role") for m in messages if isinstance(m, Mapping)]
            if isinstance(messages, list)
            else None
        ),
        "compatible": not unexpected and not missing,
    }


def assert_runtime_body_compatible(body: Mapping[str, Any]) -> dict[str, Any]:
    """Raise `RuntimeContractDrift` unless the body carries exactly the frozen field vocabulary.

    The guard refuses rather than dropping: a new model-visible field the identity cannot
    represent is an epoch decision, not a cleanup. `temperature` appearing, a third message, an
    attachment, a reasoning config or a new tool-related field all land here.

    `model`, `messages` and `stream` are required on every Runtime request. `tools` and
    `tool_choice` are conditional (the Runtime emits them together, capability-gated), so they
    are validated when present, not demanded.
    """
    report = runtime_body_field_report(body)

    for field in report["unexpected_fields"]:
        absent = absent_field_in(body)
        if field == absent:
            detail = "listed as absent by the frozen V1 contract"
        else:
            detail = "outside the frozen V1 model-visible vocabulary"
        raise RuntimeContractDrift(
            f"runtime request body carries field {field!r}, {detail}; {REVIEW_BANNER}",
            field_path=f"/{field}",
        )

    for field in report["missing_required_fields"]:
        # Only the unconditional three are genuinely required; tools/tool_choice are conditional.
        if field in {"tools", "tool_choice"}:
            continue
        raise RuntimeContractDrift(
            f"runtime request body is missing required field {field!r}; {REVIEW_BANNER}",
            field_path=f"/{field}",
        )

    # `tools` and `tool_choice` are required-together by the frozen request contract.
    if ("tools" in body) != ("tool_choice" in body):
        raise RuntimeContractDrift(
            "runtime request body carries exactly one of tools/tool_choice; "
            f"the frozen contract requires them together; {REVIEW_BANNER}",
            field_path="/tools",
        )

    messages = body.get("messages")
    if not isinstance(messages, list) or len(messages) != 2:
        raise RuntimeContractDrift(
            f"runtime request body carries {report['message_count']} messages; "
            f"the frozen V1 contract is exactly 2; {REVIEW_BANNER}",
            field_path="/messages",
        )
    roles = report["message_roles"]
    if roles != ["system", "user"]:
        raise RuntimeContractDrift(
            f"runtime request body message roles are {roles!r}; "
            f"the frozen V1 contract is [system, user]; {REVIEW_BANNER}",
            field_path="/messages",
        )
    return report


def canonical_request_from_runtime_body(
    body: Mapping[str, Any],
    *,
    workspace_namespace: str,
    provider_id: str,
) -> dict[str, Any]:
    """Translate a measured Runtime request body into a candidate `CanonicalModelRequest`.

    The guard runs first, so this function can never quietly accept a body it does not fully
    represent. The two out-of-band inputs are validated here rather than trusted blindly: a
    malformed namespace or provider id must fail at the boundary, not three layers downstream.

    The result is a *candidate*: it still goes through `validate_request` on the way to an
    identity, so the frozen schema remains the single authority over what an identity may exist
    for.
    """
    assert_runtime_body_compatible(body)

    if not is_valid_namespace(workspace_namespace):
        raise RuntimeContractDrift(
            "workspace_namespace must be 'ws-' + 32 lowercase hex characters",
            field_path="/workspace_namespace",
        )
    if not isinstance(provider_id, str) or not provider_id:
        raise RuntimeContractDrift(
            "provider_id must be a non-empty exact Runtime provider id", field_path="/provider_id"
        )

    model_id = body.get("model")
    if not isinstance(model_id, str) or not model_id:
        raise RuntimeContractDrift(
            "runtime request body model must be a non-empty exact string", field_path="/model"
        )

    request: dict[str, Any] = {
        "cache_contract_epoch": EPOCH,
        "workspace_namespace": workspace_namespace,
        "provider_id": provider_id,
        "model_id": model_id,
        "messages": [dict(m) for m in body["messages"]],
        "stream": body["stream"],
    }
    if "tools" in body:
        request["tools"] = [dict(t) for t in body["tools"]]
        request["tool_choice"] = body["tool_choice"]
    return request
