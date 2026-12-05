"""Pure, capability-gated provider prompt-cache request transformations."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

__all__ = [
    "CacheMarkerConfig",
    "apply_cache_markers",
    "baseline_key",
]

OPENAI_CACHE_KEY_CAPABILITY = "openai_prompt_cache_key_v1"
OPENAI_CACHE_ROUTES = {
    "chat_completions": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
}


@dataclass(frozen=True)
class CacheMarkerConfig:
    """Off by default; only a declared capability turns it on."""

    enabled: bool = False
    capability: str = ""
    model_id: str = ""
    tool_schema_fingerprint: str = ""


def baseline_key(config: CacheMarkerConfig) -> str:
    """The marker baseline identity: model + tool schema move = new baseline."""
    payload = json.dumps(
        {"capability": config.capability, "model": config.model_id,
         "tools": config.tool_schema_fingerprint},
        sort_keys=True, ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def apply_cache_markers(
    body: dict[str, Any], protocol: str, config: CacheMarkerConfig | None, *, endpoint: str = "",
) -> dict[str, Any]:
    """Return the wire body with markers applied, or unchanged.

    Contract per protocol:
    - disabled config (None or ``enabled=False``): byte-identical body.
    - ``anthropic_messages`` + declared capability: the LAST system block
      gains ``cache_control: {"type": "ephemeral"}``; the body is otherwise
      unchanged.
    - declared OpenAI capability: add the routing hint on the official HTTPS route only.
    """
    if config is None or not config.enabled:
        return body
    if config.capability == OPENAI_CACHE_KEY_CAPABILITY:
        route = OPENAI_CACHE_ROUTES.get(protocol)
        model = body.get("model")
        if (route and endpoint in ("https://api.openai.com" + route, "https://api.openai.com:443" + route)
                and isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", model)
                and model == config.model_id):
            identity = json.dumps(["zonghe.prompt-cache", 1, protocol, model], separators=(",", ":"))
            return {**body, "prompt_cache_key": "zh-pc1-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]}
        return body
    if config.capability != "anthropic_cache_control":
        return body
    if protocol != "anthropic_messages":
        return body
    system = body.get("system")
    if isinstance(system, str) and system:
        marked = dict(body)
        marked["system"] = [
            {"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}
        ]
        return marked
    if isinstance(system, list) and system:
        marked = dict(body)
        blocks = [dict(block) for block in system if isinstance(block, dict)]
        if blocks:
            blocks[-1] = {**blocks[-1], "cache_control": {"type": "ephemeral"}}
            marked["system"] = blocks
            return marked
    return body


def canonical_openai_tools(tools: list[dict[str, Any]], protocol: str) -> list[dict[str, Any]]:
    """Sort declarations by name and object keys; JSON arrays retain semantics."""
    def name(tool):
        return (tool["function"] if protocol == "chat_completions" else tool)["name"]

    ordered = sorted(tools, key=name)
    if len({name(tool) for tool in ordered}) != len(ordered):
        raise ValueError("DUPLICATE_TOOL_NAME")
    return json.loads(json.dumps(ordered, sort_keys=True, ensure_ascii=False, allow_nan=False))
