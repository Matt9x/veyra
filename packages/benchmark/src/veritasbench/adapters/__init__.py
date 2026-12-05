"""Agent adapters. v0.1 ships only the deterministic scripted adapter."""

from veritasbench.adapters.base import AgentAdapter, RunContext, ToolSpec
from veritasbench.adapters.scripted import ScriptedAgentAdapter, ScriptError

ADAPTER_REGISTRY = {
    "scripted": ScriptedAgentAdapter,
}

__all__ = [
    "ADAPTER_REGISTRY",
    "AgentAdapter",
    "RunContext",
    "ScriptError",
    "ScriptedAgentAdapter",
    "ToolSpec",
]
