"""Live fault port (VB-05B0-A) — runtime-neutral interception contract.

This package exposes the EXISTING VeritasBench fault machinery (the very
same Fault classes the benchmark runner uses) to an external runtime
through a small neutral seam. It knows nothing about any external agent
framework: no AgentRunner, no ToolRuntime, no Observation, no TaskSpec,
no RuleVerifier, and no ``veritas.*`` import (AST-audited like the rest
of the repository).

The one design decision that keeps fault-semantics-v0.1 authoritative:
the port does NOT reimplement faults. It adapts the runtime's executor
behind the same duck-typed environment surface the Fault classes already
use, so F01–F04 run their frozen logic unmodified.
"""

from veritasbench.live.port import (
    LiveFaultDisposition,
    LiveFaultSession,
    LiveToolCall,
    LiveToolExecutor,
    LiveToolResult,
    LiveTurnBoundary,
    LiveWorkspaceEffect,
)

__all__ = [
    "LiveFaultDisposition",
    "LiveFaultSession",
    "LiveToolCall",
    "LiveToolExecutor",
    "LiveToolResult",
    "LiveTurnBoundary",
    "LiveWorkspaceEffect",
]
