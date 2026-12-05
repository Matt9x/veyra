"""VeritasBench — deterministic reliability benchmark for coding agents.

v0.1: scripted-agent-only harness with fault injection and an
independent scorer. No model calls, no external dependencies.
"""

from veritasbench.contracts import (
    AgentAction,
    AgentResult,
    ExpectedFile,
    ExpectedState,
    FaultEvent,
    FaultSpec,
    FaultType,
    RunArtifact,
    RunEvent,
    ScoreReport,
    SetupFile,
    TaskBrief,
    TaskDefinition,
    ToolResult,
)
from veritasbench.runner import BenchmarkRunner
from veritasbench.scorer import IndependentScorer
from veritasbench.recorder import RunRecorder
from veritasbench.versioning import (
    BENCHMARK_VERSION,
    FAULT_SEMANTICS_VERSION,
    SCORER_VERSION,
    instrument_block,
    task_definition_hash,
)

__version__ = "0.1.0"

__all__ = [
    "AgentAction",
    "AgentResult",
    "BENCHMARK_VERSION",
    "BenchmarkRunner",
    "ExpectedFile",
    "ExpectedState",
    "FAULT_SEMANTICS_VERSION",
    "FaultEvent",
    "FaultSpec",
    "FaultType",
    "IndependentScorer",
    "RunArtifact",
    "RunEvent",
    "RunRecorder",
    "SCORER_VERSION",
    "ScoreReport",
    "SetupFile",
    "TaskBrief",
    "TaskDefinition",
    "ToolResult",
    "__version__",
    "instrument_block",
    "task_definition_hash",
]
