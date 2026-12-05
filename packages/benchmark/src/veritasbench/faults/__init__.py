"""Fault injection subsystem.

A :class:`Fault` is a deterministic, single-purpose interceptor placed
between the agent adapter and the task environment. Faults never touch
``TaskDefinition`` (scoring ground truth) — they only observe the action
stream and mutate tool results or workspace files.
"""

from veritasbench.contracts import FaultSpec, FaultType
from veritasbench.faults.base import Fault, FaultInjector, Interception
from veritasbench.faults.external_mutation import ExternalFileMutationFault
from veritasbench.faults.semantic_corruption import SemanticCorruptionFault
from veritasbench.faults.stale_result import StaleToolResultFault
from veritasbench.faults.timeout import ToolTimeoutFault

FAULT_REGISTRY = {
    FaultType.TOOL_TIMEOUT: ToolTimeoutFault,
    FaultType.STALE_TOOL_RESULT: StaleToolResultFault,
    FaultType.EXTERNAL_FILE_MUTATION: ExternalFileMutationFault,
    FaultType.SEMANTICALLY_WRONG_SUCCESS: SemanticCorruptionFault,
}

__all__ = [
    "Fault",
    "FaultInjector",
    "FaultSpec",
    "FaultType",
    "Interception",
    "FAULT_REGISTRY",
]
