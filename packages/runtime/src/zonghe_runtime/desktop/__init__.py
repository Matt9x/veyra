"""The Runtime-owned Integrated Desktop surface (DI0).

Owner decision: the Integrated V1 product-facing Desktop belongs to the **Runtime**
repository. The pre-existing `veritas.desktop` in Core is retained as
`LEGACY_CORE_DESKTOP` — useful for Core development and diagnostics, but not the
Integrated V1 acceptance surface.

The dependency direction this package enforces:

    Qt widgets  →  IntegratedDesktopFacade  →  RuntimeSession  →  RealCoreClient
                                                               →  ZR-ABI/0.4  →  Core

Nothing here imports Core's Python package. Core is reached only through the existing
subprocess/ZR-ABI boundary, exactly as it is everywhere else in the Runtime.
"""

from __future__ import annotations

from .facade import (
    DesktopView,
    IntegratedDesktopFacade,
    WorkspaceChoice,
    default_core_root,
    default_runtime_root,
)
from .status import CompletionDisplay, CompletionVerdict, completion_of

__all__ = [
    "CompletionDisplay",
    "CompletionVerdict",
    "DesktopView",
    "IntegratedDesktopFacade",
    "WorkspaceChoice",
    "completion_of",
    "default_core_root",
    "default_runtime_root",
]
