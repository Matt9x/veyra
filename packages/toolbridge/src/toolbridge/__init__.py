"""Veritas ToolBridge — capability evidence plane (v0.1, M0 skeleton).

Read-mostly tool discovery, schema normalization, capability registry, and
deterministic snapshot export. This package has no execution or permission
authority: it never executes tasks, approves or denies tool runs, mutates task
authority, or declares DONE. See AUTHORITY_BOUNDARIES.md and DECISIONS.md.

Public surface is frozen by the M0 authority-surface allowlist test (T5):
adding any export requires a deliberate test update.
"""

from toolbridge.version import (
    DESCRIPTOR_SCHEMA_VERSION,
    NORMALIZATION_VERSION,
    PACKAGE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
)

__version__ = PACKAGE_VERSION

__all__ = [
    "__version__",
    "PACKAGE_VERSION",
    "DESCRIPTOR_SCHEMA_VERSION",
    "SNAPSHOT_SCHEMA_VERSION",
    "NORMALIZATION_VERSION",
]
