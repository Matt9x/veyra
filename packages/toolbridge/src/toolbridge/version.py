"""Frozen v0.1 version constants (DECISIONS.md D17).

Four independent version tags. All four are embedded in every RegistrySnapshot
inside the digested payload. ``NORMALIZATION_VERSION`` bumps whenever
normalization semantics change; the schema versions bump only on wire-format
change; the package version follows SemVer for code changes.
"""

PACKAGE_VERSION = "0.1.0"
DESCRIPTOR_SCHEMA_VERSION = "v0.1"
SNAPSHOT_SCHEMA_VERSION = "v0.1"
NORMALIZATION_VERSION = "v0.1"
