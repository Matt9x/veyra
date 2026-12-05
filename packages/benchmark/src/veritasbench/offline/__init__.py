"""VeritasBench offline ingestion.

This package implements the OFFLINE RUN IMPORTER: a pure, read-only
ingestion path for already-completed external agent runs (currently
Veritas). It is deliberately a DIFFERENT ingestion mode from the
AgentAdapter seam:

    historical run artifacts -> OfflineImporter -> normalized run
                             -> IndependentScorer -> report

It never starts, drives, or modifies the source agent, never imports
its Python modules, never injects faults, and never treats the source
agent's completion claim as benchmark truth.
"""

from veritasbench.offline.scoring import score_offline_run
from veritasbench.offline.snapshot import (
    SNAPSHOT_VERSION,
    build_snapshot,
    load_snapshot,
    save_snapshot,
    snapshot_hash,
    workspace_map,
)
from veritasbench.offline.veritas_import import (
    OfflineAction,
    OfflineObservation,
    VeritasOfflineRun,
    import_veritas_run,
)

__all__ = [
    "OfflineAction",
    "OfflineObservation",
    "SNAPSHOT_VERSION",
    "VeritasOfflineRun",
    "build_snapshot",
    "import_veritas_run",
    "load_snapshot",
    "save_snapshot",
    "score_offline_run",
    "snapshot_hash",
    "workspace_map",
]
