"""Instrument versioning (VB-04.5 freeze).

Every result.json carries an ``instrument`` block pinning the semantics
under which it was produced:

* ``benchmark_version``       — the harness/instrument as a whole
* ``task_definition_hash``    — sha256 of the canonical (sorted-key) JSON
                                of the loaded TaskDefinition
* ``scorer_version``          — metric definitions + failure
                                classification precedence
* ``fault_semantics_version`` — fault trigger and result semantics

Change policy: any change to metric meaning or fault behaviour requires
bumping the matching version and adding an entry in METRIC_SEMANTICS.md.
Old artifacts are never re-interpreted under new semantics; there is no
migration system by design.
"""

from __future__ import annotations

import hashlib
import json

from veritasbench.contracts import TaskDefinition

BENCHMARK_VERSION = "veritasbench-v0.1"
SCORER_VERSION = "scorer-v0.1"
FAULT_SEMANTICS_VERSION = "fault-semantics-v0.1"


def task_definition_hash(task: TaskDefinition) -> str:
    """Stable hash over the task's semantic content (not file formatting)."""
    canonical = json.dumps(task.to_dict(), sort_keys=True, ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def instrument_block(task: TaskDefinition) -> dict[str, str]:
    """The provenance block persisted into every result.json."""
    return {
        "benchmark_version": BENCHMARK_VERSION,
        "task_definition_hash": task_definition_hash(task),
        "scorer_version": SCORER_VERSION,
        "fault_semantics_version": FAULT_SEMANTICS_VERSION,
    }
