"""S5: benchmark scenarios S01–S12 — full structured expected-vs-actual assertions."""
from __future__ import annotations

import pytest

from benchmarks.runner import SCENARIO_IDS, run_scenario


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_benchmark_scenario(scenario_id, tmp_path):
    artifact = run_scenario(scenario_id, str(tmp_path / f"{scenario_id}.db"))
    assert artifact["pass"], (
        f"{scenario_id} failed: {artifact['problems']}\nactual={artifact['actual']}"
    )
