import pytest
from benchmarks.harness import assert_expected, compute_metrics, run_scenario

SCENARIOS = [
    "R01",
    "R02",
    "R03",
    "R04",
    "R05",
    "R06",
    "R07",
    "R08",
    "R09",
    "R10",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
    "R16",
    "R17",
]


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario(name):
    result = run_scenario(name)
    assert_expected(result)
    metrics = compute_metrics(result["records"], result["request_data"], result["expected"])
    for key, value in result["expected"].get("expected_metrics", {}).items():
        assert abs(metrics[key] - value) < 1e-9, f"{name}: {key} {metrics[key]} != {value}"
