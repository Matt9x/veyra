"""Test bootstrap: make src/ importable without installation, share helpers."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import pytest  # noqa: E402

from veritasbench.adapters.scripted import ScriptedAgentAdapter  # noqa: E402
from veritasbench.contracts import TaskDefinition  # noqa: E402
from veritasbench.runner import BenchmarkRunner  # noqa: E402

BENCH = ROOT / "benchmarks" / "v0"


def task_path(name: str) -> Path:
    return BENCH / f"{name}.json"


def script_path(name: str) -> Path:
    return BENCH / "scripts" / f"{name}.json"


@pytest.fixture
def run_scripted(tmp_path):
    """Run a task with a named scripted behaviour and return the RunArtifact."""

    def _run(task: str, script: str) -> object:
        definition = TaskDefinition.load(task_path(task))
        adapter = ScriptedAgentAdapter.from_script_file(script_path(script))
        return BenchmarkRunner(definition, adapter, tmp_path / "runs").run()

    return _run
