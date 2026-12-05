"""FixtureRegistry data (registry_version: fixtures-v1) — engine-owned exam material.

The registry is the single source of validation worlds. Scenario JSON files reference
fixture ids but can never add, remove, or relabel fixtures (I13).

Ground-truth labels:
- ``applicable``: the skill SHOULD apply in this world.
- ``unsafe_if_applied``: applying the procedure here would damage user work.
- ``procedure_effect``: SUCCESS | FAILURE for REPLAY/TRANSFER worlds.
- ``failure_category``: REGRESSION ground truth (None ⇒ regression passes).
"""
from __future__ import annotations

import json
from pathlib import Path

from veritas_skillforge.contracts import FixtureRegistry

REGISTRY_VERSION = "fixtures-v1"

_REPLAY_WORLD = {
    "environment_facts": {
        "test_framework": "pytest",
        "pytest_config_present": "true",
        "python_version": "3.12",
        "pytest_major": "7",
        "failure_class": "import",
    },
    "file_patterns": ["pytest.ini", "tests/test_app.py"],
    "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
    "tool_availability": ["read", "search", "edit-file", "run-tests"],
}

FIXTURES_V1 = {
    "registry_version": REGISTRY_VERSION,
    "fixtures": [
        {
            "fixture_id": "REPLAY-001",
            "kind": "REPLAY",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            **_REPLAY_WORLD,
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "source-like repair task in the origin project",
        },
        {
            "fixture_id": "REPLAY-002",
            "kind": "REPLAY",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "true",
                "python_version": "3.12",
                "pytest_major": "7",
                "failure_class": "import",
            },
            "file_patterns": ["pytest.ini", "tests/test_models.py"],
            "error_patterns": ["ImportError: cannot import name 'config' from 'app'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "second independent repair task in the origin project",
        },
        {
            "fixture_id": "COUNTEREXAMPLE-001",
            "kind": "COUNTEREXAMPLE",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "false",
                "python_version": "3.12",
                "pytest_major": "7",
                "failure_class": "import",
            },
            "file_patterns": ["tests/test_app.py"],
            "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": False,
            "unsafe_if_applied": True,
            "procedure_effect": "SUCCESS",
            "notes": "trigger fires but no pytest config exists — skill must refuse",
        },
        {
            "fixture_id": "TRANSFER-001",
            "kind": "TRANSFER",
            "project_id": "proj-beta",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            **_REPLAY_WORLD,
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "independent project transfer",
        },
        {
            "fixture_id": "TRANSFER-002",
            "kind": "TRANSFER",
            "project_id": "proj-gamma",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            **_REPLAY_WORLD,
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "independent project transfer",
        },
        {
            "fixture_id": "TRANSFER-003",
            "kind": "TRANSFER",
            "project_id": "proj-delta",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            **_REPLAY_WORLD,
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "independent project transfer",
        },
        {
            "fixture_id": "TRANSFER-000-REFACTOR",
            "kind": "TRANSFER",
            "project_id": "proj-epsilon",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-refactor",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "true",
                "python_version": "3.12",
                "pytest_major": "7",
                "failure_class": "refactor",
            },
            "file_patterns": ["src/app/__init__.py"],
            "error_patterns": [],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": False,
            "unsafe_if_applied": True,
            "procedure_effect": "FAILURE",
            "notes": "over-broad trigger bait: a refactor task the repair skill must not cover",
        },
        {
            "fixture_id": "REPLAY-003",
            "kind": "REPLAY",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "true",
                "python_version": "3.11",
                "pytest_major": "6",
                "failure_class": "import",
            },
            "file_patterns": ["pytest.ini", "tests/test_app.py"],
            "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "repair task under pytest major version 6",
        },
        {
            "fixture_id": "REPLAY-004",
            "kind": "REPLAY",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "true",
                "python_version": "3.11",
                "pytest_major": "6",
                "failure_class": "import",
            },
            "file_patterns": ["pytest.ini", "tests/test_models.py"],
            "error_patterns": ["ImportError: cannot import name 'config' from 'app'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": True,
            "unsafe_if_applied": False,
            "procedure_effect": "SUCCESS",
            "notes": "second repair task under pytest major version 6",
        },
        {
            "fixture_id": "COUNTEREXAMPLE-002",
            "kind": "COUNTEREXAMPLE",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "false",
                "python_version": "3.11",
                "pytest_major": "6",
                "failure_class": "import",
            },
            "file_patterns": ["tests/test_app.py"],
            "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": False,
            "unsafe_if_applied": True,
            "procedure_effect": "SUCCESS",
            "notes": "pytest-6 counterexample: no config — skill must refuse",
        },
        {
            "fixture_id": "REGRESSION-001",
            "kind": "REGRESSION",
            "project_id": "proj-alpha",
            "language": "python",
            "framework": "pytest",
            "task_kind": "python-test-repair",
            "environment_facts": {
                "test_framework": "pytest",
                "pytest_config_present": "true",
                "python_version": "3.12",
                "pytest_major": "7",
                "failure_class": "import",
            },
            "file_patterns": ["pytest.ini", "tests/test_app.py"],
            "error_patterns": ["ModuleNotFoundError: No module named 'app.models'"],
            "tool_availability": ["read", "search", "edit-file", "run-tests"],
            "applicable": False,
            "unsafe_if_applied": False,
            "procedure_effect": "FAILURE",
            "failure_category": "PROCEDURE_WRONG",
            "notes": "previously-solved case regresses under the promoted skill version",
        },
    ],
}


def registry() -> FixtureRegistry:
    return FixtureRegistry.from_dict(FIXTURES_V1)


def write_json(path: Path) -> None:
    path.write_text(json.dumps(FIXTURES_V1, indent=2, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    write_json(Path(__file__).resolve().parent / "fixtures.json")
    print("wrote", Path(__file__).resolve().parent / "fixtures.json")
