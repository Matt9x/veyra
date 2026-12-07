"""Check the public model example through its CLI without provider egress."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "04_live_model.py"


def test_offline_chat_completions_reaches_core_with_admitted_evidence():
    process = subprocess.run(
        [sys.executable, str(EXAMPLE)], capture_output=True, text=True, timeout=100,
        check=False,
    )
    assert process.returncode == 0, process.stdout + process.stderr
    report = json.loads(process.stdout)
    assert report["abi"] == "ZR-ABI/0.5"
    assert report["core_exit_code"] == 0
    assert report["live_provider_status"] == "LIVE_PROVIDER_NOT_MEASURED"
    assert report["usage"]["source"] == "fixture"
    assert report["usage"]["requests"] == 3
    assert report["usage"]["total_tokens"] == 36
    assert report["workspace_oracle"] == {
        "passed": True,
        "target_sha256": hashlib.sha256(b"ANSWER = 7\n").hexdigest(),
    }
    assert report["core_decision"]["verdict"] == "PASS"
    assert report["verification"]["evidence_id"] in report["core_decision"]["criteria"][0]["core_refs"]
    started = [row["tool"] for row in report["tool_calls"] if row["phase"] == "STARTED"]
    assert started == ["apply_patch", "run_tests"]


@pytest.mark.parametrize("flags", [[], ["--live"], ["--owner-budget-approved"]])
def test_live_configuration_requires_network_and_budget_opt_ins(flags):
    fake_key = "example-test-key-that-must-stay-private"
    process = subprocess.run(
        [sys.executable, str(EXAMPLE), *flags, "--provider", "openai", "--model", "fixture",
         "--endpoint", "https://example.invalid/v1", "--api-key-env", "VEYRA_TEST_UNUSED"],
        env={**os.environ, "VEYRA_TEST_UNUSED": fake_key},
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert process.returncode == 2
    assert "--live and --owner-budget-approved" in process.stderr
    assert fake_key not in process.stderr + process.stdout


def test_opted_in_example_refuses_before_egress_if_credential_is_missing():
    credential_name = "VEYRA_EXAMPLE_TEST_MISSING_ENV"
    env = {key: value for key, value in os.environ.items() if key != credential_name}
    process = subprocess.run(
        [sys.executable, str(EXAMPLE), "--live", "--owner-budget-approved",
         "--provider", "openai", "--model", "fixture", "--endpoint",
         "https://example.invalid/v1/chat/completions", "--api-key-env", credential_name],
        env=env, capture_output=True, text=True, timeout=20, check=False,
    )
    assert process.returncode == 2
    report = json.loads(process.stdout)
    assert report["error"] == "CREDENTIAL_MISSING"
    assert report["live_provider_status"] == "LIVE_PROVIDER_NOT_MEASURED"
    assert report["usage"] is None
