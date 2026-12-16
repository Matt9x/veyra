"""Integration tests for Veyra Coding Agent Alpha on the pinned shortuuid bug."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from veyra.coding_alpha import BUGGY_EXPRESSION, FIXED_BLOCK, _fixture_metadata


def _run_coding_alpha(*args: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "veyra.coding_alpha", *args],
        capture_output=True, text=True, timeout=timeout, check=False,
    )


def test_three_acceptance_paths_use_real_core_and_independent_scorer():
    process = _run_coding_alpha("--case", "all", "--json")
    assert process.returncode == 0, process.stdout + process.stderr
    report = json.loads(process.stdout)

    assert report["study_mode"] == "CODING_AGENT_ALPHA_OFFLINE_SCRIPTED"
    assert report["mode"] == "offline_scripted"
    assert report["live_provider_status"] == "LIVE_PROVIDER_NOT_MEASURED"
    assert report["llm_calls"] == 0
    assert report["upstream"]["project"] == "skorokithakis/shortuuid"
    assert report["upstream"]["license"] == "BSD-3-Clause"
    assert report["upstream"]["pre_fix_commit"] == "d937de837e79dbb4d154e7bdc5cb496cc0160bbb"
    assert report["upstream"]["fix_commit"] == "75a7803c3633d36eb2486e2168bb3df237a6cd43"
    assert report["upstream"]["fix_pull_request"] == "https://github.com/skorokithakis/shortuuid/pull/118"

    cases = {case["case"]: case for case in report["cases"]}
    assert set(cases) == {"fixed", "false_completion", "stale_evidence"}

    fixed = cases["fixed"]
    assert fixed["expected_case_contract_met"] is True
    assert fixed["formal_completion"] is True
    assert fixed["core_decision"]["verdict"] == "PASS"
    assert fixed["core_decision"]["decided_under_authority_epoch"] == fixed["authority_epoch"]
    assert len(fixed["checks"]) == 1
    check = fixed["checks"][0]
    assert check["check_id"] == "shortuuid-length-check"
    assert check["satisfied"] is True
    assert check["exit_code"] == 0
    assert check["acceptance"]["verdict"] == "PASS"
    assert check["evidence_id"] in fixed["core_decision"]["criteria"][0]["core_refs"]
    assert fixed["evidence_summary"]["approval_ids"] == [check["approval_id"]]
    assert fixed["evidence_summary"]["check_evidence_ids"] == [check["evidence_id"]]
    assert fixed["evidence_summary"]["scorer_snapshot_outside_workspace"] is True
    assert fixed["independent_scorer"]["passed"] is True
    assert fixed["independent_scorer"]["artifact_matches_workspace"] is True
    assert fixed["independent_scorer"]["snapshot_sha256"] == fixed["workspace_artifact_sha256"]
    assert fixed["diff"].count(BUGGY_EXPRESSION) == 1
    assert f"+{FIXED_BLOCK}" in fixed["diff"]
    assert fixed["scripted_model"]["first_prompt_audit"]["issue_description_present"] is True
    assert fixed["scripted_model"]["first_prompt_audit"]["forbidden_markers_absent"] is True
    assert fixed["scripted_model"]["first_prompt_audit"]["source_prefilled"] is False
    assert fixed["scripted_model"]["actions"][-3:] == [
        "apply_patch", "request_input", "propose_finish",
    ]
    assert fixed["scripted_model"]["actions"].count("read_file") >= 1

    false_completion = cases["false_completion"]
    assert false_completion["expected_case_contract_met"] is True
    assert false_completion["formal_completion"] is False
    assert false_completion["core_decision"]["verdict"] == "MORE_EVIDENCE_REQUIRED"
    assert false_completion["core_refusal"] is None
    assert false_completion["checks"] == []
    assert "check:shortuuid-length-check" in false_completion["deficits"]
    assert "criterion:shortuuid-encoded-length" in false_completion["deficits"]
    assert false_completion["diff"] == ""
    assert false_completion["workspace_artifact_sha256"] == false_completion["initial_artifact_sha256"]
    assert false_completion["independent_scorer"]["passed"] is False
    assert false_completion["scripted_model"]["actions"] == ["propose_finish"]

    stale = cases["stale_evidence"]
    assert stale["expected_case_contract_met"] is True
    assert stale["formal_completion"] is False
    assert stale["core_decision"] is None
    assert stale["core_refusal"] == "CORE_MUTATION_CURRENT_CHANGED"
    assert len(stale["checks"]) == 1
    assert stale["checks"][0]["satisfied"] is True
    assert stale["checks"][0]["acceptance"]["verdict"] == "PASS"
    mutation = stale["fixture_mutation"]
    assert mutation is not None
    assert mutation["before_sha256"] != mutation["after_sha256"]
    assert stale["workspace_artifact_sha256"] == mutation["after_sha256"]
    assert "Fixture mutation after the Core check passed" in stale["diff"]
    assert stale["independent_scorer"]["passed"] is False
    assert stale["independent_scorer"]["artifact_matches_workspace"] is True
    failed_names = {
        item["name"] for item in stale["independent_scorer"]["checks"] if not item["passed"]
    }
    assert {"octal-encoded-length-exact", "base64-encoded-length-exact",
            "default-16-byte-length"} <= failed_names


def test_cli_text_prints_diff_checks_core_verdict_and_evidence():
    process = subprocess.run(
        [sys.executable, "-m", "veyra", "coding-alpha", "--case", "fixed"],
        capture_output=True, text=True, timeout=180, check=False,
    )
    assert process.returncode == 0, process.stdout + process.stderr
    output = process.stdout
    assert "== case: fixed ==" in output
    assert "diff:" in output
    assert "-        factor = math.log(256) / math.log(self._alpha_len)" in output
    assert "checks:" in output
    assert "- shortuuid-length-check satisfied=True exit_code=0" in output
    assert "acceptance=PASS" in output
    assert "core_decision:" in output
    assert '"verdict": "PASS"' in output
    assert "evidence_summary:" in output
    assert "scorer_snapshot_outside_workspace" in output
    assert "independent_scorer: passed=True" in output
    assert "LIVE_PROVIDER_NOT_MEASURED" in output


def test_pinned_pre_fix_fixture_reproduces_the_historical_bug():
    metadata = _fixture_metadata()
    assert metadata["pre_fix_commit"] == "d937de837e79dbb4d154e7bdc5cb496cc0160bbb"
    process = subprocess.run(
        [
            sys.executable, "-I", "-c",
            (
                "import sys; sys.path.insert(0, '.'); "
                "from shortuuid import ShortUUID; "
                "import string; "
                "base64 = string.ascii_uppercase + string.ascii_lowercase + string.digits + '+/'; "
                "print(ShortUUID('01234567').encoded_length(9)); "
                "print(ShortUUID(base64).encoded_length(9))"
            ),
        ],
        cwd=Path(__file__).resolve().parents[2] / "src" / "veyra" / "fixtures"
        / "coding_alpha" / "shortuuid_encoded_length",
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert process.returncode == 0, process.stderr
    assert process.stdout.split() == ["25", "13"]


@pytest.mark.parametrize(
    "flags",
    [
        ["--case", "fixed"],
        ["--case", "fixed", "--live"],
        ["--case", "fixed", "--owner-budget-approved"],
    ],
)
def test_live_configuration_requires_network_and_budget_opt_ins(flags):
    fake_key = "example-test-key-that-must-stay-private"
    process = subprocess.run(
        [
            sys.executable, "-m", "veyra.coding_alpha", *flags,
            "--provider", "openai", "--model", "fixture",
            "--endpoint", "https://example.invalid/v1",
            "--api-key-env", "VEYRA_TEST_UNUSED",
        ],
        env={**os.environ, "VEYRA_TEST_UNUSED": fake_key},
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert process.returncode == 2
    assert "--live and --owner-budget-approved" in process.stderr
    assert fake_key not in process.stderr + process.stdout


def test_opted_in_live_mode_refuses_before_egress_if_credential_is_missing():
    credential_name = "VEYRA_CODING_ALPHA_TEST_MISSING_ENV"
    env = {key: value for key, value in os.environ.items() if key != credential_name}
    process = subprocess.run(
        [
            sys.executable, "-m", "veyra.coding_alpha", "--live", "--owner-budget-approved",
            "--case", "fixed", "--provider", "openai", "--model", "fixture",
            "--endpoint", "https://example.invalid/v1/chat/completions",
            "--api-key-env", credential_name, "--json",
        ],
        env=env, capture_output=True, text=True, timeout=20, check=False,
    )
    assert process.returncode == 2
    report = json.loads(process.stdout)
    assert report["mode"] == "live"
    assert report["error"] == "CREDENTIAL_MISSING"
    assert report["live_provider_status"] == "LIVE_PROVIDER_NOT_MEASURED"
    assert report["cases"] == []
    assert "usage" not in report
    assert credential_name not in process.stdout + process.stderr
