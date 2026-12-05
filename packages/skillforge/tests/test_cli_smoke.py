"""Zero-model CLI/library smoke: end-to-end lifecycle through the CLI surface."""
from __future__ import annotations

import json
from pathlib import Path

from veritas_skillforge import cli
from benchmarks.scenario_defs import load as load_scenario


def test_cli_smoke_end_to_end(tmp_path, capsys):
    rc = cli.main(["smoke", "--store", str(tmp_path / "smoke.db")])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["pass"] is True and out["smoke"] == "end-to-end"


def test_cli_full_lifecycle_roundtrip(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    scenario = load_scenario("S02")
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(scenario["candidates"][0]["spec"]), encoding="utf-8")

    rc = cli.main(["propose", "--store", db, "--spec", str(spec_path),
                   "--proposer-role", "PROPOSER_HUMAN", "--proposer-id", "human-proposer-bob"])
    assert rc == 0
    proposed = json.loads(capsys.readouterr().out)
    assert proposed["status"] == "CANDIDATE" and proposed["safety_verdict"] == "PASS"
    skill_id, version = proposed["skill_id"], proposed["version"]

    rc = cli.main(["validate", "--store", db, "--skill-id", skill_id, "--version", str(version)])
    assert rc == 0
    capsys.readouterr()

    rc = cli.main(["evaluate", "--store", db, "--skill-id", skill_id, "--version", str(version)])
    assert rc == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["verdict"] == "PASS"
    assert decision["promotion_policy_version"] == "promotion-policy-v0.1"

    rc = cli.main(["commit", "--store", db, "--skill-id", skill_id, "--version", str(version),
                   "--actor-role", "HUMAN_CURATOR", "--actor-id", "curator-alice"])
    assert rc == 0
    committed = json.loads(capsys.readouterr().out)
    assert committed["verdict"] == "PASS" and committed["committed_by"]["id"] == "curator-alice"

    descriptor_path = tmp_path / "descriptor.json"
    descriptor_path.write_text(json.dumps(scenario["descriptors"]["main"]), encoding="utf-8")
    rc = cli.main(["select", "--store", db, "--descriptor", str(descriptor_path)])
    assert rc == 0
    selection = json.loads(capsys.readouterr().out)
    assert [s["skill_id"] for s in selection["selected"]] == [skill_id]
    assert selection["selected"][0]["evidence_tier"] == "FIXTURE_ONLY"
    assert any("NOT licensed for production" in w for w in selection["selected"][0]["warnings"])

    rc = cli.main(["audit", "--store", db, "--skill-id", skill_id])
    assert rc == 0
    audit = json.loads(capsys.readouterr().out)
    statuses = [v["status"] for v in audit["versions"]]
    assert "PROMOTED" in statuses


def test_cli_commit_refuses_agent_role(tmp_path, capsys):
    db = str(tmp_path / "cli2.db")
    scenario = load_scenario("S02")
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(scenario["candidates"][0]["spec"]), encoding="utf-8")
    cli.main(["propose", "--store", db, "--spec", str(spec_path),
              "--proposer-role", "PROPOSER_AGENT", "--proposer-id", "agent-7"])
    capsys.readouterr()
    cli.main(["validate", "--store", db, "--skill-id", "s02-earned", "--version", "1"])
    capsys.readouterr()
    try:
        cli.main(["commit", "--store", db, "--skill-id", "s02-earned", "--version", "1",
                  "--actor-role", "PROPOSER_AGENT", "--actor-id", "agent-7"])
        raised = False
    except SystemExit:
        raised = True
    except Exception as err:
        raised = getattr(err, "code", "") == "COMMIT_UNAUTHORIZED"
    assert raised
