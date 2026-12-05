"""Thin JSON-in/JSON-out CLI over the SkillForge facade. No CLI-only semantics.

Commands:
    propose   --store DB --spec SPEC.json --proposer-role ROLE --proposer-id ID
    validate  --store DB --skill-id ID --version N
    evaluate  --store DB --skill-id ID --version N
    commit    --store DB --skill-id ID --version N --actor-role ROLE --actor-id ID
    select    --store DB --descriptor DESCRIPTOR.json
    audit     --store DB --skill-id ID
    smoke     [--store DB]   zero-model end-to-end self-check

The fixture registry is loaded from ``benchmarks/fixtures.json`` (repo layout).
"""
from __future__ import annotations

import argparse
import importlib.resources as importlib_resources
import json
import sys
import tempfile
from pathlib import Path

from .contracts import Actor, ActorRole, CandidateSpec, SkillRef, SkillStatus, TaskDescriptor
from .contracts import FixtureRegistry
from .explain import ReasonCode


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _default_registry(registry_path: str | None = None) -> FixtureRegistry:
    if registry_path is not None:
        return FixtureRegistry.from_dict(
            json.loads(Path(registry_path).read_text(encoding="utf-8"))
        )
    try:
        pkg_file = importlib_resources.files("veritas_skillforge").joinpath("_data", "fixtures.json")
        if pkg_file.is_file():
            return FixtureRegistry.from_dict(json.loads(pkg_file.read_text(encoding="utf-8")))
    except Exception:
        pass
    path = _repo_root() / "benchmarks" / "fixtures.json"
    return FixtureRegistry.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _actor(role: str, actor_id: str) -> Actor:
    return Actor(role=ActorRole(role), id=actor_id)


def _decision_json(decision) -> dict:
    return {
        "decision_id": decision.decision_id,
        "skill_id": decision.skill_id,
        "version": decision.version,
        "verdict": decision.verdict.value,
        "reason_codes": list(decision.reason_codes),
        "checks": [
            {"requirement_id": c.requirement_id, "satisfied": c.satisfied, "detail": c.detail}
            for c in decision.checks
        ],
        "promotion_policy_version": decision.promotion_policy_version,
        "evidence_tier": decision.evidence_tier.value,
        "committed_by": decision.committed_by.to_dict() if decision.committed_by else None,
    }


def _result_json(result) -> dict:
    return {
        "task_ref": result.task_ref,
        "selected": [
            {"skill_id": b.skill_id, "version": b.version,
             "evidence_tier": b.evidence_tier.value, "warnings": list(b.warnings)}
            for b in result.selected
        ],
        "rejected": [
            {"skill_id": r.skill_id, "version": r.version, "reason_codes": list(r.reason_codes)}
            for r in result.rejected
        ],
        "ambiguities": [
            {"skill_ids": list(a.skill_ids), "reason_code": a.reason_code} for a in result.ambiguities
        ],
        "unmet_preconditions": [
            {"skill_id": u.skill_id, "condition": u.condition, "observed_state": u.observed_state}
            for u in result.unmet_preconditions
        ],
        "reason_codes": list(result.reason_codes),
    }


SMOKE_SPEC = {
    "name": "smoke-import-repair",
    "description": "Repair failing tests caused by a stale import path after a module move.",
    "trigger": {"task_kinds": ["python-test-repair"],
                "conditions": [{"kind": "env_fact", "key": "test_framework", "op": "eq", "value": "pytest"},
                               {"kind": "error_pattern", "regex": "ModuleNotFoundError|ImportError"}]},
    "scope": {"level": "PROJECT", "qualifier": "proj-alpha"},
    "preconditions": [{"kind": "env_fact", "key": "pytest_config_present", "op": "eq", "value": "true"},
                      {"kind": "env_fact", "key": "python_version", "op": "exists"}],
    "procedure": {"steps": [
        {"index": 0, "instruction": "Open the failing test file and read the import error.", "tool_class": "read"},
        {"index": 1, "instruction": "Correct the import path in the test module.", "tool_class": "edit-file"},
        {"index": 2, "instruction": "Run the affected test module to confirm the repair.", "tool_class": "run-tests"}],
        "required_tool_classes": ["read", "edit-file", "run-tests"]},
}


def cmd_smoke(args) -> int:
    """Zero-model end-to-end self-check: propose → validate → evaluate → commit → select."""
    store_path = args.store or tempfile.mktemp(suffix=".smoke.db")
    forge = _build_forge(store_path, getattr(args, "registry", None))
    problems = []
    actual = {}
    try:
        spec = CandidateSpec.from_dict(SMOKE_SPEC)
        outcome = forge.propose(spec, Actor(ActorRole.PROPOSER_HUMAN, "smoke-proposer"))
        ref = outcome.candidate.ref()
        actual["propose_status"] = outcome.status.value
        forge.run_validation(ref)
        decision = forge.evaluate_promotion(ref)
        actual["evaluate_verdict"] = decision.verdict.value
        refused = None
        try:
            forge.commit_promotion(decision, Actor(ActorRole.PROPOSER_AGENT, "smoke-agent"))
        except Exception as err:
            refused = getattr(err, "code", None)
        actual["agent_commit_refused_with"] = refused
        committed = forge.commit_promotion(decision, Actor(ActorRole.HUMAN_CURATOR, "smoke-curator"))
        actual["commit_verdict"] = committed.verdict.value
        actual["final_status"] = forge.store.current_status(ref).value
        result = forge.select(TaskDescriptor(
            task_kind="python-test-repair", language="python", framework="pytest",
            project_id="proj-alpha",
            environment_facts={"test_framework": "pytest", "pytest_config_present": "true",
                               "python_version": "3.12"},
            file_patterns=("pytest.ini",),
            error_patterns=("ModuleNotFoundError: No module named 'x'",),
            tool_availability=("read", "edit-file", "run-tests"),
        ))
        actual["selected_count"] = len(result.selected)
        actual["bundle_tier"] = result.selected[0].evidence_tier.value if result.selected else None
        expected = {"propose_status": "CANDIDATE", "evaluate_verdict": "PASS",
                    "agent_commit_refused_with": ReasonCode.COMMIT_UNAUTHORIZED.value,
                    "commit_verdict": "PASS", "final_status": "PROMOTED",
                    "selected_count": 1, "bundle_tier": "FIXTURE_ONLY"}
        problems = [k for k, v in expected.items() if actual.get(k) != v]
    finally:
        forge.store.close()
    print(json.dumps({"smoke": "end-to-end", "pass": not problems,
                      "problems": problems, "actual": actual}, indent=2))
    return 0 if not problems else 1


def _build_forge(store_path: str, registry_path: str | None = None):
    from .api import SkillForge

    return SkillForge(store_path, registry=_default_registry(registry_path))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="skillforge", description=__doc__)
    parser.add_argument("--registry", default=None, help="Optional path to fixture registry JSON.")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p, with_actor=False):
        p.add_argument("--store", required=True)
        if with_actor:
            p.add_argument("--actor-role", required=True)
            p.add_argument("--actor-id", required=True)

    p = sub.add_parser("propose")
    p.add_argument("--store", required=True)
    p.add_argument("--spec", required=True)
    p.add_argument("--proposer-role", required=True)
    p.add_argument("--proposer-id", required=True)

    p = sub.add_parser("validate")
    add_common(p)
    p.add_argument("--skill-id", required=True)
    p.add_argument("--version", type=int, required=True)

    p = sub.add_parser("evaluate")
    add_common(p)
    p.add_argument("--skill-id", required=True)
    p.add_argument("--version", type=int, required=True)

    p = sub.add_parser("commit")
    add_common(p, with_actor=True)
    p.add_argument("--skill-id", required=True)
    p.add_argument("--version", type=int, required=True)

    p = sub.add_parser("record")
    add_common(p)
    p.add_argument("--skill-id", required=True)
    p.add_argument("--version", type=int, required=True)

    p = sub.add_parser("select")
    add_common(p)
    p.add_argument("--descriptor", required=True)

    p = sub.add_parser("audit")
    add_common(p)
    p.add_argument("--skill-id", required=True)

    sub.add_parser("smoke").add_argument("--store", required=False)

    args = parser.parse_args(argv)

    if args.command == "smoke":
        return cmd_smoke(args)

    forge = _build_forge(args.store, getattr(args, "registry", None))
    try:
        if args.command == "propose":
            spec = CandidateSpec.from_dict(json.loads(Path(args.spec).read_text(encoding="utf-8")))
            outcome = forge.propose(spec, _actor(args.proposer_role, args.proposer_id))
            print(json.dumps({
                "status": outcome.status.value,
                "skill_id": outcome.candidate.skill_id,
                "version": outcome.candidate.version,
                "safety_verdict": outcome.safety_report.verdict,
                "safety_findings": [f.rule_id for f in outcome.safety_report.findings],
            }, indent=2))
            return 0
        if args.command == "validate":
            records = forge.run_validation(SkillRef(args.skill_id, args.version))
            print(json.dumps([
                {"run_id": r.run_id, "type": r.validation_type.value, "fixture_id": r.fixture_id,
                 "result": r.result.value, "reason_codes": list(r.reason_codes),
                 "tier": r.evidence_tier.value}
                for r in records
            ], indent=2))
            return 0
        if args.command == "evaluate":
            decision = forge.evaluate_promotion(SkillRef(args.skill_id, args.version))
            print(json.dumps(_decision_json(decision), indent=2))
            return 0
        if args.command == "record":
            decision = forge.evaluate_promotion(SkillRef(args.skill_id, args.version))
            recorded = forge.record_promotion_evaluation(decision)
            print(json.dumps(_decision_json(recorded), indent=2))
            return 0
        if args.command == "commit":
            decision = forge.evaluate_promotion(SkillRef(args.skill_id, args.version))
            committed = forge.commit_promotion(decision, _actor(args.actor_role, args.actor_id))
            print(json.dumps(_decision_json(committed), indent=2))
            return 0
        if args.command == "select":
            descriptor = TaskDescriptor.from_dict(
                json.loads(Path(args.descriptor).read_text(encoding="utf-8")))
            print(json.dumps(_result_json(forge.select(descriptor)), indent=2))
            return 0
        if args.command == "audit":
            print(json.dumps(forge.audit_export(args.skill_id), indent=2))
            return 0
    finally:
        forge.store.close()
    return 2


if __name__ == "__main__":
    sys.exit(main())
