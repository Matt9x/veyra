"""Structural proofs: dependency isolation (In13), authority isolation (In02),
no filesystem/network/database in the package core, and persisted-artifact
content safety (In11 / Closure-5) via serialization scans over all scenarios."""

import ast
import json
import re
import sys
from pathlib import Path

import pytest

from veritas_retrieval_policy import RetrievalBundleRecord, compute_content_hash
from veritas_retrieval_policy.provider import candidate_from_fixture

from benchmarks.harness import SCENARIOS_DIR, compute_metrics, load_scenario, run_scenario

PACKAGE_DIR = Path(__file__).resolve().parents[1] / "src" / "veritas_retrieval_policy"

FORBIDDEN_MODULE_ROOTS = {
    "socket",
    "sqlite3",
    "subprocess",
    "urllib",
    "ftplib",
    "smtplib",
    "http",
    "requests",
    "httpx",
    "urllib3",
    "os",
    "pathlib",
    "shutil",
    "asyncio",
    "veritas",
    "veritasbench",
    "memory_graph",
    "skillforge",
    "openai",
    "anthropic",
    "tiktoken",
}

FORBIDDEN_SYMBOLS = [
    "TaskSpec",
    "RuleVerifier",
    "AgentRunner",
    "ContextCompiler",
    "VeritasBench",
    "MemoryGraph",
    "SkillForge",
    "grant_permission",
    "authorize_done",
]

FORBIDDEN_CALLS = {"open", "exec", "eval", "compile", "__import__"}

ABSOLUTE_PATH_PATTERNS = ("C:\\\\", "/Users/", "/home/")


def package_sources():
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        yield path, path.read_text(encoding="utf-8")


def import_roots(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module.split(".")[0]


class TestDependencyIsolation:
    def test_only_pydantic_and_stdlib_imported(self):
        allowed = set(sys.stdlib_module_names) | {"pydantic", "veritas_retrieval_policy"}
        for path, source in package_sources():
            for root in import_roots(ast.parse(source)):
                assert root in allowed, f"{path.name}: forbidden import {root!r}"

    def test_no_forbidden_module_roots(self):
        for path, source in package_sources():
            for root in import_roots(ast.parse(source)):
                assert root not in FORBIDDEN_MODULE_ROOTS, (
                    f"{path.name}: forbidden module {root!r}"
                )

    def test_no_filesystem_network_or_exec_calls(self):
        for path, source in package_sources():
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    assert node.func.id not in FORBIDDEN_CALLS, (
                        f"{path.name}: forbidden call {node.func.id!r}"
                    )


class TestAuthorityIsolation:
    def test_no_authority_symbols_in_source(self):
        for path, source in package_sources():
            for symbol in FORBIDDEN_SYMBOLS:
                assert symbol not in source, f"{path.name}: forbidden symbol {symbol!r}"

    def test_freeze_constant_exported(self):
        import veritas_retrieval_policy as pkg

        assert pkg.RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY is True

    def test_public_api_has_no_authority_surface(self):
        import veritas_retrieval_policy as pkg

        public = {name for name in pkg.__all__}
        assert not public & {"TaskSpec", "RuleVerifier", "DONE", "grant_permission"}


class TestPersistedContentSafety:
    def test_audit_records_are_content_free_across_all_scenarios(self):
        for scenario_dir in sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir()):
            name = scenario_dir.name
            scenario = load_scenario(name)
            result = run_scenario(name)
            dumped = "\n".join(r.model_dump_json() for r in result["records"])
            corpus = list(scenario["corpus"])
            for item in scenario["request"].get("initial_state", {}).get("evidence_items", []):
                corpus.append(candidate_from_fixture(item))
            for candidate in corpus:
                snippet = candidate.content[:24]
                assert snippet not in dumped, (
                    f"{name}: selected/restricted content leaked into audit record: {snippet!r}"
                )

    def test_no_absolute_paths_in_audit_records(self):
        for scenario_dir in sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir()):
            name = scenario_dir.name
            result = run_scenario(name)
            dumped = "\n".join(r.model_dump_json() for r in result["records"])
            for pattern in ("C:\\\\", "/Users/", "/home/"):
                assert pattern not in dumped, f"{name}: absolute path pattern {pattern!r} leaked"

    def test_secret_like_content_never_reaches_audit_record(self):
        state_needs = (
            {
                "need_id": "N1",
                "kind": "FACT",
                "description": "deployment notes",
                "query_terms": ["deploy", "notes"],
                "priority": "P0",
            },
        )
        secret_content = (
            "SYNTHETIC_CANARY_TOKEN_9918 "
            "synthetic_path=/virtual/canary/file.txt "
            "synthetic_user=canary_bob"
        )
        request_data = {
            "request_id": "SECRET",
            "query": "deploy notes",
            "current_goal": "safety scan",
            "query_time": 300,
            "scope": {"path_prefixes": ["tools/"]},
            "budget": {},
            "needs": state_needs,
        }
        from benchmarks.harness import build_initial_state, build_request
        from veritas_retrieval_policy import InMemoryProvider, ScopeFilters, retrieve, update_state
        from veritas_retrieval_policy.provider import candidate_from_fixture

        corpus = [
            candidate_from_fixture(
                {
                    "candidate_id": "c-secret",
                    "content": secret_content,
                    "source_type": "first_party_file",
                    "source_ref": "tools/deploy.md",
                    "scope": {"path_prefixes": ["tools/deploy.md"]},
                }
            )
        ]
        state = build_initial_state(request_data)
        request = build_request(request_data, state)
        candidates = InMemoryProvider(corpus).search(request.query, ScopeFilters(), None, 300)
        bundle = retrieve(request, candidates)
        record = RetrievalBundleRecord.model_validate_json(
            __import__("veritas_retrieval_policy").to_audit_record(bundle).model_dump_json()
        )
        dumped = record.model_dump_json()
        assert "SYNTHETIC_CANARY_TOKEN_9918" not in dumped
        assert "/virtual/canary/file.txt" not in dumped
        assert "canary_bob" not in dumped
        assert secret_content[:24] not in dumped

    def test_withheld_records_disclose_only_safe_fields(self):
        from veritas_retrieval_policy import ConflictAvailability

        for scenario_dir in sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir()):
            result = run_scenario(scenario_dir.name)
            for record in result["records"]:
                for conflict in record.attached_conflicts:
                    if conflict.availability is ConflictAvailability.WITHHELD:
                        assert conflict.withheld is not None
                        assert conflict.withheld.access_classification.value in (
                            "RESTRICTED",
                            "REDACTED",
                        )
                        assert conflict.withheld.content_hash


class TestAuditSufficiency:
    def test_metrics_recomputable_without_runtime_content(self):
        for scenario_dir in sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir()):
            name = scenario_dir.name
            result = run_scenario(name)
            round_trip = [
                RetrievalBundleRecord.model_validate_json(r.model_dump_json())
                for r in result["records"]
            ]
            direct = compute_metrics(result["records"], result["request_data"], result["expected"])
            restored = compute_metrics(round_trip, result["request_data"], result["expected"])
            assert direct == restored, name

    def test_records_never_expose_selected_evidence_content_field(self):
        result = run_scenario("R05")
        for record in result["records"]:
            for item in record.selected_items:
                data = item.model_dump()
                assert "content" not in data
                assert set(data) == {
                    "candidate_id",
                    "source_id",
                    "source_ref",
                    "content_hash",
                    "byte_length",
                    "access_classification",
                    "reason_codes",
                    "need_ids",
                    "novelty",
                    "provenance",
                }


class TestAggregateMetrics:
    def test_stop_decision_accuracy_perfect_across_all_scenarios(self):
        scenario_dirs = sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir())
        assert len(scenario_dirs) == 17
        correct = 0
        for scenario_dir in scenario_dirs:
            result = run_scenario(scenario_dir.name)
            actual = result["records"][-1].stop_decision.state.value
            expected = result["expected"]["expected_stop_state"]
            assert actual == expected, f"{scenario_dir.name}: {actual} != {expected}"
            correct += 1
        assert correct == 17
