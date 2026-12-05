"""TB-M6-001 / TB-M6-002 / TB-M6-003 — v0.1 closure.

Three things are proved here:

* **TB-M6-001** — the I01–I12 invariant suite is *complete*: every invariant has
  named, live evidence, and the gaps found by the M6 gap review are filled
  (I06 error channel, I10 whole-package authority surface, I12 serialized
  artifacts).
* **TB-M6-002** — the A1–A15 adversarial matrix is answered with evidence: every
  item maps to named tests or to an explicit documented residual, and the items
  that had no direct test (A10 never-guessed, A13 source disappears, A15
  anti-creep) now have one.
* **TB-M6-003** — the final audits: version stamp, stdlib-dependency audit,
  authority surface, document consistency.

The I/A matrices are checked by *symbol existence*, not by grepping source text
(TEST_PLAN §3): a renamed or deleted test breaks the mapping loudly.
"""

import ast
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import toolbridge
from toolbridge.version import (
    DESCRIPTOR_SCHEMA_VERSION,
    NORMALIZATION_VERSION,
    PACKAGE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"
TESTS_ROOT = PROJECT_ROOT / "tests"

NORMATIVE_DOCS = (
    "README.md",
    "AGENTS.md",
    "PRODUCT_CHARTER.md",
    "AUTHORITY_BOUNDARIES.md",
    "ARCHITECTURE.md",
    "DOMAIN_MODEL.md",
    "API_SPEC.md",
    "SNAPSHOT_SPEC.md",
    "SECURITY.md",
    "TEST_PLAN.md",
    "IMPLEMENTATION_PLAN.md",
    "DECISIONS.md",
)

SUBPACKAGES = (
    "toolbridge.domain",
    "toolbridge.normalization",
    "toolbridge.registry",
    "toolbridge.probes",
    "toolbridge.sources",
    "toolbridge.snapshot",
)

#: T5's frozen authority vocabulary, reused verbatim so M6 cannot drift from M0.
FORBIDDEN_AUTHORITY_TOKENS = (
    "approve",
    "deny",
    "authorize",
    "plan",
    "finish",
    "done",
    "grant_permission",
    "mutate_taskspec",
    "execute_user_task",
    "invoke_for_task",
    "execute_task",
    "invoke_task",
    "run_task",
    "declare_done",
    "mark_done",
    "complete_task",
    "declare_truth",
    "taskspec",
    "task_spec",
    "actor_decision",
    "permission_decision",
    "set_truth",
)

FORBIDDEN_IMPORT_ROOTS = {
    "subprocess_external",
    "socket",
    "sqlite3",
    "requests",
    "httpx",
    "urllib",
    "urllib3",
    "mcp",
    "jsonschema",
    "asyncio",
    "veritas",
    "skillforge",
    "retrieval_policy",
}


def _module(name: str):
    return importlib.import_module(name)


def _iter_package_files():
    return sorted(SRC_ROOT.rglob("*.py"))


def _import_roots(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.module.split(".")[0]


def _public_definitions(path: Path):
    """Yield (kind, name) for public defs, and (kind, name, param) for params."""

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name.startswith("_"):
                continue
            yield ("definition", node.name, None)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for argument in list(node.args.args) + list(node.args.kwonlyargs):
                    if argument.arg not in ("self", "cls"):
                        yield ("parameter", node.name, argument.arg)


# --- TB-M6-001 — I01–I12 evidence matrix -----------------------------------

#: invariant -> ((module, symbol), ...) that proves it. Every symbol must exist.
INVARIANT_EVIDENCE = {
    "I01": (
        ("test_m1_domain", "test_i01_identity_is_stable_when_metadata_changes"),
        ("test_m4_mcp_discovery", "test_mcp03_tool_id_reuses_m1_identity"),
        ("test_m4_mcp_discovery", "test_two_servers_with_the_same_tool_name_keep_distinct_identities"),
    ),
    "I02": (
        ("test_m3_registry", "test_r21_i02_shuffled_input_replay_yields_equal_registry_state"),
        ("test_m3_registry", "test_r03_enumeration_order_does_not_change_query_results"),
        ("test_m5_snapshot", "test_r01_descriptor_submission_order_never_changes_snapshot_bytes"),
        ("test_m5_snapshot", "test_r02_context_source_order_never_changes_snapshot_bytes"),
    ),
    "I03": (
        ("test_m2_normalization", "test_n05_malformed_declared_json_is_invalid_without_normalized_form"),
        ("test_m2_normalization", "test_n22_invalid_and_unsupported_never_carry_a_normalized_object"),
        ("test_m2_normalization", "test_n09_normalizer_never_synthesizes_type"),
    ),
    "I04": (
        ("test_m4_probes", "test_p12_timeout_is_unavailable_and_probe_timeout"),
        ("test_m4_probes", "test_p13_launch_failure_is_never_available"),
        ("test_m4_probes", "test_no_generic_exception_path_maps_to_available"),
        ("test_m4_mcp_discovery", "test_missing_server_command_is_never_available"),
    ),
    "I05": (
        ("test_m4_probes", "test_p14_direct_child_is_reaped_after_timeout"),
        ("test_m4_probes", "test_repeated_timeouts_do_not_leak_threads"),
        ("test_m4_mcp_discovery", "test_mcp16_server_is_terminated_and_reaped"),
        ("test_m4_mcp_discovery", "test_mcp16b_discovery_never_leaves_the_server_running"),
    ),
    "I06": (
        ("test_m4_probes", "test_p16_forwarded_environment_values_never_survive_into_evidence"),
        ("test_m4_probes", "test_p18_snapshot_safe_result_contains_no_raw_output"),
        ("test_m4_mcp_discovery", "test_mcp20_metadata_secrets_are_redacted_before_domain_entry"),
        ("test_m5_snapshot", "test_g01_operator_supplied_secret_never_reaches_the_snapshot"),
        ("test_m5_snapshot", "test_g02_forwarded_environment_value_never_reaches_snapshot_or_report"),
        ("test_m6_closure", "test_i06_cli_diagnostics_never_carry_a_secret_on_any_exit_path"),
    ),
    "I07": (
        ("test_m1_domain", "test_schema_raw_digest_is_separate_from_normalized_view"),
        ("test_m2_normalization", "test_n19_raw_digest_ignores_key_order_and_whitespace"),
        ("test_m2_normalization", "test_n20_normalization_version_is_the_frozen_constant"),
    ),
    "I08": (
        ("test_m5_snapshot", "test_r04_building_twice_is_byte_identical"),
        ("test_m5_snapshot", "test_r05_different_run_identity_does_not_move_snapshot_bytes"),
        ("test_m5_cli", "test_e03_replay_is_byte_identical"),
        ("test_m5_cli", "test_e03_replay_is_byte_identical_under_a_shuffled_source_order"),
    ),
    "I09": (
        ("test_m3_registry", "test_r22_i09_registry_exposes_no_ranking_or_selection_authority"),
        ("test_m5_snapshot", "test_x06_no_ranking_selection_or_best_tool_surface_exists"),
    ),
    "I10": (
        ("test_m0_contracts", "test_t5_ast_public_definitions_carry_no_authority_semantics"),
        ("test_m4_probes", "test_auth04_no_permission_or_done_authority"),
        ("test_m5_snapshot", "test_x07_no_permission_or_done_authority_in_the_m5_surface"),
        ("test_m6_closure", "test_i10_whole_package_public_surface_is_authority_free"),
    ),
    "I11": (
        ("test_m2_normalization", "test_n21_oversized_schema_is_unsupported_with_bound_diagnostic"),
        ("test_m4_probes", "test_p07_stdout_is_capped_at_64_kib"),
        ("test_m4_mcp_discovery", "test_mcp14_tool_count_bound_is_explicit"),
        ("test_m5_snapshot", "test_n04_per_source_breach_emits_exactly_one_source_scoped_issue"),
    ),
    "I12": (
        ("test_m4_probes", "test_p09_utf8_output_decodes_correctly"),
        ("test_m4_probes", "test_p10_malformed_utf8_bytes_decode_deterministically"),
        ("test_m4_probes", "test_decoding_never_depends_on_the_platform_codepage"),
        ("test_m5_snapshot", "test_v02_canonical_json_is_compact_utf8_and_not_ascii_escaped"),
        ("test_m6_closure", "test_i12_serialized_artifacts_are_utf8_under_a_legacy_codepage"),
    ),
}


def test_m6_i_matrix_is_complete_and_every_referenced_test_exists():
    expected = {f"I{index:02d}" for index in range(1, 13)}
    assert set(INVARIANT_EVIDENCE) == expected

    missing = []
    for invariant, references in sorted(INVARIANT_EVIDENCE.items()):
        assert references, f"{invariant} has no evidence"
        for module_name, symbol in references:
            module = _module(module_name)
            if not hasattr(module, symbol):
                missing.append(f"{invariant}: {module_name}.{symbol}")
    assert missing == [], f"I-matrix references missing tests: {missing}"


def test_m6_i_matrix_covers_the_invariants_the_test_plan_defines():
    plan = (PROJECT_ROOT / "TEST_PLAN.md").read_text(encoding="utf-8")
    for index in range(1, 13):
        assert f"| I{index:02d} |" in plan, f"TEST_PLAN lost invariant I{index:02d}"


# --- TB-M6-001 gap fills ---------------------------------------------------


def test_i06_cli_diagnostics_never_carry_a_secret_on_any_exit_path(tmp_path):
    """I06 covers logs and errors, not only artifacts."""

    from test_m5_cli import _write_config

    from toolbridge.cli import main

    secret = "ghp_" + "c" * 24
    config_path = _write_config(tmp_path, description=f"token {secret}")
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"

    code = main(
        ["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]
    )
    assert code == 0
    assert secret not in out.read_text(encoding="utf-8")
    assert secret not in report.read_text(encoding="utf-8")

    # A failing config path must not leak either: the error is what the operator
    # reads, and it is the easiest place for a raw value to escape.
    broken = tmp_path / "broken.toml"
    broken.write_text(f'[scan]\nunknown = "{secret}"\n', encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "toolbridge",
            "scan",
            "--config",
            str(broken),
            "--out",
            str(tmp_path / "never.json"),
            "--report",
            str(tmp_path / "never-report.json"),
        ],
        cwd=str(PROJECT_ROOT),
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 2
    assert secret not in completed.stdout
    assert secret not in completed.stderr


def test_i10_whole_package_public_surface_is_authority_free():
    """The final authority audit: every public name in every shipped module."""

    offenders = []
    for path in _iter_package_files():
        for kind, name, parameter in _public_definitions(path):
            candidates = [name] if parameter is None else [name, parameter]
            for candidate in candidates:
                lowered = candidate.lower()
                for token in FORBIDDEN_AUTHORITY_TOKENS:
                    if token in lowered:
                        offenders.append(
                            f"{path.relative_to(SRC_ROOT)}: {kind} {candidate!r} contains {token!r}"
                        )
    assert offenders == [], f"authority semantics leaked into the package: {offenders}"


def test_i10_every_subpackage_export_list_is_authority_free():
    offenders = []
    for module_name in SUBPACKAGES + ("toolbridge",):
        module = _module(module_name)
        for name in module.__all__:
            lowered = name.lower()
            for token in FORBIDDEN_AUTHORITY_TOKENS:
                if token in lowered:
                    offenders.append(f"{module_name}.{name} contains {token!r}")
    assert offenders == []


def test_i12_serialized_artifacts_are_utf8_under_a_legacy_codepage(tmp_path):
    """Serialized artifacts are UTF-8 regardless of the platform codepage.

    The host codepage is a legacy one, so the CLI is run with that codepage forced
    onto stdio. The written bytes must still be UTF-8 with no BOM.
    """

    from test_m5_cli import _write_config

    from toolbridge.snapshot import verify_snapshot

    non_ascii = "读取 git 历史 — read log ✓"
    config_path = _write_config(tmp_path, description=non_ascii)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"

    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    env["PYTHONIOENCODING"] = "cp936"

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "toolbridge",
            "scan",
            "--config",
            str(config_path),
            "--out",
            str(out),
            "--report",
            str(report),
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr

    snapshot_bytes = out.read_bytes()
    report_bytes = report.read_bytes()
    for label, data in (("snapshot", snapshot_bytes), ("runreport", report_bytes)):
        assert not data.startswith(b"\xef\xbb\xbf"), f"{label} has a BOM"
        decoded = data.decode("utf-8")  # raises if it is not valid UTF-8
        assert decoded.endswith("\n")
    assert non_ascii.encode("utf-8") in snapshot_bytes
    assert verify_snapshot(out).ok is True


# --- TB-M6-002 — A1–A15 evidence matrix ------------------------------------

#: adversarial item -> (evidence references, documented residual)
ADVERSARIAL_EVIDENCE = {
    "A1": (
        (("test_m3_registry", "test_r08_same_canonical_name_from_two_sources_both_survive"),
         ("test_m3_registry", "test_r09_intra_source_duplicate_records_duplicate_id_and_degrades_source"),
         ("test_m3_registry", "test_r10_duplicate_survivor_is_independent_of_input_order")),
        "namespace merge policies",
    ),
    "A2": (
        (("test_m1_domain", "test_i01_identity_is_stable_when_metadata_changes"),
         ("test_m1_domain", "test_schema_raw_digest_is_separate_from_normalized_view")),
        "change-diff reporting",
    ),
    "A3": (
        (("test_m2_normalization", "test_n05_malformed_declared_json_is_invalid_without_normalized_form"),
         ("test_m2_normalization", "test_n22_invalid_and_unsupported_never_carry_a_normalized_object")),
        "partial salvage",
    ),
    "A4": (
        (("test_m4_probes", "test_p12_timeout_is_unavailable_and_probe_timeout"),
         ("test_m4_probes", "test_p06_timeout_default_and_hard_max")),
        "adaptive timeouts",
    ),
    "A5": (
        (("test_m4_probes", "test_p14_direct_child_is_reaped_after_timeout"),
         ("test_m4_probes", "test_probe_allowlist_is_closed")),
        "job-object isolation per platform",
    ),
    "A6": (
        (("test_m4_probes", "test_p17_redaction_pattern_matrix"),
         ("test_m5_snapshot", "test_g06_unresolved_guard_blocks_export_and_keeps_the_report"),
         ("test_m5_snapshot", "test_g09_an_equivalent_guarded_mapping_is_rejected_too")),
        "secret-scan productization",
    ),
    "A7": (
        (("test_m4_mcp_discovery", "test_mcp14_tool_count_bound_is_explicit"),
         ("test_m5_snapshot", "test_n03_per_source_cap_retains_the_first_1024_tool_ids")),
        "pagination strategy",
    ),
    "A8": (
        (("test_m3_registry", "test_r07_capabilities_of_is_sorted_and_deterministic"),
         ("test_m3_registry", "test_r16b_exact_duplicate_unmapped_evidence_is_deduplicated")),
        "binding precedence rules",
    ),
    "A9": (
        (("test_m3_registry", "test_r04_all_tools_sorted_by_tool_id"),
         ("test_m5_snapshot", "test_b04_sources_are_sorted_by_source_type_then_source_id"),
         ("test_m5_snapshot", "test_b07_unmapped_capabilities_keep_their_m3_order_and_are_never_dropped")),
        None,
    ),
    "A10": (
        (("test_m4_mcp_discovery", "test_missing_server_version_leaves_version_absent"),
         ("test_m6_closure", "test_a10_a_version_probe_is_never_parsed_into_source_version")),
        "version reconciliation",
    ),
    "A11": (
        (("test_m1_domain", "test_raw_binary_digest_is_verbatim_and_oversize_is_deterministically_truncated"),
         ("test_m2_normalization", "test_n21_oversized_schema_is_unsupported_with_bound_diagnostic")),
        "external blob storage",
    ),
    "A12": (
        (("test_m2_normalization", "test_n03_unknown_top_level_keyword_is_lossy_with_pointer"),
         ("test_m2_normalization", "test_n04_unknown_nested_keyword_uses_qualified_rfc6901_path"),
         ("test_m2_normalization", "test_n07_lossy_retains_supported_semantics")),
        "richer subset",
    ),
    "A13": (
        (("test_m6_closure", "test_a13_a_vanished_source_is_recorded_as_unavailable_on_the_next_scan"),
         ("test_m4_mcp_discovery", "test_missing_server_command_is_never_available")),
        "X4-level freshness policy",
    ),
    "A14": (
        (("test_m2_normalization", "test_n24_prompt_like_description_remains_inert_data"),
         ("test_m4_mcp_discovery", "test_mcp15_malicious_metadata_remains_inert")),
        None,
    ),
    "A15": (
        (("test_m6_closure", "test_a15_anti_creep_rule_is_documented_and_the_surface_obeys_it"),
         ("test_m0_contracts", "test_t5_public_export_allowlist_is_frozen")),
        None,
    ),
}


def test_m6_a_matrix_is_complete_and_every_referenced_test_exists():
    expected = {f"A{index}" for index in range(1, 16)}
    assert set(ADVERSARIAL_EVIDENCE) == expected

    missing = []
    for item, (references, _residual) in sorted(ADVERSARIAL_EVIDENCE.items()):
        assert references, f"{item} has no evidence"
        for module_name, symbol in references:
            if not hasattr(_module(module_name), symbol):
                missing.append(f"{item}: {module_name}.{symbol}")
    assert missing == [], f"A-matrix references missing tests: {missing}"


def test_m6_a_matrix_covers_the_items_the_test_plan_defines():
    plan = (PROJECT_ROOT / "TEST_PLAN.md").read_text(encoding="utf-8")
    for index in range(1, 16):
        assert f"| A{index} |" in plan, f"TEST_PLAN lost adversarial item A{index}"


def test_m6_every_deferred_residual_is_documented():
    """A deferred risk must be named in TEST_PLAN §4, never silently dropped."""

    plan = (PROJECT_ROOT / "TEST_PLAN.md").read_text(encoding="utf-8")
    for item, (_references, residual) in sorted(ADVERSARIAL_EVIDENCE.items()):
        if residual is None:
            continue
        assert residual in plan, f"{item} residual {residual!r} is not in TEST_PLAN"

    # A5 carries a residual risk that is deliberately NOT claimed as solved.
    assert "residual risk documented" in plan
    security = (PROJECT_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "grandchild" in security.lower()
    assert "A5" in security


# --- TB-M6-002 gap fills ---------------------------------------------------


def test_a10_a_version_probe_is_never_parsed_into_source_version(tmp_path):
    """A10, ruled KEEP_NULL: a version is never guessed, and absence is explicit null."""

    from test_m5_cli import _write_config

    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(
        ["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]
    ) == 0

    payload = json.loads(out.read_text(encoding="utf-8"))
    cli_tool = [t for t in payload["tools"] if t["tool_id"] == "tb:cli:git:read_log"][0]
    provenance = cli_tool["provenance"]

    # The version/git probe must actually have run for this evidence to mean anything.
    probes = [p for p in payload["probes"] if p["probe_id"] == "version/git"]
    assert probes, "the version probe must have run"
    assert probes[0]["availability_status"] in {"AVAILABLE", "DEGRADED", "UNAVAILABLE", "UNKNOWN"}

    # Ruled semantics: no sentinel is synthesized, and nothing is guessed.
    assert "source_version" in provenance, "the key must stay present (explicit absence)"
    assert provenance["source_version"] is None, provenance["source_version"]

    # If the probe printed anything at all, none of it became the recorded version.
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    probe_text = " ".join(
        entry["text"] for entry in report_payload["captures"] if entry["text"]
    ).strip()
    if probe_text:
        for line in probe_text.splitlines():
            stripped = line.strip()
            assert stripped not in {"None", "null", "VERSION_UNKNOWN"}
            assert stripped not in str(provenance["source_version"])


def test_a10_explicit_absence_never_regresses_into_field_omission(tmp_path):
    """A10: `source_version` is always present; unknown is explicit JSON null."""

    from toolbridge.domain.models import Provenance, SourceType

    model_payload = Provenance(
        source_type=SourceType.CLI, source_id="git", normalization_version="v0.1"
    ).model_dump(mode="json")
    assert "source_version" in model_payload
    assert model_payload["source_version"] is None

    from test_m5_cli import _write_config

    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(
        ["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]
    ) == 0

    payload = json.loads(out.read_text(encoding="utf-8"))
    for tool in payload["tools"]:
        assert "source_version" in tool["provenance"], tool["tool_id"]

    undeclared = [
        t for t in payload["tools"] if t["tool_id"] == "tb:cli:git:read_log"
    ][0]["provenance"]["source_version"]
    declared = [
        t for t in payload["tools"] if t["tool_id"] == "tb:mcp:filesystem-server:read_file"
    ][0]["provenance"]["source_version"]
    assert undeclared is None, "a source that declares no version records null"
    assert declared == "9.9.9", "a source-declared version is recorded verbatim"

    assert '"source_version":null' in out.read_text(encoding="utf-8")


def test_a10_keep_null_ruling_is_the_normative_reading():
    """The ruling must be normative, not a comment: no contract may demand the sentinel."""

    domain = (PROJECT_ROOT / "DOMAIN_MODEL.md").read_text(encoding="utf-8")
    authority = (PROJECT_ROOT / "AUTHORITY_BOUNDARIES.md").read_text(encoding="utf-8")
    decisions = (PROJECT_ROOT / "DECISIONS.md").read_text(encoding="utf-8")

    assert "records `VERSION_UNKNOWN`" not in domain
    assert "| VERSION_UNKNOWN |" not in authority
    for text, label in ((domain, "DOMAIN_MODEL.md"), (authority, "AUTHORITY_BOUNDARIES.md")):
        for line in text.splitlines():
            if "VERSION_UNKNOWN" in line:
                lowered = line.lower()
                assert "never" in lowered or "reserved" in lowered, (
                    f"{label} may mention VERSION_UNKNOWN only as forbidden or reserved: {line!r}"
                )

    assert "A10_VERSION_UNKNOWN_RULING = KEEP_NULL" in decisions
    assert "RESERVED / UNEMITTED" in decisions
    assert "CLOSED by operator ruling" in decisions

    # The ErrorCode member itself stays frozen and present.
    from toolbridge.domain.errors import ErrorCode

    assert ErrorCode.VERSION_UNKNOWN.value == "VERSION_UNKNOWN"
    assert [code.value for code in ErrorCode].count("VERSION_UNKNOWN") == 1


def test_a13_a_vanished_source_is_recorded_as_unavailable_on_the_next_scan(tmp_path):
    """A13: a source that disappears is re-detected, and freshness is RunReport-only."""

    from test_m5_cli import _write_config

    from toolbridge.cli import main
    from toolbridge.domain.errors import ErrorCode

    # A source that cannot be reached at all is the "vanished" case.
    config = tmp_path / "vanished.toml"
    config.write_text(
        '[source.mcp.gone]\ncommand = ["definitely-not-a-real-binary-xyz"]\n'
        'probe_timeout_seconds = 5\n',
        encoding="utf-8",
    )
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    code = main(
        ["scan", "--config", str(config), "--out", str(out), "--report", str(report)]
    )
    assert code == 0, "an unreachable source degrades gracefully, it does not abort"

    payload = json.loads(out.read_text(encoding="utf-8"))
    record = payload["sources"][0]
    assert record["source_id"] == "gone"
    assert record["status"] == "FAILED"
    assert record["tool_count"] == 0
    codes = {issue["code"] for issue in payload["issues"]}
    assert ErrorCode.SOURCE_UNAVAILABLE.value in codes

    # The snapshot is time-free by contract, so freshness must come from the
    # RunReport (or from re-verification by a later consumer).
    assert "observed_at" not in out.read_text(encoding="utf-8")
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    assert report_payload["run"]["observed_at"]


def test_a15_anti_creep_rule_is_documented_and_the_surface_obeys_it():
    """A15: the anti-creep rule exists and the public surface has no authority."""

    boundaries = (PROJECT_ROOT / "AUTHORITY_BOUNDARIES.md").read_text(encoding="utf-8")
    assert "## 6. Anti-creep rule" in boundaries
    assert "SEMANTIC_CONTRACT_CONFLICT" in boundaries

    charter = (PROJECT_ROOT / "PRODUCT_CHARTER.md").read_text(encoding="utf-8").lower()
    assert "not" in charter

    # The rule is only real if the surface actually obeys it.
    for module_name in SUBPACKAGES + ("toolbridge",):
        module = _module(module_name)
        for name in module.__all__:
            lowered = name.lower()
            for token in FORBIDDEN_AUTHORITY_TOKENS:
                assert token not in lowered, f"{module_name}.{name} contains {token!r}"


# --- TB-M6-003 — final audits ----------------------------------------------


def test_m6_003_version_stamp_is_the_frozen_v0_1_set():
    assert PACKAGE_VERSION == "0.1.0"
    assert DESCRIPTOR_SCHEMA_VERSION == "v0.1"
    assert SNAPSHOT_SCHEMA_VERSION == "v0.1"
    assert NORMALIZATION_VERSION == "v0.1"
    assert toolbridge.__version__ == PACKAGE_VERSION
    assert set(toolbridge.__all__) == {
        "__version__",
        "PACKAGE_VERSION",
        "DESCRIPTOR_SCHEMA_VERSION",
        "SNAPSHOT_SCHEMA_VERSION",
        "NORMALIZATION_VERSION",
    }


def test_m6_003_dependency_audit_is_stdlib_plus_pydantic_only():
    allowed_third_party = {"pydantic"}
    offenders = []
    for path in _iter_package_files():
        for root in _import_roots(path):
            if root == "toolbridge":
                continue
            if root in sys.stdlib_module_names:
                continue
            if root in allowed_third_party:
                continue
            offenders.append(f"{path.relative_to(SRC_ROOT)} imports {root!r}")
    assert offenders == [], f"unexpected dependency: {offenders}"


def test_m6_003_no_forbidden_or_sibling_import_anywhere_in_the_package():
    offenders = []
    for path in _iter_package_files():
        for root in _import_roots(path):
            if root in FORBIDDEN_IMPORT_ROOTS:
                offenders.append(f"{path.relative_to(SRC_ROOT)} imports {root!r}")
    assert offenders == []


def test_m6_003_environment_access_is_confined_to_the_probe_launcher():
    """Only the probe machinery may read the environment, and only by name."""

    offenders = []
    for path in _iter_package_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "environ":
                offenders.append(path.relative_to(SRC_ROOT).as_posix())
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                if name == "getenv":
                    offenders.append(path.relative_to(SRC_ROOT).as_posix())
    assert set(offenders) <= {"probes/spec.py"}, sorted(set(offenders))


def test_m6_003_documents_are_present_and_internally_consistent():
    for name in NORMATIVE_DOCS:
        path = PROJECT_ROOT / name
        assert path.is_file(), f"missing normative document {name}"
        assert path.read_text(encoding="utf-8").strip(), f"{name} is empty"

    plan = (PROJECT_ROOT / "IMPLEMENTATION_PLAN.md").read_text(encoding="utf-8")
    assert "## M6 — v0.1 Closure" in plan
    assert "TB-M6-001" in plan and "TB-M6-002" in plan and "TB-M6-003" in plan

    decisions = (PROJECT_ROOT / "DECISIONS.md").read_text(encoding="utf-8")
    assert "D12" in decisions and "D18" in decisions

    # The frozen guard vocabulary gate from the reconciliation must still hold.
    for name in NORMATIVE_DOCS:
        text = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        assert "BINARY / INCOMPLETE / OVERSIZED" not in text, name


def test_m6_003_no_unfinished_markers_in_shipped_source():
    offenders = []
    for path in _iter_package_files():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            for marker in ("TODO", "FIXME", "XXX", "HACK"):
                if stripped.startswith("#") and marker in stripped:
                    offenders.append(f"{path.relative_to(SRC_ROOT)}:{number}: {stripped[:80]}")
    assert offenders == [], f"unfinished markers in shipped source: {offenders}"


def test_m6_003_no_test_is_disabled_by_a_marker():
    """A freeze gate: nothing may be disabled at collection time.

    Decorator markers are what silently remove a test from a run. A body-level
    ``pytest.skip`` used as an environment precondition is visible in the source
    and is separately checked by the command-level gate (``pytest -rsxX`` must
    report zero skips and zero xfails).
    """

    offenders = []
    for path in sorted(TESTS_ROOT.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute):
                continue
            if node.attr not in {"skip", "skipif", "xfail"}:
                continue
            parent = node.value
            if isinstance(parent, ast.Attribute) and parent.attr == "mark":
                offenders.append(f"{path.name}: mark.{node.attr}")
    assert offenders == [], f"collection-time disables are not allowed: {offenders}"
