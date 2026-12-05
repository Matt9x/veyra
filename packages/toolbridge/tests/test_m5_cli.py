"""TB-M5 CLI tests: exit codes, config contract, composition, end-to-end.

Every server here is a local stdio stub child or a declarations file. There is
no network anywhere in this file.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from toolbridge.cli import (
    EXIT_CONFIG_INVALID,
    EXIT_EXPORT_REJECTED,
    EXIT_INTERNAL_INVARIANT,
    EXIT_OK,
    PROVIDER_NOT_IMPLEMENTED_NOTE,
    main,
    scan,
)
from toolbridge.config import (
    BUILTIN_PROBE_IDS,
    MAX_PROBES_IN_FLIGHT_LIMIT,
    MAX_PROBE_TIMEOUT_SECONDS,
    MAX_SOURCES_PER_SCAN,
    parse_config,
)
from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import SourceType
from toolbridge.registry import SourceStatus
from toolbridge.snapshot import VerifyStatus, verify_snapshot

from test_m5_snapshot import MCP_STUB_SOURCE, _write_config, make_descriptor

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"


def run_scan(
    tmp_path,
    config_path=None,
    *,
    config=None,
    max_probes_in_flight=4,
    out_name="snapshot.json",
    report_name="runreport.json",
):
    if config_path is None:
        config_path = _write_config(
            tmp_path, max_probes_in_flight=max_probes_in_flight
        )
    out = tmp_path / out_name
    report = tmp_path / report_name
    code = main(
        [
            "scan",
            "--config",
            str(config_path),
            "--out",
            str(out),
            "--report",
            str(report),
        ]
    )
    return code, out, report


# --- C01–C10 CLI behaviour -------------------------------------------------


def test_c01_successful_scan_exits_zero_and_writes_both_artifacts(tmp_path):
    code, out, report = run_scan(tmp_path)
    assert code == EXIT_OK
    assert out.exists() and report.exists()
    assert verify_snapshot(out).status is VerifyStatus.VERIFIED


def test_c02_invalid_config_exits_two_and_writes_no_snapshot(tmp_path):
    config = tmp_path / "toolbridge.toml"
    config.write_text('[source.mystery.thing]\nkey = "value"\n', encoding="utf-8")
    code, out, report = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID
    assert not out.exists()


def test_c02_missing_config_file_exits_two(tmp_path):
    code, out, _ = run_scan(tmp_path, tmp_path / "absent.toml")
    assert code == EXIT_CONFIG_INVALID
    assert not out.exists()


def test_c03_internal_verification_failure_exits_three_and_writes_no_snapshot(
    tmp_path, monkeypatch
):
    import toolbridge.snapshot.canonical as canonical
    from toolbridge.snapshot import VerificationResult, VerifyStatus

    def broken(path):
        return VerificationResult(
            ok=False, status=VerifyStatus.VERIFY_FAILED, error_code=None
        )

    monkeypatch.setattr(canonical, "verify_snapshot", broken)
    code, out, report = run_scan(tmp_path)
    assert code == EXIT_INTERNAL_INVARIANT
    assert not out.exists()
    assert report.exists()
    assert not list(tmp_path.glob("*.tmp")), "no partial file may survive"


def test_c04_unresolved_secret_guard_exits_four_and_keeps_the_report(
    tmp_path, monkeypatch
):
    import toolbridge.cli as cli_module
    from toolbridge.snapshot import SnapshotBuildContext

    original = cli_module.build_snapshot

    def guarded(registry, *, context):
        return original(
            registry,
            context=SnapshotBuildContext(
                sources=context.sources,
                probes=context.probes,
                orchestration_issues=context.orchestration_issues,
                secret_guard_reasons=("BINARY",),
            ),
        )

    monkeypatch.setattr(cli_module, "build_snapshot", guarded)
    code, out, report = run_scan(tmp_path)
    assert code == EXIT_EXPORT_REJECTED
    assert not out.exists()
    assert report.exists()
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["sources"], "the local report must still describe the run"


def test_c05_provider_source_is_skipped_and_noted_not_implemented(tmp_path):
    code, out, report = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    provider = [item for item in payload["sources"] if item["source_type"] == "provider"]
    assert len(provider) == 1
    assert provider[0]["status"] == SourceStatus.SKIPPED.value
    assert provider[0]["tool_count"] == 0

    report_payload = json.loads(report.read_text(encoding="utf-8"))
    entry = [
        item
        for item in report_payload["sources"]
        if item["source_type"] == "provider"
    ][0]
    assert any("NOT_IMPLEMENTED" in note for note in entry["notes"])
    assert PROVIDER_NOT_IMPLEMENTED_NOTE in entry["notes"]


def test_c06_unknown_source_type_is_config_invalid(tmp_path):
    config = tmp_path / "toolbridge.toml"
    config.write_text("[source.telepathy.thing]\n", encoding="utf-8")
    code, out, _ = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID
    assert not out.exists()


def test_c07_duplicate_source_id_is_config_invalid(tmp_path):
    with pytest.raises(DomainError) as error:
        parse_config(
            {
                "source": {
                    "cli": {"shared": {"command_basename": "git"}},
                    "mcp": {"shared": {"command": ["git"]}},
                }
            }
        )
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_c08_unknown_probe_reference_is_config_invalid(tmp_path):
    with pytest.raises(DomainError) as error:
        parse_config(
            {"source": {"cli": {"git": {"command_basename": "git", "probe": "version/rust"}}}}
        )
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_c08_mcp_handshake_is_not_a_configurable_source_probe():
    with pytest.raises(DomainError):
        parse_config(
            {
                "source": {
                    "cli": {"git": {"command_basename": "git", "probe": "mcp/handshake"}}
                }
            }
        )


def test_c09_output_arguments_are_required(tmp_path):
    config = _write_config(tmp_path)
    with pytest.raises(SystemExit) as error:
        main(["scan", "--config", str(config), "--out", str(tmp_path / "s.json")])
    assert error.value.code != 0


def test_c09_missing_subcommand_is_rejected():
    with pytest.raises(SystemExit):
        main([])


def test_c10_python_dash_m_entrypoint_runs(tmp_path):
    import os

    config = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "toolbridge",
            "scan",
            "--config",
            str(config),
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
    assert completed.returncode == EXIT_OK, completed.stderr
    assert out.exists()
    assert verify_snapshot(out).ok is True


def test_c11_no_verify_subcommand_exists(tmp_path):
    config = _write_config(tmp_path)
    with pytest.raises(SystemExit):
        main(["verify", "--snapshot", str(tmp_path / "snapshot.json")])


# --- config contract -------------------------------------------------------


def test_config_uses_the_frozen_probe_allowlist():
    from toolbridge.probes.spec import BUILTIN_PROBE_IDS as PROBE_LAYER_IDS
    from toolbridge.probes.spec import MAX_PROBE_TIMEOUT_SECONDS as PROBE_LAYER_MAX

    assert BUILTIN_PROBE_IDS == PROBE_LAYER_IDS
    assert MAX_PROBE_TIMEOUT_SECONDS == PROBE_LAYER_MAX


def test_config_bounds_are_the_frozen_d18_values():
    assert MAX_SOURCES_PER_SCAN == 64
    assert MAX_PROBE_TIMEOUT_SECONDS == 30.0
    assert MAX_PROBES_IN_FLIGHT_LIMIT == MAX_SOURCES_PER_SCAN


def test_config_rejects_a_timeout_beyond_the_hard_maximum():
    with pytest.raises(DomainError):
        parse_config({"scan": {"probe_timeout_seconds": 31}})


def test_config_rejects_a_non_positive_timeout():
    with pytest.raises(DomainError):
        parse_config({"scan": {"probe_timeout_seconds": 0}})


def test_config_rejects_unknown_top_level_keys():
    with pytest.raises(DomainError) as error:
        parse_config({"nonsense": {}})
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_config_accepts_the_documented_shape(tmp_path):
    config_path = _write_config(tmp_path)
    from toolbridge.config import load_config

    config = load_config(config_path)
    assert config.config_path == str(config_path.resolve())
    assert [source.source_type for source in config.ordered_sources()] == [
        "cli",
        "mcp",
        "native",
        "provider",
    ]
    assert config.privacy.runreport_raw_bytes == 262144


def test_config_missing_declarations_file_is_config_invalid(tmp_path):
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        '[source.native.host]\ndeclarations = "absent.json"\n', encoding="utf-8"
    )
    code, out, _ = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID
    assert not out.exists()


def test_config_unparseable_declarations_file_is_config_invalid(tmp_path):
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        '[source.native.host]\ndeclarations = "broken.json"\n', encoding="utf-8"
    )
    code, out, _ = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID
    assert not out.exists()


def test_config_declarations_must_be_a_json_object(tmp_path):
    (tmp_path / "list.json").write_text("[1,2,3]", encoding="utf-8")
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        '[source.native.host]\ndeclarations = "list.json"\n', encoding="utf-8"
    )
    code, _, _ = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID


def test_config_duplicate_declaration_names_are_rejected(tmp_path):
    (tmp_path / "dup.json").write_text(
        json.dumps({"tools": [{"name": "a"}, {"name": "a"}]}), encoding="utf-8"
    )
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        '[source.native.host]\ndeclarations = "dup.json"\n', encoding="utf-8"
    )
    code, _, _ = run_scan(tmp_path, config)
    assert code == EXIT_CONFIG_INVALID


# --- declarative adapters --------------------------------------------------


def test_cli_source_produces_operator_mapped_capabilities(tmp_path):
    code, out, _ = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    tool = [
        item
        for item in payload["tools"]
        if item["tool_id"] == "tb:cli:git:read_log"
    ][0]
    assert tool["capabilities"] == [
        {
            "capability": "git.inspect",
            "binding_origin": "OPERATOR_MAP",
            "evidence": tool["capabilities"][0]["evidence"],
        }
    ]
    assert tool["capabilities"][0]["evidence"].startswith("config.source.cli.git")
    assert tool["input_schema"]["normalization_status"] == "NORMALIZED"
    assert tool["source"]["declared_command_basename"] == "git"
    assert tool["provenance"]["source_version"] is None


def test_cli_source_availability_comes_from_the_allowlisted_probe(tmp_path):
    code, out, _ = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    tool = [item for item in payload["tools"] if item["tool_id"] == "tb:cli:git:read_log"][0]
    assert tool["availability"]["availability_status"] in {
        "AVAILABLE",
        "DEGRADED",
        "UNAVAILABLE",
        "UNKNOWN",
    }
    assert tool["availability"]["availability_status"] != "AVAILABLE" or (
        tool["availability"]["reason"] == "PROBE_OK"
    )
    probes = [item for item in payload["probes"] if item["source_type"] == "cli"]
    assert [item["probe_id"] for item in probes] == ["version/git"]


def test_native_source_uses_adapter_defaults_and_declarations(tmp_path):
    code, out, _ = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    tool = [item for item in payload["tools"] if item["tool_id"] == "tb:native:host-tools:host_echo"][0]
    assert tool["source"]["source_type"] == "native"
    assert tool["availability"] == {
        "availability_status": "UNKNOWN",
        "reason": "NOT_PROBED",
    }
    assert tool["capabilities"][0]["capability"] == "fs.read"


def test_unknown_capability_stays_visible_as_unmapped_evidence(tmp_path):
    (tmp_path / "tools.json").write_text(
        json.dumps(
            {"tools": [{"name": "magic", "capabilities": ["vendor.magic"]}]}
        ),
        encoding="utf-8",
    )
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        '[source.native.host]\ndeclarations = "tools.json"\n', encoding="utf-8"
    )
    code, out, _ = run_scan(tmp_path, config)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert [item["capability"] for item in payload["unmapped_capabilities"]] == [
        "vendor.magic"
    ]
    assert payload["sources"][0]["status"] == SourceStatus.PARTIAL.value


def test_freeform_schema_text_is_unsupported_never_sniffed(tmp_path):
    (tmp_path / "tools.json").write_text(
        json.dumps(
            {"tools": [{"name": "loose", "input_schema": {"type": "object"}}]}
        ),
        encoding="utf-8",
    )
    config = tmp_path / "toolbridge.toml"
    config.write_text(
        f"""
[source.native.host]
declarations = "{(tmp_path / "tools.json").as_posix()}"

[source.cli.loose]
command_basename = "git"

[source.cli.loose.tools.describe]
input_schema_text = "this is prose, not a schema"
""",
        encoding="utf-8",
    )
    code, out, _ = run_scan(tmp_path, config)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    tool = [item for item in payload["tools"] if item["tool_id"] == "tb:cli:loose:describe"][0]
    assert tool["input_schema"]["normalization_status"] == "UNSUPPORTED"
    assert tool["input_schema"]["normalized"] is None


# --- E01–E04 end to end ----------------------------------------------------


def test_e01_scan_writes_snapshot_and_report(tmp_path):
    code, out, report = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["source_count"] == 4
    assert payload["tool_count"] == 4
    assert payload["secret_guard"] is False
    assert payload["secret_guard_reasons"] == []


def test_e02_written_snapshot_verifies(tmp_path):
    _, out, _ = run_scan(tmp_path)
    result = verify_snapshot(out)
    assert result.ok is True
    assert result.stored_digest == result.computed_digest


def test_e03_replay_is_byte_identical(tmp_path):
    _, first, _ = run_scan(tmp_path, out_name="snapshot-1.json")
    _, second, _ = run_scan(tmp_path, out_name="snapshot-2.json")
    assert first.read_bytes() == second.read_bytes()


def test_e03_replay_is_byte_identical_under_a_shuffled_source_order(tmp_path):
    """The same evidence, declared in a different order, must not move a byte."""

    forward_dir = tmp_path / "forward"
    reverse_dir = tmp_path / "reverse"
    forward_dir.mkdir()
    reverse_dir.mkdir()

    baseline_config = _write_config(forward_dir)
    reordered_config = _write_config(reverse_dir, source_order="reverse")
    assert reordered_config.read_text(encoding="utf-8") != baseline_config.read_text(
        encoding="utf-8"
    )

    _, baseline, _ = run_scan(forward_dir, baseline_config)
    _, other, _ = run_scan(reverse_dir, reordered_config)
    assert other.read_bytes() == baseline.read_bytes()


def test_e04_provider_source_does_not_break_the_scan(tmp_path):
    config_path = _write_config(tmp_path)
    text = config_path.read_text(encoding="utf-8")
    text += "\n[source.provider.second-provider]\n"
    extended = tmp_path / "toolbridge-two-providers.toml"
    extended.write_text(text, encoding="utf-8")

    code, out, _ = run_scan(tmp_path, extended)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    providers = [
        item for item in payload["sources"] if item["source_type"] == "provider"
    ]
    assert len(providers) == 2
    assert all(item["status"] == SourceStatus.SKIPPED.value for item in providers)
    assert payload["tool_count"] == 4


def test_e05_scan_is_callable_as_a_library_function(tmp_path):
    from toolbridge.config import load_config

    config_path = _write_config(tmp_path)
    outcome = scan(load_config(config_path))
    assert outcome.snapshot.tool_count == 4
    assert outcome.run_report.counts.configured_sources == 4
    assert outcome.export_rejected is False


def test_e06_mcp_source_evidence_is_recorded_verbatim(tmp_path):
    code, out, _ = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    mcp = [item for item in payload["probes"] if item["source_type"] == "mcp"]
    assert len(mcp) == 1
    assert mcp[0]["probe_id"] == "mcp/handshake"
    assert set(mcp[0]) == {
        "source_type",
        "source_id",
        "probe_id",
        "availability_status",
        "reason",
        "exit_code",
        "stdout_truncated",
        "stderr_truncated",
        "redacted",
    }
    tool = [item for item in payload["tools"] if item["tool_id"] == "tb:mcp:filesystem-server:read_file"][0]
    assert tool["provenance"]["source_version"] == "9.9.9"
    assert tool["capabilities"][0]["capability"] == "mcp.tool_invoke"


def test_e07_mcp_source_never_records_a_command_basename(tmp_path):
    code, out, _ = run_scan(tmp_path)
    assert code == EXIT_OK
    payload = json.loads(out.read_text(encoding="utf-8"))
    record = [
        item
        for item in payload["sources"]
        if item["source_type"] == "mcp"
    ][0]
    assert record["declared_command_basename"] is None


def test_e08_stub_server_module_is_available_for_other_tests():
    assert "initialize" in MCP_STUB_SOURCE and "tools/list" in MCP_STUB_SOURCE
    assert make_descriptor(SourceType.CLI, "git", "status").tool_id == "tb:cli:git:status"
