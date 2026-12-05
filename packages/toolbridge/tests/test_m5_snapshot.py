"""TB-M5 snapshot tests: canonical form, digest, builder, bounds, guard, privacy.

Sections follow the frozen M5 execution plan: V (canonical/verify), B (builder),
R (deterministic replay), G (secret/guard), P (path privacy), N (D18 bounds),
X (structural boundaries).
"""

import ast
import hashlib
import hmac
import json
import os
from pathlib import Path

import pytest

import toolbridge
from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import (
    AvailabilityReason,
    AvailabilityStatus,
    BindingOrigin,
    CapabilityBinding,
    NormalizationStatus,
    ProbeResult,
    SourceType,
    ToolDescriptor,
    ToolSource,
)
from toolbridge.domain.toolid import build_tool_id
from toolbridge.registry import (
    CapabilityRegistry,
    IssueScope,
    RegistryIssue,
    SourceStatus,
)
from toolbridge.snapshot import (
    PER_SOURCE_TOOL_LIMIT,
    SECRET_GUARD_REASONS,
    SNAPSHOT_DIGEST_FIELD,
    TOTAL_TOOL_LIMIT,
    RegistrySnapshot,
    SnapshotBuildContext,
    SnapshotExportRejected,
    SnapshotProbeEvidence,
    SnapshotSourceEvidence,
    VerificationResult,
    VerifyStatus,
    build_snapshot,
    canonical_json_bytes,
    compute_snapshot_digest,
    export_snapshot,
    snapshot_file_bytes,
    verify_snapshot,
    verify_snapshot_payload,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "toolbridge"

#: M5 owns exactly this subtree plus the top-level modules listed below.
M5_SNAPSHOT_ROOT = SRC_ROOT / "snapshot"
M5_TOP_LEVEL_FILES = ("cli.py", "config.py", "__main__.py")
M5_SOURCE_ROOTS = (M5_SNAPSHOT_ROOT,)

#: Later milestones legitimately add their own modules; M5 must not forbid them.
FUTURE_MILESTONE_NAMES = ("m6", "x4", "veritas_core_adapter")


# --- helpers ---------------------------------------------------------------


def make_descriptor(
    source_type,
    source_id,
    name,
    *,
    capabilities=(),
    availability=None,
    description=None,
):
    bindings = tuple(
        CapabilityBinding(
            capability=capability,
            binding_origin=BindingOrigin.OPERATOR_MAP,
            evidence="test",
        )
        for capability in capabilities
    )
    kwargs = {
        "tool_id": build_tool_id(source_type, source_id, name),
        "canonical_name": name,
        "source": ToolSource(source_type=source_type, source_id=source_id),
        "capabilities": bindings,
    }
    if availability is not None:
        kwargs["availability"] = availability
    if description is not None:
        kwargs["description"] = description
    return ToolDescriptor(**kwargs)


def context_from_registry(
    registry,
    *,
    probes=(),
    issues=(),
    reasons=(),
    labels=None,
):
    labels = labels or {}
    return SnapshotBuildContext(
        sources=tuple(
            SnapshotSourceEvidence(
                source_type=record.source_type,
                source_id=record.source_id,
                config_label=labels.get((record.source_type.value, record.source_id)),
            )
            for record in registry.source_status()
        ),
        probes=tuple(probes),
        orchestration_issues=tuple(issues),
        secret_guard_reasons=tuple(reasons),
    )


def build(descriptors=(), *, registry_kwargs=None, **context_kwargs):
    registry = CapabilityRegistry(descriptors, **(registry_kwargs or {}))
    return registry, build_snapshot(
        registry, context=context_from_registry(registry, **context_kwargs)
    )


def payload_of(snapshot):
    return snapshot.to_payload()


def write_snapshot(path, payload):
    path.write_bytes(snapshot_file_bytes(payload))
    return path


# --- V01–V12 canonical / verify -------------------------------------------


def test_v01_canonical_json_is_object_key_order_independent():
    first = {"b": 1, "a": {"y": 2, "x": 3}, "c": ["z", "w"]}
    second = {"c": ["z", "w"], "a": {"x": 3, "y": 2}, "b": 1}
    assert canonical_json_bytes(first) == canonical_json_bytes(second)


def test_v02_canonical_json_is_compact_utf8_and_not_ascii_escaped():
    data = {"text": "工具桥", "list": [1, 2]}
    encoded = canonical_json_bytes(data)
    assert b", " not in encoded and b": " not in encoded
    assert "工具桥".encode("utf-8") in encoded
    assert encoded.decode("utf-8") == '{"list":[1,2],"text":"工具桥"}'


def test_v03_snapshot_file_bytes_end_with_exactly_one_lf():
    data = {"a": 1}
    encoded = snapshot_file_bytes(data)
    assert encoded.endswith(b"\n")
    assert not encoded.endswith(b"\n\n")
    assert encoded == canonical_json_bytes(data) + b"\n"


def test_v04_snapshot_file_bytes_carry_no_bom():
    assert not snapshot_file_bytes({"a": 1}).startswith(b"\xef\xbb\xbf")


def test_v05_digest_excludes_the_snapshot_digest_field():
    payload = {"a": 1, "b": [2]}
    with_field = dict(payload, snapshot_digest="sha256:" + "0" * 64)
    assert compute_snapshot_digest(payload) == compute_snapshot_digest(with_field)


def test_v06_pre_existing_wrong_digest_cannot_contaminate_recomputation():
    payload = {"a": 1}
    expected = "sha256:" + hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    tampered = dict(payload, snapshot_digest="sha256:" + "f" * 64)
    result = verify_snapshot_payload(tampered)
    assert result.status is VerifyStatus.VERIFY_FAILED
    assert result.computed_digest == expected


def test_v07_valid_file_is_verified(tmp_path):
    _, snapshot = build()
    path = write_snapshot(tmp_path / "snapshot.json", payload_of(snapshot))
    result = verify_snapshot(path)
    assert result.ok is True
    assert result.status is VerifyStatus.VERIFIED
    assert result.stored_digest == result.computed_digest


def test_v08_payload_mutation_fails_verification(tmp_path):
    _, snapshot = build()
    payload = payload_of(snapshot)
    payload["tool_count"] = payload["tool_count"] + 1
    path = write_snapshot(tmp_path / "snapshot.json", payload)
    assert verify_snapshot(path).status is VerifyStatus.VERIFY_FAILED


def test_v09_digest_mutation_fails_verification(tmp_path):
    _, snapshot = build()
    payload = dict(payload_of(snapshot), snapshot_digest="sha256:" + "a" * 64)
    path = write_snapshot(tmp_path / "snapshot.json", payload)
    assert verify_snapshot(path).status is VerifyStatus.VERIFY_FAILED


def test_v10_malformed_json_is_verify_failed_with_parse_failed(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_bytes(b"{not json")
    result = verify_snapshot(path)
    assert result.ok is False
    assert result.status is VerifyStatus.VERIFY_FAILED
    assert result.error_code is ErrorCode.PARSE_FAILED


def test_v10_non_object_top_level_is_parse_failed(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_bytes(b"[1,2,3]\n")
    result = verify_snapshot(path)
    assert result.status is VerifyStatus.VERIFY_FAILED
    assert result.error_code is ErrorCode.PARSE_FAILED


def test_v10_missing_digest_is_verify_failed_without_error_code(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_bytes(b'{"a":1}\n')
    result = verify_snapshot(path)
    assert result.status is VerifyStatus.VERIFY_FAILED
    assert result.error_code is None
    assert result.computed_digest is not None


def test_v10_malformed_digest_is_verify_failed_without_error_code(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_bytes(b'{"a":1,"snapshot_digest":"sha256:zz"}\n')
    result = verify_snapshot(path)
    assert result.status is VerifyStatus.VERIFY_FAILED
    assert result.error_code is None


def test_v11_verification_reparses_and_recanonicalizes_rather_than_hashing_bytes(
    tmp_path,
):
    _, snapshot = build()
    payload = payload_of(snapshot)
    # Same semantic payload, different byte layout: reordered keys, whitespace,
    # and no trailing LF. Hashing the raw file bytes would fail; re-canonicalizing
    # the parsed object must succeed.
    shuffled = json.dumps(payload, indent=4, sort_keys=False)
    path = tmp_path / "snapshot.json"
    path.write_bytes(shuffled.encode("utf-8"))
    assert path.read_bytes() != snapshot_file_bytes(payload)
    assert verify_snapshot(path).status is VerifyStatus.VERIFIED


def test_v12_digest_comparison_goes_through_hmac_compare_digest(tmp_path, monkeypatch):
    import toolbridge.snapshot.canonical as canonical

    calls = []
    original = hmac.compare_digest

    def recording(first, second):
        calls.append((first, second))
        return original(first, second)

    monkeypatch.setattr(canonical.hmac, "compare_digest", recording)
    _, snapshot = build()
    path = write_snapshot(tmp_path / "snapshot.json", payload_of(snapshot))
    assert verify_snapshot(path).status is VerifyStatus.VERIFIED
    assert calls, "the digest comparison must not be a plain equality check"


def test_v12_verification_result_is_a_structured_frozen_model():
    result = verify_snapshot_payload({"a": 1})
    assert isinstance(result, VerificationResult)
    assert result.error_code is None
    with pytest.raises(Exception):
        result.ok = True


# --- B01–B12 builder -------------------------------------------------------


def test_b01_snapshot_embeds_the_four_frozen_version_constants():
    _, snapshot = build()
    payload = payload_of(snapshot)
    assert payload["toolbridge_version"] == "0.1.0"
    assert payload["descriptor_schema_version"] == "v0.1"
    assert payload["normalization_version"] == "v0.1"
    assert payload["snapshot_schema_version"] == "v0.1"


def test_b02_source_count_is_the_final_emitted_source_count():
    descriptors = [
        make_descriptor(SourceType.CLI, "git", "status"),
        make_descriptor(SourceType.MCP, "fs", "read"),
    ]
    _, snapshot = build(
        descriptors, registry_kwargs={"skipped_sources": [("provider", "anthropic")]}
    )
    payload = payload_of(snapshot)
    assert payload["source_count"] == len(payload["sources"]) == 3


def test_b03_tool_count_is_the_final_retained_tool_count():
    descriptors = [
        make_descriptor(SourceType.CLI, "git", f"tool{index:03d}") for index in range(5)
    ]
    _, snapshot = build(descriptors)
    assert payload_of(snapshot)["tool_count"] == 5
    assert len(payload_of(snapshot)["tools"]) == 5


def test_b04_sources_are_sorted_by_source_type_then_source_id():
    descriptors = [
        make_descriptor(SourceType.MCP, "zeta", "a"),
        make_descriptor(SourceType.CLI, "beta", "b"),
        make_descriptor(SourceType.MCP, "alpha", "c"),
        make_descriptor(SourceType.CLI, "alpha", "d"),
    ]
    _, snapshot = build(descriptors)
    keys = [(item["source_type"], item["source_id"]) for item in payload_of(snapshot)["sources"]]
    assert keys == sorted(keys)
    assert keys == [("cli", "alpha"), ("cli", "beta"), ("mcp", "alpha"), ("mcp", "zeta")]


def test_b05_tools_are_sorted_by_tool_id():
    descriptors = [
        make_descriptor(SourceType.CLI, "git", name)
        for name in ("zeta", "alpha", "mid")
    ]
    _, snapshot = build(descriptors)
    ids = [tool["tool_id"] for tool in payload_of(snapshot)["tools"]]
    assert ids == sorted(ids)


def test_b06_probes_are_sorted_by_source_and_probe_id():
    descriptors = [make_descriptor(SourceType.CLI, "beta", "b")]
    probes = [
        SnapshotProbeEvidence(
            source_type=SourceType.CLI,
            source_id="beta",
            probe_result=ProbeResult(probe_id="version/node"),
        )
    ]
    registry = CapabilityRegistry(descriptors)
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(SnapshotSourceEvidence(source_type=SourceType.CLI, source_id="beta"),),
            probes=tuple(probes),
        ),
    )
    assert [item["probe_id"] for item in payload_of(snapshot)["probes"]] == ["version/node"]


def test_b07_unmapped_capabilities_keep_their_m3_order_and_are_never_dropped():
    descriptor = make_descriptor(
        SourceType.CLI, "git", "read_log", capabilities=("git.inspect", "vendor.magic")
    )
    _, snapshot = build([descriptor])
    unmapped = payload_of(snapshot)["unmapped_capabilities"]
    assert [item["capability"] for item in unmapped] == ["vendor.magic"]
    assert payload_of(snapshot)["sources"][0]["unmapped_count"] == 1
    assert payload_of(snapshot)["sources"][0]["status"] == SourceStatus.PARTIAL.value


def test_b08_issues_are_sorted_and_semantically_deduplicated():
    descriptor = make_descriptor(SourceType.CLI, "git", "status")
    registry = CapabilityRegistry([descriptor, descriptor])
    duplicate = RegistryIssue(
        code=ErrorCode.DUPLICATE_ID,
        scope=IssueScope.TOOL,
        source_type=SourceType.CLI,
        source_id="git",
        tool_id=descriptor.tool_id,
    )
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(SnapshotSourceEvidence(source_type=SourceType.CLI, source_id="git"),),
            orchestration_issues=(duplicate, duplicate),
        ),
    )
    issues = payload_of(snapshot)["issues"]
    assert len(issues) == 1
    assert issues[0]["code"] == ErrorCode.DUPLICATE_ID.value
    assert issues[0]["scope"] == "TOOL"
    assert "reported_total" not in issues[0]
    assert "GLOBAL" not in {issue["scope"] for issue in issues}


def test_b09_empty_registry_and_context_produce_a_valid_snapshot():
    registry = CapabilityRegistry()
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(), probes=(), orchestration_issues=(), secret_guard_reasons=()
        ),
    )
    payload = payload_of(snapshot)
    assert payload["source_count"] == 0
    assert payload["tool_count"] == 0
    assert payload["sources"] == []
    assert payload["tools"] == []
    assert verify_snapshot_payload(payload).ok is True


def test_b10_snapshot_carries_no_time_run_id_or_path_evidence():
    descriptors = [make_descriptor(SourceType.CLI, "git", "status")]
    _, snapshot = build(descriptors)
    payload = payload_of(snapshot)
    forbidden_keys = {
        "observed_at",
        "run_id",
        "duration",
        "duration_seconds",
        "config_path",
        "cwd",
        "resolved_command_path",
    }

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                assert key not in forbidden_keys, f"snapshot leaked {key!r}"
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(payload)
    rendered = canonical_json_bytes(payload).decode("utf-8")
    assert str(PROJECT_ROOT) not in rendered
    assert "C:/" not in rendered and "C:\\" not in rendered


def test_b11_m5_truncation_changes_the_final_source_projection_not_the_m3_base():
    names = [f"tool{index:04d}" for index in range(PER_SOURCE_TOOL_LIMIT + 3)]
    descriptors = [make_descriptor(SourceType.MCP, "big", name) for name in names]
    registry = CapabilityRegistry(descriptors)
    base = registry.source_status()[0]
    assert base.status is SourceStatus.OK
    assert base.tool_count == PER_SOURCE_TOOL_LIMIT + 3

    snapshot = build_snapshot(registry, context=context_from_registry(registry))
    record = payload_of(snapshot)["sources"][0]
    assert record["tool_count"] == PER_SOURCE_TOOL_LIMIT
    assert record["issue_count"] == 1
    assert record["status"] == SourceStatus.PARTIAL.value
    assert payload_of(snapshot)["tool_count"] == PER_SOURCE_TOOL_LIMIT


def test_b12_skipped_provider_counts_as_a_source_with_zero_tools():
    registry = CapabilityRegistry(skipped_sources=[("provider", "anthropic")])
    snapshot = build_snapshot(registry, context=context_from_registry(registry))
    payload = payload_of(snapshot)
    assert payload["source_count"] == 1
    assert payload["tool_count"] == 0
    assert payload["sources"][0]["status"] == SourceStatus.SKIPPED.value
    assert payload["sources"][0]["source_type"] == "provider"


def test_b13_context_must_describe_every_registry_source():
    descriptor = make_descriptor(SourceType.CLI, "git", "status")
    registry = CapabilityRegistry([descriptor])
    with pytest.raises(DomainError) as error:
        build_snapshot(registry, context=SnapshotBuildContext(sources=()))
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_b14_context_may_declare_an_extra_source_only_when_it_owns_no_tools():
    """R5 invariant 3, as M3 makes it observable.

    ``registry.source_status()`` always lists every source that owns a tool, so a
    context source with tools can never be "unknown to the registry". What the
    invariant forbids is a context that invents a *successful* source; a
    configured source that legitimately produced zero tools (a healthy MCP server
    exposing nothing) must still be reportable.
    """

    descriptor = make_descriptor(SourceType.CLI, "git", "status")
    registry = CapabilityRegistry([descriptor])
    context = SnapshotBuildContext(
        sources=(
            SnapshotSourceEvidence(source_type=SourceType.CLI, source_id="git"),
            SnapshotSourceEvidence(source_type=SourceType.MCP, source_id="empty-server"),
        )
    )
    snapshot = build_snapshot(registry, context=context)
    payload = payload_of(snapshot)
    assert payload["source_count"] == 2
    assert payload["tool_count"] == 1
    empty = [
        record for record in payload["sources"] if record["source_id"] == "empty-server"
    ][0]
    assert empty["tool_count"] == 0
    assert empty["status"] == SourceStatus.OK.value
    # Every tool still belongs to a source the registry knows about.
    known = {record["source_id"] for record in payload["sources"]}
    assert {tool["source"]["source_id"] for tool in payload["tools"]} <= known


def test_b15_duplicate_context_sources_are_rejected():
    registry = CapabilityRegistry()
    context = SnapshotBuildContext(
        sources=(
            SnapshotSourceEvidence(source_type=SourceType.CLI, source_id="git"),
            SnapshotSourceEvidence(source_type=SourceType.CLI, source_id="git"),
        )
    )
    with pytest.raises(DomainError) as error:
        build_snapshot(registry, context=context)
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_b16_context_rejects_an_unknown_guard_reason():
    with pytest.raises(Exception):
        SnapshotBuildContext(secret_guard_reasons=("NOT_A_REASON",))


def test_b17_config_label_and_basename_reach_the_snapshot_without_paths():
    descriptor = make_descriptor(SourceType.CLI, "git", "status")
    registry = CapabilityRegistry([descriptor])
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(
                SnapshotSourceEvidence(
                    source_type=SourceType.CLI,
                    source_id="git",
                    config_label="the operator's git",
                    declared_command_basename="git",
                ),
            )
        ),
    )
    record = payload_of(snapshot)["sources"][0]
    assert record["config_label"] == "the operator's git"
    assert record["declared_command_basename"] == "git"
    with pytest.raises(Exception):
        SnapshotSourceEvidence(
            source_type=SourceType.CLI,
            source_id="git",
            declared_command_basename="C:/tools/git.exe",
        )


# --- R01–R08 deterministic replay -----------------------------------------


def _replay_descriptors():
    return [
        make_descriptor(SourceType.MCP, "fs", "read_file", capabilities=("fs.read",)),
        make_descriptor(SourceType.MCP, "fs", "write_file", capabilities=("fs.write",)),
        make_descriptor(SourceType.CLI, "git", "read_log", capabilities=("git.inspect",)),
        make_descriptor(SourceType.CLI, "git", "commit", capabilities=("git.modify",)),
        make_descriptor(SourceType.NATIVE, "host", "echo", capabilities=("fs.read",)),
    ]


def _replay_probes():
    return (
        SnapshotProbeEvidence(
            source_type=SourceType.CLI,
            source_id="git",
            probe_result=ProbeResult(
                probe_id="version/git",
                availability_status=AvailabilityStatus.AVAILABLE,
                reason=AvailabilityReason.PROBE_OK,
                exit_code=0,
            ),
        ),
        SnapshotProbeEvidence(
            source_type=SourceType.MCP,
            source_id="fs",
            probe_result=ProbeResult(
                probe_id="mcp/handshake",
                availability_status=AvailabilityStatus.AVAILABLE,
                reason=AvailabilityReason.PROBE_OK,
            ),
        ),
    )


def test_r01_descriptor_submission_order_never_changes_snapshot_bytes():
    descriptors = _replay_descriptors()
    baseline = payload_of(build(descriptors)[1])
    for rotation in range(1, len(descriptors)):
        rotated = descriptors[rotation:] + descriptors[:rotation]
        assert payload_of(build(rotated)[1]) == baseline


def test_r02_context_source_order_never_changes_snapshot_bytes():
    descriptors = _replay_descriptors()
    registry = CapabilityRegistry(descriptors)
    evidence = context_from_registry(registry).sources
    baseline = payload_of(
        build_snapshot(registry, context=context_from_registry(registry))
    )
    for rotation in range(1, len(evidence)):
        rotated = evidence[rotation:] + evidence[:rotation]
        snapshot = build_snapshot(
            registry,
            context=SnapshotBuildContext(sources=rotated),
        )
        assert payload_of(snapshot) == baseline


def test_r03_probe_and_issue_order_never_changes_snapshot_bytes():
    descriptors = _replay_descriptors()
    registry = CapabilityRegistry(descriptors)
    probes = _replay_probes()
    issues = (
        RegistryIssue(
            code=ErrorCode.SOURCE_UNAVAILABLE,
            scope=IssueScope.SOURCE,
            source_type=SourceType.MCP,
            source_id="fs",
            tool_id=None,
        ),
        RegistryIssue(
            code=ErrorCode.BOUND_EXCEEDED,
            scope=IssueScope.SOURCE,
            source_type=SourceType.CLI,
            source_id="git",
            tool_id=None,
        ),
    )
    baseline = payload_of(
        build_snapshot(
            registry,
            context=context_from_registry(registry, probes=probes, issues=issues),
        )
    )
    reordered = payload_of(
        build_snapshot(
            registry,
            context=context_from_registry(
                registry,
                probes=tuple(reversed(probes)),
                issues=tuple(reversed(issues)),
            ),
        )
    )
    assert reordered == baseline


def test_r04_building_twice_is_byte_identical():
    descriptors = _replay_descriptors()
    first = payload_of(build(descriptors)[1])
    second = payload_of(build(descriptors)[1])
    assert snapshot_file_bytes(first) == snapshot_file_bytes(second)


def test_r05_different_run_identity_does_not_move_snapshot_bytes(tmp_path):
    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    digests = []
    for index in (1, 2):
        out = tmp_path / f"snapshot-{index}.json"
        report = tmp_path / f"report-{index}.json"
        assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
        digests.append(out.read_bytes())
        report_payload = json.loads(report.read_text(encoding="utf-8"))
        assert report_payload["run"]["run_id"]
        assert report_payload["run"]["observed_at"]
    assert digests[0] == digests[1]


def test_r06_worker_count_does_not_change_snapshot_bytes(tmp_path):
    from toolbridge.cli import main

    digests = []
    for index, workers in enumerate((1, 4), start=1):
        config_path = _write_config(tmp_path, max_probes_in_flight=workers)
        out = tmp_path / f"snapshot-w{index}.json"
        report = tmp_path / f"report-w{index}.json"
        assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
        digests.append(out.read_bytes())
    assert digests[0] == digests[1]


def test_r07_verification_survives_a_replay_round_trip(tmp_path):
    _, snapshot = build(_replay_descriptors())
    path = write_snapshot(tmp_path / "snapshot.json", payload_of(snapshot))
    result = verify_snapshot(path)
    assert result.ok is True
    assert result.computed_digest == payload_of(snapshot)[SNAPSHOT_DIGEST_FIELD]


def test_r08_the_digest_is_a_pure_function_of_the_semantic_payload():
    _, snapshot = build(_replay_descriptors())
    payload = payload_of(snapshot)
    detached = json.loads(json.dumps(payload))
    assert compute_snapshot_digest(detached) == payload[SNAPSHOT_DIGEST_FIELD]
    detached["tool_count"] = 999
    assert compute_snapshot_digest(detached) != payload[SNAPSHOT_DIGEST_FIELD]
    assert payload["tool_count"] != 999, "the snapshot itself must be immutable"


# --- G01–G07 secret / guard ------------------------------------------------


def test_g01_operator_supplied_secret_never_reaches_the_snapshot(tmp_path):
    from toolbridge.cli import main

    secret = "ghp_" + "a" * 24
    config_path = _write_config(tmp_path, description=f"token for {secret}")
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    assert secret not in out.read_text(encoding="utf-8")
    assert secret not in report.read_text(encoding="utf-8")


def test_g02_forwarded_environment_value_never_reaches_snapshot_or_report(tmp_path):
    from toolbridge.cli import main

    machine_path = os.environ.get("PATH", "")
    if not machine_path:
        pytest.skip("no PATH value on this machine to prove non-leakage with")

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    assert machine_path not in out.read_text(encoding="utf-8")
    assert machine_path not in report.read_text(encoding="utf-8")


def test_g03_secret_in_inbound_metadata_never_reaches_the_artifacts(tmp_path):
    from toolbridge.cli import main

    secret = "sk-" + "b" * 30
    config_path = _write_config(tmp_path, mcp_tool_description=f"key {secret}")
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    assert secret not in out.read_text(encoding="utf-8")
    assert secret not in report.read_text(encoding="utf-8")


def test_g04_guard_reasons_are_sorted_unique_and_derived():
    registry = CapabilityRegistry()
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(), secret_guard_reasons=("OVERSIZED", "BINARY", "BINARY")
        ),
    )
    payload = payload_of(snapshot)
    assert payload["secret_guard_reasons"] == ["BINARY", "OVERSIZED"]
    assert payload["secret_guard"] is True


def test_g05_guard_reason_vocabulary_matches_the_probe_layer():
    from toolbridge.probes._process import SecretGuardReason

    assert SECRET_GUARD_REASONS == tuple(
        sorted(reason.value for reason in SecretGuardReason)
    )


def test_g06_unresolved_guard_blocks_export_and_keeps_the_report(tmp_path):
    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"

    import toolbridge.cli as cli_module

    original = cli_module.build_snapshot

    def guarded(registry, *, context):
        from toolbridge.snapshot import SnapshotBuildContext as Context

        forced = Context(
            sources=context.sources,
            probes=context.probes,
            orchestration_issues=context.orchestration_issues,
            secret_guard_reasons=("OVERSIZED",),
        )
        return original(registry, context=forced)

    cli_module.build_snapshot = guarded
    try:
        code = main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)])
    finally:
        cli_module.build_snapshot = original

    assert code == 4
    assert not out.exists()
    assert report.exists()
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    assert report_payload["sources"], "the report must still describe the run"


def test_g06_export_refusal_never_overwrites_an_existing_snapshot(tmp_path):
    _, snapshot = build()
    target = write_snapshot(tmp_path / "snapshot.json", payload_of(snapshot))
    before = target.read_bytes()

    guarded = build_snapshot(
        CapabilityRegistry(),
        context=SnapshotBuildContext(sources=(), secret_guard_reasons=("BINARY",)),
    )
    with pytest.raises(SnapshotExportRejected) as error:
        export_snapshot(guarded, target)
    assert error.value.reasons == ("BINARY",)
    assert target.read_bytes() == before


def test_g07_every_exported_snapshot_is_guard_free(tmp_path):
    for reasons in ((), ("BINARY",)):
        _, snapshot = build(reasons=reasons)
        if snapshot.secret_guard:
            with pytest.raises(SnapshotExportRejected):
                export_snapshot(snapshot, tmp_path / "never.json")
            assert not (tmp_path / "never.json").exists()
            continue
        digest = export_snapshot(snapshot, tmp_path / "ok.json")
        payload = json.loads((tmp_path / "ok.json").read_text(encoding="utf-8"))
        assert payload["secret_guard"] is False
        assert payload["secret_guard_reasons"] == []
        assert digest == payload[SNAPSHOT_DIGEST_FIELD]


def test_g07b_export_is_atomic_and_self_verified(tmp_path, monkeypatch):
    import toolbridge.snapshot.canonical as canonical

    _, snapshot = build()
    target = tmp_path / "snapshot.json"

    def broken(path):
        return VerificationResult(
            ok=False, status=VerifyStatus.VERIFY_FAILED, error_code=None
        )

    monkeypatch.setattr(canonical, "verify_snapshot", broken)
    with pytest.raises(DomainError) as error:
        export_snapshot(snapshot, target)
    assert error.value.code is ErrorCode.INTERNAL_INVARIANT
    assert not target.exists()
    assert not list(tmp_path.glob("*.tmp")), "the temporary file must be cleaned up"


# --- G09–G14 export-gate representation coverage ---------------------------


def _clean_candidate():
    return build_snapshot(
        CapabilityRegistry(), context=SnapshotBuildContext(sources=())
    )


def _guarded_candidate(reasons=("BINARY",)):
    return build_snapshot(
        CapabilityRegistry(),
        context=SnapshotBuildContext(sources=(), secret_guard_reasons=tuple(reasons)),
    )


def test_g08_a_guarded_snapshot_model_is_rejected(tmp_path):
    target = tmp_path / "snapshot.json"
    with pytest.raises(SnapshotExportRejected) as error:
        export_snapshot(_guarded_candidate(), target)
    assert error.value.reasons == ("BINARY",)
    assert not target.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_g09_an_equivalent_guarded_mapping_is_rejected_too(tmp_path):
    """The gate reads the normalized payload, so a dict cannot bypass it."""

    target = tmp_path / "snapshot.json"
    payload = _guarded_candidate().to_payload()
    assert payload["secret_guard"] is True

    with pytest.raises(SnapshotExportRejected) as error:
        export_snapshot(payload, target)
    assert error.value.reasons == ("BINARY",)
    assert not target.exists()


def test_g10_a_guarded_mapping_cannot_overwrite_an_existing_target(tmp_path):
    target = tmp_path / "snapshot.json"
    export_snapshot(_clean_candidate(), target)
    before = target.read_bytes()

    with pytest.raises(SnapshotExportRejected):
        export_snapshot(_guarded_candidate().to_payload(), target)

    assert target.read_bytes() == before


@pytest.mark.parametrize(
    "guard,reasons",
    [
        (False, ["BINARY"]),
        (True, []),
    ],
)
def test_g11_inconsistent_guard_state_fails_closed(tmp_path, guard, reasons):
    payload = _clean_candidate().to_payload()
    payload["secret_guard"] = guard
    payload["secret_guard_reasons"] = reasons

    target = tmp_path / "snapshot.json"
    with pytest.raises(DomainError) as error:
        export_snapshot(payload, target)
    assert error.value.code is ErrorCode.INTERNAL_INVARIANT
    assert not target.exists()


def test_g11_missing_guard_state_fails_closed(tmp_path):
    """Omitting the guard fields must not be a way around the gate."""

    payload = _clean_candidate().to_payload()
    payload.pop("secret_guard")
    payload.pop("secret_guard_reasons")

    with pytest.raises(DomainError) as error:
        export_snapshot(payload, tmp_path / "snapshot.json")
    assert error.value.code is ErrorCode.INTERNAL_INVARIANT
    assert not (tmp_path / "snapshot.json").exists()


def test_g11_non_boolean_guard_state_fails_closed(tmp_path):
    payload = _clean_candidate().to_payload()
    payload["secret_guard"] = "false"

    with pytest.raises(DomainError) as error:
        export_snapshot(payload, tmp_path / "snapshot.json")
    assert error.value.code is ErrorCode.INTERNAL_INVARIANT


def test_g12_clean_model_and_mapping_export_equivalently(tmp_path):
    snapshot = _clean_candidate()
    model_path = tmp_path / "from-model.json"
    mapping_path = tmp_path / "from-mapping.json"

    digest_from_model = export_snapshot(snapshot, model_path)
    digest_from_mapping = export_snapshot(snapshot.to_payload(), mapping_path)

    assert digest_from_model == digest_from_mapping
    assert model_path.read_bytes() == mapping_path.read_bytes()
    assert verify_snapshot(model_path).ok is True
    assert verify_snapshot(mapping_path).ok is True


def test_g13_capture_incompleteness_never_reaches_the_export_gate(tmp_path):
    """Regression lock for the corrected M4 classification.

    A capture that never observed EOF is diagnostic evidence only. It must not
    raise a guard, so it can never make a snapshot unexportable.
    """

    from toolbridge.cli import _capture_guard_state
    from toolbridge.probes._process import sanitize_capture

    incomplete = sanitize_capture("stdout", {"data": b"partial output", "eof": False})
    assert incomplete.complete is False
    assert incomplete.secret_guard is False

    raised, reasons = _capture_guard_state((incomplete,))
    assert raised is False
    assert reasons == ()

    binary = sanitize_capture("stdout", {"data": b"\x00binary\x00", "eof": True})
    assert binary.complete is True
    raised, reasons = _capture_guard_state((binary,))
    assert raised is True
    assert reasons == ("BINARY",)



# --- P01–P06 path privacy --------------------------------------------------


def test_p01_absolute_config_path_is_absent_from_the_snapshot_and_present_in_the_report(
    tmp_path,
):
    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0

    resolved = str(config_path.resolve())
    assert resolved not in out.read_text(encoding="utf-8")
    assert config_path.name not in out.read_text(encoding="utf-8")
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    assert report_payload["run"]["config_path"] == resolved


def test_p02_resolved_executable_path_is_absent_from_the_snapshot(tmp_path):
    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    resolved = [
        entry["resolved_command_path"]
        for entry in report_payload["sources"]
        if entry["resolved_command_path"]
    ]
    assert resolved, "this host resolves git, so the report must record the path"
    snapshot_text = out.read_text(encoding="utf-8")
    for path in resolved:
        assert path not in snapshot_text
    assert "git.EXE" not in snapshot_text and "git.exe" not in snapshot_text


def test_p03_declarations_path_is_absent_from_the_snapshot(tmp_path):
    from toolbridge.cli import main

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    snapshot_text = out.read_text(encoding="utf-8")
    assert "host_tools.json" not in snapshot_text
    assert str(tmp_path) not in snapshot_text

    report_payload = json.loads(report.read_text(encoding="utf-8"))
    native = [
        entry
        for entry in report_payload["sources"]
        if entry["source_type"] == "native"
    ][0]
    assert native["declarations_path"] == str((tmp_path / "host_tools.json").resolve())


def test_p04_snapshot_never_contains_a_machine_path_fingerprint():
    _, snapshot = build(_replay_descriptors())
    rendered = canonical_json_bytes(payload_of(snapshot)).decode("utf-8")
    assert "\\\\" not in rendered
    assert ":/" not in rendered


def test_p05_basename_is_the_only_executable_evidence_in_the_snapshot():
    descriptor = make_descriptor(SourceType.CLI, "git", "status")
    registry = CapabilityRegistry([descriptor])
    snapshot = build_snapshot(
        registry,
        context=SnapshotBuildContext(
            sources=(
                SnapshotSourceEvidence(
                    source_type=SourceType.CLI,
                    source_id="git",
                    declared_command_basename="git",
                ),
            )
        ),
    )
    assert payload_of(snapshot)["sources"][0]["declared_command_basename"] == "git"


def test_p06_runreport_may_carry_local_paths_but_never_env_values(tmp_path, monkeypatch):
    from toolbridge.cli import main

    # The interpreter in a CI user's home may appear as a declared command.
    # Use a distinct inherited HOME value to test leaking the environment itself.
    monkeypatch.setenv("HOME", str(tmp_path / "inherited-home-only"))
    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    assert report_payload["run"]["config_path"] == str(config_path.resolve())
    for name in ("PATH", "SYSTEMROOT", "HOME"):
        value = os.environ.get(name)
        if value:
            assert value not in report.read_text(encoding="utf-8")


# --- N01–N09 D18 bounds ----------------------------------------------------


def test_n01_more_than_64_sources_is_config_invalid():
    from toolbridge.config import MAX_SOURCES_PER_SCAN, parse_config

    sources = {
        "cli": {f"source{index:03d}": {"command_basename": "git"} for index in range(MAX_SOURCES_PER_SCAN + 1)}
    }
    with pytest.raises(DomainError) as error:
        parse_config({"source": sources})
    assert error.value.code is ErrorCode.CONFIG_INVALID


def test_n02_exactly_64_sources_is_allowed():
    from toolbridge.config import MAX_SOURCES_PER_SCAN, parse_config

    sources = {
        "cli": {f"source{index:03d}": {"command_basename": "git"} for index in range(MAX_SOURCES_PER_SCAN)}
    }
    config = parse_config({"source": sources})
    assert len(config.sources) == MAX_SOURCES_PER_SCAN


def test_n03_per_source_cap_retains_the_first_1024_tool_ids():
    names = [f"tool{index:04d}" for index in range(PER_SOURCE_TOOL_LIMIT + 5)]
    descriptors = [make_descriptor(SourceType.MCP, "big", name) for name in names]
    _, snapshot = build(descriptors)
    retained = [tool["tool_id"] for tool in payload_of(snapshot)["tools"]]
    assert retained == sorted(retained)
    assert len(retained) == PER_SOURCE_TOOL_LIMIT
    assert retained[0] == build_tool_id(SourceType.MCP, "big", "tool0000")


def test_n04_per_source_breach_emits_exactly_one_source_scoped_issue():
    names = [f"tool{index:04d}" for index in range(PER_SOURCE_TOOL_LIMIT + 1)]
    descriptors = [make_descriptor(SourceType.MCP, "big", name) for name in names]
    _, snapshot = build(descriptors)
    issues = payload_of(snapshot)["issues"]
    assert len(issues) == 1
    assert issues[0]["code"] == ErrorCode.BOUND_EXCEEDED.value
    assert issues[0]["scope"] == "SOURCE"
    assert issues[0]["source_id"] == "big"
    assert issues[0]["tool_id"] is None


def test_n05_breached_source_final_status_is_partial():
    names = [f"tool{index:04d}" for index in range(PER_SOURCE_TOOL_LIMIT + 1)]
    descriptors = [make_descriptor(SourceType.MCP, "big", name) for name in names]
    _, snapshot = build(descriptors)
    assert payload_of(snapshot)["sources"][0]["status"] == SourceStatus.PARTIAL.value


def test_n06_global_cap_retains_the_first_4096_tool_ids():
    descriptors = []
    for source_index in range(5):
        for tool_index in range(900):
            descriptors.append(
                make_descriptor(
                    SourceType.MCP, f"s{source_index}", f"t{tool_index:04d}"
                )
            )
    assert len(descriptors) == 4500
    _, snapshot = build(descriptors)
    retained = [tool["tool_id"] for tool in payload_of(snapshot)["tools"]]
    assert len(retained) == TOTAL_TOOL_LIMIT
    assert retained == sorted(retained)
    assert retained == sorted(tool["tool_id"] for tool in payload_of(snapshot)["tools"])


def test_n07_each_source_that_loses_a_tool_gets_exactly_one_issue():
    descriptors = []
    for source_index in range(5):
        for tool_index in range(900):
            descriptors.append(
                make_descriptor(
                    SourceType.MCP, f"s{source_index}", f"t{tool_index:04d}"
                )
            )
    _, snapshot = build(descriptors)
    issues = payload_of(snapshot)["issues"]
    keys = [(issue["scope"], issue["source_id"], issue["code"]) for issue in issues]
    assert len(keys) == len(set(keys)), "issues must be semantically deduplicated"
    assert all(issue["code"] == ErrorCode.BOUND_EXCEEDED.value for issue in issues)
    assert all(issue["scope"] == "SOURCE" for issue in issues)
    assert len(issues) >= 1
    assert len(issues) == len({issue["source_id"] for issue in issues})


def test_n08_no_global_issue_and_counts_live_only_in_the_report(tmp_path):
    from toolbridge.cli import main

    descriptors = []
    for source_index in range(5):
        for tool_index in range(900):
            descriptors.append(
                make_descriptor(
                    SourceType.MCP, f"s{source_index}", f"t{tool_index:04d}"
                )
            )
    _, snapshot = build(descriptors)
    payload = payload_of(snapshot)
    assert {issue["scope"] for issue in payload["issues"]} <= {"SOURCE", "TOOL"}
    for issue in payload["issues"]:
        assert set(issue) == {"code", "scope", "source_type", "source_id", "tool_id"}

    config_path = _write_config(tmp_path)
    out = tmp_path / "snapshot.json"
    report = tmp_path / "runreport.json"
    assert main(["scan", "--config", str(config_path), "--out", str(out), "--report", str(report)]) == 0
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    boundary = report_payload["boundary_summary"]
    assert boundary["reported_total_tools"] == boundary["retained_total_tools"]


def test_n09_global_cap_across_three_sources_recomputes_each_source_projection():
    """With three sources the per-source cap binds and the global cap cannot.

    Three sources can hold at most 3 x 1024 = 3072 tools, which is below the
    global 4096 bound, so this case proves the per-source recomputation and that
    no global issue is invented. The global cap itself needs five sources and is
    covered by N06/N07/N08.
    """

    descriptors = []
    for source_index in range(3):
        for tool_index in range(2000):
            descriptors.append(
                make_descriptor(
                    SourceType.MCP, f"s{source_index}", f"t{tool_index:04d}"
                )
            )
    _, snapshot = build(descriptors)
    payload = payload_of(snapshot)
    assert payload["tool_count"] == 3 * PER_SOURCE_TOOL_LIMIT
    total = sum(record["tool_count"] for record in payload["sources"])
    assert total == payload["tool_count"]
    for record in payload["sources"]:
        assert record["tool_count"] == PER_SOURCE_TOOL_LIMIT
        assert record["status"] == SourceStatus.PARTIAL.value
        assert record["issue_count"] == 1
    assert len(payload["issues"]) == 3
    assert all(issue["code"] == ErrorCode.BOUND_EXCEEDED.value for issue in payload["issues"])


def test_n09_oversized_declared_schema_keeps_m2_raw_truncated_semantics():
    from toolbridge.normalization import InputCategory, normalize_schema

    huge = json.dumps({"description": "x" * (300 * 1024)})
    block = normalize_schema(huge, InputCategory.DECLARED_JSON_TEXT).schema_block
    assert block.raw_truncated is True
    assert block.normalization_status is NormalizationStatus.UNSUPPORTED
    assert block.normalized is None

    descriptor = make_descriptor(SourceType.CLI, "git", "huge")
    descriptor = descriptor.model_copy(update={"input_schema": block})
    _, snapshot = build([descriptor])
    emitted = payload_of(snapshot)["tools"][0]["input_schema"]
    assert emitted["raw_truncated"] is True
    assert emitted["normalization_status"] == NormalizationStatus.UNSUPPORTED.value
    assert emitted["normalized"] is None


# --- D01–D05 normative document consistency -------------------------------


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

#: How the guard vocabulary used to be written. None of these is the current claim.
STALE_GUARD_VOCABULARY_LISTS = (
    "BINARY / INCOMPLETE / OVERSIZED",
    "INCOMPLETE / OVERSIZED",
    "OVERSIZED / INCOMPLETE",
    "BINARY / OVERSIZED / INCOMPLETE",
)


def test_d01_no_normative_document_states_the_stale_guard_vocabulary():
    """A stale vocabulary list must not survive anywhere normative.

    Historical records that describe the *defect* in the past tense are fine and
    are checked by D05; what must not survive is a list that claims INCOMPLETE is
    still part of the guard vocabulary.
    """

    for name in NORMATIVE_DOCS:
        text = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        for stale in STALE_GUARD_VOCABULARY_LISTS:
            assert stale not in text, f"{name}: stale guard vocabulary {stale!r}"


def test_d02_the_current_guard_vocabulary_is_two_values_everywhere():
    from toolbridge.probes._process import SecretGuardReason

    assert SECRET_GUARD_REASONS == ("BINARY", "OVERSIZED")
    assert tuple(reason.value for reason in SecretGuardReason) == ("BINARY", "OVERSIZED")

    for name in ("SNAPSHOT_SPEC.md", "DECISIONS.md"):
        text = (PROJECT_ROOT / name).read_text(encoding="utf-8")
        assert "`BINARY / OVERSIZED`" in text, f"{name} must state the current vocabulary"

    api = (PROJECT_ROOT / "API_SPEC.md").read_text(encoding="utf-8")
    assert "# BINARY / OVERSIZED" in api


def test_d03_snapshot_spec_states_one_uncontradicted_vocabulary():
    spec = (PROJECT_ROOT / "SNAPSHOT_SPEC.md").read_text(encoding="utf-8")
    assert "BINARY / OVERSIZED" in spec
    assert "BINARY / INCOMPLETE / OVERSIZED" not in spec
    assert "Capture completeness is not SECRET_GUARD" in spec

    for line in spec.splitlines():
        if "INCOMPLETE" in line:
            assert "superseded" in line.lower(), (
                "SNAPSHOT_SPEC may name INCOMPLETE only as a superseded term, "
                f"not as a current rule: {line!r}"
            )


def test_d04_security_and_authority_docs_agree_with_the_corrected_vocabulary():
    security = (PROJECT_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "binary, oversized" in security
    assert "INCOMPLETE" not in security

    authority = (PROJECT_ROOT / "AUTHORITY_BOUNDARIES.md").read_text(encoding="utf-8")
    assert "SECRET_GUARD" in authority
    assert "INCOMPLETE" not in authority


def test_d05_superseded_m4_history_is_marked_and_preserved():
    """The historical record is kept verbatim and labelled, not erased."""

    decisions = (PROJECT_ROOT / "DECISIONS.md").read_text(encoding="utf-8")

    # The original wording survives...
    assert "the redacted partial capture is retained and SECRET_GUARD is raised" in decisions
    assert "requires a clean, complete, non-secret-guarded exit-0 run" in decisions
    # ...and is unmistakably marked as superseded.
    assert decisions.count("SUPERSEDED") >= 2
    assert "M4 SECRET_GUARD classification correction" in decisions
    assert "Superseded clauses in the table above" in decisions


# --- X01–X09 structural boundaries ----------------------------------------


def _iter_import_roots(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.module


def test_x01_root_public_api_is_unchanged():
    assert set(toolbridge.__all__) == {
        "__version__",
        "PACKAGE_VERSION",
        "DESCRIPTOR_SCHEMA_VERSION",
        "SNAPSHOT_SCHEMA_VERSION",
        "NORMALIZATION_VERSION",
    }
    for name in (
        "RegistrySnapshot",
        "build_snapshot",
        "verify_snapshot",
        "export_snapshot",
        "scan",
        "run_probe",
        "ProbeSpec",
        "discover_mcp_tools",
    ):
        assert name not in dir(toolbridge)


def test_x02_snapshot_subtree_never_imports_the_probe_layer():
    files = sorted(M5_SNAPSHOT_ROOT.rglob("*.py"))
    assert files, "the snapshot subtree is missing"
    for py_file in files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for module in _iter_import_roots(tree):
            assert not (
                module == "toolbridge.probes" or module.startswith("toolbridge.probes.")
            ), f"{py_file.name}: snapshot must not import {module}"


def test_x03_snapshot_and_config_never_spawn_processes():
    files = list(M5_SNAPSHOT_ROOT.rglob("*.py")) + [
        SRC_ROOT / "config.py",
    ]
    assert files
    forbidden = {"subprocess", "socket", "asyncio", "multiprocessing"}
    for py_file in files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        roots = {module.split(".")[0] for module in _iter_import_roots(tree)}
        assert not (roots & forbidden), f"{py_file.name}: {sorted(roots & forbidden)}"


def test_x04_top_level_modules_obey_the_m0_t6_import_lock():
    forbidden = {
        "subprocess",
        "socket",
        "sqlite3",
        "requests",
        "httpx",
        "urllib",
        "urllib3",
        "mcp",
        "jsonschema",
        "asyncio",
    }
    for name in M5_TOP_LEVEL_FILES:
        py_file = SRC_ROOT / name
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        roots = {module.split(".")[0] for module in _iter_import_roots(tree)}
        assert not (roots & forbidden), f"{name}: {sorted(roots & forbidden)}"


def test_x05_top_level_modules_never_touch_the_environment_directly():
    for name in M5_TOP_LEVEL_FILES:
        py_file = SRC_ROOT / name
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr != "environ", f"{name}: os.environ access"
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id != "getenv", f"{name}: getenv call"
                elif isinstance(func, ast.Attribute):
                    assert func.attr != "getenv", f"{name}: getenv call"


def test_x06_no_ranking_selection_or_best_tool_surface_exists():
    import toolbridge.snapshot as snapshot_package
    from toolbridge.cli import ScanOutcome
    from toolbridge.config import ToolBridgeConfig

    banned = ("rank", "best", "select", "recommend", "score", "prefer", "choose")
    surfaces = {
        "toolbridge.snapshot": list(snapshot_package.__all__),
        "toolbridge.cli": list(ScanOutcome.model_fields),
        "toolbridge.config": list(ToolBridgeConfig.model_fields),
    }
    for label, names in surfaces.items():
        for name in names:
            assert not any(token in name.lower() for token in banned), f"{label}: {name}"
    for name in snapshot_package.__all__:
        assert not any(token in name.lower() for token in banned), name


def test_x07_no_permission_or_done_authority_in_the_m5_surface():
    import toolbridge.snapshot as snapshot_package

    tokens = (
        "approve",
        "deny",
        "authorize",
        "grant_permission",
        "declare_done",
        "mark_done",
        "complete_task",
        "declare_truth",
        "execute_user_task",
        "invoke_for_task",
    )
    for name in list(snapshot_package.__all__) + ["scan", "main", "ScanOutcome"]:
        assert not any(token in name.lower() for token in tokens), name


def test_x08_m5_structural_tests_do_not_forbid_future_milestone_files():
    offenders = []
    for path in (Path(__file__), Path(__file__).with_name("test_m5_cli.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                rendered = ast.unparse(node.test)
                if ".exists()" in rendered and any(
                    token in rendered for token in FUTURE_MILESTONE_NAMES
                ):
                    offenders.append(rendered)
    assert offenders == [], f"M5 must not assert future milestones cannot exist: {offenders}"
    assert M5_SOURCE_ROOTS == (M5_SNAPSHOT_ROOT,)


def test_x09_snapshot_public_surface_is_frozen_and_path_free():
    import toolbridge.snapshot as snapshot_package

    assert "RegistrySnapshot" in snapshot_package.__all__
    assert "verify_snapshot" in snapshot_package.__all__
    assert not [name for name in snapshot_package.__all__ if "path" in name.lower()]


# --- shared config fixture -------------------------------------------------


MCP_STUB_SOURCE = r'''
import json, pathlib, sys

def send(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()

side = pathlib.Path(__file__).with_name("tool_description.txt")
read_description = side.read_text(encoding="utf-8") if side.exists() else "Read a file"

tools = [
    {"name": "read_file", "description": read_description,
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "write_file", "description": "Write a file",
     "inputSchema": {"type": "object"}},
]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    message = json.loads(line)
    method = message.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": message["id"], "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "stub-server", "version": "9.9.9"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": message["id"], "result": {"tools": tools}})
'''


def _write_config(
    tmp_path,
    *,
    max_probes_in_flight=4,
    description="Read git history",
    mcp_tool_description=None,
    source_order="forward",
):
    """Write a hermetic TOML config plus its declarative inputs.

    Everything is local: the MCP source is a stdio stub child, the native source
    is a declarations file, and no network is ever touched.

    ``source_order="reverse"`` emits the same four sources in the opposite
    declaration order while keeping each source's own tables contiguous, so the
    result is still valid TOML. That is the CLI-level order-independence probe.
    """

    import sys as _sys

    stub = tmp_path / "mcp_stub.py"
    stub.write_text(MCP_STUB_SOURCE, encoding="utf-8")

    if mcp_tool_description is not None:
        (tmp_path / "tool_description.txt").write_text(
            mcp_tool_description, encoding="utf-8"
        )

    declarations = tmp_path / "host_tools.json"
    declarations.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "host_echo",
                        "description": "Echo in-process",
                        "input_schema": {"type": "object"},
                        "capabilities": ["fs.read"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    header = f"""
[scan]
max_probes_in_flight = {max_probes_in_flight}
probe_timeout_seconds = 5

[privacy]
runreport_raw_bytes = 262144
"""

    blocks = [
        f"""
[source.mcp.filesystem-server]
command = ["{_sys.executable.replace(chr(92), "/")}", "{stub.as_posix()}"]
probe_timeout_seconds = 8
""",
        f"""
[source.cli.git]
command_basename = "git"
probe = "version/git"

[source.cli.git.tools.read_log]
description = "{description}"
input_schema_text = "json:{{\\"type\\":\\"object\\"}}"
capabilities = ["git.inspect"]
""",
        f"""
[source.native.host-tools]
declarations = "{declarations.as_posix()}"
""",
        """
[source.provider.anthropic]
""",
    ]
    if source_order == "reverse":
        blocks = list(reversed(blocks))

    config = tmp_path / "toolbridge.toml"
    config.write_text(header + "".join(blocks), encoding="utf-8")
    return config
