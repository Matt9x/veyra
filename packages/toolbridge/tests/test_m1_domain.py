"""TB-M1 domain contract tests.

These tests deliberately exercise only the pure descriptor/provenance domain.
Normalization, registry, probes, snapshots, and authority-bearing behavior are
not part of M1.
"""

import hashlib
import json
import unicodedata

import pytest
from pydantic import ValidationError


def _api():
    """Load the not-yet-present M1 API as a testable RED failure."""

    try:
        from toolbridge.domain import (
            Availability,
            AvailabilityReason,
            AvailabilityStatus,
            BindingOrigin,
            CapabilityBinding,
            EffectClass,
            ErrorCode,
            NormalizationStatus,
            ProbeResult,
            Provenance,
            RawFormat,
            SchemaBlock,
            SourceType,
            ToolDescriptor,
            ToolSource,
        )
        from toolbridge.domain.provenance import (
            MAX_RAW_EVIDENCE_BYTES,
            build_raw_evidence,
            canonicalize_raw_payload,
        )
        from toolbridge.domain.toolid import (
            build_tool_id,
            encode_identity_component,
        )
    except (ImportError, ModuleNotFoundError) as exc:
        pytest.fail(f"TB-M1 domain API is missing: {exc}")

    return locals()


def _descriptor(api, *, description="Read files", tool_id=None, **overrides):
    source = api["ToolSource"](
        source_type="CLI",
        source_id="Local/Tools",
        config_label="local",
        declared_command_basename="git",
    )
    canonical_name = overrides.pop("canonical_name", "read/文件")
    expected_id = api["build_tool_id"](
        source.source_type, source.source_id, canonical_name
    )
    return api["ToolDescriptor"](
        tool_id=tool_id or expected_id,
        canonical_name=canonical_name,
        source=source,
        description=description,
        **overrides,
    )


def _assert_no_lists(value):
    if isinstance(value, list):
        raise AssertionError(f"mutable list found at {value!r}")
    if isinstance(value, dict):
        for item in value.values():
            _assert_no_lists(item)
    elif isinstance(value, tuple):
        for item in value:
            _assert_no_lists(item)


def test_i01_identity_is_stable_when_metadata_changes():
    api = _api()
    first = _descriptor(api, description="one")
    second = _descriptor(
        api,
        description="two",
        input_schema=api["SchemaBlock"](
            normalization_status="NORMALIZED",
            normalized={"type": "object"},
            raw_digest="sha256:" + "1" * 64,
            raw_size=18,
            raw_format="json",
        ),
        provenance=api["Provenance"](
            source_type="cli",
            source_id="Local/Tools",
            normalization_version="v0.1",
            source_version="2.0",
        ),
    )

    assert first.tool_id == second.tool_id
    assert first.tool_id.startswith("tb:cli:")


def test_tool_id_uses_exact_byte_percent_encoding():
    api = _api()
    encode = api["encode_identity_component"]

    assert encode("abc-_.012") == "abc-_.012"
    assert encode("A Z/%:~") == "%41%20%5A%2F%25%3A%7E"
    assert encode("é") == "%C3%A9"
    assert encode("e\u0301") == "e%CC%81"
    assert encode("é") != encode(unicodedata.normalize("NFD", "é"))

    tool_id = api["build_tool_id"]("MCP", "Server/ABC", "Read/é")
    assert tool_id == "tb:mcp:%53erver%2F%41%42%43:%52ead%2F%C3%A9"


def test_empty_identity_components_fail_with_name_invalid():
    api = _api()
    error_type = api["ErrorCode"]
    for source_id, canonical_name in (("", "read"), ("server", "")):
        with pytest.raises(ValueError) as exc_info:
            api["build_tool_id"]("cli", source_id, canonical_name)
        assert getattr(exc_info.value, "code", None) == error_type.NAME_INVALID


def test_domain_models_are_deeply_immutable_and_forbid_extra_fields():
    api = _api()
    schema = api["SchemaBlock"](
        normalization_status="LOSSY",
        normalized={
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        unsupported_keywords=["zeta", "alpha"],
        raw_digest="sha256:" + "2" * 64,
        raw_size=80,
        raw_truncated=False,
        raw_format="json",
    )
    descriptor = _descriptor(
        api,
        input_schema=schema,
        capabilities=[
            api["CapabilityBinding"](
                capability="fs.read",
                binding_origin="ADAPTER_DEFAULT",
                evidence="adapter:cli",
            )
        ],
    )

    assert isinstance(descriptor.capabilities, tuple)
    assert isinstance(descriptor.input_schema.unsupported_keywords, tuple)
    assert descriptor.input_schema.unsupported_keywords == ("alpha", "zeta")
    _assert_no_lists(descriptor.model_dump(mode="python"))

    with pytest.raises((TypeError, ValidationError)):
        descriptor.description = "changed"
    with pytest.raises((TypeError, ValidationError)):
        descriptor.capabilities += ()
    with pytest.raises(TypeError):
        descriptor.input_schema.normalized["properties"]["path"]["type"] = "integer"
    with pytest.raises(TypeError):
        descriptor.input_schema.normalized["required"] += ("extra",)

    with pytest.raises(ValidationError):
        api["ToolSource"](source_type="cli", source_id="x", unexpected=True)


def test_tool_id_mismatch_is_rejected():
    api = _api()
    with pytest.raises(ValidationError, match="TOOL_ID_MISMATCH"):
        _descriptor(api, tool_id="tb:cli:wrong:read")


def test_description_bound_is_exactly_8192_characters():
    api = _api()
    _descriptor(api, description="x" * 8192)
    with pytest.raises(ValidationError):
        _descriptor(api, description="x" * 8193)


def test_raw_json_digest_canonicalizes_map_order_and_whitespace():
    api = _api()
    canonical_a = api["canonicalize_raw_payload"](
        b'{ "b": 2, "a": [1, true] }', api["RawFormat"].JSON
    )
    canonical_b = api["canonicalize_raw_payload"](
        '{"a":[1,true],"b":2}', "json"
    )
    assert canonical_a == canonical_b == b'{"a":[1,true],"b":2}'

    evidence = api["build_raw_evidence"](
        b'{ "b": 2, "a": [1, true] }', "json"
    )
    assert evidence.raw_format == api["RawFormat"].JSON
    assert evidence.raw_size == len(canonical_a)
    assert evidence.raw_truncated is False
    assert evidence.raw_digest == "sha256:" + hashlib.sha256(canonical_a).hexdigest()


def test_raw_text_digest_normalizes_newlines_and_final_whitespace():
    api = _api()
    canonical = api["canonicalize_raw_payload"]("a\r\nb\rc  \r\n\t", "text")
    assert canonical == b"a\nb\nc"
    evidence = api["build_raw_evidence"]("a\r\nb\rc  \r\n\t", "text")
    assert evidence.raw_size == 5
    assert evidence.raw_digest == "sha256:" + hashlib.sha256(canonical).hexdigest()


def test_raw_binary_digest_is_verbatim_and_oversize_is_deterministically_truncated():
    api = _api()
    raw = b"\x00\xff" * (api["MAX_RAW_EVIDENCE_BYTES"] // 2 + 1)
    evidence = api["build_raw_evidence"](raw, "binary")
    prefix = raw[: api["MAX_RAW_EVIDENCE_BYTES"]]

    assert evidence.raw_format == api["RawFormat"].BINARY
    assert evidence.raw_truncated is True
    assert evidence.raw_size == api["MAX_RAW_EVIDENCE_BYTES"]
    assert evidence.raw_digest == "sha256:" + hashlib.sha256(prefix).hexdigest()


def test_schema_raw_digest_is_separate_from_normalized_view():
    api = _api()
    block = api["SchemaBlock"](
        normalization_status=api["NormalizationStatus"].NORMALIZED,
        normalized={"type": "string"},
        raw_digest="sha256:" + "3" * 64,
        raw_size=17,
        raw_format=api["RawFormat"].JSON,
    )
    assert block.normalized == {"type": "string"}
    assert block.raw_digest == "sha256:" + "3" * 64
    assert block.raw_size == 17


def test_availability_and_probe_result_are_snapshot_safe_data_shapes():
    api = _api()
    availability = api["Availability"]()
    assert availability.availability_status == api["AvailabilityStatus"].UNKNOWN
    assert availability.reason == api["AvailabilityReason"].NOT_PROBED

    probe = api["ProbeResult"](
        probe_id="version/python",
        availability_status="UNAVAILABLE",
        reason="PROBE_TIMEOUT",
        exit_code=None,
        stdout_truncated=False,
        stderr_truncated=True,
        redacted=False,
    )
    assert probe.exit_code is None
    assert "observed_at" not in probe.model_dump()
    assert "command" not in probe.model_dump()


def test_descriptor_canonical_json_round_trips_byte_identically():
    api = _api()
    descriptor = _descriptor(
        api,
        display_name="读取文件",
        description="Read files",
        input_schema=api["SchemaBlock"](
            normalization_status="LOSSY",
            normalized={"type": "object", "required": ["path"]},
            unsupported_keywords=["x-z", "anyOf"],
            raw_digest="sha256:" + "4" * 64,
            raw_size=1024,
            raw_truncated=False,
            raw_format="json",
        ),
        capabilities=[
            api["CapabilityBinding"](
                capability="fs.write",
                binding_origin="OPERATOR_MAP",
                evidence="operator:map",
            ),
            api["CapabilityBinding"](
                capability="fs.read",
                binding_origin="ADAPTER_DEFAULT",
                evidence="adapter:cli",
            ),
        ],
        availability=api["Availability"](
            availability_status="DEGRADED",
            reason="PROBE_PARTIAL",
        ),
        effect_class_hint="COMMAND",
        determinism_hint=True,
        network_requirement="NONE",
        filesystem_scope_hint="configured",
        provenance=api["Provenance"](
            source_type="cli",
            source_id="Local/Tools",
            normalization_version="v0.1",
            raw_digest="sha256:" + "5" * 64,
            raw_size=100,
            raw_format="json",
        ),
    )

    first = descriptor.to_canonical_json()
    restored = api["ToolDescriptor"].from_canonical_json(first)

    assert isinstance(first, bytes)
    assert json.loads(first) == json.loads(restored.to_canonical_json())
    assert restored == descriptor
    assert restored.to_canonical_json() == first
