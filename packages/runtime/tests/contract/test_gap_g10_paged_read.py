"""G10-A: real bounded file pages; synthetic mechanism evidence, no provider."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.abi.authority import TaskAuthorityProjection, TaskAuthorityResult
from zonghe_runtime.runtime import native_paths
from zonghe_runtime.runtime.native_model import _wire_preview
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tools import ToolInvocation


def reader(root, **limits):
    return native_paths.NativeReadFileAdapter(workspace_root=root,
        policy=native_paths.NativePathPolicy(root, read_scopes=("source.txt",), write_scopes=(), **limits))


def invoke(adapter, **args):
    return adapter.invoke(ToolInvocation(attempt_id="g10-synthetic", tool_id="read_file",
        args_digest="synthetic", args={"path": "source.txt", **args}))


def page(adapter, **args):
    result = invoke(adapter, mode="page_v1", **args)
    assert not result.failed, result.payload
    data = json.loads(result.payload)
    assert data["schema"] == "native.read_file.page_v1" and data["version"] == 1
    assert len(result.payload) <= 1900
    assert _wire_preview(result.payload, None) == result.payload
    assert result.output_bytes == len(result.payload.encode("utf-8"))
    assert result.output_digest == hashlib.sha256(result.payload.encode("utf-8")).hexdigest()
    assert result.capture_complete is True
    return data


def test_middle_page_reads_the_unique_80k_region_and_hashes_whole_source(tmp_path):
    raw = b"a" * 81920 + b"UNIQUE_MIDDLE_BLOCK\r\n" + b"z" * (16384 - 21)
    (tmp_path / "source.txt").write_bytes(raw)
    data = page(reader(tmp_path), offset=81920, limit_bytes=20)
    assert data["text"] == "UNIQUE_MIDDLE_BLOCK\r"
    assert (data["byte_start"], data["byte_end"], data["next_offset"]) == (81920, 81940, 81940)
    assert data["source_bytes"] == len(raw) and data["source_sha256"] == hashlib.sha256(raw).hexdigest()
    assert data["source_sha256"] != hashlib.sha256(raw[:81940]).hexdigest()
    assert data["eof"] is False and data["integrity"] == "double_read_sha256"
    assert (tmp_path / "source.txt").read_bytes() == raw


def test_opted_in_four_mib_source_is_paged_but_plain_output_stays_bounded(tmp_path):
    size = 4 * 1024 * 1024
    middle = size // 2
    raw = b"x" * middle + b"middle" + b"z" * (middle - 6)
    (tmp_path / "source.txt").write_bytes(raw)
    options = dict(max_file_bytes=size, max_input_bytes=2 * (size + 1), max_output_bytes=1 << 20)
    adapter = reader(tmp_path, **options)
    data = page(adapter, offset=middle, limit_bytes=6)
    assert data["text"] == "middle"
    assert data["source_sha256"] == hashlib.sha256(raw).hexdigest()
    plain = invoke(adapter)
    assert not plain.capture_complete
    assert plain.output_bytes <= 256 * 1024
    assert "middle" not in plain.payload
    with pytest.raises(native_paths.NativePathRefused, match="FINITE_READ_LIMIT_REQUIRED"):
        reader(tmp_path, **(options | {"max_file_bytes": size + 1}))


def test_native_host_file_ceiling_is_optional_and_bounded(tmp_path):
    from test_upg6_native_config import config_value
    from zonghe_runtime.desktop.native_config import NativeConfigError, load_native_backend, parse_native_config_bytes

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config = config_value(workspace, "http://127.0.0.1:9/v1")
    original = parse_native_config_bytes(json.dumps(config).encode())
    assert "native_file_max_bytes" not in original.model_dump()
    for invalid in (True, 0, (4 << 20) + 1):
        with pytest.raises(NativeConfigError):
            parse_native_config_bytes(json.dumps(config | {"native_file_max_bytes": invalid}).encode())
    host = parse_native_config_bytes(json.dumps(config | {"native_file_max_bytes": 4 << 20}).encode())
    backend = load_native_backend(None, tmp_path / "state", config_snapshot=host)
    try:
        assert backend.config.native_file_max_bytes == 4 << 20
    finally:
        backend.close()


def test_pages_concatenate_exact_utf8_bom_crlf_and_advance_actual_bytes(tmp_path):
    raw = ("\ufeff首行\r\n第二行🙂\n" + '\\"\x00\t' * 500 + "尾\r\n").encode("utf-8")
    path = tmp_path / "source.txt"; path.write_bytes(raw)
    adapter = reader(tmp_path); offset = 0; pieces = []; identity = None
    while offset < len(raw):
        data = page(adapter, offset=offset, limit_bytes=2048,
            **({"expected_source_id": identity} if identity else {}))
        identity = identity or data["source_id"]
        assert isinstance(identity, str) and identity == data["source_id"]
        piece = data["text"].encode("utf-8"); pieces.append(piece)
        assert data["byte_end"] == offset + len(piece) and piece
        assert data["line_start"] == raw[:offset].count(b"\n") + 1
        assert data["line_end"] == raw[:data["byte_end"] - 1].count(b"\n") + 1
        assert data["eof"] is (data["byte_end"] == len(raw))
        assert data["next_offset"] == (None if data["eof"] else data["byte_end"])
        offset = data["byte_end"]
    assert b"".join(pieces) == raw and path.read_bytes() == raw
    end = page(adapter, offset=len(raw), limit_bytes=3, expected_source_id=identity)
    assert end["text"] == "" and end["eof"] and end["next_offset"] is None
    assert end["byte_start"] == end["byte_end"] == len(raw) and end["line_end"] is None


def test_utf8_limits_trim_end_and_refuse_interior_offset_or_no_progress(tmp_path):
    (tmp_path / "source.txt").write_bytes("a🙂中".encode())
    adapter = reader(tmp_path)
    data = page(adapter, offset=0, limit_bytes=4)
    assert data["text"] == "a" and data["next_offset"] == 1
    data = page(adapter, offset=1, limit_bytes=4)
    assert data["text"] == "🙂" and data["next_offset"] == 5
    for args, code in ((dict(offset=2, limit_bytes=4), "OFFSET_UTF8_BOUNDARY"),
                       (dict(offset=1, limit_bytes=3), "PAGE_LIMIT_TOO_SMALL")):
        result = invoke(adapter, mode="page_v1", **args)
        assert result.failed and code in result.payload


@pytest.mark.parametrize("raw", [b"ok\xff", b"\xff\xfeA\x00", b"valid-prefix" + b"x" * 5000 + b"\xff"])
def test_invalid_utf8_anywhere_in_source_refuses_instead_of_prefix_success(tmp_path, raw):
    (tmp_path / "source.txt").write_bytes(raw)
    adapter = reader(tmp_path); result = invoke(adapter, mode="page_v1", limit_bytes=2)
    assert result.failed and "INVALID_UTF8" in result.payload
    assert adapter.last_capture is None and adapter.last_file_identity is None


def test_stale_hash_identity_and_replacement_refuse(tmp_path):
    path = tmp_path / "source.txt"; path.write_bytes(b"first content")
    adapter = reader(tmp_path); first = page(adapter, limit_bytes=3)
    assert page(adapter, expected_sha256=first["source_sha256"])["text"] == "first content"
    for expected in (dict(expected_sha256="0" * 64), dict(expected_source_id="native-source-v1:" + "0" * 64)):
        result = invoke(adapter, mode="page_v1", **expected)
        assert result.failed and "SOURCE_" in result.payload
    replacement = tmp_path / "replacement.txt"; replacement.write_bytes(b"first content")
    os.replace(replacement, path)
    result = invoke(adapter, mode="page_v1", expected_source_id=first["source_id"])
    assert result.failed and "SOURCE_ID_MISMATCH" in result.payload


def observe_reads(monkeypatch, callback=None):
    original = native_paths.verified_read; reads = []
    @contextmanager
    def observed(path, check, **options):
        with original(path, check, **options) as source:
            class Stream:
                def __getattr__(self, name): return getattr(source, name)
                def read(self, limit):
                    value = source.read(limit); reads.append((limit, len(value)))
                    if callback is not None: callback(path, len(reads))
                    return value
            yield Stream()
    monkeypatch.setattr(native_paths, "verified_read", observed)
    return reads


def test_snapshot_uses_fixed_bounded_double_reads_and_real_input_accounting(tmp_path, monkeypatch):
    raw = b"a" * 20000; (tmp_path / "source.txt").write_bytes(raw)
    reads = observe_reads(monkeypatch)
    data = page(reader(tmp_path, max_input_bytes=40002), offset=19000, limit_bytes=20)
    assert data["input_bytes"] == sum(actual for _, actual in reads) == 40000
    assert max(requested for requested, _ in reads) <= 8192
    assert sum(requested for requested, _ in reads) <= 40002


def test_same_metadata_content_mutation_during_snapshot_refuses(tmp_path, monkeypatch):
    path = tmp_path / "source.txt"; path.write_bytes(b"first content")
    state = path.stat()
    def mutate(selected, number):
        if number == 1:
            selected.write_bytes(b"other content")
            os.utime(selected, ns=(state.st_atime_ns, state.st_mtime_ns))
    observe_reads(monkeypatch, mutate)
    adapter = reader(tmp_path); result = invoke(adapter, mode="page_v1")
    assert result.failed and adapter.last_capture is None and adapter.last_file_identity is None


def test_path_swap_during_actual_open_is_refused_before_body(tmp_path, monkeypatch):
    path = tmp_path / "source.txt"; path.write_bytes(b"original")
    other = tmp_path / "other.txt"; other.write_bytes(b"SYNTHETIC_UNAPPROVED")
    original = Path.open
    def swapped(selected, *args, **kwargs):
        if selected == path and args and args[0] == "rb":
            return original(other, *args, **kwargs)
        return original(selected, *args, **kwargs)
    monkeypatch.setattr(Path, "open", swapped)
    result = invoke(reader(tmp_path), mode="page_v1")
    assert result.failed and "OPENED_FILE_CHANGED" in result.payload
    assert "SYNTHETIC_UNAPPROVED" not in result.payload


@pytest.mark.parametrize("change", ["replacement", "hardlink"])
def test_changed_path_or_link_count_after_first_capture_refuses(tmp_path, monkeypatch, change):
    path = tmp_path / "source.txt"; path.write_bytes(b"synthetic source")
    def mutate(selected, number):
        if number != 1: return
        if change == "hardlink": os.link(selected, tmp_path / "alias.txt")
        else:
            replacement = tmp_path / "replacement.txt"; replacement.write_bytes(b"synthetic source")
            os.replace(replacement, selected)
    observe_reads(monkeypatch, mutate)
    adapter = reader(tmp_path); result = invoke(adapter, mode="page_v1")
    assert result.failed and adapter.last_capture is None and adapter.last_file_identity is None


def test_source_id_keeps_large_stat_integer_differences_opaque(tmp_path, monkeypatch):
    path = tmp_path / "source.txt"; path.write_bytes(b"same bytes")
    fstat = os.fstat; path_stat = Path.stat; delta = 0
    def changed(state):
        fields = {key: getattr(state, key) for key in dir(state) if key.startswith("st_")}
        fields["st_mtime_ns"] = (1 << 60) + delta
        return SimpleNamespace(**fields)
    def selected_stat(selected, *args, **kwargs):
        state = path_stat(selected, *args, **kwargs)
        return changed(state) if selected == path else state
    monkeypatch.setattr(os, "fstat", lambda fd: changed(fstat(fd)))
    monkeypatch.setattr(Path, "stat", selected_stat)
    adapter = reader(tmp_path); first = page(adapter)
    assert isinstance(first["source_id"], str)
    delta = 1
    second = page(adapter)
    assert first["source_id"] != second["source_id"]
    assert first["source_sha256"] == second["source_sha256"]
    assert not {"device", "fileId", "mtimeNs"} & set(first)


def test_default_file_cap_refuses_page_without_reducing_legacy_prefix(tmp_path):
    (tmp_path / "source.txt").write_bytes(b"x" * (256 * 1024 + 1))
    adapter = reader(tmp_path)
    result = invoke(adapter, mode="page_v1")
    assert result.failed and "FILE_BYTE_LIMIT" in result.payload
    legacy = invoke(adapter)
    assert not legacy.failed and legacy.capture_complete is False and "TRUNCATED" in legacy.payload


def test_junction_page_target_is_refused_before_read(tmp_path):
    if os.name != "nt": pytest.skip("Windows junction contract")
    import subprocess
    root = tmp_path / "workspace"; root.mkdir()
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "source.txt").write_bytes(b"SYNTHETIC_OUTSIDE")
    linked = root / "linked"
    assert subprocess.run(["cmd", "/c", "mklink", "/J", str(linked), str(outside)], capture_output=True).returncode == 0
    policy = native_paths.NativePathPolicy(root, read_scopes=("linked",), write_scopes=())
    adapter = native_paths.NativeReadFileAdapter(workspace_root=root, policy=policy)
    result = invoke(adapter, path="linked/source.txt", mode="page_v1")
    assert result.failed and "REPARSE_PATH" in result.payload and "SYNTHETIC_OUTSIDE" not in result.payload


def test_current_core_scope_is_checked_before_read_and_identity_never_grants_path(tmp_path, monkeypatch):
    (tmp_path / "source.txt").write_bytes(b"allowed")
    def projected(scopes):
        return native_paths.NativePathPolicy.from_projection(tmp_path, TaskAuthorityProjection(
            spec_ref="g10", spec_version=2, authority_revision="1", allowed_paths=scopes,
            must_not_modify=(), criteria=()))
    current = projected(("source.txt",))
    adapter = native_paths.NativeReadFileAdapter(workspace_root=tmp_path, policy=lambda: current)
    identity = page(adapter)["source_id"]
    current = projected(())
    reads = observe_reads(monkeypatch)
    result = invoke(adapter, mode="page_v1", expected_source_id=identity)
    assert result.failed and "READ_SCOPE" in result.payload and not reads
    for policy, code in ((None, "CORE_SCOPE_REQUIRED"),
        (native_paths.NativePathPolicy(tmp_path, read_scopes=("source.txt",), write_scopes=(),
            host_private_paths=("source.txt",)), "PRIVATE_HOST_PATH")):
        adapter.policy = policy
        result = invoke(adapter, mode="page_v1")
        assert result.failed and code in result.payload and not reads


@pytest.mark.parametrize("args", [dict(mode="future"), dict(mode=None), dict(offset=0),
    dict(mode="page_v1", max_lines=2), dict(mode="page_v1", offset=True),
    dict(mode="page_v1", offset=-1), dict(mode="page_v1", offset=4), dict(mode="page_v1", offset="0"),
    dict(mode="page_v1", offset=1.5), dict(mode="page_v1", offset=None),
    dict(mode="page_v1", limit_bytes=False), dict(mode="page_v1", limit_bytes=0),
    dict(mode="page_v1", limit_bytes="4"), dict(mode="page_v1", limit_bytes=None),
    dict(mode="page_v1", limit_bytes=262145), dict(mode="page_v1", surprise=1),
    dict(mode="page_v1", expected_sha256="short"), dict(mode="page_v1", expected_sha256=None),
    dict(mode="page_v1", expected_source_id=123), dict(mode="page_v1", expected_source_id="guess"),
    dict(max_lines=True), dict(max_lines=0)])
def test_invalid_page_or_legacy_combinations_refuse(tmp_path, args):
    (tmp_path / "source.txt").write_bytes(b"abc")
    result = invoke(reader(tmp_path), **args)
    assert result.failed and result.capture_complete is False


@pytest.mark.parametrize("limits,code", [
    (dict(max_file_bytes=3), "FILE_BYTE_LIMIT"),
    (dict(max_input_bytes=9), "INPUT_BYTE_LIMIT"),
    (dict(max_output_bytes=80), "OUTPUT_LIMIT_TOO_SMALL")])
def test_insufficient_real_limits_refuse_no_empty_success(tmp_path, limits, code):
    (tmp_path / "source.txt").write_bytes(b"abcd")
    result = invoke(reader(tmp_path, **limits), mode="page_v1", limit_bytes=2)
    assert result.failed and code in result.payload


def test_escaped_payload_is_complete_under_small_output_budget(tmp_path):
    (tmp_path / "source.txt").write_bytes(('"\\\x00\t\n🙂' * 500).encode())
    adapter = reader(tmp_path, max_output_bytes=620)
    data = page(adapter, limit_bytes=2000)
    result = invoke(adapter, mode="page_v1", limit_bytes=2000)
    assert result.output_bytes <= 620 and 0 < data["byte_end"] < 2000
    assert data["next_offset"] == len(data["text"].encode())


def test_first_character_envelope_can_fit_when_empty_envelope_does_not(tmp_path):
    (tmp_path / "source.txt").write_bytes(b"abc")
    full = invoke(reader(tmp_path), mode="page_v1", limit_bytes=1)
    assert not full.failed
    result = invoke(reader(tmp_path, max_output_bytes=len(full.payload)), mode="page_v1", limit_bytes=3)
    assert not result.failed, result.payload
    assert json.loads(result.payload)["text"] == "a"


def test_even_tiny_budget_refusal_stays_within_actual_output_limit(tmp_path):
    (tmp_path / "source.txt").write_bytes(b"abc")
    result = invoke(reader(tmp_path, max_output_bytes=1), mode="page_v1")
    assert result.failed and not result.capture_complete and result.output_bytes <= 1
    assert len(result.payload.encode()) <= 1


def test_legacy_plain_honors_explicit_lines_without_new_default_limit(tmp_path):
    raw = b"first\r\nsecond\nthird"; (tmp_path / "source.txt").write_bytes(raw)
    adapter = reader(tmp_path)
    assert invoke(adapter).payload == raw.decode()
    assert invoke(adapter, mode="plain").payload == raw.decode()
    result = invoke(adapter, max_lines=1)
    assert result.payload.endswith("first\r\n") and "second" not in result.payload
    assert result.capture_complete is False and "TRUNCATED" in result.payload
    assert adapter.last_capture.data == b"first\r\n" and not adapter.last_capture.capture_complete


def test_legacy_byte_boundary_trims_only_incomplete_final_utf8(tmp_path):
    (tmp_path / "source.txt").write_bytes("a🙂z".encode())
    result = invoke(reader(tmp_path, max_file_bytes=4))
    assert not result.failed and result.capture_complete is False and result.payload.endswith("a")
    (tmp_path / "source.txt").write_bytes(b"a\xffzzz")
    assert invoke(reader(tmp_path, max_file_bytes=4)).failed


@pytest.mark.parametrize("raw,cap", [(b"a\xe2\xfftrailing", 2), (b"a\xff", 1)])
def test_legacy_cannot_hide_invalid_utf8_already_seen_in_sentinel(tmp_path, raw, cap):
    (tmp_path / "source.txt").write_bytes(raw)
    result = invoke(reader(tmp_path, max_file_bytes=cap))
    assert result.failed and "INVALID_UTF8" in result.payload


def test_legacy_trims_valid_incomplete_character_including_sentinel(tmp_path):
    (tmp_path / "source.txt").write_bytes("a€tail".encode())
    result = invoke(reader(tmp_path, max_file_bytes=2))
    assert not result.failed and result.capture_complete is False and result.payload.endswith("a")


def test_empty_source_is_honest_and_no_artifact_capture_is_advertised(tmp_path):
    (tmp_path / "source.txt").write_bytes(b"")
    adapter = reader(tmp_path); data = page(adapter)
    assert data["text"] == "" and data["eof"] and data["next_offset"] is None
    assert data["byte_start"] == data["byte_end"] == data["source_bytes"] == 0
    assert adapter.last_capture is None


def test_actual_model_schema_accepts_page_fields_and_rejects_unknown_or_bool_cursor():
    manifest = build_catalog()
    args = dict(path="source.txt", mode="page_v1", offset=20, limit_bytes=100,
        expected_sha256="0" * 64, expected_source_id="native-source-v1:" + "0" * 64)
    assert manifest.validate("read_file", args).ok
    assert not manifest.validate("read_file", {**args, "offset": True}).ok
    assert not manifest.validate("read_file", {**args, "unknown": 1}).ok
    schema = next(s for s in manifest.model_schema() if s["name"] == "read_file")
    assert set(schema["parameters"]["properties"]) == set(args) | {"max_lines"}


def test_ordinary_native_session_policy_attenuates_page_and_refusals_to_trusted_bound(tmp_path):
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession
    (tmp_path / "source.txt").write_bytes(('"\\\x00\n🙂' * 200).encode())
    projection = TaskAuthorityProjection(spec_ref="g10-session", spec_version=2,
        authority_revision="1", allowed_paths=("source.txt",), must_not_modify=(), criteria=())
    session = RuntimeSession.__new__(RuntimeSession)
    session.workspace = tmp_path; session._opened = True; session._epoch = 1
    session.core = SimpleNamespace(task_authority=lambda **_: TaskAuthorityResult(available=True, projection=projection))
    def bound(output):
        return ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=output, wall_seconds=30)
    session.tool_call_bounds = bound(620)
    assert session._current_native_path_policy().max_output_bytes == 620
    adapter = native_paths.NativeReadFileAdapter(workspace_root=tmp_path, policy=session._current_native_path_policy)
    result = invoke(adapter, mode="page_v1", limit_bytes=2000)
    assert not result.failed and result.output_bytes <= 620
    assert json.loads(result.payload)["next_offset"] > 0
    session.tool_call_bounds = bound(1)
    assert session._current_native_path_policy().max_output_bytes == 1
    result = invoke(adapter, mode="page_v1")
    assert result.failed and not result.capture_complete and result.payload == "E" and result.output_bytes == 1
    projection = TaskAuthorityProjection(spec_ref="g10-session", spec_version=2,
        authority_revision="2", allowed_paths=(), must_not_modify=(), criteria=())
    result = invoke(adapter, mode="page_v1")
    assert result.failed and result.payload == "E" and result.output_bytes == 1
    session.tool_call_bounds = bound(620)
    result = invoke(adapter, mode="page_v1")
    assert result.failed and "READ_SCOPE" in result.payload and result.output_bytes <= 620
    session.tool_call_bounds = bound(100000)
    assert session._current_native_path_policy().max_output_bytes == 65536
    del session.tool_call_bounds
    assert session._current_native_path_policy().max_output_bytes == 65536


@pytest.mark.parametrize("mode", ["plain", "page_v1"])
def test_zero_output_session_budget_refuses_with_zero_output_before_open(tmp_path, monkeypatch, mode):
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession
    (tmp_path / "source.txt").write_bytes(b"must not be opened")
    projection = TaskAuthorityProjection(spec_ref="g10-zero", spec_version=2,
        authority_revision="1", allowed_paths=("source.txt",), must_not_modify=(), criteria=())
    session = RuntimeSession.__new__(RuntimeSession)
    session.workspace = tmp_path; session._opened = True; session._epoch = 1
    session.core = SimpleNamespace(task_authority=lambda **_: TaskAuthorityResult(available=True, projection=projection))
    session.tool_call_bounds = ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=0, wall_seconds=30)
    with pytest.raises(native_paths.NativePathRefused, match="^OUTPUT_BUDGET_ZERO$"):
        session._current_native_path_policy()
    def unexpected_open(*args, **kwargs):
        pytest.fail("zero output budget must refuse before verified open")
    monkeypatch.setattr(native_paths, "verified_read", unexpected_open)
    adapter = native_paths.NativeReadFileAdapter(workspace_root=tmp_path, policy=session._current_native_path_policy)
    result = invoke(adapter, mode=mode)
    assert result.failed and result.capture_complete is False and result.payload == "" and result.output_bytes == 0
    assert result.output_digest == hashlib.sha256(b"").hexdigest()
    assert result.effect_receipt.endswith(":OUTPUT_BUDGET_ZERO")
    assert adapter.last_capture is None and adapter.last_file_identity is None
    assert session.tool_call_bounds.output_bytes == 0


def test_unknown_policy_failure_cannot_be_relabelled_as_zero_budget(tmp_path):
    def unavailable():
        raise native_paths.NativePathRefused("OTHER_POLICY_FAILURE")
    adapter = native_paths.NativeReadFileAdapter(workspace_root=tmp_path, policy=unavailable)
    result = invoke(adapter, mode="page_v1")
    assert result.failed and result.capture_complete is False
    assert "OTHER_POLICY_FAILURE" in result.payload and result.output_bytes > 0
    assert "OUTPUT_BUDGET_ZERO" not in result.effect_receipt
