"""RA04 bounded read stability; injected races are not Core qualification."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime import native_paths
from zonghe_runtime.runtime.tools import ToolInvocation


def reader(root, **limits):
    policy = native_paths.NativePathPolicy(root, read_scopes=("hello.py",), write_scopes=(), **limits)
    return native_paths.NativeReadFileAdapter(workspace_root=root, policy=policy)


def invoke(adapter):
    return adapter.invoke(ToolInvocation(attempt_id="ra04-stable-read", tool_id="read_file",
        args_digest="synthetic-control", args={"path": "hello.py"}))


def observe_reads(monkeypatch, callback=None):
    original = native_paths.verified_read
    reads = []

    @contextmanager
    def observed(path, check, **options):
        with original(path, check, **options) as source:
            class Stream:
                def __getattr__(self, name):
                    return getattr(source, name)

                def read(self, limit):
                    value = source.read(limit)
                    reads.append((limit, len(value)))
                    if callback is not None:
                        replacement = callback(path, len(reads), value)
                        if replacement is not None:
                            value = replacement
                    return value
            yield Stream()

    monkeypatch.setattr(native_paths, "verified_read", observed)
    return reads


def assert_refused(adapter, outcome):
    assert outcome.failed and outcome.capture_complete is False
    assert adapter.last_capture is None
    assert adapter.last_file_identity is None


def test_complete_capture_rereads_real_bytes_with_same_identity(tmp_path, monkeypatch):
    raw = "print('完整正文')\n".encode("utf-8")
    path = tmp_path / "hello.py"
    path.write_bytes(raw)
    reads = observe_reads(monkeypatch)
    adapter = reader(tmp_path)
    outcome = invoke(adapter)
    state = path.stat()
    assert not outcome.failed and outcome.capture_complete is True
    assert adapter.last_capture.data == raw
    assert outcome.output_digest == hashlib.sha256(raw).hexdigest()
    assert adapter.last_file_identity == dict(device=str(state.st_dev), fileId=str(state.st_ino),
        size=len(raw), mtimeNs=state.st_mtime_ns)
    assert len(reads) == 2 and [count for _, count in reads] == [len(raw), len(raw)]


def test_injected_same_metadata_byte_change_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "hello.py"
    path.write_bytes(b"first body\n")
    state = path.stat()

    def mutate(selected, number, value):
        if number == 1:
            selected.write_bytes(b"other body\n")
            os.utime(selected, ns=(state.st_atime_ns, state.st_mtime_ns))

    observe_reads(monkeypatch, mutate)
    adapter = reader(tmp_path)
    assert_refused(adapter, invoke(adapter))


@pytest.mark.parametrize("field", ["st_ino", "st_dev", "st_size", "st_mtime_ns"])
def test_injected_final_path_metadata_conflict_is_refused(tmp_path, monkeypatch, field):
    path = tmp_path / "hello.py"
    path.write_bytes(b"complete body\n")
    seen = observe_reads(monkeypatch)
    original = Path.stat

    def changed(selected, *args, **kwargs):
        actual = original(selected, *args, **kwargs)
        if selected == path and seen:
            values = {name: getattr(actual, name) for name in dir(actual) if name.startswith("st_")}
            values[field] += 1
            return SimpleNamespace(**values)
        return actual

    monkeypatch.setattr(Path, "stat", changed)
    adapter = reader(tmp_path)
    assert_refused(adapter, invoke(adapter))


def test_injected_short_read_cannot_claim_complete_size(tmp_path, monkeypatch):
    (tmp_path / "hello.py").write_bytes(b"complete body\n")
    observe_reads(monkeypatch, lambda selected, number, value: value[:-1])
    adapter = reader(tmp_path)
    assert_refused(adapter, invoke(adapter))


def test_injected_path_deleted_after_read_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "hello.py"
    path.write_bytes(b"complete body\n")
    seen = observe_reads(monkeypatch)
    original = Path.stat

    def disappeared(selected, *args, **kwargs):
        if selected == path and seen:
            raise FileNotFoundError("injected pathname disappearance")
        return original(selected, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", disappeared)
    adapter = reader(tmp_path)
    assert_refused(adapter, invoke(adapter))


def test_double_capture_respects_original_total_input_limit(tmp_path, monkeypatch):
    (tmp_path / "hello.py").write_bytes(b"abcdefgh")
    reads = observe_reads(monkeypatch)
    adapter = reader(tmp_path, max_input_bytes=20)
    outcome = invoke(adapter)
    assert outcome.capture_complete and not outcome.failed
    assert len(reads) == 2
    assert sum(limit for limit, _ in reads) <= 20


def test_insufficient_double_read_budget_remains_incomplete(tmp_path, monkeypatch):
    (tmp_path / "hello.py").write_bytes(b"abcdefgh")
    reads = observe_reads(monkeypatch)
    adapter = reader(tmp_path, max_input_bytes=10)
    outcome = invoke(adapter)
    assert outcome.capture_complete is False
    assert sum(limit for limit, _ in reads) <= 10


def test_hardlink_introduced_during_capture_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "hello.py"
    path.write_bytes(b"complete body\n")

    def link(selected, number, value):
        if number == 1:
            os.link(selected, tmp_path / "alias.py")

    observe_reads(monkeypatch, link)
    adapter = reader(tmp_path)
    outcome = invoke(adapter)
    assert_refused(adapter, outcome)
    assert "HARDLINK_PATH" in outcome.payload


def test_tiny_input_budget_does_not_read_more_than_it_can_verify(tmp_path, monkeypatch):
    (tmp_path / "hello.py").write_bytes(b"a")
    reads = observe_reads(monkeypatch)
    adapter = reader(tmp_path, max_input_bytes=1)
    outcome = invoke(adapter)
    assert outcome.capture_complete is False
    assert sum(limit for limit, _ in reads) <= 1
