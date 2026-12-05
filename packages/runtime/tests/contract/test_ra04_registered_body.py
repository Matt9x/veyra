"""RA04-A store-byte controls; current review admission remains the caller's job."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from zonghe_runtime.runtime.artifacts import ArtifactStore


@pytest.fixture
def registered(tmp_path):
    root = tmp_path / "artifacts"
    store = ArtifactStore(root=root)
    body = "完整注册正文\nhello.py remains a separate object\n".encode("utf-8")
    identifier = "artifact:ra04:response:synthetic"
    store.store(artifact_id=identifier, stream="combined", content=body.decode("utf-8"))
    options = dict(expected_sha256=hashlib.sha256(body).hexdigest(),
                   expected_size_bytes=len(body), expected_stream="combined")
    stem = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    return store, identifier, body, options, root / (stem + ".txt"), root / (stem + ".meta.json")


def read(value):
    store, identifier, _, options, *_ = value
    return store.read_registered_bytes(identifier, **options)


def test_reads_original_persisted_bytes_instead_of_memory_catalogue(registered):
    store, identifier, body, *_ = registered
    store.get(identifier).content = "altered memory cache"
    assert read(registered) == body


def test_reopened_store_reads_original_registered_bytes(registered):
    store, identifier, body, options, body_path, _ = registered
    reopened = ArtifactStore(root=body_path.parent)
    assert reopened.read_registered_bytes(identifier, **options) == body


def test_empty_and_exact_65536_byte_bodies_are_complete(tmp_path):
    store = ArtifactStore(root=tmp_path / "artifacts")
    for size in (0, 65536):
        body = b"a" * size
        identifier = "artifact:" + str(size)
        store.store(artifact_id=identifier, stream="readtext", content=body.decode())
        assert store.read_registered_bytes(identifier, expected_sha256=hashlib.sha256(body).hexdigest(),
            expected_size_bytes=size, expected_stream="readtext") == body


@pytest.mark.parametrize("missing", [4, 5])
def test_missing_persisted_body_or_metadata_refuses_even_with_cache(registered, missing):
    registered[missing].unlink()
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


def test_changed_disk_body_refuses_even_with_original_cache(registered):
    registered[4].write_bytes(b"x" * len(registered[2]))
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


@pytest.mark.parametrize("key,value", [
    ("version", True), ("version", 2), ("artifact_id", "foreign-artifact"),
    ("stream", "readtext"), ("sha256", "0" * 64), ("size_bytes", 1),
    ("size_bytes", True), ("total_bytes", 999), ("total_bytes", False),
    ("partial", True), ("partial", 0), ("readable", False), ("readable", 1),
    ("missing_reason", "missing"), ("retention", "foreign"), ("extra", "field"),
])
def test_strict_persisted_metadata_refuses_mismatch(registered, key, value):
    path = registered[5]
    metadata = json.loads(path.read_bytes())
    metadata[key] = value
    path.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


def test_duplicate_metadata_keys_refuse(registered):
    path = registered[5]
    text = path.read_text(encoding="utf-8")
    path.write_text('{"version":1,' + text[1:], encoding="utf-8")
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


@pytest.mark.parametrize("changes", [
    {"expected_size_bytes": True}, {"expected_size_bytes": -1},
    {"expected_size_bytes": 65537}, {"expected_sha256": "0" * 64},
    {"expected_sha256": "A" * 64}, {"expected_stream": "readtext"},
    {"max_bytes": True}, {"max_bytes": 0}, {"max_bytes": 65537}, {"max_bytes": 1},
])
def test_invalid_or_conflicting_expected_facts_refuse(registered, changes):
    options = dict(registered[3], **changes)
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        registered[0].read_registered_bytes(registered[1], **options)


@pytest.mark.parametrize("body", [b"a\x00b", b"\xff\xfe\xfd"])
def test_binary_or_non_utf8_refuses_even_with_matching_sha(registered, body):
    registered[4].write_bytes(body)
    metadata = json.loads(registered[5].read_bytes())
    metadata.update(size_bytes=len(body), total_bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
    registered[5].write_text(json.dumps(metadata), encoding="utf-8")
    options = dict(registered[3], expected_sha256=metadata["sha256"], expected_size_bytes=len(body))
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        registered[0].read_registered_bytes(registered[1], **options)


@pytest.mark.parametrize("index", [4, 5])
def test_hardlinked_body_or_metadata_refuses(registered, index):
    path = registered[index]
    os.link(path, path.parent / "synthetic-second-link")
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


def test_root_physical_replacement_refuses_identical_bytes(registered):
    root = registered[4].parent
    old = root.with_name("old-artifacts")
    root.rename(old)
    root.mkdir()
    for path in old.iterdir():
        (root / path.name).write_bytes(path.read_bytes())
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)


def test_reparse_store_alias_refuses(registered, tmp_path):
    root = registered[4].parent
    alias = tmp_path / "junction-artifacts"
    if os.name == "nt":
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(root)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False,
                                encoding="utf-8", errors="replace")
        assert result.returncode == 0, "Synthetic junction setup failed"
    else:
        alias.symlink_to(root, target_is_directory=True)
    store = ArtifactStore(root=alias)
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_REPARSE_PATH"):
        store.read_registered_bytes(registered[1], **registered[3])


def test_metadata_changes_between_captures_refuse(registered, monkeypatch):
    original_open = Path.open
    target, metadata = registered[4:]
    touched = []

    def open_with_race(path, *args, **kwargs):
        if path == target and args and args[0] == "rb":
            state = metadata.stat()
            os.utime(metadata, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
            touched.append(True)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_with_race)
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_UNSTABLE"):
        read(registered)
    assert touched


def test_in_memory_only_store_is_not_persisted_provenance():
    store = ArtifactStore()
    store.store(artifact_id="artifact:memory", stream="combined", content="hello")
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        store.read_registered_bytes("artifact:memory", expected_sha256=hashlib.sha256(b"hello").hexdigest(),
            expected_size_bytes=5, expected_stream="combined")


def test_read_race_changes_metadata_and_refuses(registered, monkeypatch):
    original_open = Path.open
    target = registered[4]
    touched = []

    class MutatingRead:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def __enter__(self):
            self.wrapped.__enter__()
            return self

        def __exit__(self, *args):
            return self.wrapped.__exit__(*args)

        def fileno(self):
            return self.wrapped.fileno()

        def read(self, count):
            body = self.wrapped.read(count)
            state = target.stat()
            os.utime(target, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
            touched.append(True)
            return body

    def open_with_race(path, *args, **kwargs):
        stream = original_open(path, *args, **kwargs)
        return MutatingRead(stream) if path == target and args and args[0] == "rb" else stream

    monkeypatch.setattr(Path, "open", open_with_race)
    with pytest.raises(ValueError, match="REGISTERED_ARTIFACT_"):
        read(registered)
    assert touched
