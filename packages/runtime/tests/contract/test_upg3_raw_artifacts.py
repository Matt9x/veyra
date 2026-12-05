"""Raw process streams are retained before any readable pointer is published."""
import hashlib
import json

import pytest


def test_original_bytes_and_distinct_streams_survive_restart(tmp_path):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
    store = TypedRawArtifactStorage(root=tmp_path)
    data = b"line\r\n\x00\xff"
    pointer = store.save(artifact_id="raw:inv:stdout", stream="stdout", data=data, capture_complete=True)
    assert pointer.sha256 == hashlib.sha256(data).hexdigest()
    restored = TypedRawArtifactStorage(root=tmp_path)
    assert restored.read_bytes("raw:inv:stdout") == data
    page = restored.read_page("raw:inv:stdout", limit=3)
    assert page.encoding == "base64" and page.next_offset == 3 and page.more
    assert pointer.stream == "stdout"
    assert store.save(artifact_id="raw:inv:stderr", stream="stderr", data=b"", capture_complete=True).size_bytes == 0


def test_same_pointer_is_immutable_and_retries_are_idempotent(tmp_path):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
    store = TypedRawArtifactStorage(root=tmp_path)
    first = store.save(artifact_id="raw:inv:stdout", stream="stdout", data=b"hello", capture_complete=True)
    assert store.save(artifact_id="raw:inv:stdout", stream="stdout", data=b"hello", capture_complete=True) == first
    for stream, data, complete in [("stderr", b"hello", True), ("stdout", b"other", True), ("stdout", b"hello", False)]:
        with pytest.raises(RawArtifactRefused, match="ARTIFACT_ID_CONFLICT"):
            store.save(artifact_id=first.artifact_id, stream=stream, data=data, capture_complete=complete)


def test_partial_capture_has_no_claim_of_full_stream(tmp_path):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
    store = TypedRawArtifactStorage(root=tmp_path)
    pointer = store.save(artifact_id="partial", stream="stdout", data=b"known prefix", capture_complete=False)
    assert not pointer.capture_complete
    page = store.read_page("partial", limit=65536)
    assert page.partial and page.total_bytes is None and page.captured_bytes == 12


def test_quota_and_failed_metadata_write_do_not_publish_a_pointer(tmp_path, monkeypatch):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
    store = TypedRawArtifactStorage(root=tmp_path, max_artifact_bytes=8, max_disk_bytes=8)
    with pytest.raises(RawArtifactRefused, match="ARTIFACT_SIZE_LIMIT"):
        store.save(artifact_id="too-big", stream="stdout", data=b"123456789", capture_complete=True)
    original = store._atomic_write
    def fail_meta(path, data):
        if path.name.endswith(".raw.meta.json"):
            raise OSError("synthetic write failure")
        return original(path, data)
    monkeypatch.setattr(store, "_atomic_write", fail_meta)
    assert store.save(artifact_id="write-failure", stream="stdout", data=b"12345678", capture_complete=True) is None
    assert not list(tmp_path.glob("*.raw.meta.json"))
    # The orphan capture still occupies the quota; failure is not free storage.
    with pytest.raises(RawArtifactRefused, match="ARTIFACT_DISK_LIMIT"):
        store.save(artifact_id="next", stream="stdout", data=b"x", capture_complete=True)


def test_changed_or_missing_body_refuses_readback(tmp_path):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
    store = TypedRawArtifactStorage(root=tmp_path)
    pointer = store.save(artifact_id="saved", stream="stderr", data=b"raw", capture_complete=True)
    path = tmp_path / (hashlib.sha256(pointer.artifact_id.encode()).hexdigest() + ".bin")
    path.write_bytes(b"bad")
    with pytest.raises(RawArtifactRefused, match="NOT_READABLE"):
        store.read_bytes(pointer.artifact_id)


def test_metadata_schema_is_exact_and_text_store_is_separate(tmp_path):
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage, RawArtifactRefused
    from zonghe_runtime.runtime.artifacts import ArtifactStore
    root = tmp_path / "artifacts"
    ArtifactStore(root=root).store(artifact_id="text", stream="combined", content="text")
    raw = TypedRawArtifactStorage(root=root / "raw")
    raw.save(artifact_id="bytes", stream="stdout", data=b"bytes", capture_complete=True)
    assert ArtifactStore(root=root).get("text").content == "text"
    meta_path = next((root / "raw").glob("*.raw.meta.json"))
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["verdict"] = "PASS"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(RawArtifactRefused, match="ARTIFACT_METADATA_INVALID"):
        raw.read_bytes("bytes")
