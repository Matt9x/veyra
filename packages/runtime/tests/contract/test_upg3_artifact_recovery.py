"""Persistent output readback, with actual bytes and explicit loss states."""
from pathlib import Path
import hashlib
import pytest

from zonghe_runtime.runtime.artifacts import ArtifactStore, ReadRefusal


def test_restart_recovers_partial_output_and_missing_records(tmp_path):
    store = ArtifactStore(root=tmp_path)
    pointer = store.store(artifact_id="run:output", stream="stdout", content="你好abc", partial=True, total_bytes=99)
    store.record_missing(artifact_id="run:lost", stream="stderr", reason="CAPTURE_FAILED")
    reopened = ArtifactStore(root=tmp_path)
    value, error = reopened.read(artifact_id="run:output", offset=0, limit=6)
    assert error is None and value.content == "你好" and value.partial
    assert value.next_offset == 6 and value.more
    assert reopened.get("run:output").digest() == pointer.digest
    assert reopened.get("run:output").total_bytes == 99
    value, error = reopened.read(artifact_id="run:lost", offset=0, limit=10)
    assert value is None and error is ReadRefusal.NOT_READABLE


def test_changed_or_missing_saved_body_is_not_readable(tmp_path):
    store = ArtifactStore(root=tmp_path)
    store.store(artifact_id="saved", stream="stdout", content="original")
    body = tmp_path / (hashlib.sha256(b"saved").hexdigest() + ".txt")
    body.write_text("changed", encoding="utf-8")
    reopened = ArtifactStore(root=tmp_path)
    assert reopened.read(artifact_id="saved", limit=20)[1] is ReadRefusal.NOT_READABLE
    body.unlink()
    assert ArtifactStore(root=tmp_path).read(artifact_id="saved", limit=20)[1] is ReadRefusal.NOT_READABLE


def test_disk_and_item_budget_refuses_new_output_without_a_pointer(tmp_path):
    store = ArtifactStore(root=tmp_path, max_artifact_bytes=4, max_disk_bytes=6)
    store.store(artifact_id="one", stream="stdout", content="1234")
    with pytest.raises(ValueError, match="ARTIFACT_DISK_LIMIT"):
        store.store(artifact_id="two", stream="stdout", content="abc")
    with pytest.raises(ValueError, match="ARTIFACT_CAPTURE_LIMIT"):
        store.store(artifact_id="large", stream="stdout", content="12345")
    assert ArtifactStore(root=tmp_path).get("two") is None
    assert ArtifactStore(root=tmp_path).get("large") is None


def test_small_utf8_page_never_reports_the_same_next_cursor_forever():
    store = ArtifactStore()
    store.store(artifact_id="text", stream="stdout", content="你好abc")
    chunk, error = store.read(artifact_id="text", limit=1)
    assert chunk is None and error is ReadRefusal.INVALID_PAGE
    chunk, error = store.read(artifact_id="text", offset=1, limit=6)
    assert chunk is None and error is ReadRefusal.INVALID_PAGE
    chunk, error = store.read(artifact_id="text", limit=4)
    assert error is None and chunk.content == "你" and chunk.next_offset == 3


def test_orphaned_capture_bytes_still_count_against_disk_budget(tmp_path):
    # A body can land before its metadata transaction crashes. No pointer exists,
    # but ignoring the real disk bytes would let repeated crashes grow forever.
    (tmp_path / "orphan.txt").write_bytes(b"1234")
    store = ArtifactStore(root=tmp_path, max_disk_bytes=6)
    with pytest.raises(ValueError, match="ARTIFACT_DISK_LIMIT"):
        store.store(artifact_id="new", stream="stdout", content="abc")


def test_failed_reuse_cannot_overwrite_an_existing_capture(tmp_path):
    store = ArtifactStore(root=tmp_path)
    store.store(artifact_id="original", stream="stdout", content="preserve")
    with pytest.raises(ValueError, match="ARTIFACT_ID_CONFLICT"):
        store.record_missing(artifact_id="original", stream="stdout", reason="NEW_CAPTURE_FAILED")
    reopened = ArtifactStore(root=tmp_path)
    assert reopened.read(artifact_id="original", limit=20)[0].content == "preserve"
