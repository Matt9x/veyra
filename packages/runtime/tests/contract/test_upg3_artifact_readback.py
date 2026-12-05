"""UPG3 — artifact readback: a pointer exists only when the artifact is readable.

Plan §9 UPG3 bullet 5 and the §5.1 rule:

    "支持完整/部分输出 artifacts 和有权限的分页回读"
    "输出 artifacts 必须先形成可读取记录，再发布成功指针；保存失败时返回明确缺失状态和有界预览，
     不回退为无限 inline 内容。"
    exit: "全文保存失败时不产假指针"

The load-bearing test is the failure path: when the write fails, the caller must get NO pointer.
A pointer to something nobody can read turns "we lost the output" into "the output is fine",
and only the first is actionable.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.artifacts import ArtifactStore, ReadRefusal


class TestNoPointerIsPublishedWhenTheWriteFails(unittest.TestCase):
    """The exit condition, stated as an observable property."""

    def test_a_failed_write_yields_no_pointer(self):
        def write(artifact_id, content):
            raise OSError("disk full")

        store = ArtifactStore(write=write)
        try:
            pointer = store.store(artifact_id="a", stream="stdout", content="hello")
        except OSError:
            pointer = None
        self.assertIsNone(pointer, "a pointer was published for an artifact nobody can read")
        self.assertIsNone(store.get("a"), "a failed write must not leave a registered artifact")

    def test_a_successful_write_publishes_a_pointer_that_reads_back(self):
        store = ArtifactStore()
        pointer = store.store(artifact_id="a", stream="stdout", content="hello world")
        self.assertIsNotNone(pointer)
        chunk, err = store.read(artifact_id="a", offset=0, limit=64)
        self.assertIsNone(err)
        self.assertEqual(chunk.content, "hello world")

    def test_the_pointer_digest_matches_the_stored_content(self):
        store = ArtifactStore()
        pointer = store.store(artifact_id="a", stream="stdout", content="payload")
        self.assertEqual(pointer.digest, store.get("a").digest())


class TestMissingOutputIsRecordedNotSilent(unittest.TestCase):
    """A caller must distinguish "we tried and failed" from "nobody asked"."""

    def test_a_missing_record_is_readable_as_missing(self):
        store = ArtifactStore()
        artifact = store.record_missing(artifact_id="lost", stream="stderr", reason="disk full")
        self.assertFalse(artifact.readable)
        self.assertEqual(artifact.missing_reason, "disk full")
        _chunk, err = store.read(artifact_id="lost", offset=0, limit=64)
        self.assertEqual(err, ReadRefusal.NOT_READABLE)

    def test_an_unknown_artifact_is_a_different_refusal_from_an_unreadable_one(self):
        store = ArtifactStore()
        store.record_missing(artifact_id="lost", stream="stdout", reason="disk full")
        self.assertEqual(store.read(artifact_id="lost", offset=0, limit=8)[1], ReadRefusal.NOT_READABLE)
        self.assertEqual(store.read(artifact_id="never", offset=0, limit=8)[1], ReadRefusal.UNKNOWN_ARTIFACT)


class TestPagesAreBoundedAndPermissionChecked(unittest.TestCase):
    def setUp(self):
        self.store = ArtifactStore()
        self.store.store(artifact_id="a", stream="stdout", content="0123456789" * 5)

    def test_a_page_is_bounded_by_its_limit(self):
        chunk, err = self.store.read(artifact_id="a", offset=0, limit=10)
        self.assertIsNone(err)
        self.assertEqual(len(chunk.content), 10)
        self.assertTrue(chunk.more)
        self.assertEqual(chunk.next_offset, 10)

    def test_paging_to_the_end_reports_no_more(self):
        chunk, _err = self.store.read(artifact_id="a", offset=0, limit=10_000)
        self.assertFalse(chunk.more)
        self.assertEqual(chunk.content, "0123456789" * 5)

    def test_an_unbounded_read_is_refused(self):
        """A zero/negative limit is how "return everything" reintroduces unbounded inline content."""
        _chunk, err = self.store.read(artifact_id="a", offset=0, limit=0)
        self.assertEqual(err, ReadRefusal.INVALID_PAGE)

    def test_an_offset_past_the_end_is_refused(self):
        _chunk, err = self.store.read(artifact_id="a", offset=10_000, limit=10)
        self.assertEqual(err, ReadRefusal.RANGE_BEYOND_END)

    def test_a_path_outside_the_authorised_set_is_refused(self):
        """Path authority applies to the READ, not only to the write that produced it."""
        _chunk, err = self.store.read(
            artifact_id="a", offset=0, limit=10,
            authorised_paths=("src/allowed.py",), requested_path="src/secret.py",
        )
        self.assertEqual(err, ReadRefusal.UNAUTHORISED)

    def test_a_path_inside_the_authorised_set_is_served(self):
        chunk, err = self.store.read(
            artifact_id="a", offset=0, limit=10,
            authorised_paths=("src/allowed.py",), requested_path="src/allowed.py",
        )
        self.assertIsNone(err)
        self.assertEqual(len(chunk.content), 10)


class TestPartialCaptureIsVisibleAtTheArtifactLayer(unittest.TestCase):
    """If the artifact said "complete" while the matcher refused the clipped stream, they
    would disagree -- and the disagreement would surface as a mystery, not as a bug."""

    def test_a_partial_artifact_reports_itself_partial(self):
        store = ArtifactStore()
        pointer = store.store(artifact_id="p", stream="stdout", content="prefix", partial=True, total_bytes=99_999)
        self.assertTrue(pointer.partial)
        chunk, _err = store.read(artifact_id="p", offset=0, limit=64)
        self.assertTrue(chunk.partial, "a page of a partial artifact must say so")

    def test_a_complete_artifact_does_not_claim_partiality(self):
        store = ArtifactStore()
        pointer = store.store(artifact_id="c", stream="stdout", content="all of it")
        self.assertFalse(pointer.partial)


class TestLargeOutputDoesNotFallBackToInline(unittest.TestCase):
    def test_large_content_is_not_returned_inline(self):
        store = ArtifactStore(max_inline_bytes=10)
        inline, pointer = store.inline_or_pointer(artifact_id="big", content="x" * 100, stream="stdout")
        self.assertEqual(inline, "", "large output must not be inlined")
        self.assertIsNotNone(pointer)

    def test_small_content_may_be_inlined_and_is_still_stored(self):
        store = ArtifactStore(max_inline_bytes=100)
        inline, pointer = store.inline_or_pointer(artifact_id="small", content="ok", stream="stdout")
        self.assertEqual(inline, "ok")
        self.assertIsNotNone(pointer, "even small output keeps a readable record")


if __name__ == "__main__":
    unittest.main()
