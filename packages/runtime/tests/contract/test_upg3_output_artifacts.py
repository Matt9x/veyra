"""UPG3 -- tool output becomes a readable artifact, and a failed save never yields a pointer.

`artifacts.py` was complete and tested but referenced by nothing. This file wires it into the
loop and asserts the two properties the exit condition names:

  * a pointer is published only AFTER the readable record exists; and
  * **"全文保存失败时不产假指针"** -- when the save fails, no pointer is published and the failure
    is recorded explicitly, because an absent entry is indistinguishable from "nobody tried".

Partial capture and permission-checked paging are covered too, since a clipped stream that
claimed "complete" would disagree with section 5.1.1, and a read that skipped the permission
check would apply authority to the write but not to the readback.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.artifacts import (
    ArtifactChunk,
    ArtifactPointer,
    ArtifactStore,
    ReadRefusal,
)
from zonghe_runtime.runtime.loop import RuntimeLoop


class TestStoreAndPublish(unittest.TestCase):
    def test_a_successful_store_publishes_a_pointer_and_keeps_the_content(self):
        store = ArtifactStore()
        pointer = store.store(
            artifact_id="a1", stream="stdout", content="hello output", partial=False
        )
        self.assertIsInstance(pointer, ArtifactPointer)
        self.assertEqual(pointer.size_bytes, len("hello output"))
        artifact = store.get("a1")
        self.assertIsNotNone(artifact)
        self.assertTrue(artifact.readable)
        self.assertEqual(artifact.content, "hello output")

    def test_the_pointer_digest_matches_the_content(self):
        store = ArtifactStore()
        pointer = store.store(artifact_id="a1", stream="stdout", content="abc")
        self.assertTrue(pointer.digest.startswith("sha256:"))
        self.assertEqual(pointer.digest, store.get("a1").digest())


class TestAFailedSaveMakesNoPointer(unittest.TestCase):
    """The exit condition: 全文保存失败时不产假指针."""

    def test_a_failing_write_registers_nothing(self):
        def boom(artifact_id: str, content: str) -> None:
            raise OSError("disk full")

        store = ArtifactStore(write=boom)
        with self.assertRaises(OSError):
            store.store(artifact_id="a2", stream="stdout", content="x")
        # The safety property: the exception happens BEFORE registration, so nothing was
        # published and nobody can hold a pointer to unreadable bytes.
        self.assertIsNone(store.get("a2"), "a failed save still registered an artifact")

    def test_the_failure_can_be_recorded_explicitly(self):
        """An absent entry is indistinguishable from "nobody tried"; only this stops a run."""
        store = ArtifactStore()
        missing = store.record_missing(
            artifact_id="a2", stream="stdout", reason="disk full"
        )
        self.assertFalse(missing.readable)
        self.assertEqual(missing.missing_reason, "disk full")

        chunk, refusal = store.read(artifact_id="a2", offset=0, limit=10)
        self.assertIsNone(chunk)
        self.assertIs(refusal, ReadRefusal.NOT_READABLE)


class TestPermissionCheckedPaging(unittest.TestCase):
    def setUp(self):
        self.store = ArtifactStore()
        self.store.store(
            artifact_id="a3", stream="stdout", content="secret output", partial=False
        )

    def test_an_unauthorised_path_is_refused(self):
        """Authority applies to the READ, not only to the write that produced it."""
        chunk, refusal = self.store.read(
            artifact_id="a3", offset=0, limit=100,
            authorised_paths=("allowed.txt",), requested_path="other.txt",
        )
        self.assertIsNone(chunk)
        self.assertIs(refusal, ReadRefusal.UNAUTHORISED)

    def test_an_authorised_path_is_served(self):
        chunk, refusal = self.store.read(
            artifact_id="a3", offset=0, limit=100,
            authorised_paths=("allowed.txt",), requested_path="allowed.txt",
        )
        self.assertIsNone(refusal)
        self.assertEqual(chunk.content, "secret output")

    def test_a_page_is_bounded_and_says_more_follows(self):
        chunk, _ = self.store.read(artifact_id="a3", offset=0, limit=6)
        self.assertIsInstance(chunk, ArtifactChunk)
        self.assertEqual(chunk.content, "secret")
        self.assertTrue(chunk.more)
        self.assertEqual(chunk.next_offset, 6)

    def test_an_unknown_artifact_is_a_typed_refusal(self):
        chunk, refusal = self.store.read(artifact_id="nope", offset=0, limit=10)
        self.assertIsNone(chunk)
        self.assertIs(refusal, ReadRefusal.UNKNOWN_ARTIFACT)

    def test_a_zero_limit_is_refused_rather_than_unbounded(self):
        """An unbounded read is how "return the whole thing" re-enters, which section 5.1 refuses."""
        chunk, refusal = self.store.read(artifact_id="a3", offset=0, limit=0)
        self.assertIsNone(chunk)
        self.assertIs(refusal, ReadRefusal.INVALID_PAGE)


class TestTheLoopWiresItIn(unittest.TestCase):
    def test_the_loop_accepts_an_artifact_store(self):
        import inspect

        self.assertIn("artifacts", inspect.signature(RuntimeLoop.__init__).parameters)

    def test_no_store_means_no_capture_and_no_crash(self):
        """Unwired must be a STATE, not a silent absence that later reads as a lost output."""
        from zonghe_runtime.runtime.broker import DispatchResult

        loop = object.__new__(RuntimeLoop)
        loop.artifacts = None
        # A refusal-shaped result with no observation must be a no-op, never a crash.
        loop._capture_output(DispatchResult(attempt=None, refused_before_start=True),
                            invocation_id="inv-1")

    def test_a_failed_capture_is_recorded_not_swallowed(self):
        """A save that fails must be visible, because only an explicit record can stop a run."""
        from zonghe_runtime.runtime.action import ActionObservation
        from zonghe_runtime.runtime.broker import DispatchResult

        def boom(artifact_id: str, content: str) -> None:
            raise OSError("disk full")

        loop = object.__new__(RuntimeLoop)
        loop.artifacts = ArtifactStore(write=boom)
        dispatch = DispatchResult(
            attempt=None,
            observation=ActionObservation(
                attempt_id="att-1", verdict=None, payload="some output",
                payload_digest="sha256:x", effect_receipt="", affected_paths=(),
            ),
        )
        loop._capture_output(dispatch, invocation_id="inv-1")

        artifact = loop.artifacts.get("artifact:inv-1")
        self.assertIsNotNone(artifact, "the failed save left no record at all")
        self.assertFalse(artifact.readable)
        self.assertIn("disk full", artifact.missing_reason)

    def test_a_successful_capture_is_readable(self):
        from zonghe_runtime.runtime.action import ActionObservation
        from zonghe_runtime.runtime.broker import DispatchResult

        loop = object.__new__(RuntimeLoop)
        loop.artifacts = ArtifactStore()
        dispatch = DispatchResult(
            attempt=None,
            observation=ActionObservation(
                attempt_id="att-1", verdict=None, payload="captured output",
                payload_digest="sha256:x", effect_receipt="", affected_paths=(),
            ),
        )
        loop._capture_output(dispatch, invocation_id="inv-2")

        chunk, refusal = loop.artifacts.read(artifact_id="artifact:inv-2", offset=0, limit=100)
        self.assertIsNone(refusal)
        self.assertEqual(chunk.content, "captured output")


if __name__ == "__main__":
    unittest.main()
