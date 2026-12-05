"""PW-5.3: the replay capsule -- rebuild one request offline and check its hash.

Contract:

1. Deterministic: same messages + identity -> same capsule bytes.
2. The order hash covers ORDER and CONTENT: reordering or editing a message
   changes it.
3. A missing ref fails loudly (CapsuleRefMissing) BEFORE any hash is
   compared -- a rebuild that skipped a cited artifact would describe a
   different request.
4. A mismatched rebuild raises CapsuleMismatch; the capsule never rewrites
   itself to match the caller.
5. No secrets: the capsule carries metadata only (asserted by checking that
   the dict has no payload/text keys and that a secret in a message does not
   appear in the capsule dict).
6. Transformations are carried with their own digests (compaction /
   in-history / instruction injection lineage).
"""
from __future__ import annotations

import json
import unittest

from veritas.replay_capsule import (
    CAPSULE_VERSION,
    CapsuleMismatch,
    CapsuleRefMissing,
    build_capsule,
    rebuild_request_hash,
)

_ID = dict(prompt_version="v0.3", prompt_hash="a" * 64, compiler_version="context-compiler/v1")


def _messages() -> list[dict]:
    return [
        {"role": "system", "content": "you are an agent"},
        {"role": "user", "content": "read a.md"},
        {"role": "assistant", "content": '{"kind":"tool_call","name":"read_file"}'},
    ]


class CapsuleTests(unittest.TestCase):
    def test_deterministic(self):
        first = build_capsule(messages=_messages(), refs=["art-1"], **_ID)
        second = build_capsule(messages=_messages(), refs=["art-1"], **_ID)
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual(first.version, CAPSULE_VERSION)

    def test_order_and_content_are_both_covered(self):
        base = build_capsule(messages=_messages(), **_ID)
        reordered = build_capsule(messages=list(reversed(_messages())), **_ID)
        edited = build_capsule(
            messages=[*_messages()[:-1], {"role": "assistant", "content": '{"kind":"request_input"}'}], **_ID
        )
        self.assertNotEqual(base.message_order_hash, reordered.message_order_hash)
        self.assertNotEqual(base.message_order_hash, edited.message_order_hash)

    def test_missing_ref_fails_before_any_comparison(self):
        capsule = build_capsule(messages=_messages(), refs=["art-1", "art-2"], **_ID)
        with self.assertRaises(CapsuleRefMissing) as caught:
            rebuild_request_hash(capsule, _messages(), available_refs={"art-1"})
        self.assertIn("art-2", str(caught.exception))

    def test_matching_rebuild_returns_the_hash(self):
        capsule = build_capsule(messages=_messages(), **_ID)
        self.assertEqual(rebuild_request_hash(capsule, _messages()), capsule.message_order_hash)

    def test_mismatched_rebuild_raises_and_capsule_is_unchanged(self):
        capsule = build_capsule(messages=_messages(), **_ID)
        before = capsule.as_dict()
        with self.assertRaises(CapsuleMismatch):
            rebuild_request_hash(capsule, [{"role": "user", "content": "something else"}])
        self.assertEqual(capsule.as_dict(), before, "the capsule never rewrites itself")

    def test_no_secret_material(self):
        capsule = build_capsule(
            messages=[{"role": "user", "content": "use key sk-live-SECRET123"}],
            **_ID,
        )
        serialized = json.dumps(capsule.as_dict())
        self.assertNotIn("SECRET123", serialized)
        self.assertNotIn("content", capsule.as_dict())
        self.assertNotIn("messages", capsule.as_dict())

    def test_transformations_are_carried_with_digests(self):
        capsule = build_capsule(
            messages=_messages(),
            transformations=[{"kind": "compaction", "digest": "d1"}, {"kind": "in_history", "digest": "d2"}],
            **_ID,
        )
        self.assertEqual([t["kind"] for t in capsule.transformations], ["compaction", "in_history"])

    def test_identity_fields_are_required(self):
        with self.assertRaises(ValueError):
            build_capsule(messages=_messages(), prompt_version="", prompt_hash="h", compiler_version="c")
        with self.assertRaises(ValueError):
            build_capsule(messages=_messages(), prompt_version="v", prompt_hash="", compiler_version="c")


if __name__ == "__main__":
    unittest.main()
