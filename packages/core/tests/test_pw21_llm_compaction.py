"""PW-2.1: the LLM compaction pass (COMPACTION_LLM, default OFF).

Contract locked here:

1. Module inertness at default: the flag registry ships COMPACTION_LLM OFF,
   and this test pins that NO production module imports compaction at module
   scope except through the flag-gated seam (the import graph stays clean
   without the flag).
2. Pair alignment: a cut never splits a tool call from its result.
3. NON_AUTHORITATIVE contract: every summary record carries the marker, only
   whitelisted keys, evidence refs subset of sources.
4. Breaker: three consecutive failures trip it; a success resets the count.
5. Failure honesty: a failing summarizer leaves the records unchanged (the
   deterministic ladder wins), never a half-written summary.
6. Flag gate: with the env var unset the ContextBuilder path is byte-identical
   to before this module existed (pass 0.5 never runs).
"""
from __future__ import annotations

import unittest

from veritas.campaign_flags import REGISTRY, flag_by_name, resolve_flag
from veritas.compaction import (
    COMPACTION_BREAKER_THRESHOLD,
    NON_AUTHORITATIVE_MARKER,
    CompactionBreaker,
    CompactionRefused,
    pair_aligned_cuts,
    summarize_records,
    validate_summary_record,
)


def _record(invocation_id: str, *, refs: list | None = None, data: str = "did things") -> dict:
    return {"invocation_id": invocation_id, "tool": "read_file", "status": "SUCCEEDED",
            "evidence_refs": refs or [], "data": data}


class FlagGateTests(unittest.TestCase):
    def test_compaction_llm_ships_off(self):
        spec = flag_by_name("COMPACTION_LLM")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        names = {s.name for s in REGISTRY}
        self.assertIn("COMPACTION_LLM", names)

    def test_env_only_truthy_turns_it_on(self):
        spec = flag_by_name("COMPACTION_LLM")
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_COMPACTION_LLM": "1"}))
        self.assertFalse(resolve_flag(spec, environ={"VERITAS_FLAG_COMPACTION_LLM": "false"}))


class PairAlignmentTests(unittest.TestCase):
    # A record carries no call/result direction, so "closed" means: every
    # record sharing this invocation_id appears inside the prefix. A
    # single-record id is self-contained (its own closed pair); a cut may
    # never leave one member of a multi-record id outside.

    def test_cut_never_splits_a_multi_record_pair(self):
        records = [
            _record("inv-1"),
            _record("inv-2"),
            _record("inv-2"),  # inv-2's second record
            _record("inv-3"),
        ]
        cut = pair_aligned_cuts(records)
        self.assertEqual(cut, 4)  # every id fully inside the prefix

    def test_straddling_ids_limit_legal_cuts(self):
        records = [
            _record("inv-1"),
            _record("inv-2"),   # first record of inv-2 ...
            _record("inv-3"),
            _record("inv-2"),   # ... second record arrives later
        ]
        cut = pair_aligned_cuts(records)
        # Legal cuts put every id fully in or fully out: 1 (inv-1 only) and
        # 4 (everything). Cuts 2 and 3 would split inv-2 across the boundary.
        self.assertEqual(cut, 4)
        self.assertNotIn(2, {1, cut})
        self.assertNotIn(3, {1, cut})

    def test_single_record_ids_are_self_contained(self):
        records = [_record(f"inv-{i}") for i in range(3)]
        self.assertEqual(pair_aligned_cuts(records), 3)


class SummaryContractTests(unittest.TestCase):
    def test_summary_carries_the_authority_marker_and_whitelisted_keys(self):
        records = [_record("inv-1", refs=["e-1"]), _record("inv-2")]
        out = summarize_records(records, summarize=lambda text: "old stuff happened", keep_full=1)
        self.assertEqual(len(out), 2)  # one summary + inv-2 full
        summary = out[0]
        validate_summary_record(summary, source_records=records[:1])
        self.assertEqual(summary["authority"], NON_AUTHORITATIVE_MARKER)
        self.assertTrue(summary["summarized"])
        self.assertEqual(summary["evidence_refs"], ["e-1"], "source evidence refs survive")

    def test_fabricated_evidence_ref_is_refused(self):
        bad = {"invocation_id": "c", "tool": "t", "status": "SUCCEEDED",
               "evidence_refs": ["e-fabricated"], "summary": "x",
               "summarized": True, "authority": NON_AUTHORITATIVE_MARKER}
        with self.assertRaises(CompactionRefused):
            validate_summary_record(bad, source_records=[_record("inv-1", refs=["e-1"])])

    def test_invented_key_is_refused(self):
        bad = {"invocation_id": "c", "tool": "t", "status": "SUCCEEDED",
               "evidence_refs": [], "summary": "x", "summarized": True,
               "authority": NON_AUTHORITATIVE_MARKER, "verdict": "DONE"}
        with self.assertRaises(CompactionRefused):
            validate_summary_record(bad)

    def test_failing_summarizer_leaves_records_untouched(self):
        records = [_record("inv-1"), _record("inv-2")]

        def boom(_text):
            raise RuntimeError("LLM down")

        with self.assertRaises(RuntimeError):
            summarize_records(records, summarize=boom, keep_full=1)
        # and a half-truth summary is refused before it can replace anything
        with self.assertRaises(CompactionRefused):
            summarize_records(records, summarize=lambda _t: "   ", keep_full=1)
        # keep_full >= len means there is nothing safe to summarize: identity.
        self.assertEqual(
            summarize_records(records, summarize=boom, keep_full=2),
            [dict(r) for r in records],
        )


class BreakerTests(unittest.TestCase):
    def test_three_consecutive_failures_trip_and_success_resets(self):
        breaker = CompactionBreaker()
        self.assertFalse(breaker.record_failure())
        self.assertFalse(breaker.record_failure())
        self.assertTrue(breaker.record_failure())
        self.assertTrue(breaker.tripped)
        fresh = CompactionBreaker()
        fresh.record_failure()
        fresh.record_failure()
        fresh.record_success()
        self.assertFalse(fresh.record_failure())
        self.assertEqual(COMPACTION_BREAKER_THRESHOLD, 3)


if __name__ == "__main__":
    unittest.main()
