"""Token usage must not change meaning depending on which runtime reported it.

Measured background: across the frozen dataset the native runtime's
`input_tokens` mean was ~14891 while pi-veritas-core's was ~379. That was not a
behavioural difference. DeepSeek reports `prompt_tokens` gross (cache hits
included); the Pi runtime reports `input` net (cache hits excluded, in
`cacheRead`). Both were being mapped onto one field name.

These tests freeze the canonicalisation: `input_tokens` is always gross, the
uncached figure is available separately, and the convention actually observed is
recorded rather than guessed.
"""

import unittest

from veritas.provider import normalize_usage


class UsageConventionTests(unittest.TestCase):
    def test_deepseek_gross_convention_is_preserved(self):
        mapped = normalize_usage(
            {
                "prompt_tokens": 17092,
                "prompt_cache_hit_tokens": 12672,
                "prompt_cache_miss_tokens": 4420,
                "completion_tokens": 1987,
                "total_tokens": 19079,
            }
        )
        self.assertEqual(mapped["input_tokens"], 17092)
        self.assertEqual(mapped["input_tokens_net"], 4420)
        self.assertEqual(mapped["cached_input_tokens"], 12672)
        self.assertEqual(mapped["input_tokens_convention"], "gross")

    def test_pi_disjoint_convention_is_canonicalised_to_gross(self):
        mapped = normalize_usage(
            {
                "input": 246,
                "cacheRead": 3712,
                "cacheWrite": 0,
                "output": 85,
                "reasoning": 6,
                "totalTokens": 4043,
            }
        )
        self.assertEqual(mapped["input_tokens"], 3958)  # 246 + 3712
        self.assertEqual(mapped["input_tokens_net"], 246)
        self.assertEqual(mapped["cached_input_tokens"], 3712)
        self.assertEqual(mapped["input_tokens_convention"], "net_disjoint")

    def test_both_conventions_land_on_the_same_scale(self):
        """The whole point: two payloads describing the same traffic agree."""
        deepseek = normalize_usage({"prompt_tokens": 3958, "prompt_cache_hit_tokens": 3712})
        pi = normalize_usage({"input": 246, "cacheRead": 3712})
        self.assertEqual(deepseek["input_tokens"], pi["input_tokens"])
        self.assertEqual(deepseek["input_tokens_net"], pi["input_tokens_net"])

    def test_unknown_convention_is_recorded_not_guessed(self):
        mapped = normalize_usage({"input_tokens": 10})
        self.assertEqual(mapped["input_tokens"], 10)
        self.assertEqual(mapped["input_tokens_convention"], "unknown")

    def test_merge_records_every_convention_seen(self):
        from veritas.provider import merge_usage

        totals: dict = {}
        merge_usage(totals, {"prompt_tokens": 100, "prompt_cache_hit_tokens": 40})
        merge_usage(totals, {"input": 5, "cacheRead": 10})
        self.assertEqual(totals["input_tokens"], 115)  # 100 gross + 15 gross
        self.assertEqual(totals["input_tokens_net"], 65)  # 60 + 5
        self.assertEqual(sorted(totals["input_tokens_conventions"]), ["gross", "net_disjoint"])


if __name__ == "__main__":
    unittest.main()
