"""PW-8.2: classified provider failover (FAILOVER, default OFF).

Contract:

1. Flag ships OFF.
2. Five classes, decided from facts the provider already reports (status +
   error class) -- never a re-guess of the code.
3. NEVER replay an unknown-effect or aborted turn: those are refused with
   the reason named, not classified into a failover class.
4. AUTH/CONTRACT are refused (permanent for the configuration).
5. RATE_LIMIT/SERVER_ERROR/TRANSPORT may switch to the owner's declared
   candidate order, skipping a candidate still in cooldown and never
   re-choosing the failed provider.
6. Cooldown: exponential from 30s to a 900s ceiling, reset on success.
7. Deterministic: the caller supplies `now`; every boundary is pinnable.
8. No candidate available -> "stay" (stop), never a guessed provider.
"""
from __future__ import annotations

import unittest

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.failover import (
    FAILOVER_CLASSES,
    INITIAL_COOLDOWN_S,
    MAX_COOLDOWN_S,
    NEVER_REPLAY_CLASSES,
    ProviderCooldown,
    choose_candidate,
    classify_failure,
)


class FlagTests(unittest.TestCase):
    def test_failover_ships_off(self):
        spec = flag_by_name("FAILOVER")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_FAILOVER": "1"}))


class ClassificationTests(unittest.TestCase):
    def test_rate_limit(self):
        self.assertEqual(classify_failure(status_code=429, error_class="HTTP_429"), "RATE_LIMIT")

    def test_server_errors(self):
        for code in (500, 502, 503, 504):
            with self.subTest(code=code):
                self.assertEqual(classify_failure(status_code=code, error_class=None), "SERVER_ERROR")

    def test_auth(self):
        for code in (401, 403):
            with self.subTest(code=code):
                self.assertEqual(classify_failure(status_code=code, error_class=None), "AUTH")
        self.assertEqual(classify_failure(status_code=None, error_class="missing_credential"), "AUTH")

    def test_contract(self):
        for name in ("response_contract", "invalid_json", "provider_config_error"):
            with self.subTest(name=name):
                self.assertEqual(classify_failure(status_code=None, error_class=name), "CONTRACT")

    def test_transport(self):
        self.assertEqual(classify_failure(status_code=None, error_class="transport_error"), "TRANSPORT")

    def test_unknown_effect_and_aborted_are_not_failover_classes(self):
        self.assertEqual(classify_failure(status_code=429, error_class="HTTP_429", effect_known=False), "UNKNOWN_EFFECT")
        self.assertEqual(classify_failure(status_code=503, error_class=None, aborted=True), "ABORTED")
        self.assertNotIn("UNKNOWN_EFFECT", FAILOVER_CLASSES)
        self.assertNotIn("ABORTED", FAILOVER_CLASSES)


class NeverReplayTests(unittest.TestCase):
    def test_unknown_effect_is_refused(self):
        decision = choose_candidate(
            failure_class="UNKNOWN_EFFECT", failed_provider="agnes",
            candidates=("agnes", "deepseek"),
        )
        self.assertEqual(decision.action, "refuse")
        self.assertIn("must not be replayed", decision.reason)

    def test_aborted_is_refused(self):
        decision = choose_candidate(failure_class="ABORTED", failed_provider="agnes",
                                    candidates=("agnes", "deepseek"))
        self.assertEqual(decision.action, "refuse")

    def test_auth_and_contract_are_refused(self):
        for failure_class in sorted(NEVER_REPLAY_CLASSES):
            with self.subTest(failure_class=failure_class):
                decision = choose_candidate(failure_class=failure_class, failed_provider="agnes",
                                            candidates=("agnes", "deepseek"))
                self.assertEqual(decision.action, "refuse")


class CandidateTests(unittest.TestCase):
    def test_switches_to_the_first_available_declared_candidate(self):
        decision = choose_candidate(
            failure_class="RATE_LIMIT", failed_provider="agnes",
            candidates=("agnes", "sensenova", "deepseek"), now=0.0,
        )
        self.assertEqual(decision.action, "switch")
        self.assertEqual(decision.provider_id, "sensenova")
        self.assertFalse(decision.replay_safe, "a switch is never a replay of the same turn")

    def test_skips_a_cooling_candidate(self):
        cooldowns = {"sensenova": ProviderCooldown("sensenova", until=100.0)}
        decision = choose_candidate(
            failure_class="SERVER_ERROR", failed_provider="agnes",
            candidates=("agnes", "sensenova", "deepseek"), cooldowns=cooldowns, now=50.0,
        )
        self.assertEqual(decision.provider_id, "deepseek")

    def test_never_rechooses_the_failed_provider(self):
        decision = choose_candidate(failure_class="TRANSPORT", failed_provider="agnes",
                                    candidates=("agnes",))
        self.assertEqual(decision.action, "stay")

    def test_no_candidate_is_stay_not_a_guess(self):
        decision = choose_candidate(failure_class="RATE_LIMIT", failed_provider="agnes",
                                    candidates=("agnes",))
        self.assertEqual(decision.action, "stay")
        self.assertIn("no declared candidate", decision.reason)


class CooldownTests(unittest.TestCase):
    def test_exponential_with_ceiling_and_reset(self):
        state = ProviderCooldown("x")
        state.record_failure(now=0.0)
        self.assertEqual(state.until, INITIAL_COOLDOWN_S)
        state.record_failure(now=0.0)
        self.assertEqual(state.until, INITIAL_COOLDOWN_S * 2)
        for _ in range(10):
            state.record_failure(now=0.0)
        self.assertEqual(state.until, MAX_COOLDOWN_S, "the ceiling holds")
        state.record_success()
        self.assertEqual(state.until, 0.0)
        self.assertEqual(state.level, 0)

    def test_availability_boundary(self):
        state = ProviderCooldown("x", until=30.0)
        self.assertFalse(state.available(29.999))
        self.assertTrue(state.available(30.0))


if __name__ == "__main__":
    unittest.main()
