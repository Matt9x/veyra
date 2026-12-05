"""WP12 wiring: the NORMAL entry point installs the provider request controls.

Under test:

1. Runner construction with a cancel check installs it on the provider, and
   the retry path consults it: a set cancel stops the wait AND the next
   attempt with a typed non-retryable error.
2. The deadline parameter bounds the whole request (attempts + waits).
3. Without the parameters the path is the historical one (byte-identical
   behaviour: plain sleeps, no extra checks).
4. Providers without the seam are simply not given controls (no attribute
   errors anywhere).
"""

from __future__ import annotations

import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import OpenAICompatibleProvider, ProviderError
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class RunnerEntryPointTests(unittest.TestCase):
    def _provider(self, status, headers=None, max_retries=3):
        provider = OpenAICompatibleProvider(model="fixture", api_key_env="WP12_UNUSED", max_retries=max_retries)
        return provider, HTTPError("http://fixture", status, "nope", headers or {}, None)

    def test_cancel_interrupts_the_retry_wait(self):
        provider, error = self._provider(429)
        cancelled = {"set": False}

        class FakeUrlopen:
            calls = 0

            def __call__(self, request, timeout=None):
                FakeUrlopen.calls += 1
                cancelled["set"] = True
                raise error

        def one_shot_cancel() -> bool:
            # The external fact changes AFTER the first 429, independently
            # of how often the sender checks before sending. Extra safety
            # checks must not turn this wait-cancellation fixture into a
            # pre-send cancellation fixture.
            return cancelled["set"]

        with patch("veritas.provider.urlopen", FakeUrlopen()), patch(
            "veritas.retry_policy.time.sleep"
        ):
            provider.set_run_controls(cancel_check=one_shot_cancel)
            with self.assertRaises(ProviderError) as caught:
                provider._send_with_retry(lambda: None)
        self.assertEqual(caught.exception.error_class, "cancelled")
        self.assertFalse(caught.exception.retryable)
        self.assertEqual(FakeUrlopen.calls, 1)

    def test_cancel_before_the_first_attempt_sends_nothing(self):
        provider, error = self._provider(429)
        with patch("veritas.provider.urlopen") as never:
            provider.set_run_controls(cancel_check=lambda: True)
            with self.assertRaises(ProviderError) as caught:
                provider._send_with_retry(lambda: None)
        self.assertEqual(caught.exception.error_class, "cancelled")
        never.assert_not_called()

    def test_deadline_bounds_the_total_request(self):
        provider, error = self._provider(429, max_retries=3)
        with patch("veritas.provider.urlopen", side_effect=error), patch(
            "veritas.retry_policy.time.sleep"
        ) as fake_sleep, patch("veritas.provider.time.monotonic") as fake_mono:
            # provider and retry_policy share the one `time` module object, so
            # this fake clock serves every call: deadline math, pre-attempt
            # checks, and the wait's deadline consultation.
            fake_mono.side_effect = [1000.0] * 8
            provider.set_run_controls(deadline_s=1.0)
            with self.assertRaises(ProviderError) as caught:
                provider._send_with_retry(lambda: None)
        # deadline 1s, first backoff would be 5s: refused before sleeping
        self.assertEqual(caught.exception.error_class, "deadline_exceeded")
        fake_sleep.assert_not_called()

    def test_controls_absent_keep_historical_behaviour(self):
        provider, error = self._provider(429, max_retries=2)
        with patch("veritas.provider.urlopen", side_effect=error), patch(
            "veritas.retry_policy.time.sleep"
        ) as fake_sleep:
            with self.assertRaises(ProviderError) as caught:
                provider._send_with_retry(lambda: None)
        self.assertEqual(caught.exception.error_class, "HTTP_429")
        self.assertEqual(fake_sleep.call_count, 2)  # same waits as before WP12

    def test_runner_install_reaches_provider(self):
        provider, _error = self._provider(429)
        with DisposableFixtureScope() as fixture_scope:
            store = StateStore(fixture_scope.root / "state.sqlite3")
            try:
                spec = TaskSpec(
                    task_id="task-wp12-entry", repo_root=str(fixture_scope.root), request="x",
                    success_conditions=[Criterion(criterion_id="C1", description="d", evidence_method="read_file")],
                )
                runner = AgentRunner(
                    provider=provider,
                    runtime=ToolRuntime(fixture_scope.root),
                    store=store,
                    provider_cancel_check=lambda: False,
                    provider_request_deadline_s=30.0,
                )
                # the install happened in __init__: the provider holds the controls
                self.assertTrue(callable(provider._run_cancel_check))
                self.assertEqual(provider._run_deadline_s, 30.0)
                self.assertIsNotNone(runner)
            finally:
                store.close()

    def test_provider_without_the_seam_is_not_broken(self):
        # ScriptedProvider has no set_run_controls; the runner guard is hasattr.
        from veritas.provider import ScriptedProvider

        provider = ScriptedProvider([ActorDecision(kind="request_input", question="q?")])
        with DisposableFixtureScope() as fixture_scope:
            store = StateStore(fixture_scope.root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=provider, runtime=ToolRuntime(fixture_scope.root), store=store,
                    provider_cancel_check=lambda: False,
                )
                self.assertIsNotNone(runner)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
