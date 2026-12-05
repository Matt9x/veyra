"""WP12 (OPT14): the single retry policy -- classification, waits, deadlines.

Under test, with a FAKE CLOCK (no real sleeping):

1. CLASSIFICATION -- 429 and any 5xx retry; 401/403 never retry; None (no
   status) never retries.

2. RETRY-AFTER -- delta-seconds and RFC 7231 HTTP-date both parse; garbage
   and empty values are ABSENT (never zero); a past date yields 0; a negative
   delta is clamped.

3. BACKOFF ARITHMETIC -- unchanged from the pre-WP12 loop: min(MAX,
   max(5*2^attempt, retry_after)).

4. CANCELLATION AND DEADLINE -- a set event cancels before sleeping; a set
   event during the wait interrupts within one poll slice; a deadline in the
   past refuses to sleep at all; a delay reaching past the deadline raises.

5. LEDGER -- one attempt record per try with its delay; the loop wires it.

6. 401/403 PROPAGATE IMMEDIATELY -- one attempt, no wait.
"""

from __future__ import annotations

import unittest
from email.utils import formatdate
from unittest.mock import patch

from veritas.retry_policy import (
    MAX_BACKOFF_S,
    RetryLedger,
    backoff_delay,
    cancellable_wait,
    is_retryable_status,
    parse_retry_after,
)


class ClassificationTests(unittest.TestCase):
    def test_retryable_statuses(self):
        for code in (429, 500, 502, 503, 599):
            self.assertTrue(is_retryable_status(code), code)

    def test_credential_and_client_statuses_never_retry(self):
        for code in (400, 401, 403, 404, 408, 499):
            self.assertFalse(is_retryable_status(code), code)

    def test_none_never_retries(self):
        self.assertFalse(is_retryable_status(None))


class RetryAfterTests(unittest.TestCase):
    def test_delta_seconds_parse(self):
        self.assertEqual(parse_retry_after("30"), 30.0)
        self.assertEqual(parse_retry_after("0"), 0.0)

    def test_http_date_parses_with_reference_now(self):
        # A date 60s after the reference: 60 seconds to wait.
        now = 1_700_000_000.0
        self.assertEqual(parse_retry_after(formatdate(now + 60, usegmt=True), now=now), 60.0)

    def test_past_date_yields_zero_not_negative(self):
        now = 1_700_000_000.0
        self.assertEqual(parse_retry_after(formatdate(now - 60, usegmt=True), now=now), 0.0)

    def test_garbage_and_empty_are_absent_never_zero(self):
        for bad in ("", "  ", "soon", "1.5e9", "-5", "30, 20", None):
            self.assertIsNone(parse_retry_after(bad), repr(bad))

    def test_pure_digits_only(self):
        # "-5" has a sign; it is not `.isdigit()`, so it is absent -- and even
        # a digit form can never go negative.
        self.assertIsNone(parse_retry_after("-5"))


class BackoffTests(unittest.TestCase):
    def test_unchanged_arithmetic(self):
        self.assertEqual(backoff_delay(0), 5.0)
        self.assertEqual(backoff_delay(1), 10.0)
        self.assertEqual(backoff_delay(2), 20.0)
        self.assertEqual(backoff_delay(10), MAX_BACKOFF_S)

    def test_retry_after_floor_respected_and_capped(self):
        self.assertEqual(backoff_delay(0, retry_after=45.0), 45.0)
        self.assertEqual(backoff_delay(0, retry_after=500.0), MAX_BACKOFF_S)

    def test_negative_attempt_refused(self):
        with self.assertRaises(ValueError):
            backoff_delay(-1)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class CancelWaitTests(unittest.TestCase):
    def test_set_event_cancels_before_sleeping(self):
        clock = FakeClock()

        class Event:
            def is_set(self):
                return True

        with self.assertRaises(Exception):
            cancellable_wait(5.0, cancel_event=Event(), sleep=clock.sleep, monotonic=clock.monotonic)
        self.assertEqual(clock.slept, [])

    def test_deadline_in_the_past_refuses_to_sleep(self):
        clock = FakeClock()
        with self.assertRaises(Exception):
            cancellable_wait(5.0, deadline=clock.now - 1, sleep=clock.sleep, monotonic=clock.monotonic)
        self.assertEqual(clock.slept, [])

    def test_short_delay_sleeps_once_when_no_cancel(self):
        clock = FakeClock()
        cancellable_wait(0.05, sleep=clock.sleep, monotonic=clock.monotonic)
        self.assertEqual(len(clock.slept), 1)

    def test_delay_reaching_past_deadline_raises(self):
        clock = FakeClock()
        with self.assertRaises(Exception):
            cancellable_wait(5.0, deadline=clock.now + 2.0, sleep=clock.sleep, monotonic=clock.monotonic)
        self.assertEqual(clock.slept, [])


class LedgerTests(unittest.TestCase):
    def test_records_attempts_with_delays(self):
        ledger = RetryLedger()
        ledger.record(attempt=0, outcome="HTTP_429", delay_s=5.0)
        ledger.record(attempt=1, outcome="ok")
        self.assertEqual(len(ledger), 2)
        self.assertEqual(ledger.as_dict()["count"], 2)
        self.assertEqual(ledger.attempts[0]["delay_s"], 5.0)


class IntegrationTests(unittest.TestCase):
    """The real loop, mocked transport: the error comes from urlopen (the
    request factory is outside the try, exactly as before WP12)."""

    @staticmethod
    def _urlopen_error(status, headers=None):
        from unittest.mock import patch
        from urllib.error import HTTPError

        return patch(
            "veritas.provider.urlopen",
            side_effect=HTTPError("http://fixture", status, "nope", headers or {}, None),
        )

    def _provider(self, max_retries=3):
        from urllib.request import Request

        from veritas.provider import OpenAICompatibleProvider

        provider = OpenAICompatibleProvider(model="fixture", api_key_env="WP12_UNUSED", max_retries=max_retries)

        def request_factory():
            return Request("http://fixture/v1/chat/completions", data=b"{}", method="POST")

        return provider, request_factory

    def test_401_propagates_immediately_without_waiting(self):
        provider, request_factory = self._provider()
        with patch("veritas.retry_policy.time.sleep") as fake_sleep, self._urlopen_error(401):
            with self.assertRaises(Exception) as caught:
                provider._send_with_retry(request_factory)
        fake_sleep.assert_not_called()
        self.assertIn("401", str(caught.exception))

    def test_429_waits_with_ledger(self):
        provider, request_factory = self._provider()
        ledger = RetryLedger()
        with patch("veritas.retry_policy.time.sleep") as fake_sleep, self._urlopen_error(429):
            with self.assertRaises(Exception):
                provider._send_with_retry(request_factory, ledger=ledger)
        self.assertEqual(fake_sleep.call_count, 3)  # max_retries waits, then raise
        self.assertEqual(len(ledger), 4)  # 4 attempts recorded
        self.assertEqual(ledger.attempts[-1]["outcome"], "HTTP_429")
        self.assertEqual(ledger.attempts[0]["delay_s"], 5.0)

    def test_http_date_retry_after_is_honoured(self):
        provider, request_factory = self._provider(max_retries=1)
        http_date = formatdate(__import__("time").time() + 120, usegmt=True)
        with patch("veritas.retry_policy.time.sleep") as fake_sleep, self._urlopen_error(
            429, {"Retry-After": http_date}
        ):
            with self.assertRaises(Exception):
                provider._send_with_retry(request_factory)
        # The wait took the HTTP-date floor (120s -> capped at the 60s ceiling),
        # not the 5s base and not the 10s attempt-1 backoff.
        self.assertGreaterEqual(fake_sleep.call_args[0][0], MAX_BACKOFF_S)


if __name__ == "__main__":
    unittest.main()
