import io
import json
import unittest
from unittest import mock
from urllib.error import HTTPError

from veritas.provider import OpenAICompatibleProvider, ProviderError


class _FakeResponse(io.BytesIO):
    headers: dict = {}


def _ok_response():
    body = json.dumps(
        {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": json.dumps({"kind": "request_input", "question": "hi"})},
                }
            ],
            "usage": {"total_tokens": 1},
        }
    ).encode("utf-8")
    return _FakeResponse(body)


def _http_error(code):
    return HTTPError("https://x/v1/chat/completions", code, "err", {"x-request-id": "req-1"}, io.BytesIO(b""))


class ProviderRetryTests(unittest.TestCase):
    def make_provider(self):
        return OpenAICompatibleProvider(
            base_url="https://x/v1",
            model="m",
            api_key_env="TEST_KEY",
            max_retries=3,
        )

    def test_retryable_429_is_retried_then_succeeds(self):
        provider = self.make_provider()
        responses = [_http_error(429), _http_error(429), _ok_response()]
        sleeps = []
        with (
            mock.patch("veritas.provider.urlopen", side_effect=responses),
            mock.patch("veritas.provider.time.sleep", side_effect=sleeps.append),
            mock.patch.dict("os.environ", {"TEST_KEY": "k"}),
        ):
            decision = provider.decide("ctx")
        self.assertEqual(decision.kind, "request_input")
        self.assertEqual(len(sleeps), 2)

    def test_retries_are_exhausted_then_raise(self):
        provider = self.make_provider()
        responses = [_http_error(429)] * 5
        with (
            mock.patch("veritas.provider.urlopen", side_effect=responses),
            mock.patch("veritas.provider.time.sleep"),
            mock.patch.dict("os.environ", {"TEST_KEY": "k"}),
        ):
            with self.assertRaises(ProviderError) as ctx:
                provider.decide("ctx")
        self.assertEqual(ctx.exception.error_class, "HTTP_429")

    def test_non_retryable_4xx_raises_immediately(self):
        provider = self.make_provider()
        responses = [_http_error(401)]
        with (
            mock.patch("veritas.provider.urlopen", side_effect=responses),
            mock.patch("veritas.provider.time.sleep") as sleeper,
            mock.patch.dict("os.environ", {"TEST_KEY": "k"}),
        ):
            with self.assertRaises(ProviderError) as ctx:
                provider.decide("ctx")
        self.assertEqual(ctx.exception.error_class, "HTTP_401")
        sleeper.assert_not_called()

    def test_retry_after_header_is_honored(self):
        provider = self.make_provider()
        error = HTTPError("https://x/v1/chat/completions", 429, "err", {"Retry-After": "30"}, io.BytesIO(b""))
        sleeps = []
        with (
            mock.patch("veritas.provider.urlopen", side_effect=[error, _ok_response()]),
            mock.patch("veritas.provider.time.sleep", side_effect=sleeps.append),
            mock.patch.dict("os.environ", {"TEST_KEY": "k"}),
        ):
            provider.decide("ctx")
        self.assertEqual(sleeps, [30.0])


if __name__ == "__main__":
    unittest.main()


class MergeUsageUnknownMarkerTests(unittest.TestCase):
    """Beta G-TaskA (2026-09-11): agnes returned usage 'UNKNOWN' on one request
    and a real number on the next; merge_usage crashed int('UNKNOWN')."""

    def test_unknown_then_int_does_not_crash_and_keeps_the_number(self):
        from veritas.provider import merge_usage

        totals = {}
        totals = merge_usage(totals, {"prompt_tokens": "UNKNOWN", "completion_tokens": 5})
        self.assertEqual(totals.get("input_tokens"), "UNKNOWN")
        totals = merge_usage(totals, {"prompt_tokens": 100, "completion_tokens": 7})
        self.assertEqual(totals.get("input_tokens"), 100)
        self.assertEqual(totals.get("output_tokens"), 12)

    def test_int_then_int_accumulates(self):
        from veritas.provider import merge_usage

        totals = merge_usage({}, {"prompt_tokens": 10, "completion_tokens": 2})
        totals = merge_usage(totals, {"prompt_tokens": 5})
        self.assertEqual(totals.get("input_tokens"), 15)
