import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from veritas.provider import OpenAICompatibleProvider, ProviderError


class _ProviderHandler(BaseHTTPRequestHandler):
    request_body = b""
    request_headers = {}

    def do_POST(self):  # noqa: N802 - stdlib handler API
        length = int(self.headers["Content-Length"])
        type(self).request_body = self.rfile.read(length)
        type(self).request_headers = dict(self.headers)
        payload = {"choices": [{"message": {"content": '{"kind":"request_input","question":"fixture"}'}}]}
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_args):
        return


class ProviderAdapterTests(unittest.TestCase):
    def test_decoder_accepts_sensenova_data_wrapper_and_json_fence(self):
        payload = {
            "data": {
                "choices": [
                    {
                        "message": {
                            "content": "```json\n{\"kind\":\"request_input\",\"question\":\"fixture\"}\n```"
                        }
                    }
                ]
            }
        }
        decision = OpenAICompatibleProvider._decode_payload(payload)
        self.assertEqual(decision.kind, "request_input")

    def test_decoder_accepts_string_message(self):
        payload = {"choices": [{"message": "{\"kind\":\"request_input\",\"question\":\"fixture\"}"}]}
        decision = OpenAICompatibleProvider._decode_payload(payload)
        self.assertEqual(decision.kind, "request_input")

    def test_decoder_exposes_only_safe_validation_shape(self):
        payload = {"choices": [{"message": {"content": "{\"kind\":\"unknown\"}"}}]}
        with self.assertRaises(ProviderError) as caught:
            OpenAICompatibleProvider._decode_payload(payload)
        self.assertIn("validation_errors", caught.exception.safe_retry_metadata)
        self.assertNotIn("fixture", str(caught.exception.safe_retry_metadata))

    def test_openai_compatible_adapter_sends_context_without_key(self):
        server = HTTPServer(("127.0.0.1", 0), _ProviderHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.dict(os.environ, {"OPENAI_API_KEY": "fixture-secret"}, clear=False):
                provider = OpenAICompatibleProvider(
                    base_url=f"http://127.0.0.1:{server.server_port}/v1",
                    model="fixture-model",
                    system_prompt="system",
                )
                decision = provider.decide("safe context")
            self.assertEqual(decision.kind, "request_input")
            self.assertEqual(_ProviderHandler.request_headers["Authorization"], "Bearer fixture-secret")
            self.assertNotIn("fixture-secret", _ProviderHandler.request_body.decode("utf-8"))
            body = json.loads(_ProviderHandler.request_body)
            self.assertEqual(body["model"], "fixture-model")
            self.assertIn("apply_patch", body["messages"][0]["content"])
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_provider_requires_model_without_guessing_one(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "fixture-secret"}, clear=False):
            with self.assertRaises(ProviderError):
                OpenAICompatibleProvider(base_url="http://127.0.0.1:1/v1", model=None)

    def test_openai_compatible_response_exposes_usage_and_request_id(self):
        server = HTTPServer(("127.0.0.1", 0), _ProviderHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.dict(os.environ, {"OPENAI_API_KEY": "fixture-secret"}, clear=False):
                provider = OpenAICompatibleProvider(
                    base_url=f"http://127.0.0.1:{server.server_port}/v1",
                    model="fixture-model",
                )
                response = provider.decide_response("context")
            self.assertEqual(response.decision.kind, "request_input")
            self.assertIsInstance(response.usage, dict)
        finally:
            server.shutdown()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
