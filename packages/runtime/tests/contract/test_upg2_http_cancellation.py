"""Real localhost sockets, no external provider or credentials."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest


@pytest.fixture
def server():
    started = threading.Event()
    release = threading.Event()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"data: first\n\n")
            self.wfile.flush()
            started.set()
            release.wait(10)
    host = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{host.server_port}/messages", started
    release.set()
    host.shutdown()
    host.server_close()
    thread.join(2)


def test_cancel_interrupts_a_real_blocked_response(server):
    from zonghe_runtime.runtime.cancellable_transport import CancellableTransport
    from zonghe_runtime.runtime.provider_transport import HttpRequest
    from zonghe_runtime.runtime.providers import ProviderFailure
    url, started = server
    transport = CancellableTransport(provider_id="local-test", use_proxy=False)
    failures = []
    def request():
        try:
            result = transport.stream(HttpRequest(url, {}, b"{}"), timeout_s=10)
            list(result.lines)
        except ProviderFailure as exc:
            failures.append(exc)
    thread = threading.Thread(target=request, daemon=True)
    thread.start()
    assert started.wait(3)
    begin = time.monotonic()
    transport.cancel()
    thread.join(2)
    assert not thread.is_alive()
    assert time.monotonic() - begin < 2
    assert failures and failures[0].kind.value == "STREAM_INTERRUPTED"


def test_cancel_before_dispatch_sends_no_request(server):
    from zonghe_runtime.runtime.cancellable_transport import CancellableTransport
    from zonghe_runtime.runtime.provider_transport import HttpRequest
    from zonghe_runtime.runtime.providers import ProviderFailure
    url, started = server
    transport = CancellableTransport(provider_id="local-test", use_proxy=False)
    transport.cancel()
    with pytest.raises(ProviderFailure):
        transport.send(HttpRequest(url, {}, b"{}"), timeout_s=1)
    assert not started.is_set()


def test_stream_capture_has_a_real_size_bound(server):
    from zonghe_runtime.runtime.cancellable_transport import CancellableTransport
    from zonghe_runtime.runtime.provider_transport import HttpRequest
    from zonghe_runtime.runtime.providers import ProviderFailure
    transport = CancellableTransport(provider_id="local-test", use_proxy=False, max_response_bytes=4)
    with pytest.raises(ProviderFailure, match="CAPTURE_LIMIT"):
        list(transport.stream(HttpRequest(server[0], {}, b"{}"), timeout_s=1).lines)


def test_header_diagnostics_redact_all_supported_auth_forms():
    from zonghe_runtime.runtime.provider_transport import HttpRequest
    headers = {"Authorization": "Bearer synthetic-a", "x-api-key": "synthetic-b", "Proxy-Authorization": "Basic synthetic-c", "Content-Type": "application/json"}
    safe = HttpRequest("https://example.invalid", headers, b"").safe_headers()
    assert all("synthetic" not in value for value in safe.values())
    assert safe["Content-Type"] == "application/json"


def test_production_adapter_cancellation_does_not_resolve_credentials():
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, ProviderFailure
    calls = []
    spec = ProviderSpec(provider_id="offline-test", model="test", base_url="https://example.invalid/v1", api_key_env="UNUSED_TEST_KEY")
    adapter = OpenAICompatibleAdapter(spec, credential_resolver=lambda value: calls.append(value))
    adapter.cancel()
    with pytest.raises(ProviderFailure, match="REQUEST_CANCELLED"):
        adapter.probe_connection()
    assert not calls


def test_cancel_interrupts_retry_after_wait_without_a_second_request():
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.provider_transport import HttpResponse
    from zonghe_runtime.runtime.providers import ProviderSpec, ProviderFailure, RateLimitProfile
    requested = threading.Event()
    class RateLimited:
        calls = 0
        def send(self, request, timeout_s):
            self.calls += 1
            requested.set()
            return HttpResponse(429, {"Retry-After": "10"}, b"")
    transport = RateLimited()
    spec = ProviderSpec(provider_id="offline", model="test", base_url="https://example.invalid", api_key_env="UNUSED", rate_limit=RateLimitProfile(max_retries=1))
    adapter = OpenAICompatibleAdapter(spec, transport=transport, credential_resolver=lambda _: "synthetic")
    failures = []
    def run():
        try:
            adapter.probe_connection()
        except ProviderFailure as exc:
            failures.append(exc)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    assert requested.wait(1)
    # Wait until the retry sleep has begun, rather than cancel before the request.
    time.sleep(.05)
    adapter.cancel()
    worker.join(.5)
    assert not worker.is_alive()
    assert transport.calls == 1
    assert failures and "REQUEST_CANCELLED" in str(failures[0])
