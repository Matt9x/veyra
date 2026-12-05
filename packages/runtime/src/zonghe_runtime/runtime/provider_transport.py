"""The HTTP transport seam — stdlib only, injectable, and blind to provider semantics.

**Why stdlib and not `httpx` (§13).** §13 says to inspect installed dependencies first, and to prefer
an existing lightweight HTTP dependency or `httpx` *if justified*. Measured: this environment has
**no** HTTP client installed at all (`httpx`, `requests`, `urllib3`, `aiohttp` — none present), and
the project's declared dependency surface is `pydantic` alone. Two facts settle the choice:

  - `project-0010-Veritas`, the sibling product this Runtime was designed against, already ships a
    production provider client on stdlib `urllib.request` (`src/veritas/provider.py`) — a working
    precedent inside the same project family, not a preference;
  - the R7 call shape is one serialized `POST /chat/completions` per turn (§14, §20). Connection
    pooling, HTTP/2 and async concurrency are the reasons to take a client library, and R7 forbids
    all three of them being useful.

So the transport is ~90 lines of stdlib and the dependency surface does not move. The trade-off is
recorded honestly: no connection reuse (irrelevant for a serialized path whose calls are seconds
apart), no HTTP/2, and timeouts are per-socket-operation rather than split into connect/read — which
is why :class:`~zonghe_runtime.runtime.providers.ProviderSpec` declares a connect timeout *and* a
request timeout and the transport is handed the larger of the two, with the distinction recorded as
a limitation rather than pretended.

**The seam exists for testing, not for swapping HTTP libraries.** A `Transport` is a Protocol so the
qualification controls can drive every failure path — 429, 401, 5xx, timeout, malformed body,
interrupted stream — deterministically, with no network and no credentials. §49 requires real-provider
tests to be a separate, opt-in class; the fake transport is how everything *else* about the adapter
stays provable without them.
"""

from __future__ import annotations

import http.client
import socket
import threading
from time import monotonic
import json
from base64 import b64encode
from dataclasses import dataclass, field
from typing import Iterator, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, getproxies, proxy_bypass, urlopen

from .providers import ProviderFailure, ProviderFailureKind, redact

#: §45: request and response bodies are never logged. The header that carries the credential is named
#: once, here, so that a control can assert it never reaches an exception or a log line.
AUTHORIZATION_HEADER = "Authorization"


@dataclass(frozen=True)
class HttpRequest:
    """One POST. Carries the credential in `headers` and nowhere else."""

    url: str
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)

    def safe_headers(self) -> dict[str, str]:
        """Headers with any credential-bearing value redacted. For diagnostics only.

        Deliberately a *method* rather than a property: a caller has to ask for the safe view, so a
        future `repr(request)` cannot accidentally print the live one.
        """
        return {
            key: (redact(value, (value,)) if key.lower() in {"authorization", "x-api-key", "proxy-authorization"} else value)
            for key, value in self.headers.items()
        }


@dataclass(frozen=True)
class HttpResponse:
    """A completed response. **Any** HTTP status is returned, including 4xx and 5xx.

    Status classification belongs to the adapter, not here: the transport's job is to say what the
    wire said. An `HTTPError` from `urllib` is therefore converted into an ordinary response so the
    one place that maps status → `ProviderFailureKind` is the adapter.
    """

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = field(default=b"", repr=False)

    def json(self) -> object:
        """Decode the body as JSON, or raise `MALFORMED_RESPONSE` (never a raw `JSONDecodeError`).

        §19: no vendor exception class crosses the adapter boundary, and a JSON decode error is a
        standard-library one that a caller should not have to know about.
        """
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderFailure(
                f"response body is not valid UTF-8 JSON ({type(exc).__name__})",
                kind=ProviderFailureKind.MALFORMED_RESPONSE,
                provider_id="",
            ) from None


@dataclass(frozen=True)
class StreamResponse:
    """A streamed response: the status and headers, plus an iterator of raw SSE lines.

    `lines` yields bytes, one per line, exactly as the wire produced them. The *interpretation* of
    those lines is the assembler's job and stays inside the adapter (§23) — this type deliberately
    has no idea what a `data:` prefix means.
    """

    status: int
    headers: Mapping[str, str]
    lines: Iterator[bytes]
    error_body: bytes = field(default=b"", repr=False)


class Transport(Protocol):
    """Two methods. A provider is a spec; a transport is how the bytes move."""

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse: ...

    def stream(self, request: HttpRequest, *, timeout_s: float) -> StreamResponse: ...


class UrllibTransport:
    """The production transport. `urllib.request`, explicit timeouts, no retries of its own.

    Retries belong to the adapter, which owns the rate-limit policy and the failure vocabulary (§20/
    §21). A transport that also retried would make the retry count unobservable, and §21 requires
    every retry count to be observable.
    """

    def __init__(self, *, provider_id: str, secrets: tuple[str, ...] = ()) -> None:
        self._provider_id = provider_id
        self._secrets = secrets

    # -- internals ---------------------------------------------------------------------

    def _open(self, request: HttpRequest, timeout_s: float):
        wire = Request(
            request.url,
            data=request.body,
            headers=dict(request.headers),
            method="POST",
        )
        try:
            return urlopen(wire, timeout=timeout_s)
        except HTTPError as exc:
            # A 4xx/5xx is a *response*, not a transport failure: return it so the adapter can
            # classify it (429 → RATE_LIMITED, 401 → AUTHENTICATION_FAILED, 5xx → SERVER_ERROR).
            return exc
        except TimeoutError as exc:
            raise self._failure(
                f"request timed out after {timeout_s}s ({type(exc).__name__})",
                ProviderFailureKind.TIMEOUT,
            ) from None
        except (URLError, OSError, http.client.HTTPException) as exc:
            # `URLError.reason` is often a `socket.gaierror`/`ConnectionRefusedError`; the message is
            # redacted, and the *type* is what a reader needs.
            raise self._failure(
                f"transport error ({type(exc).__name__})",
                ProviderFailureKind.CONNECTION_FAILED,
            ) from None

    def _failure(self, message: str, kind: ProviderFailureKind) -> ProviderFailure:
        return ProviderFailure(
            message,
            kind=kind,
            provider_id=self._provider_id,
            secrets=self._secrets,
        )

    # -- Transport ---------------------------------------------------------------------

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        response = self._open(request, timeout_s)
        try:
            body = response.read()
            headers = {str(k): str(v) for k, v in (response.headers or {}).items()}
            status = int(getattr(response, "status", None) or getattr(response, "code", 0))
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
        return HttpResponse(status=status, headers=headers, body=body or b"")

    def send_split(
        self,
        request: HttpRequest,
        *,
        connect_timeout_s: float,
        request_timeout_s: float,
    ) -> HttpResponse:
        """Send one non-streaming diagnostic with distinct connect and I/O timeouts.

        `urllib.request` exposes a single socket timeout. The Desktop connection probe needs a real
        five-second connection ceiling without forcing a valid model response to finish in five
        seconds, so this narrow method uses the underlying stdlib `http.client`: connect/TLS first,
        then replace the connected socket timeout before sending and reading. Ordinary task traffic
        continues to use :meth:`send` and its established urllib behavior.
        """

        parsed = urlsplit(request.url)
        if parsed.scheme not in {"http", "https"}:
            raise self._failure(
                "transport error (unsupported URL scheme)",
                ProviderFailureKind.CONNECTION_FAILED,
            )
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        proxies = getproxies()
        proxy_url = None if proxy_bypass(host) else (
            proxies.get(parsed.scheme) or proxies.get("all")
        )
        tunnel_headers: dict[str, str] = {}
        if proxy_url:
            if "://" not in proxy_url:
                proxy_url = f"http://{proxy_url}"
            proxy = urlsplit(proxy_url)
            if proxy.scheme != "http" or not proxy.hostname:
                raise self._failure(
                    "transport error (unsupported proxy scheme)",
                    ProviderFailureKind.CONNECTION_FAILED,
                )
            proxy_port = proxy.port or 80
            if proxy.username is not None:
                user = unquote(proxy.username)
                password = unquote(proxy.password or "")
                encoded = b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
                tunnel_headers["Proxy-Authorization"] = f"Basic {encoded}"
            if parsed.scheme == "https":
                connection = http.client.HTTPSConnection(
                    proxy.hostname,
                    port=proxy_port,
                    timeout=connect_timeout_s,
                )
                connection.set_tunnel(
                    host,
                    port=parsed.port or 443,
                    headers=tunnel_headers,
                )
                request_target = path
            else:
                connection = http.client.HTTPConnection(
                    proxy.hostname,
                    port=proxy_port,
                    timeout=connect_timeout_s,
                )
                request_target = request.url
        else:
            connection_type = (
                http.client.HTTPSConnection
                if parsed.scheme == "https"
                else http.client.HTTPConnection
            )
            connection = connection_type(host, port=parsed.port, timeout=connect_timeout_s)
            request_target = path
        wire_headers = dict(request.headers)
        if proxy_url and parsed.scheme == "http":
            wire_headers.update(tunnel_headers)
        try:
            try:
                connection.connect()
            except TimeoutError:
                raise self._failure(
                    f"connection timed out after {connect_timeout_s}s",
                    ProviderFailureKind.TIMEOUT,
                ) from None
            except (OSError, http.client.HTTPException) as exc:
                raise self._failure(
                    f"transport error ({type(exc).__name__})",
                    ProviderFailureKind.CONNECTION_FAILED,
                ) from None

            if connection.sock is None:
                raise self._failure(
                    "transport error (connection opened without a socket)",
                    ProviderFailureKind.CONNECTION_FAILED,
                )
            connection.sock.settimeout(request_timeout_s)
            try:
                connection.request(
                    "POST",
                    request_target,
                    body=request.body,
                    headers=wire_headers,
                )
                response = connection.getresponse()
                body = response.read()
                headers = {str(key): str(value) for key, value in response.getheaders()}
                return HttpResponse(status=int(response.status), headers=headers, body=body or b"")
            except TimeoutError:
                raise self._failure(
                    f"request timed out after {request_timeout_s}s",
                    ProviderFailureKind.TIMEOUT,
                ) from None
            except (OSError, http.client.HTTPException) as exc:
                raise self._failure(
                    f"transport error ({type(exc).__name__})",
                    ProviderFailureKind.CONNECTION_FAILED,
                ) from None
        finally:
            connection.close()

    def stream(self, request: HttpRequest, *, timeout_s: float) -> StreamResponse:
        response = self._open(request, timeout_s)
        headers = {str(k): str(v) for k, v in (response.headers or {}).items()}
        status = int(getattr(response, "status", None) or getattr(response, "code", 0))

        def lines() -> Iterator[bytes]:
            """Yield raw lines; a break **mid-stream** becomes `STREAM_INTERRUPTED` (§24).

            The distinction that matters is *where* the failure happened. A connection error before
            any byte arrives is a transport failure the adapter may retry; an error after partial
            content is an interrupted stream, which §24 requires to be its own kind precisely because
            retrying it silently would risk turning partial output into a proposal.
            """
            started = False
            try:
                for line in response:
                    started = True
                    yield line
            except TimeoutError as exc:
                raise self._failure(
                    f"stream timed out after {timeout_s}s ({type(exc).__name__})",
                    ProviderFailureKind.STREAM_INTERRUPTED
                    if started
                    else ProviderFailureKind.TIMEOUT,
                ) from None
            except (URLError, OSError, http.client.HTTPException) as exc:
                raise self._failure(
                    f"stream ended abnormally ({type(exc).__name__})",
                    ProviderFailureKind.STREAM_INTERRUPTED
                    if started
                    else ProviderFailureKind.CONNECTION_FAILED,
                ) from None
            finally:
                close = getattr(response, "close", None)
                if callable(close):
                    close()

        return StreamResponse(status=status, headers=headers, lines=lines())


# A stuck system DNS lookup may outlive its caller. Bound the number of such
# lookups, and give the resolver no reference to a transport or request body.
_DNS_SLOTS = threading.BoundedSemaphore(4)
_ERROR_BODY_CAP = 8192


def _resolve_address(host, port, ready, result):
    try:
        result.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
    except BaseException as exc:
        result.append(exc)
    finally:
        _DNS_SLOTS.release()
        ready.set()


class CancellableTransport:
    def __init__(self, *, provider_id: str, max_response_bytes: int = 16 << 20,
                 max_line_bytes: int = 1 << 20, use_proxy: bool = True):
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise ValueError("positive capture budget required")
        if type(max_line_bytes) is not int or max_line_bytes <= 0:
            raise ValueError("positive line budget required")
        self.provider_id = provider_id
        self.max_response_bytes = max_response_bytes
        self.max_line_bytes = max_line_bytes
        self.use_proxy = use_proxy
        self._cancelled = threading.Event()
        self._lock = threading.Lock()
        self._timer = None
        self._generation = None
        self._deadline = 0.0
        self._connection = None
        self._socket = None

    def _failure(self, code, kind=ProviderFailureKind.STREAM_INTERRUPTED):
        return ProviderFailure(code, kind=kind, provider_id=self.provider_id)

    def _remaining(self):
        if self._cancelled.is_set():
            raise self._failure("REQUEST_CANCELLED")
        remaining = self._deadline - monotonic()
        if remaining <= 0:
            raise self._failure("REQUEST_TIMEOUT", ProviderFailureKind.TIMEOUT)
        return remaining

    def _interrupt_socket(self):
        # Called with the generation lock. An HTTPResponse makefile may defer
        # close on Windows, so take and close the one underlying handle here.
        active = self._socket
        if active is None:
            return
        try:
            active.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            handle = active.detach()
            if handle != -1:
                socket.close(handle)
        except OSError:
            pass

    def _expire(self, generation):
        with self._lock:
            if generation is self._generation:
                self._interrupt_socket()

    def _arm_deadline(self, deadline):
        # The connect and request phases share the same monotonic origin.
        # Switching phase invalidates even a previous timer already queued.
        if self._timer is not None:
            self._timer.cancel()
        self._deadline = deadline
        self._generation = object()
        self._timer = threading.Timer(max(0.0, deadline - monotonic()), self._expire, args=(self._generation,))
        self._timer.daemon = True
        self._timer.start()

    def cancel(self):
        with self._lock:
            self._cancelled.set()
            self._interrupt_socket()

    def reset_cancel(self):
        with self._lock:
            if self._timer is not None:
                raise RuntimeError("request still active")
            self._cancelled.clear()

    def _dial(self, address, _timeout=None, source_address=None, *, connect_deadline):
        def remaining():
            duration = min(self._remaining(), connect_deadline - monotonic())
            if duration <= 0:
                raise TimeoutError
            return duration

        if not _DNS_SLOTS.acquire(blocking=False):
            raise self._failure("DNS_CAPACITY_UNAVAILABLE", ProviderFailureKind.CONNECTION_FAILED)
        ready, resolved = threading.Event(), []
        worker = threading.Thread(target=_resolve_address, args=(*address, ready, resolved), daemon=True)
        try:
            worker.start()
        except BaseException:
            _DNS_SLOTS.release()
            raise
        while not ready.wait(min(.05, remaining())):
            pass
        if isinstance(resolved[0], BaseException):
            raise resolved[0]
        for family, socktype, protocol, _, target in resolved[0]:
            sock = socket.socket(family, socktype, protocol)
            try:
                with self._lock:
                    sock.settimeout(remaining())
                    self._socket = sock
                if source_address:
                    sock.bind(source_address)
                sock.connect(target)
                sock.settimeout(remaining())
                return sock
            except BaseException as exc:
                sock.close()
                if not isinstance(exc, OSError):
                    raise
                remaining()
        raise OSError("connect failed")

    def _connect(self, request, connect_timeout_s, request_timeout_s):
        parsed = urlsplit(request.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise self._failure("INVALID_ENDPOINT", ProviderFailureKind.CONNECTION_FAILED)
        now = monotonic()
        connect_deadline = now + min(connect_timeout_s, request_timeout_s)
        request_deadline = now + request_timeout_s
        with self._lock:
            if self._timer is not None:
                raise self._failure("CONCURRENT_REQUEST_REFUSED")
            if self._cancelled.is_set():
                raise self._failure("REQUEST_CANCELLED")
            self._arm_deadline(connect_deadline)
        response = None
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            headers = dict(request.headers)
            proxy_url = None
            if self.use_proxy and not proxy_bypass(parsed.hostname):
                proxies = getproxies()
                proxy_url = proxies.get(parsed.scheme) or proxies.get("all")
            cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            if proxy_url:
                proxy = urlsplit(proxy_url if "://" in proxy_url else "http://" + proxy_url)
                if proxy.scheme != "http" or not proxy.hostname:
                    raise self._failure("UNSUPPORTED_PROXY", ProviderFailureKind.CONNECTION_FAILED)
                tunnel = {}
                if proxy.username is not None:
                    raw = (unquote(proxy.username) + ":" + unquote(proxy.password or "")).encode()
                    tunnel["Proxy-Authorization"] = "Basic " + b64encode(raw).decode("ascii")
                connection = cls(proxy.hostname, port=proxy.port or 80, timeout=connect_timeout_s)
                if parsed.scheme == "https":
                    connection.set_tunnel(parsed.hostname, parsed.port or 443, headers=tunnel)
                else:
                    path = request.url
                    headers.update(tunnel)
            else:
                connection = cls(parsed.hostname, port=parsed.port, timeout=connect_timeout_s)
            self._connection = connection
            connection._create_connection = lambda address, timeout, source: self._dial(
                address, timeout, source, connect_deadline=connect_deadline)
            # Register the SSL socket before its handshake can block. The HTTP
            # connect method includes CONNECT for configured HTTPS proxy tunnels.
            http.client.HTTPConnection.connect(connection)
            if parsed.scheme == "https":
                with self._lock:
                    handshake_time = min(self._remaining(), connect_deadline - monotonic())
                    if handshake_time <= 0:
                        raise TimeoutError
                    tls = connection._context.wrap_socket(connection.sock, server_hostname=parsed.hostname,
                                                          do_handshake_on_connect=False)
                    connection.sock = self._socket = tls
                    tls.settimeout(handshake_time)
                tls.do_handshake()
            with self._lock:
                self._remaining()
                if request_deadline != connect_deadline:
                    self._arm_deadline(request_deadline)
                connection.sock.settimeout(self._remaining())
            connection.request("POST", path, body=request.body, headers=headers)
            self._remaining()
            response = connection.getresponse()
            self._remaining()
            return response
        except BaseException as exc:
            try:
                self._remaining()
                if isinstance(exc, TimeoutError):
                    raise self._failure("REQUEST_TIMEOUT", ProviderFailureKind.TIMEOUT) from None
                if isinstance(exc, (OSError, http.client.HTTPException, ValueError)):
                    raise self._failure("CONNECTION_FAILED", ProviderFailureKind.CONNECTION_FAILED) from None
                raise
            finally:
                self._finish(response)

    def _finish(self, response=None):
        if response is not None:
            response.close()
        with self._lock:
            connection = self._connection
            self._connection = self._socket = None
            self._timer.cancel()
            self._timer = self._generation = None
        if connection is not None:
            connection.close()

    def _read(self, response, limit, *, bounded_error=False):
        try:
            body = response.read(limit + 1)
            self._remaining()
            if len(body) > limit:
                if bounded_error:
                    return b""
                raise self._failure("CAPTURE_LIMIT")
            if response.length not in (None, 0):
                raise self._failure("RESPONSE_INTERRUPTED")
            return body
        except TimeoutError:
            self._remaining()
            raise self._failure("REQUEST_TIMEOUT", ProviderFailureKind.TIMEOUT) from None
        except (OSError, http.client.HTTPException):
            self._remaining()
            raise self._failure("RESPONSE_INTERRUPTED") from None

    def _error_body(self, response):
        # Authentication and server errors need no body to classify, and a
        # gateway must not delay these status-only decisions with its text.
        if response.status not in (400, 404, 422, 429):
            return b""
        try:
            return self._read(response, min(_ERROR_BODY_CAP, self.max_response_bytes), bounded_error=True)
        except ProviderFailure as exc:
            if self._cancelled.is_set():
                raise
            if exc.kind is ProviderFailureKind.TIMEOUT:
                raise ProviderFailure("REQUEST_TIMEOUT", kind=exc.kind, provider_id=self.provider_id,
                                      status_code=response.status) from None
            return b""

    def send(self, request: HttpRequest, *, timeout_s: float) -> HttpResponse:
        return self.send_split(request, connect_timeout_s=min(timeout_s, 10), request_timeout_s=timeout_s)

    def send_split(self, request: HttpRequest, *, connect_timeout_s: float, request_timeout_s: float) -> HttpResponse:
        response = self._connect(request, connect_timeout_s, request_timeout_s)
        try:
            body = (self._read(response, self.max_response_bytes) if 200 <= response.status < 300
                    else self._error_body(response))
            return HttpResponse(response.status, dict(response.getheaders()), body)
        finally:
            self._finish(response)

    def stream(self, request: HttpRequest, *, timeout_s: float) -> StreamResponse:
        response = self._connect(request, min(timeout_s, 10), timeout_s)
        status, headers = response.status, dict(response.getheaders())
        if not 200 <= status < 300:
            try:
                return StreamResponse(status, headers, iter(()), self._error_body(response))
            finally:
                self._finish(response)

        def lines():
            captured = 0
            try:
                while True:
                    remaining = self._remaining()
                    if response.isclosed():
                        if response.length not in (None, 0):
                            raise self._failure("RESPONSE_INTERRUPTED")
                        break
                    if self._socket is not None:
                        self._socket.settimeout(remaining)
                    line = response.readline(min(self.max_line_bytes, self.max_response_bytes - captured) + 1)
                    self._remaining()
                    if not line:
                        if response.length not in (None, 0):
                            raise self._failure("RESPONSE_INTERRUPTED")
                        break
                    captured += len(line)
                    if captured > self.max_response_bytes or len(line) > self.max_line_bytes:
                        raise self._failure("CAPTURE_LIMIT")
                    yield line
            except TimeoutError:
                self._remaining()
                raise self._failure("REQUEST_TIMEOUT", ProviderFailureKind.TIMEOUT) from None
            except (OSError, http.client.HTTPException):
                self._remaining()
                raise self._failure("RESPONSE_INTERRUPTED") from None
            finally:
                self._finish(response)
        return StreamResponse(status, headers, lines())
