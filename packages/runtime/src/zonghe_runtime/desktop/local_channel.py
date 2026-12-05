"""Authenticated local JSON channel to the existing desktop service.

Windows uses a named pipe. The connection protocol uses send_bytes/recv_bytes;
pickle deserialization is never exposed. The endpoint capability is local host
state and must never be returned to the renderer or included in diagnostics.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import threading
import re
from dataclasses import dataclass, field
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener

from .contracts import MAX_FRAME_BYTES, error_reply
from .service import DesktopService


def _encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def _decode(raw):
    def pairs(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate key")
            obj[key] = value
        return obj
    def invalid(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=pairs, parse_constant=invalid)


class LocalChannelServer:
    def __init__(self, service: DesktopService):
        self.service = service
        self._closed = threading.Event()
        self._auth = secrets.token_bytes(32)
        self._identity = secrets.token_hex(16)
        family = "AF_PIPE" if os.name == "nt" else "AF_INET"
        address = "\\\\.\\pipe\\zonghe-" + self._identity if os.name == "nt" else ("127.0.0.1", 0)
        self._listener = Listener(address, family=family, authkey=self._auth)
        self._family, self._address = family, self._listener.address
        self._endpoint = service.root / "local-endpoint.json"
        self._publish({"format": 1, "active": True, "owner": self._identity,
                       "family": family, "address": self._address, "auth": self._auth.hex()})
        self._thread = threading.Thread(target=self._serve, name="zonghe-local-channel", daemon=True)
        self._thread.start()

    def _publish(self, value):
        temporary = self.service.root / ("endpoint-" + self._identity + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(_encode(value))
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(self._endpoint)

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection = self._listener.accept()
            except AuthenticationError:
                continue
            except (OSError, EOFError):
                break
            with connection:
                if self._closed.is_set():
                    break
                try:
                    if not connection.poll(5):
                        continue
                    request = _decode(connection.recv_bytes(MAX_FRAME_BYTES))
                    # Application shutdown belongs to the Electron host lifecycle.
                    # CLI run cancellation is the named workbench.control operation.
                    if type(request) is dict and request.get("method") == "app.shutdown":
                        reply = error_reply(request.get("requestId"), "UNKNOWN_METHOD")
                    else:
                        reply = self.service.handle(request)
                    wire = _encode(reply)
                    if len(wire) > MAX_FRAME_BYTES:
                        wire = _encode(error_reply(reply.get("requestId"), "RESPONSE_TOO_LARGE"))
                    connection.send_bytes(wire)
                except (OSError, EOFError, ValueError, UnicodeError, RecursionError):
                    # Malformed or abandoned callers cannot terminate the host.
                    continue

    def close(self):
        if self._closed.is_set():
            return
        self._closed.set()
        # Wake a blocking accept WITHOUT this caller ever being able to block. The wake-up is an
        # authenticated connect whose challenge is answered by `Listener.accept()`, so it must be
        # attempted while the listener is still open -- and it must never be waited on forever if
        # the serve thread has already exited. Hence: a bounded helper thread, then close the
        # listener (which also unblocks a pending accept), then a bounded join.
        def wake():
            try:
                with Client(self._address, family=self._family, authkey=self._auth):
                    pass
            except (OSError, EOFError, AuthenticationError):
                pass
        waker = threading.Thread(target=wake, name="zonghe-local-channel-wake", daemon=True)
        waker.start()
        waker.join(2)
        try:
            self._listener.close()
        except (OSError, EOFError):
            pass
        self._thread.join(2)
        self._publish({"format": 1, "active": False, "owner": self._identity})

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


@dataclass(frozen=True)
class _Endpoint:
    owner: str
    family: str
    address: str | tuple
    auth: bytes = field(repr=False)


def _load_endpoint(state_root):
    try:
        with (Path(state_root)/"local-endpoint.json").open("rb", buffering=0) as source:
            raw = source.read(4097)
        if len(raw) > 4096:
            raise ValueError("oversized endpoint")
        endpoint = _decode(raw)
        if (type(endpoint) is not dict or type(endpoint.get("format")) is not int or endpoint["format"] != 1
                or endpoint.get("active") is not True or type(endpoint.get("owner")) is not str
                or re.fullmatch(r"[0-9a-f]{32}", endpoint["owner"]) is None):
            raise ValueError("inactive endpoint")
        family, address = endpoint["family"], endpoint["address"]
        if os.name == "nt":
            if family != "AF_PIPE" or type(address) is not str or not address.startswith("\\\\.\\pipe\\zonghe-"):
                raise ValueError("nonlocal endpoint")
        else:
            if (family != "AF_INET" or type(address) is not list or len(address) != 2
                    or address[0] != "127.0.0.1" or type(address[1]) is not int or not 1 <= address[1] <= 65535):
                raise ValueError("nonlocal endpoint")
            address = tuple(address)
        auth = bytes.fromhex(endpoint["auth"])
        if len(auth) != 32:
            raise ValueError("invalid capability")
        return _Endpoint(endpoint["owner"], family, address, auth)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("LOCAL_ENDPOINT_INVALID") from None


def _send(endpoint, request, *, timeout_s):
    request_id = request.get("requestId") if type(request) is dict else None
    try:
        wire = _encode(request)
        if len(wire) > MAX_FRAME_BYTES:
            return error_reply(request_id, "MESSAGE_TOO_LARGE")
        with Client(endpoint.address, family=endpoint.family, authkey=endpoint.auth) as connection:
            connection.send_bytes(wire)
            if not connection.poll(timeout_s):
                return error_reply(request_id, "HOST_REQUEST_TIMEOUT")
            result = _decode(connection.recv_bytes(MAX_FRAME_BYTES))
        if type(result) is not dict or result.get("requestId") != request_id or type(result.get("ok")) is not bool:
            raise ValueError("mismatched response")
        return result
    except (OSError, EOFError, ValueError, KeyError, TypeError, AuthenticationError, RecursionError):
        return error_reply(request_id, "HOST_UNAVAILABLE")


@dataclass(frozen=True)
class BoundLocalChannel:
    state_root: Path
    _endpoint: _Endpoint = field(repr=False)

    def request(self, request, *, timeout_s=5.0):
        request_id = request.get("requestId") if type(request) is dict else None
        try:
            if _load_endpoint(self.state_root) != self._endpoint:
                return error_reply(request_id, "HOST_CONTEXT_CHANGED")
        except ValueError:
            return error_reply(request_id, "HOST_UNAVAILABLE")
        # Never rediscover or retry another recipient after a failed request.
        return _send(self._endpoint, request, timeout_s=timeout_s)


def bind_local_channel(state_root):
    return BoundLocalChannel(Path(state_root), _load_endpoint(state_root))


def local_request(state_root: Path, request: dict, *, timeout_s: float = 5.0) -> dict:
    request_id = request.get("requestId") if type(request) is dict else None
    try:
        endpoint = _load_endpoint(state_root)
    except ValueError:
        return error_reply(request_id, "HOST_UNAVAILABLE")
    return _send(endpoint, request, timeout_s=timeout_s)
