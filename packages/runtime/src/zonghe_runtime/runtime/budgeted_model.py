"""Budget the transport boundary, once per actual provider request including retry.

Decoder hooks supply normalized usage explicitly. This module never parses vendor
wire fields or reads adapter.last_usage, which may belong to a different attempt.
"""
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Mapping
import uuid

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from .provider_transport import StreamResponse
from .providers import ProviderFailure, ProviderFailureKind
from .real_core_client_v05 import ResourceBounds


WINDOW_REQUEST_CAP_EXCEEDED = "WINDOW_REQUEST_CAP_EXCEEDED"
WINDOW_GATE_LEDGER_SCHEMA = "veritas.r130-window-gate-ledger/v1"
WINDOW_GATE_LEDGER_ENV = "ZONGHE_WINDOW_GATE_LEDGER"
WINDOW_GATE_ID_ENV = "ZONGHE_WINDOW_GATE_ID"
WINDOW_GATE_CAP_ENV = "ZONGHE_WINDOW_GATE_CAP"
WINDOW_GATE_LABEL_ENV = "ZONGHE_WINDOW_GATE_LABEL"
_DEFAULT_LOCK_TIMEOUT_S = 10.0

_IN_PROCESS_LOCKS_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


class WindowRequestGateError(ProviderFailure):
    """Non-retryable fail-closed window gate configuration, lock, or ledger error."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "WINDOW_GATE_INVALID",
        provider_id: str = "unknown",
        result: dict[str, object] | None = None,
    ) -> None:
        self.error_code = error_code
        self.result = result
        super().__init__(
            f"{error_code}: {message}",
            kind=ProviderFailureKind.CAPABILITY_UNSUPPORTED,
            provider_id=provider_id or "unknown",
        )

    @property
    def retryable(self) -> bool:
        return False


class WindowRequestCapExceeded(WindowRequestGateError):
    """Raised when the persistent cross-process window request cap is exhausted."""

    def __init__(
        self,
        result: dict[str, object],
        *,
        provider_id: str = "unknown",
    ) -> None:
        detail = ""
        record = result.get("record") if isinstance(result, dict) else None
        if isinstance(record, dict):
            detail = str(record.get("detail") or "")
        super().__init__(
            detail or f"used={result.get('requests_used')} cap={result.get('cap')}",
            error_code=WINDOW_REQUEST_CAP_EXCEEDED,
            provider_id=provider_id or "unknown",
            result=result,
        )

    @property
    def retryable(self) -> bool:
        return False


def _parse_positive_cap(raw: object, *, provider_id: str = "unknown") -> int:
    if type(raw) is int:
        if raw > 0:
            return raw
        raise WindowRequestGateError(
            "window gate cap must be a positive integer",
            error_code="WINDOW_GATE_INVALID_CAP",
            provider_id=provider_id,
        )
    if isinstance(raw, str) and raw.isascii() and raw.isdigit():
        value = int(raw)
        if value > 0:
            return value
    raise WindowRequestGateError(
        f"invalid window gate cap {raw!r}; expected positive integer",
        error_code="WINDOW_GATE_INVALID_CAP",
        provider_id=provider_id,
    )


def _validate_ledger_path(raw: object, *, provider_id: str = "unknown") -> Path:
    if not isinstance(raw, (str, os.PathLike)):
        raise WindowRequestGateError(
            "window gate ledger path must be a string or Path",
            error_code="WINDOW_GATE_INVALID_PATH",
            provider_id=provider_id,
        )
    text = os.fspath(raw)
    if not isinstance(text, str) or not text or text != text.strip():
        raise WindowRequestGateError(
            "window gate ledger path must be a non-empty trimmed path",
            error_code="WINDOW_GATE_INVALID_PATH",
            provider_id=provider_id,
        )
    path = Path(text)
    if not path.is_absolute():
        raise WindowRequestGateError(
            f"window gate ledger path must be absolute: {text!r}",
            error_code="WINDOW_GATE_INVALID_PATH",
            provider_id=provider_id,
        )
    try:
        if path.exists() and path.is_dir():
            raise WindowRequestGateError(
                f"window gate ledger path must be a file, not a directory: {text!r}",
                error_code="WINDOW_GATE_INVALID_PATH",
                provider_id=provider_id,
            )
    except (OSError, ValueError) as exc:
        raise WindowRequestGateError(
            f"window gate ledger path is invalid: {text!r}",
            error_code="WINDOW_GATE_INVALID_PATH",
            provider_id=provider_id,
        ) from exc
    return path


class PersistentWindowRequestGate:
    """Fail-closed, cross-process persistent window request cap gate.

    Uses a per-ledger OS file lock sidecar (`<ledger>.lock`) plus atomic
    temp-file + `os.replace()` persistence so cold-started processes and
    concurrent OS workers strictly serialize check-increment-persist before
    any Core reservation or network egress.
    """

    def __init__(
        self,
        *,
        ledger_path: str | os.PathLike[str],
        window_id: str,
        cap: int | str,
        label: str = "",
        provider_id: str = "unknown",
        lock_timeout_s: float = _DEFAULT_LOCK_TIMEOUT_S,
    ) -> None:
        eff_provider = provider_id if isinstance(provider_id, str) and provider_id else "unknown"
        if not isinstance(window_id, str) or not window_id or window_id != window_id.strip():
            raise WindowRequestGateError(
                "window gate window_id must be a non-empty trimmed string",
                error_code="WINDOW_GATE_CONFIG_INVALID",
                provider_id=eff_provider,
            )
        self.ledger_path = _validate_ledger_path(ledger_path, provider_id=eff_provider)
        self.lock_path = Path(str(self.ledger_path) + ".lock")
        self.window_id = window_id
        self.cap = _parse_positive_cap(cap, provider_id=eff_provider)
        self.pid = os.getpid()
        self.label = (
            label.strip()
            if isinstance(label, str) and label.strip()
            else f"pid-{self.pid}"
        )
        self.provider_id = eff_provider
        self.lock_timeout_s = float(lock_timeout_s)

    @classmethod
    def from_env(
        cls,
        *,
        environ: Mapping[str, str] | None = None,
        provider_id: str = "unknown",
    ) -> "PersistentWindowRequestGate | None":
        env = os.environ if environ is None else environ
        ledger_raw = env.get(WINDOW_GATE_LEDGER_ENV)
        window_id_raw = env.get(WINDOW_GATE_ID_ENV)
        cap_raw = env.get(WINDOW_GATE_CAP_ENV)
        label_raw = env.get(WINDOW_GATE_LABEL_ENV)

        if not ledger_raw and not window_id_raw and not cap_raw:
            return None

        eff_provider = provider_id if isinstance(provider_id, str) and provider_id else "unknown"
        if ledger_raw is None or not ledger_raw.strip():
            raise WindowRequestGateError(
                f"{WINDOW_GATE_LEDGER_ENV} is required when window gate is enabled",
                error_code="WINDOW_GATE_CONFIG_MISSING",
                provider_id=eff_provider,
            )
        if window_id_raw is None or not window_id_raw.strip() or window_id_raw != window_id_raw.strip():
            raise WindowRequestGateError(
                f"{WINDOW_GATE_ID_ENV} is required when {WINDOW_GATE_LEDGER_ENV} is set",
                error_code="WINDOW_GATE_CONFIG_MISSING",
                provider_id=eff_provider,
            )
        if cap_raw is None or not cap_raw:
            raise WindowRequestGateError(
                f"{WINDOW_GATE_CAP_ENV} is required when {WINDOW_GATE_LEDGER_ENV} is set",
                error_code="WINDOW_GATE_CONFIG_MISSING",
                provider_id=eff_provider,
            )
        label = label_raw.strip() if isinstance(label_raw, str) and label_raw.strip() else ""
        return cls(
            ledger_path=ledger_raw,
            window_id=window_id_raw,
            cap=cap_raw,
            label=label,
            provider_id=eff_provider,
        )

    def _empty_ledger(self) -> dict[str, object]:
        now = _now_utc_iso()
        return {
            "schema": WINDOW_GATE_LEDGER_SCHEMA,
            "window_id": self.window_id,
            "cap": self.cap,
            "requests_used": 0,
            "created_ts": now,
            "updated_ts": now,
            "attempts": [],
        }

    def _load(self, *, provider_id: str) -> dict[str, object]:
        if not self.ledger_path.exists():
            return self._empty_ledger()
        if self.ledger_path.is_dir():
            raise WindowRequestGateError(
                f"ledger path is a directory: {self.ledger_path}",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            )
        try:
            raw_text = self.ledger_path.read_text(encoding="utf-8", errors="strict")
            ledger = json.loads(raw_text, parse_constant=_reject_json_constant)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise WindowRequestGateError(
                f"ledger unreadable or corrupted at {self.ledger_path}; refusing to reset",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            ) from exc
        if not isinstance(ledger, dict):
            raise WindowRequestGateError(
                "ledger root must be a JSON object; refusing to reset",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            )
        if "schema" in ledger and ledger["schema"] != WINDOW_GATE_LEDGER_SCHEMA:
            raise WindowRequestGateError(
                f"ledger schema mismatch ({ledger.get('schema')!r}); refusing to reset",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            )
        if ledger.get("window_id") != self.window_id:
            raise WindowRequestGateError(
                f"ledger window_id mismatch (expected {self.window_id!r}, got {ledger.get('window_id')!r})",
                error_code="WINDOW_GATE_WINDOW_ID_MISMATCH",
                provider_id=provider_id,
            )
        ledger_cap = ledger.get("cap")
        if type(ledger_cap) is not int or ledger_cap <= 0 or ledger_cap != self.cap:
            raise WindowRequestGateError(
                f"ledger cap mismatch (expected {self.cap}, got {ledger_cap!r})",
                error_code="WINDOW_GATE_CAP_MISMATCH",
                provider_id=provider_id,
            )
        used = ledger.get("requests_used")
        if type(used) is not int or used < 0:
            raise WindowRequestGateError(
                f"ledger requests_used invalid ({used!r}); refusing to reset",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            )
        if "attempts" not in ledger:
            ledger["attempts"] = []
        elif not isinstance(ledger["attempts"], list):
            raise WindowRequestGateError(
                "ledger attempts must be a list; refusing to reset",
                error_code="WINDOW_GATE_LEDGER_CORRUPT",
                provider_id=provider_id,
            )
        return ledger

    def _persist(self, ledger: dict[str, object], *, provider_id: str) -> None:
        ledger["updated_ts"] = _now_utc_iso()
        payload = json.dumps(ledger, indent=2, ensure_ascii=False) + "\n"
        try:
            fd, tmp_path = tempfile.mkstemp(
                dir=str(self.ledger_path.parent),
                prefix=f".{self.ledger_path.name}.",
                suffix=".tmp",
            )
        except OSError as exc:
            raise WindowRequestGateError(
                f"unable to allocate temporary ledger file near {self.ledger_path}: {type(exc).__name__}",
                error_code="WINDOW_GATE_PERSIST_ERROR",
                provider_id=provider_id,
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            for _ in range(4):
                try:
                    os.replace(tmp_path, self.ledger_path)
                    break
                except PermissionError:
                    time.sleep(0.005)
            else:
                os.replace(tmp_path, self.ledger_path)
        except BaseException as exc:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
            if isinstance(exc, WindowRequestGateError):
                raise
            if isinstance(exc, OSError):
                raise WindowRequestGateError(
                    f"unable to persist ledger at {self.ledger_path}: {type(exc).__name__}",
                    error_code="WINDOW_GATE_PERSIST_ERROR",
                    provider_id=provider_id,
                ) from exc
            raise

    @contextlib.contextmanager
    def _locked(self, *, provider_id: str):
        key = str(self.ledger_path.resolve(strict=False))
        with _IN_PROCESS_LOCKS_GUARD:
            thread_lock = _IN_PROCESS_LOCKS.get(key)
            if thread_lock is None:
                thread_lock = threading.Lock()
                _IN_PROCESS_LOCKS[key] = thread_lock
        with thread_lock:
            try:
                self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
                handle = open(self.lock_path, "a+b")
            except OSError as exc:
                raise WindowRequestGateError(
                    f"unable to open window gate lock {self.lock_path}: {type(exc).__name__}",
                    error_code="WINDOW_GATE_LOCK_ERROR",
                    provider_id=provider_id,
                ) from exc
            locked = False
            try:
                if os.name == "nt":
                    handle.seek(0, os.SEEK_END)
                    if handle.tell() == 0:
                        handle.write(b"\0")
                        handle.flush()
                    deadline = time.monotonic() + self.lock_timeout_s
                    while True:
                        handle.seek(0)
                        try:
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError as exc:
                            if time.monotonic() >= deadline:
                                raise WindowRequestGateError(
                                    f"timed out acquiring window gate lock at {self.lock_path}",
                                    error_code="WINDOW_GATE_LOCK_TIMEOUT",
                                    provider_id=provider_id,
                                ) from exc
                            time.sleep(0.005)
                else:
                    deadline = time.monotonic() + self.lock_timeout_s
                    while True:
                        try:
                            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            locked = True
                            break
                        except OSError as exc:
                            if time.monotonic() >= deadline:
                                raise WindowRequestGateError(
                                    f"timed out acquiring window gate lock at {self.lock_path}",
                                    error_code="WINDOW_GATE_LOCK_TIMEOUT",
                                    provider_id=provider_id,
                                ) from exc
                            time.sleep(0.005)
                yield
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        if os.name == "nt":
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    handle.close()

    def snapshot(self) -> dict[str, object]:
        with self._locked(provider_id=self.provider_id):
            return self._load(provider_id=self.provider_id)

    def reserve(
        self,
        *,
        provider_id: str | None = None,
        action_class: str = "model_request",
    ) -> dict[str, object]:
        eff_provider_id = (
            provider_id
            if isinstance(provider_id, str) and provider_id
            else self.provider_id
        )
        eff_action_class = (
            action_class
            if isinstance(action_class, str) and action_class
            else "model_request"
        )
        with self._locked(provider_id=eff_provider_id):
            ledger = self._load(provider_id=eff_provider_id)
            attempts: list[dict[str, object]] = ledger["attempts"]  # type: ignore[assignment]
            seq = len(attempts) + 1
            ts = _now_utc_iso()
            used = int(ledger["requests_used"])  # type: ignore[arg-type]
            cap = int(ledger["cap"])  # type: ignore[arg-type]
            if used >= cap:
                record: dict[str, object] = {
                    "seq": seq,
                    "pid": self.pid,
                    "label": self.label,
                    "ts": ts,
                    "decision": "REJECTED",
                    "egress": False,
                    "provider_id": eff_provider_id,
                    "action_class": eff_action_class,
                    "error_code": WINDOW_REQUEST_CAP_EXCEEDED,
                    "detail": f"used={used} cap={cap}; send #{seq} blocked before egress",
                }
                attempts.append(record)
                self._persist(ledger, provider_id=eff_provider_id)
                return {
                    "decision": "REJECTED",
                    "error_code": WINDOW_REQUEST_CAP_EXCEEDED,
                    "seq": seq,
                    "requests_used": used,
                    "cap": cap,
                    "egress": False,
                    "record": record,
                }

            used += 1
            ledger["requests_used"] = used
            record = {
                "seq": seq,
                "pid": self.pid,
                "label": self.label,
                "ts": ts,
                "decision": "ADMITTED",
                "egress": True,
                "provider_id": eff_provider_id,
                "action_class": eff_action_class,
                "error_code": None,
                "detail": f"admitted as request #{used} of cap {cap}",
            }
            attempts.append(record)
            self._persist(ledger, provider_id=eff_provider_id)
            return {
                "decision": "ADMITTED",
                "error_code": None,
                "seq": seq,
                "requests_used": used,
                "cap": cap,
                "egress": True,
                "record": record,
            }

    def reserve_or_raise(
        self,
        *,
        provider_id: str | None = None,
        action_class: str = "model_request",
    ) -> dict[str, object]:
        eff_provider_id = (
            provider_id
            if isinstance(provider_id, str) and provider_id
            else self.provider_id
        )
        result = self.reserve(provider_id=eff_provider_id, action_class=action_class)
        if result["decision"] != "ADMITTED":
            raise WindowRequestCapExceeded(result, provider_id=eff_provider_id)
        return result


def reserve_active_window_gate(
    *,
    provider_id: str = "unknown",
    action_class: str = "model_request",
    environ: Mapping[str, str] | None = None,
) -> dict[str, object] | None:
    """Enforce the persistent window request gate when env config is active."""
    gate = PersistentWindowRequestGate.from_env(
        environ=environ, provider_id=provider_id
    )
    if gate is None:
        return None
    return gate.reserve_or_raise(
        provider_id=provider_id, action_class=action_class
    )


@dataclass(frozen=True)
class NormalizedModelUsage:
    tokens:int|None
    source:str

    def __post_init__(self):
        if self.tokens is not None and (type(self.tokens) is not int or self.tokens<0):
            raise ValueError('Usage tokens must be a measured nonnegative integer or unknown')
        if type(self.source) is not str or not self.source:
            raise ValueError('Usage measurement source is required')


@dataclass
class _Attempt:
    reservation_id:str
    response:object|None=None
    output_bytes:int=0
    complete:bool=False
    terminal:str|None=None
    overrun:bool=False


class BudgetedTransport:
    def __init__(self,*,transport,core,bounds:ResourceBounds,action_class='model_request',parent_reservation_id=None,child_session_id=None):
        if not isinstance(bounds,ResourceBounds):raise TypeError('Trusted finite request bounds required')
        if action_class not in ('model_request','summary'):raise ValueError('Model request class required')
        self.transport,self.core,self.bounds=transport,core,bounds
        if (parent_reservation_id is None)!=(child_session_id is None):raise ValueError("paired parent/child budget binding required")
        for value in (parent_reservation_id,child_session_id):
            if value is not None and (type(value) is not str or not value or value!=value.strip()):raise ValueError("strict parent/child identity required")
        self.parent_reservation_id=parent_reservation_id;self.child_session_id=child_session_id
        self.action_class=action_class
        self._current=None;self._by_response={};self._lock=threading.RLock()
        self.dispatch_count = 0
        self.on_provider_dispatch = None
        self._owner_thread=None;self._cancelled=threading.Event()

    def _begin(self, *, provider_dispatch=True):
        with self._lock:
            owner=threading.get_ident()
            if self._owner_thread is None:self._owner_thread=owner
            if self._owner_thread!=owner:raise RuntimeError('Only the request owner may dispatch')
            if provider_dispatch:
                reserve_active_window_gate(
                    provider_id=(
                        getattr(self.transport, 'provider_id', None)
                        or getattr(self.transport, '_provider_id', None)
                        or 'unknown'
                    ),
                    action_class=self.action_class,
                )
            if self._current is not None and self._current.terminal is None:
                self._settle(self._current,None)
            if self._cancelled.is_set():
                raise ProviderFailure("REQUEST_CANCELLED", kind=ProviderFailureKind.STREAM_INTERRUPTED,
                                      provider_id=getattr(self.transport, "provider_id", "unknown"))
            binding={} if self.parent_reservation_id is None else dict(parent_reservation_id=self.parent_reservation_id,child_session_id=self.child_session_id)
            reservation=self.core.reserve_budget(idempotency_key='request-'+uuid.uuid4().hex,
                action_class=self.action_class,bounds=self.bounds,**binding)
            self.core.dispatch_started(reservation.reservation_id)
            attempt=_Attempt(reservation.reservation_id)
            self._current=attempt
            if provider_dispatch:
                self.dispatch_count += 1
                if self.on_provider_dispatch is not None:
                    self.on_provider_dispatch()
            return attempt

    def settle_local_model_projection(self, *, output_bytes: int) -> bool:
        """Charge a logical model turn to the current owner with zero provider egress."""
        if self.action_class != "model_request" or type(output_bytes) is not int or not 0 <= output_bytes <= self.bounds.output_bytes:
            raise ValueError("LOCAL_MODEL_PROJECTION_OUTSIDE_BOUNDS")
        attempt = self._begin(provider_dispatch=False)
        try:
            attempt.output_bytes = output_bytes
            attempt.complete = True
            return not self._settle(attempt, NormalizedModelUsage(0, "local_model_cache")) and attempt.terminal == "known"
        finally:
            # Display/cache provenance never inherits a provider reservation.
            self._current = None

    def _settle(self,attempt,usage):
        with self._lock:
            if self._owner_thread!=threading.get_ident():
                raise RuntimeError('Only the request owner may settle Core usage')
            if attempt.terminal is not None:return attempt.overrun
            known=usage is not None and usage.tokens is not None and attempt.complete and not self._cancelled.is_set()
            actual=ResourceBounds(requests=1,tool_calls=0,tokens=usage.tokens,
                output_bytes=attempt.output_bytes,wall_seconds=0) if known else None
            receipt = self.core.settle_usage(attempt.reservation_id,actual=actual,
                outcome_certainty='known' if known else 'unknown')
            attempt.terminal='known' if known else 'unknown'
            attempt.overrun = getattr(receipt, 'overrun', False) is True
            return attempt.overrun

    def _send(self,request,method,kwargs):
        attempt=self._begin()
        try:
            response=getattr(self.transport,method)(request,**kwargs)
            attempt.response=response;attempt.output_bytes=len(response.body);attempt.complete=True
            self._by_response[id(response)]=attempt
            return response
        except BaseException:
            self._settle(attempt,None);raise

    def send(self,request,*,timeout_s):return self._send(request,'send',dict(timeout_s=timeout_s))

    def send_split(self,request,*,connect_timeout_s,request_timeout_s):
        if hasattr(self.transport,'send_split'):
            return self._send(request,'send_split',dict(connect_timeout_s=connect_timeout_s,request_timeout_s=request_timeout_s))
        return self.send(request,timeout_s=max(connect_timeout_s,request_timeout_s))

    def stream(self,request,*,timeout_s):
        attempt=self._begin()
        try:response=self.transport.stream(request,timeout_s=timeout_s)
        except BaseException:
            self._settle(attempt,None);raise
        def lines():
            exhausted=False
            try:
                for line in response.lines:
                    attempt.output_bytes+=len(line)
                    yield line
                exhausted=True;attempt.complete=True
            finally:
                try:
                    close = getattr(response.lines, "close", None)
                    if callable(close):
                        close()
                finally:
                    if not exhausted:
                        self._settle(attempt,None)
        wrapped=StreamResponse(response.status,response.headers,lines(),response.error_body)
        attempt.response=wrapped;self._by_response[id(wrapped)]=attempt
        return wrapped

    def finish_request(self,response,*,usage:NormalizedModelUsage|None):
        if usage is not None and not isinstance(usage,NormalizedModelUsage):raise TypeError('Decoder-normalized usage required')
        attempt=self._by_response.get(id(response))
        if attempt is None or not (attempt.response is response or any(alias is response for alias in getattr(attempt,'aliases',()))):
            raise ValueError('Response belongs to no budgeted request')
        return self._settle(attempt,usage)

    def fail_request(self,response):self.finish_request(response,usage=None)

    def alias_response(self,original,new):
        attempt=self._by_response.get(id(original))
        if attempt is None or attempt.response is not original:
            raise ValueError('Original response belongs to no budgeted request')
        if id(new) in self._by_response:
            raise ValueError('Assembled response already belongs to a request')
        self._by_response[id(new)]=attempt
        # Keep exact object identities; the alias is an explicit decoder operation.
        aliases=getattr(attempt,'aliases',None)
        if aliases is None:attempt.aliases=[]
        attempt.aliases.append(new)

    def fail_current_request(self):
        if self._current is not None:return self._settle(self._current,None)
        return False

    def completion_binding(self):
        """Return the owner's latest terminal transport facts, without querying Core."""
        with self._lock:
            if self._owner_thread is None:return None
            if self._owner_thread!=threading.get_ident():
                raise RuntimeError('Only the request owner may read completion binding')
            attempt=self._current
            if attempt is None or attempt.terminal not in ('known','unknown'):return None
            return dict(reservation_id=attempt.reservation_id,output_bytes=attempt.output_bytes,terminal=attempt.terminal)

    def cancel(self):
        with self._lock:
            self._cancelled.set()
        if hasattr(self.transport,'cancel'):self.transport.cancel()

    def reset_cancel(self):
        self._cancelled.clear()
        if hasattr(self.transport,'reset_cancel'):self.transport.reset_cancel()
