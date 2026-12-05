"""Shared fixtures for the MC1 test suite.

Everything here is **synthetic**. No real credentials, no personal file content, no real API
responses, and no real user prompt text appears in any fixture -- per the MC1 privacy rule.
Workspace paths are synthetic (`C:/ws/<name>`) unless a test is explicitly measuring host path
behaviour, in which case it uses `tmp_path`.
"""

from __future__ import annotations

import hashlib
import sys
import threading
from pathlib import Path

import pytest

#: The package lives under src/ and is not installed in this environment.
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from zonghe_model_cache import workspace_namespace  # noqa: E402

#: A synthetic namespace, so tests never depend on this machine real path.
NS_A = "ws-" + hashlib.sha256(b"C:/ws/alpha").hexdigest()[:32]
NS_B = "ws-" + hashlib.sha256(b"C:/ws/beta").hexdigest()[:32]

#: A small, non-sensitive tool declaration used by tool-bearing vectors.
TOOL_ALPHA = {
    "type": "function",
    "function": {
        "name": "alpha",
        "description": "Synthetic tool alpha.",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
}

TOOL_BETA = {
    "type": "function",
    "function": {
        "name": "beta",
        "description": "Synthetic tool beta.",
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
    },
}


def make_request(
    *,
    namespace: str = NS_A,
    provider_id: str = "sensenova",
    model_id: str = "deepseek-flash",
    system: str = "SYSTEM BYTES",
    user: str = "USER BYTES",
    stream: bool = False,
    tools: object = None,
    tool_choice: object = None,
    epoch: int = 1,
) -> dict:
    """Build a candidate canonical request. Tools/tool_choice are added only when given."""
    request: dict = {
        "cache_contract_epoch": epoch,
        "workspace_namespace": namespace,
        "provider_id": provider_id,
        "model_id": model_id,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": stream,
    }
    if tools is not None:
        request["tools"] = tools
    if tool_choice is not None:
        request["tool_choice"] = tool_choice
    return request


@pytest.fixture
def synthetic_workspace(tmp_path: Path) -> Path:
    """A real temporary directory, for tests that measure actual host path behaviour."""
    root = tmp_path / "workspace"
    root.mkdir()
    return root


@pytest.fixture
def module_src_path() -> str:
    return str(SRC)


# ======================================================================================
# MC2 fixtures -- durable response CAS
# ======================================================================================

#: A second synthetic namespace, used for cross-workspace isolation controls.
NS_MC2_A = "ws-" + hashlib.sha256(b"C:/ws/mc2-alpha").hexdigest()[:32]
NS_MC2_B = "ws-" + hashlib.sha256(b"C:/ws/mc2-beta").hexdigest()[:32]


def make_store_request(
    *,
    namespace: str = NS_MC2_A,
    provider_id: str = "sensenova",
    model_id: str = "deepseek-flash",
    user: str = "USER BYTES",
    stream: bool = False,
) -> dict:
    """A synthetic canonical request for MC2 store tests. No real prompt content."""
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": namespace,
        "provider_id": provider_id,
        "model_id": model_id,
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": user},
        ],
        "stream": stream,
    }


def make_response(*, kind: str = "PROPOSE_FINISH", rationale: str = "the work is complete") -> dict:
    """A synthetic normalized canonical response."""
    return {"cache_contract_epoch": 1, "kind": kind, "rationale": rationale}


def make_tool_call_response() -> dict:
    """A well-formed TOOL_CALL response: valid against the RESPONSE schema, NON_CACHEABLE."""
    return {
        "cache_contract_epoch": 1,
        "kind": "TOOL_CALL",
        "rationale": "calling a tool",
        "action": "read_file",
        "resource": "notes.txt",
        "args_digest": "a" * 32,
    }


@pytest.fixture
def store_root(tmp_path: Path) -> Path:
    """A dedicated host-private store root, isolated per test.

    Not inside the workspace under test and not inside any checkout -- the location policy MC2
    requires for qualification.
    """
    root = tmp_path / "mc2-store"
    root.mkdir()
    return root


@pytest.fixture
def store(store_root: Path):
    """An open durable response store in a disposable root."""
    from zonghe_model_cache import DurableResponseStore

    return DurableResponseStore(store_root / "cache.sqlite3")


# ======================================================================================
# MC3 fixtures -- single-flight coordination
# ======================================================================================


def make_profile(**overrides):
    """An ExecutionProfile with non-secret identity strings only."""
    from zonghe_model_cache import ExecutionProfile

    return ExecutionProfile(**overrides)


def make_flight_key(cache_key_suffix: str = "default", profile=None):
    """A FlightKey whose cache-key half is derived from a synthetic suffix.

    Derived through the real MC1/MC2 canonical key encoding rather than a raw byte literal, so the tests
    exercise the same composition production would use.
    """
    import hashlib

    from zonghe_model_cache import flight_key_for

    cache_key_bytes = hashlib.sha256(f"synthetic-cache-key:{cache_key_suffix}".encode("utf-8")).digest()
    return flight_key_for(cache_key_bytes, profile)


def wait_for_flight_registrations(count: int, *, timeout: float = 60):
    """Require each caller to join before the first caller can start the producer."""
    registered = threading.Barrier(count, timeout=timeout)

    def hook(phase: str) -> None:
        if phase == "waiter_registered":
            registered.wait()

    return hook


@pytest.fixture
def coordinator():
    """A fresh process-local coordinator per test."""
    from zonghe_model_cache import SingleFlightCoordinator

    return SingleFlightCoordinator()


# ======================================================================================
# MC3-R1 section 13/14 -- thread-exception ownership
# ======================================================================================


class ClaimedThreadExceptions:
    """A SCOPED claim on thread exceptions, so expected ones never become background noise.

    The problem this solves: MC3 has two legitimate sources of thread exceptions that must not be silently
    normalized.

      1. A **test thread** may let an *expected* waiter exception escape (a cancelled or timed-out waiter
         raising in the thread that awaited it). Those belong in a result container, not in a warning.
      2. The **producer worker** deliberately RE-RAISES a process-control BaseException after publishing a
         typed failure (the accepted D-1 boundary). Production must keep re-raising, so the test must
         explicitly CLAIM that exception rather than suppress it.

    Installed as a scoped threading.excepthook for the duration of one test. Every captured exception is
    recorded, and the test asserts on it afterwards. An exception that was NOT expected is re-surfaced as a
    pytest failure, so an unexpected thread exception still turns the test RED -- the hook is a claim, not a
    blanket silencer.
    """

    def __init__(self, expected: tuple[type[BaseException], ...] = ()) -> None:
        self.expected = expected
        self.captured: list[BaseException] = []
        self.unexpected: list[BaseException] = []
        self._previous = None

    def _hook(self, args) -> None:
        exc = args.exc_value
        self.captured.append(exc)
        if not isinstance(exc, self.expected):
            self.unexpected.append(exc)

    def __enter__(self) -> "ClaimedThreadExceptions":
        self._previous = threading.excepthook
        threading.excepthook = self._hook
        return self

    def __exit__(self, *exc_info) -> bool:
        threading.excepthook = self._previous
        if self.unexpected:
            names = ", ".join(sorted({type(e).__name__ for e in self.unexpected}))
            raise AssertionError(
                "an UNEXPECTED thread exception escaped: "
                + names
                + ". Thread exceptions must be either claimed as expected or fixed in the test."
            )
        return False

    def count_of(self, exc_type: type[BaseException]) -> int:
        return sum(1 for exc in self.captured if isinstance(exc, exc_type))


@pytest.fixture
def counted_producer():
    """A producer factory that counts invocations and can be gated on an event.

    Returns `(make, calls)` where `make` builds a producer. Barriers/events are used instead of sleeps so
    races are deterministic rather than timing-dependent.
    """
    import threading

    calls: list[int] = []
    started = threading.Event()
    release = threading.Event()

    def make(value="shared-result", *, hold=False, fail_with=None, on_start=None):
        def producer(flight):
            calls.append(1)
            if on_start is not None:
                on_start()
            started.set()
            if hold:
                release.wait(timeout=30)
            if fail_with is not None:
                raise fail_with
            return value

        return producer

    return make, calls, started, release



