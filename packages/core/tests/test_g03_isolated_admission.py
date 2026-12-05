"""G03.4 S3-a — the admission record is single-use, expiring, and bound.

These are the Core-side controls that do not need a live peer: an admission is consumed exactly
once, a stale one is refused, and one issued for a different demand/invocation/reservation is
refused rather than matched by position.
"""
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from veritas.durable_authority import AuthorityRefused
from veritas.native_isolation import NativeIsolationService


class _Store:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    @contextmanager
    def _tx(self):
        yield self.db
        self.db.commit()

    def clock(self):
        return self.now


def _service():
    store = _Store()
    return NativeIsolationService(store, None, {"version": 1}), store


def _admit(store, *, admission_id="isolation-1", expires="2026-01-01T12:05:00Z",
           demand="d-1", invocation="i-1", reservation="r-1"):
    payload = dict(admission_id=admission_id, demand_id=demand, invocation_id=invocation,
                   reservation_id=reservation, expires_at=expires)
    store.db.execute("INSERT INTO native_isolation_admissions VALUES(?,?,?,?,?,0)",
                     (admission_id, "run-1", demand, invocation, json.dumps(payload)))
    return payload


def test_an_admission_is_single_use():
    service, store = _service()
    _admit(store)
    with store._tx() as db:
        service.consume(db, "run-1", "isolation-1", "d-1", "i-1", "r-1")
    with pytest.raises(AuthorityRefused) as refused:
        with store._tx() as db:
            service.consume(db, "run-1", "isolation-1", "d-1", "i-1", "r-1")
    assert refused.value.code == "ISOLATION_ADMISSION_ALREADY_USED"


def test_an_expired_admission_is_refused():
    service, store = _service()
    _admit(store, expires="2026-01-01T11:59:59Z")
    with pytest.raises(AuthorityRefused) as refused:
        with store._tx() as db:
            service.consume(db, "run-1", "isolation-1", "d-1", "i-1", "r-1")
    assert refused.value.code == "ISOLATION_ADMISSION_EXPIRED"


def test_an_admission_bound_to_another_invocation_is_refused():
    service, store = _service()
    _admit(store)
    with pytest.raises(AuthorityRefused) as refused:
        with store._tx() as db:
            service.consume(db, "run-1", "isolation-1", "d-1", "i-2", "r-1")
    assert refused.value.code == "ISOLATION_ADMISSION_MISMATCH"


def test_an_unknown_admission_is_refused():
    service, store = _service()
    with pytest.raises(AuthorityRefused) as refused:
        with store._tx() as db:
            service.consume(db, "run-1", "isolation-missing", "d-1", "i-1", "r-1")
    assert refused.value.code == "ISOLATION_ADMISSION_REQUIRED"


def test_no_policy_means_no_admission_at_all():
    store = _Store()
    service = NativeIsolationService(store, None, None)
    assert service.enabled is False
    with pytest.raises(AuthorityRefused) as refused:
        service.admit("run-1", "holder", 1, {})
    assert refused.value.code == "ISOLATION_POLICY_NOT_CONFIGURED"


class _Acceptance:
    """Synthetic authority inputs; admission itself remains the production service."""

    def __init__(self, workspace, declared_argv):
        self.spec = SimpleNamespace(repo_root=str(workspace))
        self.check = dict(check_id="check-1", argv=declared_argv)
        self.binding = dict(task_id="task-1", workspace_id="workspace-1",
                            authority_revision=1, engine_generation=1, holder="holder-1",
                            owner_epoch=1, authority_digest="synthetic-authority")

    def _binding(self, db, run, holder, epoch):
        assert (run, holder, epoch) == ("run-1", "holder-1", 1)
        return self.binding

    def _fresh_demand(self, db, run, demand_id, binding):
        assert (run, demand_id, binding) == ("run-1", "demand-1", self.binding)
        return (dict(invocation_id="invocation-1", check=self.check,
                     expires_at="2026-01-01T12:05:00Z"),
                SimpleNamespace(check_id="check-1"))


@pytest.fixture
def admission_fixture(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    staging_root = tmp_path / "staging"
    execution_cwd = staging_root / "run-1"
    execution_cwd.mkdir(parents=True)
    interpreter = tmp_path / "dedicated-python.exe"
    interpreter_bytes = b"synthetic interpreter identity; never execute\n"
    interpreter.write_bytes(interpreter_bytes)
    stores = []

    def make(declared_argv):
        store = _Store()
        stores.append(store)
        store.db.execute("CREATE TABLE native_checks(demand_id TEXT)")
        policy = dict(version=1, interpreter_path=str(interpreter),
                      staging_root=str(staging_root), max_timeout_s=60)
        service = NativeIsolationService(store, _Acceptance(workspace, declared_argv), policy)
        policy_json = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        data = dict(demand_id="demand-1", check_id="check-1", invocation_id="invocation-1",
                    reservation_id="reservation-1", interpreter_path=str(interpreter),
                    interpreter_sha256=hashlib.sha256(interpreter_bytes).hexdigest(),
                    policy_digest=hashlib.sha256(policy_json.encode("utf-8")).hexdigest(),
                    execution_cwd=str(execution_cwd))
        return service, store, data

    yield make
    for store in stores:
        store.db.close()


_DECLARED_AND_GUARDED_ARGV = [
    (["python", "check.py"], ["-I", "-B", "check.py"]),
    (["python3", "check.py"], ["-I", "-B", "check.py"]),
    (["py", "check.py"], ["-I", "-B", "check.py"]),
    (["pytest", "-q", "tests/check.py"],
     ["-I", "-B", "-m", "pytest", "-q", "tests/check.py"]),
]


@pytest.mark.parametrize(("declared_argv", "execution_tail"), _DECLARED_AND_GUARDED_ARGV,
                         ids=["python", "python3", "py", "pytest"])
def test_guarded_execution_argv_is_admitted(admission_fixture, declared_argv, execution_tail):
    service, store, data = admission_fixture(declared_argv)
    execution_argv = [data["interpreter_path"], *execution_tail]
    result = service.admit("run-1", "holder-1", 1, dict(data, execution_argv=execution_argv))
    assert result["execution_argv"] == execution_argv
    row = store.db.execute("SELECT payload, consumed FROM native_isolation_admissions").fetchone()
    assert json.loads(row["payload"]) == result
    assert row["consumed"] == 0


@pytest.mark.parametrize(("declared_argv", "execution_tail"), _DECLARED_AND_GUARDED_ARGV,
                         ids=["python", "python3", "py", "pytest"])
@pytest.mark.parametrize("variant", ["legacy_unguarded", "removed_I", "removed_B", "unrelated_arg"])
def test_unguarded_or_changed_execution_argv_is_refused_before_admission(
        admission_fixture, declared_argv, execution_tail, variant):
    service, store, data = admission_fixture(declared_argv)
    changed_tail = list(execution_tail)
    if variant in ("legacy_unguarded", "removed_B"):
        changed_tail.remove("-B")
    elif variant == "removed_I":
        changed_tail.remove("-I")
    else:
        changed_tail.append("--unrelated-argument")
    execution_argv = [data["interpreter_path"], *changed_tail]
    with pytest.raises(AuthorityRefused) as refused:
        service.admit("run-1", "holder-1", 1, dict(data, execution_argv=execution_argv))
    assert refused.value.code == "ISOLATION_ARGV_MISMATCH"
    assert store.db.execute("SELECT count(*) FROM native_isolation_admissions").fetchone()[0] == 0


def test_unsupported_program_is_refused_before_admission(admission_fixture):
    service, store, data = admission_fixture(["node", "check.js"])
    execution_argv = [data["interpreter_path"], "-I", "-B", "check.js"]
    with pytest.raises(AuthorityRefused) as refused:
        service.admit("run-1", "holder-1", 1, dict(data, execution_argv=execution_argv))
    assert refused.value.code == "ISOLATION_PROGRAM_UNSUPPORTED"
    assert store.db.execute("SELECT count(*) FROM native_isolation_admissions").fetchone()[0] == 0


def test_interpreter_digest_mismatch_is_refused_before_admission(admission_fixture):
    """R21 (D6b/G03.5 matrix correction): a declared interpreter digest that does not match the
    dedicated interpreter's actual bytes is refused AT ADMISSION with ISOLATION_INTERPRETER_CHANGED
    -- before any process, with zero admission rows. The same fixture admits when the digest
    matches (test_guarded_execution_argv_is_admitted), so the refusal is the digest's doing."""
    service, store, data = admission_fixture(["pytest", "-q", "tests/check.py"])
    execution_argv = [data["interpreter_path"], "-I", "-B", "-m", "pytest", "-q", "tests/check.py"]
    tampered = dict(data, interpreter_sha256="0" * 64)
    with pytest.raises(AuthorityRefused) as refused:
        service.admit("run-1", "holder-1", 1, dict(tampered, execution_argv=execution_argv))
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"
    assert store.db.execute("SELECT count(*) FROM native_isolation_admissions").fetchone()[0] == 0


def test_interpreter_file_tamper_after_declaration_is_refused(admission_fixture):
    """R21: the interpreter FILE itself changed after the Host declared its digest. Core
    recomputes the digest from the actual bytes at admission and refuses the stale declaration
    with ISOLATION_INTERPRETER_CHANGED -- zero admission rows, no process."""
    service, store, data = admission_fixture(["pytest", "-q", "tests/check.py"])
    execution_argv = [data["interpreter_path"], "-I", "-B", "-m", "pytest", "-q", "tests/check.py"]
    interpreter = Path(data["interpreter_path"])
    interpreter.write_bytes(interpreter.read_bytes() + b"# tampered after declaration\n")
    with pytest.raises(AuthorityRefused) as refused:
        service.admit("run-1", "holder-1", 1, dict(data, execution_argv=execution_argv))
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"
    assert store.db.execute("SELECT count(*) FROM native_isolation_admissions").fetchone()[0] == 0
