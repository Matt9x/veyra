"""R9 C3-B — real Lease integration over the ABI/0.4 wire, its process-lifetime model,
and the proof that a lease is not authority.

**The measured topology.** One `RealCoreClient` owns ONE peer process, and one peer owns
ONE lease universe: there is no second connection to share, so a second writer only ever
exists (a) inside one peer — the same client acquiring as a different holder — or (b) on
a second peer process, which the §11 experiment shows does NOT see the first peer's
lease. Both are proven here, over the real wire, and the classification is recorded on
the experiment.

**Expiry** is proven through Core's own deterministic clock seam (`LeaseManager(clock=...)`
— Core's existing test seam for exactly this) with the manager's real 120s TTL, plus the
wire-level lifecycle that maps onto it. No production TTL override is added anywhere.

A measured finding recorded for the report: the peer does not yet forward the wire's
`ttl_seconds` to its LeaseManager (the manager's 120 s default governs every acquire);
the field is transport-declared but not honored. Lease non-authority — the load-bearing
property — is unaffected.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
)
from zonghe_runtime.runtime.real_core_client import build_production_core_client

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"


@pytest.fixture()
def lease_world(tmp_path):
    """One real peer + one open run; extra PEER PROCESSES spawned per-test share the meta."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    meta = tmp_path / "meta"
    meta.mkdir()
    (meta / "workspace").mkdir()
    spec = {
        "task_id": "T-C3B", "spec_version": 2, "repo_root": str(meta / "workspace"),
        "request": "lease integration",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the artifact exists",
             "evidence_method": "read_file"},
        ],
    }
    (meta / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    profile = tmp_path / "operator-profile.json"
    profile.write_text(
        json.dumps({"policy_version": "v2",
                    "rules": [{"capabilities": ["write"], "authorization": "allow"}]}),
        encoding="utf-8",
    )

    def make_client() -> RealCoreClient:
        return build_production_core_client(
            core_root=CORE_ROOT, meta_root=meta, permission_profile=profile,
        )

    client = make_client()
    opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
    client.epoch = opened.authority_epoch
    client.run_key = "k1"
    yield client, make_client, meta, tmp_path
    client.close()


def _lease(client: RealCoreClient, op: LeaseOp, holder: str):
    answer = client.lease(LeaseRequest(op=op, holder=holder), authority_epoch=client.epoch)
    assert not isinstance(answer, ABIRefusal), answer
    return answer


class TestLeaseLifecycleOnOnePeer:
    def test_acquire_heartbeat_second_writer_conflict_release_reacquire(self, lease_world) -> None:
        """The full lifecycle inside ONE lease universe: the holder, a heartbeat, a second
        writer refused while the lease reserves, release, and reacquire by another holder."""
        client, make_client, meta, tmp = lease_world

        acquired = _lease(client, LeaseOp.ACQUIRE, "runtime-a")
        assert acquired.granted is True
        assert acquired.expiry_epoch_seconds is not None

        # Re-acquiring as the holder is idempotent (Core's own resume rule).
        again = _lease(client, LeaseOp.ACQUIRE, "runtime-a")
        assert again.granted is True

        heartbeat = _lease(client, LeaseOp.HEARTBEAT, "runtime-a")
        assert heartbeat.granted is True

        # The second writer, in the SAME lease universe, is refused while the lease
        # reserves — Core raises StaleLease, the wire answers granted=false.
        conflicting = _lease(client, LeaseOp.ACQUIRE, "runtime-b")
        assert conflicting.granted is False, conflicting

        released = _lease(client, LeaseOp.RELEASE, "runtime-a")
        assert released.granted is True

        reacquired = _lease(client, LeaseOp.ACQUIRE, "runtime-b")
        assert reacquired.granted is True

        # ... and the original holder is now the refused one.
        after_release = _lease(client, LeaseOp.ACQUIRE, "runtime-a")
        assert after_release.granted is False

    def test_release_by_a_non_holder_is_refused(self, lease_world) -> None:
        client, make_client, meta, tmp = lease_world
        assert _lease(client, LeaseOp.ACQUIRE, "runtime-a").granted is True
        # Only the holder may release: another name cannot kill the reservation...
        stranger = _lease(client, LeaseOp.RELEASE, "runtime-b")
        assert stranger.granted is False
        # ...and the lease still reserves afterwards.
        assert _lease(client, LeaseOp.ACQUIRE, "runtime-b").granted is False


class TestPeerLifetimeExperiment:
    def test_the_lease_is_ephemeral_and_scoped_to_one_peer_process(self, lease_world) -> None:
        """The §11 experiment, measured and classified.

        Peer A holds; a client on peer B (same meta root, same store, DIFFERENT peer
        process) acquires without conflict — the lease universe is per-process. After
        peer A is killed, a new peer C answers from an empty universe the same way.

        Classification (recorded, not assumed): the lease is **ephemeral mutual exclusion
        scoped to one Core peer process**. It is not durable coordination, and no
        production component treats it as such: what stops a second writer from corrupting
        the run is Core's store layer — settlement identity, upsert-once rows, derived
        authority ids — whose fail-closed behavior the C2 controls prove. The lease answers
        "who may act now, as seen by THIS Core process"; it was never "who owns the truth".
        """
        client_a, make_client, meta, tmp = lease_world

        acquired = _lease(client_a, LeaseOp.ACQUIRE, "runtime-a")
        assert acquired.granted is True

        # A second PEER PROCESS (fresh LeaseManager, same store).
        client_b = make_client()
        try:
            opened_b = client_b.open_run(
                OpenRunRequest(spec_ref="spec.json", idempotency_key=client_a.run_key)
            )
            client_b.epoch = opened_b.authority_epoch
            from_b = _lease(client_b, LeaseOp.ACQUIRE, "runtime-b")
            assert from_b.granted is True, (
                "measured: the second peer process does not see peer A's lease"
            )
        finally:
            client_b.close()

        # Kill peer A outright; the Runtime observes a typed transport death (already
        # covered by C2-N6), then a NEW peer answers from an empty universe.
        client_a._proc.kill()
        client_a._proc.wait(timeout=30)
        client_a._proc = None

        client_c = make_client()
        try:
            opened_c = client_c.open_run(
                OpenRunRequest(spec_ref="spec.json", idempotency_key=client_a.run_key)
            )
            client_c.epoch = opened_c.authority_epoch
            from_c = _lease(client_c, LeaseOp.ACQUIRE, "runtime-c")
            assert from_c.granted is True, (
                "measured: a restarted peer starts with an empty lease universe"
            )
        finally:
            client_c.close()


class TestLeaseIsNotAuthority:
    def test_lease_operations_move_no_authority(self, lease_world) -> None:
        client, make_client, meta, tmp = lease_world
        import sqlite3

        def authority_state() -> tuple[int, str]:
            with sqlite3.connect(str(meta / "T-C3B" / "state.sqlite3")) as connection:
                count = int(connection.execute(
                    "SELECT COUNT(*) FROM events e JOIN runs r ON r.run_id = e.run_id"
                    " WHERE r.task_id = 'T-C3B'"
                    " AND e.kind IN ('CRITERION_PROPOSED', 'CRITERION_ACCEPTED')"
                ).fetchone()[0])
            revision = client.task_authority(authority_epoch=client.epoch).require().authority_revision
            return count, revision

        before = authority_state()
        assert _lease(client, LeaseOp.ACQUIRE, "runtime-a").granted is True
        assert _lease(client, LeaseOp.HEARTBEAT, "runtime-a").granted is True
        assert _lease(client, LeaseOp.RELEASE, "runtime-a").granted is True
        after = authority_state()
        assert after == before, "a lease operation moved authority"

    def test_the_lease_answer_carries_no_authority_vocabulary(self, lease_world) -> None:
        """The signed LeaseResult fields are exactly the answer's surface: no verdict, no
        DONE, no criterion, no evidence, no revision."""
        client, make_client, meta, tmp = lease_world
        answer = _lease(client, LeaseOp.ACQUIRE, "runtime-a")
        assert set(answer.model_dump()) == {
            "op", "granted", "expiry_epoch_seconds", "holder", "reason",
        }
        assert not hasattr(answer, "verdict")
        assert not hasattr(answer, "done")
        assert not hasattr(answer, "criterion")
        assert not hasattr(answer, "evidence")

    def test_losing_the_lease_does_not_change_what_core_says_the_task_means(
        self, lease_world
    ) -> None:
        """Within one universe: runtime-b takes over after runtime-a's lease is released;
        runtime-a's authority read is unchanged by having lost the lease."""
        client, make_client, meta, tmp = lease_world
        assert _lease(client, LeaseOp.ACQUIRE, "runtime-a").granted is True
        assert _lease(client, LeaseOp.RELEASE, "runtime-a").granted is True
        assert _lease(client, LeaseOp.ACQUIRE, "runtime-b").granted is True
        projection = client.task_authority(authority_epoch=client.epoch).require()
        assert projection.authority_revision == "0"
        assert [c.criterion_id for c in projection.criteria] == ["C-1"]


class TestExpiryThroughCoreClockSeam:
    """Exact expiry, through Core's own deterministic clock seam.

    The peer's LeaseManager takes a `clock` — the seam exists so expiry can be tested
    exactly without waiting out the real 120 s TTL and without any production override.
    The wire-level lifecycle above proves the mapping; this proves the time semantics
    under it, at the layer where the clock lives.
    """

    def test_ttl_expiry_permits_takeover_and_refuses_the_expired_holder(self) -> None:
        import sys

        sys.path.insert(0, str(CORE_ROOT / "src"))
        from veritas.lease import LeaseManager, LeaseState

        class Clock:
            def __init__(self) -> None:
                self.now_value = 1000.0

            def __call__(self) -> float:
                return self.now_value

        clock = Clock()
        manager = LeaseManager(clock=clock)  # the production default TTL: 120 s

        first = manager.acquire("run-x", "runtime-a")
        assert first.lease is not None and first.lease.state is LeaseState.HELD

        # Inside the TTL: a second writer is refused (StaleLease raises).
        clock.now_value += 60
        with pytest.raises(Exception) as excinfo:
            manager.acquire("run-x", "runtime-b")
        assert "STALE_LEASE" in str(excinfo.value)

        # After expiry the takeover is permitted...
        clock.now_value += 61  # 121 s: past the 120 s TTL
        takeover = manager.acquire("run-x", "runtime-b")
        assert takeover.lease is not None and takeover.lease.state is LeaseState.HELD

        # ...and the expired holder's heartbeat does not come back to life: Core raises
        # StaleLease at the non-holder (the wire maps that to granted=false).
        with pytest.raises(Exception) as excinfo:
            manager.heartbeat("run-x", "runtime-a")
        assert "STALE_LEASE" in str(excinfo.value)

    def test_heartbeat_staleness_does_not_release_the_reservation(self) -> None:
        """Core's own rule, re-proven at the seam: a quiet holder still reserves until the
        TTL expires — loss is a report, expiry is the permission to take over."""
        import sys

        sys.path.insert(0, str(CORE_ROOT / "src"))
        from veritas.lease import LeaseManager

        class Clock:
            def __init__(self) -> None:
                self.now_value = 0.0

            def __call__(self) -> float:
                return self.now_value

        clock = Clock()
        manager = LeaseManager(clock=clock)
        assert manager.acquire("run-y", "runtime-a").lease is not None
        clock.now_value += 40  # past the 30 s heartbeat window, inside the 120 s TTL
        manager.heartbeat("run-y", "runtime-a")  # may report the loss; that is a report
        with pytest.raises(Exception) as excinfo:
            manager.acquire("run-y", "runtime-b")
        assert "STALE_LEASE" in str(excinfo.value)
        clock.now_value += 200  # past the TTL: takeover finally permitted
        assert manager.acquire("run-y", "runtime-b").lease is not None
