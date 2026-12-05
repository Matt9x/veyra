"""R9 C3-A — real TaskAuthority integration, proven against the real Core.

The production chain under test:

    RealCoreClient -> view(TASK_AUTHORITY) -> TaskAuthorityProjection -> (recovery boundary)
    -> snapshot_from_core_projection -> the resumed loop's Z1 snapshot

with the authority revision itself derived ONLY by Core
(`runner.derive_effective_authority` over Core-owned authority events). Nothing here
exercises a manually-instantiated fixture for the authority answer: every read goes over
the real ABI/0.4 wire, and the one authority transition in the suite is performed by
Core's OWN authority write path (`append_authority_event` with derived event ids, the
authority principals check, and the acceptance chain rules) in a separate Core process —
never through any Runtime-side call.

Fail-closed controls (§8) prove the other direction: an unavailable projection is a typed
stop, a malformed one a contract violation, a locally incremented epoch is refused by
Core itself, a stale cached authority is detectable, and no Guest payload can move the
authority.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    AuthorityUnavailable,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
    SettleEffectRequest,
    TaskAuthorityResult,
    ViewName,
    ViewRequest,
)
from zonghe_runtime.runtime.real_core_client import (
    CoreContractViolation,
    RealCoreClient,
    build_production_core_client,
)
from zonghe_runtime.runtime.recovery import recover
from zonghe_runtime.runtime.context import TASK_AUTHORITY_ORIGIN_CORE, snapshot_from_core_projection

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"
CORE_SRC = CORE_ROOT / "src"


def _binding(tool: str, args_digest: str) -> str:
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


#: Core's own authority write path, run as a separate Core process: a criterion proposal
#: raised and accepted through `append_authority_event` with the derived event ids, the
#: authority principal, and the acceptance chain rules. This is exactly how Core's runner
#: and application write authority — the Runtime has no part in it beyond observing the
#: revision afterwards.
AUTHORITY_TRANSITION = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from veritas.store import StateStore
from veritas.runner import (
    append_authority_event,
    acceptance_logical_key,
    criterion_proposal_digest,
)
from veritas.contracts import CriterionProposal, CURRENT_SPEC_VERSION, VERIFICATION_POLICY_VERSION
from veritas.events import EventKind

meta, task_id, run_id = sys.argv[2], sys.argv[3], sys.argv[4]
store = StateStore(Path(meta) / task_id / "state.sqlite3")
proposal = CriterionProposal(
    proposal_id="prop-c3a-1", description="the extra accepted criterion",
    evidence_method="read_file", evidence_paths=[], authority_revision=0,
)
correlation = "c3a-authority-transition"
occurred = "2026-09-26T00:00:00+00:00"
proposal_receipt = append_authority_event(
    store, kind=EventKind.CRITERION_PROPOSED,
    payload={
        "proposal_id": proposal.proposal_id, "description": proposal.description,
        "evidence_method": proposal.evidence_method, "evidence_paths": [],
        "proposal_digest": criterion_proposal_digest(proposal),
        "raised_by": "local_operator", "reason": "C3-A real authority transition",
        "authority_revision": 0,
    },
    logical_key=f"criterion-proposed:{proposal.proposal_id}",
    correlation_id=correlation, occurred_at=occurred, run_id=run_id, task_id=task_id,
)
acceptance_receipt = append_authority_event(
    store, kind=EventKind.CRITERION_ACCEPTED,
    payload={
        "proposal_id": proposal.proposal_id,
        "proposal_digest": criterion_proposal_digest(proposal),
        "criterion_id": "accepted-1", "accepted_by": "local_operator",
        "base_authority_revision": 0, "resulting_authority_revision": 1,
        "spec_version": CURRENT_SPEC_VERSION,
        "policy_version": VERIFICATION_POLICY_VERSION,
        "logical_key": acceptance_logical_key(task_id, proposal.proposal_id),
    },
    logical_key=acceptance_logical_key(task_id, proposal.proposal_id),
    correlation_id=correlation, occurred_at=occurred, run_id=run_id, task_id=task_id,
)
print(json.dumps({"proposal": proposal_receipt, "acceptance": acceptance_receipt}))
"""


@pytest.fixture()
def ta_world(tmp_path):
    """A real peer, a real client, and one open run with a single base criterion."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    spec = {
        "task_id": "T-C3A", "spec_version": 2, "repo_root": str(workspace),
        "request": "authority integration",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the base criterion",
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
    client = build_production_core_client(
        core_root=CORE_ROOT, meta_root=meta, permission_profile=profile,
    )
    client.workspace = workspace
    client.meta = meta
    opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
    yield client, opened.run_id, opened.authority_epoch, meta, tmp_path
    client.close()


def _transition(meta: pathlib.Path, task_id: str, run_id: str) -> dict:
    result = subprocess.run(
        [sys.executable, "-c", AUTHORITY_TRANSITION, str(CORE_SRC), str(meta), str(task_id), str(run_id)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
    )
    assert result.returncode == 0, result.stderr[-400:]
    return json.loads(result.stdout)


# ======================================================================================
# The positive matrix (§7)
# ======================================================================================


class TestTaskAuthorityPositive:
    def test_ta1_fresh_task_reads_the_base_revision(self, ta_world) -> None:
        client, run_id, epoch, meta, tmp = ta_world
        answer = client.task_authority(authority_epoch=epoch)
        assert answer.available is True
        projection = answer.require()
        # TA-1: the base task's revision, derived by Core from its own (empty) event chain.
        assert projection.authority_revision == "0"
        assert projection.origin == "CORE"
        assert [c.criterion_id for c in projection.criteria] == ["C-1"]
        assert projection.spec_ref == "T-C3A"

    def test_ta2_real_accepted_transition_moves_the_revision_and_the_runtime_observes_it(
        self, ta_world
    ) -> None:
        client, run_id, epoch, meta, tmp = ta_world
        before = client.task_authority(authority_epoch=epoch).require()
        assert before.authority_revision == "0"

        receipts = _transition(meta, "T-C3A", run_id)
        assert receipts["acceptance"]["replayed"] is False

        # The SAME connection now observes the exact new revision and the new criterion.
        after = client.task_authority(authority_epoch=epoch).require()
        assert after.authority_revision == "1", after
        assert [c.criterion_id for c in after.criteria] == ["C-1", "accepted-1"]
        # Core is the only epoch source: a wire call composed under the old epoch is stale.
        authorized = client.authorize_action(
            AuthorizeActionRequest(
                invocation_id="inv-stale", action="file_writer", args_digest="a",
                binding_digest=_binding("file_writer", "a"), effect_class="RECONCILABLE_WRITE",
            ),
            authority_epoch=epoch,
        )
        assert isinstance(authorized, ABIRefusal)
        assert authorized.reason.value == "AUTHORITY_STALE"

    def test_ta3_a_fresh_client_reads_the_same_current_authority(self, ta_world) -> None:
        client, run_id, epoch, meta, tmp = ta_world
        _transition(meta, "T-C3A", run_id)
        fresh = build_production_core_client(
            core_root=CORE_ROOT, meta_root=client.meta,
            permission_profile=client.meta.parent / "operator-profile.json",
        )
        try:
            # A second process resumes work on the same TASK through its own run; the
            # authority is task-scoped, so what it reads must be what Core currently says.
            fresh_open = fresh.open_run(
                OpenRunRequest(spec_ref="spec.json", idempotency_key="k2")
            )
            assert fresh_open.admitted is True
            answer = fresh.task_authority(authority_epoch=fresh_open.authority_epoch)
            assert answer.available is True
            projection = answer.require()
            assert projection.authority_revision == "1"
            assert [c.criterion_id for c in projection.criteria] == ["C-1", "accepted-1"]
        finally:
            fresh.close()

    def test_ta4_repeated_reads_are_stable_without_authority_change(self, ta_world) -> None:
        client, run_id, epoch, meta, tmp = ta_world
        revisions = {
            client.task_authority(authority_epoch=epoch).require().authority_revision
            for _ in range(3)
        }
        assert revisions == {"0"}, revisions

    def test_ta5_authority_is_independent_of_settlements_and_leases(self, ta_world) -> None:
        """Settlements and lease operations are not authority events: the revision and the
        authority event count are unchanged by either."""
        client, run_id, epoch, meta, tmp = ta_world
        store = meta / "T-C3A" / "state.sqlite3"
        import sqlite3

        def authority_event_count() -> int:
            # The same read Core's `authority_events` performs (store.py): the events table
            # joined through runs, keyed by task.
            with sqlite3.connect(str(store)) as connection:
                return int(connection.execute(
                    "SELECT COUNT(*) FROM events e JOIN runs r ON r.run_id = e.run_id"
                    " WHERE r.task_id = 'T-C3A'"
                    " AND e.kind IN ('CRITERION_PROPOSED', 'CRITERION_ACCEPTED')"
                ).fetchone()[0])

        before_count = authority_event_count()
        before_revision = client.task_authority(authority_epoch=epoch).require().authority_revision

        binding = _binding("file_writer", "args-A")
        authorized = client.authorize_action(
            AuthorizeActionRequest(
                invocation_id="inv-1", action="file_writer", args_digest="args-A",
                binding_digest=binding, effect_class="RECONCILABLE_WRITE",
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(authorized, ABIRefusal)
        (client.workspace / "effect.txt").write_bytes(b"content\n")
        settled = client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
                affected_paths=("effect.txt",),
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(settled, ABIRefusal), settled
        lease = client.lease(
            LeaseRequest(op=LeaseOp.ACQUIRE, holder="runtime", ttl_seconds=60),
            authority_epoch=epoch,
        )
        assert not isinstance(lease, ABIRefusal)

        after_revision = client.task_authority(authority_epoch=epoch).require().authority_revision
        assert after_revision == before_revision == "0"
        assert authority_event_count() == before_count


# ======================================================================================
# The fail-closed matrix (§8)
# ======================================================================================


class TestTaskAuthorityFailClosed:
    def test_ta_n1_unavailable_projection_is_a_typed_stop(self, ta_world) -> None:
        """A connection with no run bound cannot read the projection: the client reports a
        typed unavailability and `require()` raises — never a stale-truth fallback."""
        client, run_id, epoch, meta, tmp = ta_world
        bare = build_production_core_client(
            core_root=CORE_ROOT, meta_root=client.meta,
            permission_profile=client.meta.parent / "operator-profile.json",
        )
        try:
            answer = bare.task_authority(authority_epoch=epoch)
            assert answer.available is False
            with pytest.raises(AuthorityUnavailable):
                answer.require()
        finally:
            bare.close()

    def test_ta_n2_malformed_projection_is_a_contract_violation(self, tmp_path) -> None:
        """A peer whose TASK_AUTHORITY projection violates the signed model cannot be read:
        the client refuses the frame rather than improvising a projection."""
        schema = json.loads(
            (REPO_ROOT / "src" / "zonghe_runtime" / "abi" / "core_schema.json").read_text(encoding="utf-8")
        )["export"]
        root = tmp_path / "stub-core"
        package = root / "src" / "veritas"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "zr_abi.py").write_text(
            "import json, os, struct, sys\n"
            "def read_frame(stream):\n"
            "    header = stream.read(4)\n"
            "    if not header: return None\n"
            "    (length,) = struct.unpack('>I', header)\n"
            "    return stream.read(length)\n"
            "def main():\n"
            "    if '--export-schema' in sys.argv:\n"
            "        sys.stdout.write(os.environ['STUB_SCHEMA']); return 0\n"
            "    while True:\n"
            "        body = read_frame(sys.stdin.buffer)\n"
            "        if body is None: return 0\n"
            "        request = json.loads(body.decode('utf-8'))\n"
            "        response = {'protocol': request['protocol'],"
            " 'schema_digest': request['schema_digest'],"
            " 'direction': 'response', 'request_id': request['request_id'], 'ok': True,\n"
            "                    'result': {'what': 'TASK_AUTHORITY', 'available': True,"
            " 'unavailable_reason': '', 'projection':"
            " {'spec_ref': 'T', 'spec_version': 2, 'authority_revision': 0,"
            " 'criteria': 'not-a-list', 'origin': 'CORE'}}}\n"
            "        encoded = json.dumps(response).encode('utf-8')\n"
            "        sys.stdout.buffer.write(struct.pack('>I', len(encoded)) + encoded)\n"
            "        sys.stdout.buffer.flush()\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(main())\n",
            encoding="utf-8",
        )
        os.environ["STUB_SCHEMA"] = json.dumps(schema)
        client = RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        try:
            with pytest.raises(CoreContractViolation):
                client.task_authority(authority_epoch=0)
        finally:
            client.close()

    def test_ta_n3_a_runtime_side_epoch_increment_is_refused_by_core(self, ta_world) -> None:
        """The plant: a Runtime that increments the epoch locally composes every wire call
        one revision ahead of Core — and Core refuses each one. The guard is Core's
        staleness check, and it makes a local increment self-defeating, visibly."""
        client, run_id, epoch, meta, tmp = ta_world
        forged_epoch = epoch + 1  # the Runtime does not own this number
        authorized = client.authorize_action(
            AuthorizeActionRequest(
                invocation_id="inv-1", action="file_writer", args_digest="a",
                binding_digest=_binding("file_writer", "a"), effect_class="RECONCILABLE_WRITE",
            ),
            authority_epoch=forged_epoch,
        )
        assert isinstance(authorized, ABIRefusal)
        assert authorized.reason.value == "AUTHORITY_STALE"

    def test_ta_n4_a_stale_cached_authority_is_detectable_at_the_recovery_boundary(
        self, ta_world, monkeypatch
    ) -> None:
        """The plant: a client that serves a CACHED (stale) projection. Recovery's snapshot
        must name what Core CURRENTLY says — so the plant is caught by comparing recovery's
        snapshot against a live read, and the control goes RED under the plant, GREEN after
        the exact bytes are restored."""
        import zonghe_runtime.runtime.real_core_client as client_module

        client, run_id, epoch, meta, tmp = ta_world
        # Recovery re-opens the run on the connection it is handed, so the resume needs a
        # spec the real peer can open under the resume key — same task, same store, same
        # task-scoped authority.
        resume_spec = dict(json.loads((meta / "spec.json").read_text(encoding="utf-8")))
        # the peer resolves spec_ref literally against the meta root
        (meta / "c3a-stale").write_text(json.dumps(resume_spec), encoding="utf-8")
        log = __import__("zonghe_runtime.runtime", fromlist=["open_run_log"]).open_run_log(
            run_id="c3a-stale", start_wall_time=0.0, path=tmp / "stale" / "run.db"
        )
        real_task_authority = client_module.RealCoreClient.task_authority

        def live_revision() -> str:
            answer = real_task_authority(client, authority_epoch=epoch)
            assert not isinstance(answer, ABIRefusal)
            return answer.require().authority_revision

        current = live_revision()
        report = recover(
            run_id="c3a-stale", core=client, log=log, holder="runtime-c3a",
        )
        assert report.task_authority_snapshot is not None
        assert report.task_authority_snapshot.origin == TASK_AUTHORITY_ORIGIN_CORE
        assert report.task_authority_snapshot.authority_revision == current

        # The plant: a stale cache one revision behind Core.
        def stale_task_authority(self, *, authority_epoch: int):
            result = real_task_authority(self, authority_epoch=authority_epoch)
            assert not isinstance(result, ABIRefusal)
            projection = result.require().model_copy(
                update={"authority_revision": "0" if current != "0" else "999"}
            )
            return TaskAuthorityResult(available=True, projection=projection)

        monkeypatch.setattr(client_module.RealCoreClient, "task_authority", stale_task_authority)
        try:
            planted_report = recover(
                run_id="c3a-stale", core=client, log=log, holder="runtime-c3a",
            )
            assert planted_report.task_authority_snapshot is not None
            # RED under the plant: recovery's snapshot no longer names what Core says now.
            assert planted_report.task_authority_snapshot.authority_revision != live_revision()
        finally:
            monkeypatch.undo()
        restored_report = recover(
            run_id="c3a-stale", core=client, log=log, holder="runtime-c3a",
        )
        assert restored_report.task_authority_snapshot.authority_revision == live_revision()

    def test_ta_n6_authority_like_guest_payloads_move_nothing(self, ta_world) -> None:
        """Authority-like fields cannot even be represented in a Guest payload (extra is
        forbidden), no wire operation writes authority events, and the revision is unmoved
        after traffic that tries."""
        client, run_id, epoch, meta, tmp = ta_world
        import sqlite3

        def authority_event_count() -> int:
            with sqlite3.connect(str(meta / "T-C3A" / "state.sqlite3")) as connection:
                return int(connection.execute(
                    "SELECT COUNT(*) FROM events e JOIN runs r ON r.run_id = e.run_id"
                    " WHERE r.task_id = 'T-C3A'"
                    " AND e.kind IN ('CRITERION_PROPOSED', 'CRITERION_ACCEPTED')"
                ).fetchone()[0])

        before = authority_event_count()
        for operation, payload in (
            ("authorize_action", {
                "invocation_id": "inv-1", "action": "file_writer", "args_digest": "a",
                "binding_digest": _binding("file_writer", "a"),
                "effect_class": "RECONCILABLE_WRITE", "authority_revision": 1,
            }),
            ("settle_effect", {
                "invocation_id": "inv-1", "tool": "file_writer",
                "effect_class": "RECONCILABLE_WRITE", "args_digest": "a",
                "binding_digest": _binding("file_writer", "a"), "outcome": "SUCCEEDED",
                "affected_paths": ["effect.txt"], "resulting_authority_revision": 1,
            }),
        ):
            answer = client._transact(operation, payload, epoch)
            assert answer["ok"] is False, (operation, answer)
        assert authority_event_count() == before
        assert client.task_authority(authority_epoch=epoch).require().authority_revision == "0"


# ======================================================================================
# Structural: the Runtime has no second authority counter (§4/TA-N3, static half)
# ======================================================================================


def test_ta_n3_static_the_loops_epoch_only_originates_from_core_responses() -> None:
    """Every assignment of the loop's wire-epoch variable comes from a Core response field
    or a Core-origin parameter — never from Runtime arithmetic. This is the static half of
    TA-N3; the behavioral half (Core refuses a forged epoch) is the control above.

    **Frontier close (2026-09-29), D2 attached-loop: `opened_epoch` joins the allowlist.**
    `run_opened()` executes the loop on a run an owning session already opened, and receives the
    authority epoch that session obtained from **Core recovery** — a Core-origin parameter, which
    is exactly the second source this control's contract admits. `RuntimeLoop._run` binds
    `epoch = opened_epoch` only after asserting it is a non-negative `int` bound to the same run
    id as the opened log, so the value is still Core-minted, never Runtime arithmetic. The old
    contract ("the token must name a Core response") predates the attached-loop entry; the
    measured new behavior is "the token names a Core-origin parameter validated at the entry
    point", and the update is correct because the behavioral half (Core refuses a forged epoch)
    still holds on this path.
    """
    loop_source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "loop.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(loop_source)
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "epoch":
                source = ast.unparse(node.value)
                if not any(
                    token in source
                    for token in (
                        "open_result", "ack.decided_under_authority_epoch",
                        "decision.decided_under_authority_epoch", "authority_epoch",
                        # The D2 attached-loop parameter: Core-derived by the owning session's
                        # recovery, validated at the `_run` entry (see the docstring note).
                        "opened_epoch",
                    )
                ):
                    offenders.append(f"line {node.lineno}: epoch = {source}")
    assert offenders == [], offenders
