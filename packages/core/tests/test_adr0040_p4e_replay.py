"""P4-E: a crash is a restart, and a restart may not re-grant anything.

The claim under test is that authority, acceptance, obligations and budget all survive a
process boundary as *one* history rather than as N allowances: replaying a log must not
re-open a demand, re-issue a grant, roll the spec back, or hand out a fresh Budget. Each
control therefore closes the store, builds a fresh runner on the same file, and reads the
disk -- an assertion made against the first segment's own objects would prove nothing about
durability, which is the one property this phase is about.

Two rules hold every green row here honest:

* Idempotence may not be bought by dropping work. The demand ledger suppresses a second
  *activation*, never the re-observation, because the observation genuinely did not survive
  the restart -- so the same tests that count ledger rows also count the calls that ran.
* An untyped bookkeeping row is not authority. The ledger is deliberately invisible to the
  typed event stream and to ``authority_events``; if it ever became readable there, a derived
  obligation would own a piece of the verdict (INV-6).

The acceptance helpers are imported from the P4-B suite rather than restated: two copies of
the "how to write a lawful authority event" recipe is the divergence this repository has
already been bitten by.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from tests.adr0040_harness import TASK_ID, finish
from tests.test_adr0040_p4b_acceptance import acceptance_payload, proposal_row
from veritas.contracts import ActorDecision, Budget, Criterion, ProviderResponse, TaskSpec
from veritas.crash_inject import CrashInjected, CrashKind, CrashPoint, CrashScenario
from veritas.obligations import (
    ObligationPolicy,
    ObligationRegistry,
    ObligationShape,
    VerificationObligation,
    obligation_digest,
)
from veritas.runner import (
    LOCAL_OPERATOR,
    AgentRunner,
    ToolRuntime,
    _now_iso,
    _spec_digest,
    acceptance_logical_key,
    append_authority_event,
    authority_event_id,
    derive_effective_authority,
)
from veritas.store import StateStore
from veritas.events import EventKind
from veritas.owner_migration import DisposableFixtureScope

TARGET = "app.py"
BODY = "first\nsecond\nthird\n"
LEDGER = "OBLIGATION_ACTIVATED"


class Recording(ToolRuntime):
    """The only instrumentation here: it records the calls that really went through."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[tuple[str, dict]] = []

    def call(self, name, args):
        self.calls.append((name, dict(args)))
        return super().call(name, args)


class RepairActor:
    """Edit the same path every segment, so each segment derives the same structural demand.

    The patch is hash-checked and its context lines are read from the file as it stands: an
    edit that fails to land touches no file, and a segment that touched nothing would let
    every replay control below pass by measuring an empty demand set.
    """

    provider_id = "fixture"
    model_id = "adr0040-repair"
    manifest = {"provider_id": provider_id, "model_id": model_id, "config_hash": "fixture"}

    def __init__(self, root: Path, index: int) -> None:
        self.root = root
        self.index = index
        self.turns = 0

    def decide_response(self, context):
        import hashlib

        if self.turns:
            decision = finish(ref=f"file:{TARGET}")
        else:
            body = (self.root / TARGET).read_bytes()
            old = [line for line in body.decode().splitlines(keepends=True) if line.startswith("second")]
            decision = ActorDecision(
                kind="tool_call",
                name="apply_patch",
                args={
                    "changes": [
                        {
                            "op": "update",
                            "path": TARGET,
                            "expected_hash": hashlib.sha256(body).hexdigest(),
                            "old_lines": old,
                            "new_lines": [f"second-v{self.index}\n"],
                        }
                    ]
                },
            )
        self.turns += 1
        return ProviderResponse(decision=decision)


def spec_for(root: Path, *, description: str = "app.py keeps working") -> TaskSpec:
    return TaskSpec(
        task_id=TASK_ID,
        repo_root=str(root),
        request="keep editing app.py",
        success_conditions=[
            Criterion(
                criterion_id="C1",
                description=description,
                evidence_method="read_file",
                evidence_paths=[TARGET],
            )
        ],
        allowed_paths=[TARGET],
        verification_plan=[],
        budget=Budget(max_tool_calls=60, max_repair_cycles=3),
    )


def make_world(fixture_scope: DisposableFixtureScope) -> tuple[Path, Path]:
    base = fixture_scope.root
    root = base / "repo"
    root.mkdir()
    (root / TARGET).write_text(BODY, encoding="utf-8")
    return base, root


def run_segment(
    fixture_scope: DisposableFixtureScope,
    base: Path,
    root: Path,
    index: int,
    *,
    crash: CrashPoint | None = CrashPoint.C11,
    spec: TaskSpec | None = None,
    authority_reader=None,
    fail_reads_after: int | None = None,
):
    """One process: fresh store connection, fresh runner, nothing inherited by memory."""
    store = StateStore(base / "state.sqlite3")

    class Runtime(Recording):
        def call(self, name, args):
            if fail_reads_after is not None and name == "read_file":
                if len([call for call in self.calls if call[0] == "read_file"]) >= fail_reads_after:
                    raise RuntimeError("simulated process death between action and bind")
            return super().call(name, args)

    runtime = Runtime(root, allow_writes=True, allow_commands=False)
    provider = fixture_scope.bind_provider(RepairActor(root, index))
    runner = AgentRunner(
        provider=provider,
        runtime=runtime,
        store=store,
        fixture_scope=fixture_scope,
        preexisting_paths={TARGET},
        authority_reader=authority_reader,
    )
    effective = spec or spec_for(root)
    result = None
    crashed = None
    try:
        if crash is None:
            result = runner.run(effective)
        else:
            with CrashScenario(crash, CrashKind.RAISE):
                try:
                    result = runner.run(effective)
                except (CrashInjected, RuntimeError) as error:
                    crashed = error
    finally:
        report = getattr(runner, "_last_report", None)
        ledger = store.connection.execute(
            "SELECT event_id, payload_json FROM events WHERE event_type = ?", (LEDGER,)
        ).fetchall()
        runs = store.connection.execute("SELECT run_id, state_json FROM runs ORDER BY rowid").fetchall()
        invocations = [(name, args["path"] if "path" in args else None) for name, args in runtime.calls]
        store.close()
    states = {row["run_id"]: json.loads(row["state_json"]) for row in runs}
    return {
        "runner": runner,
        "report": report,
        "result": result,
        "crashed": crashed,
        "authority_digest": runner._bound_authority_digest,
        "ledger": [json.loads(row["payload_json"]) for row in ledger],
        "ledger_ids": [row["event_id"] for row in ledger],
        "runs": states,
        "calls": invocations,
        "reads": [call for call in invocations if call[0] == "read_file"],
    }


def ledger_for(segment: dict, digest: str | None = None) -> list[dict]:
    entries = segment["ledger"]
    if digest is None:
        return entries
    return [entry for entry in entries if entry["authority_digest"] == digest]


def demand(criterion_id: str = "C1", target: str = TARGET) -> VerificationObligation:
    return VerificationObligation(
        criterion_id=criterion_id,
        shape=ObligationShape.REQUIRED_REVALIDATION,
        target=target,
        tool="read_file",
        description="re-observe the file this run changed",
        raised_by="veritas:run-changed-this-file",
    )


def open_store(path: Path) -> StateStore:
    return StateStore(path)


def first_run_id(store: StateStore) -> str:
    return store.connection.execute("SELECT run_id FROM runs ORDER BY rowid").fetchone()["run_id"]


class ObligationReplayTests(unittest.TestCase):
    """E-NC1..E-NC4: one demand, one activation, however many times the process dies."""

    def test_one_demand_opens_one_ledger_row_across_three_segments(self) -> None:
        # E-NC1. Before P4-E the registry was per-process, so the same structural demand was
        # activated once per segment and nothing durable existed to say otherwise.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            for index in range(3):
                segment = run_segment(fixture_scope, base, root, index)
            self.assertEqual(
                len({entry["obligation_digest"] for entry in ledger_for(segment)}),
                1,
                f"one demand opened {segment['ledger']} distinct activations across three segments",
            )
            self.assertEqual(len(segment["ledger_ids"]), 1, "the ledger grew by crashing")
            self.assertEqual(
                {entry["obligation_digest"] for entry in segment["ledger"]},
                {obligation_digest(demand())},
                "the recorded identity is not the structural one P4-C froze (§5.12)",
            )

    def test_idempotence_is_not_bought_by_dropping_the_re_observation(self) -> None:
        # The canonical green row: the resumed segment still re-observes, because its own
        # observation list is empty. Suppressing the action would have "fixed" the ledger by
        # destroying P4-D's substance instead.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            run_segment(fixture_scope, base, root, 0)
            resumed = run_segment(fixture_scope, base, root, 1)
            self.assertEqual(
                resumed["reads"],
                [("read_file", TARGET)],
                f"a resumed segment performed no re-observation: {resumed['calls']}",
            )
            self.assertEqual(len(ledger_for(resumed)), 1)

    def test_a_demand_opened_under_a_superseded_name_is_not_inherited(self) -> None:
        # T10's recovery half: the ledger is scoped to the authority that opened it, so a new
        # name neither inherits the old cap charges nor loses the old rows from history.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            first = run_segment(fixture_scope, base, root, 0)
            store = open_store(base / "state.sqlite3")
            try:
                kept = store.obligation_activations(TASK_ID, first["authority_digest"])
                other = store.obligation_activations(TASK_ID, "0" * 64)
            finally:
                store.close()
            self.assertEqual(len(kept), 1)
            self.assertEqual(other, [], "the ledger is not scoped to the authority that opened it")

    def test_the_load_bearing_part_is_the_ledger(self) -> None:
        # E-NC2, and the honest statement of the harm. The activation row is idempotent by its
        # own deterministic id, so a blind ledger does NOT show up as extra rows -- it shows up
        # as the caps being re-charged to one demand until the policy refuses it, which makes
        # the re-observation silently disappear after enough crashes. Pre-fix this was the
        # real defect: crashing was a way to stop being verified.
        def loop(*, blind: bool) -> tuple[int, list]:
            with DisposableFixtureScope() as fixture_scope:
                base, root = make_world(fixture_scope)
                original = ObligationRegistry.was_opened
                if blind:
                    ObligationRegistry.was_opened = lambda self, obligation: False
                try:
                    for index in range(5):
                        last = run_segment(fixture_scope, base, root, index)
                finally:
                    ObligationRegistry.was_opened = original
                return len(ledger_for(last)), last["reads"]

        rows, reads = loop(blind=False)
        self.assertEqual(rows, 1)
        self.assertEqual(reads, [("read_file", TARGET)], "the fix stopped the re-observation")
        blind_rows, blind_reads = loop(blind=True)
        self.assertEqual(
            blind_rows,
            1,
            "the control was supposed to exhaust the caps, not to duplicate the ledger",
        )
        self.assertEqual(
            blind_reads,
            [],
            "with the ledger blind the demand was still re-observed -- nothing here is load-bearing",
        )

    def test_a_replayed_activation_still_counts_against_the_caps(self) -> None:
        # Fabricated-input test on the counting surface itself: an inherited demand must be
        # visible to `can_auto_activate`'s per-criterion cap without being re-opened.
        policy = ObligationPolicy()
        ob = demand()
        digest = obligation_digest(ob)
        registry = ObligationRegistry(policy, replayed=(("C1", digest),))
        self.assertIn(f"C1\x1f{digest}", registry.active_keys())
        _decision, opened = registry.activate(
            ob, spec=spec_for(Path(".")), permitted_tools=frozenset({"read_file"}), tool_calls_used=0
        )
        self.assertFalse(opened, "an already-open demand was opened a second time")
        self.assertEqual([entry.criterion_id for entry in registry._entries], [])
        registry.note_reopened(ob)
        self.assertEqual([entry.criterion_id for entry in registry.unmet()], ["C1"])

    def test_the_ledger_is_bookkeeping_and_not_an_authority_event(self) -> None:
        # INV-6 by construction: if an activation ever surfaced in the typed stream or the
        # authority chain, a derived obligation would own part of the verdict's provenance.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            segment = run_segment(fixture_scope, base, root, 0)
            run_id = next(iter(segment["runs"]))
            store = open_store(base / "state.sqlite3")
            try:
                typed = [event["kind"] for event in store.typed_events(run_id)]
                authority = [row["kind"] for row in store.authority_events(TASK_ID)]
            finally:
                store.close()
        self.assertNotIn(LEDGER, typed)
        self.assertNotIn(LEDGER, authority)
        self.assertEqual(len(ledger_for(segment)), 1)

    def test_a_death_between_activation_and_action_leaves_the_demand_open(self) -> None:
        # §7.2's two innermost obligation boundaries. The ledger row is written when the demand
        # opens, so dying before the action cannot re-charge the cap -- and the resumed segment
        # still has to perform the observation.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            try:
                run_segment(fixture_scope, base, root, 0, fail_reads_after=0)
            except RuntimeError:  # pragma: no cover - run_segment swallows it
                self.fail("the simulated death escaped the segment driver")
            after = run_segment(fixture_scope, base, root, 1)
            self.assertEqual(
                len(ledger_for(after)),
                1,
                "a segment that died before acting let the same demand be opened twice",
            )
            self.assertEqual([call[1] for call in after["reads"]], [TARGET])

    def test_no_crash_boundary_produces_a_done_the_verifier_did_not_authorise(self) -> None:
        # §7.2's sweep over the durable boundaries: whatever the crash point, the run row may
        # not say DONE unless this segment's own verifier report said PASS.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            for point in CrashPoint:
                (root / TARGET).write_text(BODY, encoding="utf-8")
                segment = run_segment(fixture_scope, base, root, int(point.value[1:]), crash=point)
                phases = {state.get("phase") for state in segment["runs"].values()}
                if segment["crashed"] is not None:
                    self.assertNotIn(
                        "DONE",
                        phases,
                        f"a crash at {point.value} still let a run row reach DONE",
                    )
                elif segment["report"] is not None and segment["report"].conclusion.value != "PASS":
                    self.assertNotIn("DONE", phases, f"{point.value}: DONE without a PASS")


class AuthorityReplayAcrossRestartsTests(unittest.TestCase):
    """E-NC5..E-NC8: the grant, the proposal and the name all survive a restart unchanged."""

    def _accept(self, base: Path, *, payload_overrides: dict | None = None):
        store = open_store(base / "state.sqlite3")
        try:
            run_id = first_run_id(store)
            proposal = proposal_row()
            append_authority_event(
                store,
                kind=EventKind.CRITERION_PROPOSED,
                payload=proposal["payload"],
                logical_key=f"criterion-proposed:{proposal['payload']['proposal_id']}",
                correlation_id="corr-p4e",
                occurred_at=_now_iso(),
                run_id=run_id,
                task_id=TASK_ID,
            )
            payload = acceptance_payload(**(payload_overrides or {}))
            return append_authority_event(
                store,
                kind=EventKind.CRITERION_ACCEPTED,
                payload=payload,
                logical_key=payload["logical_key"],
                correlation_id="corr-p4e",
                occurred_at=_now_iso(),
                run_id=run_id,
                task_id=TASK_ID,
            )
        finally:
            store.close()

    def _authority(self, base: Path, root: Path):
        store = open_store(base / "state.sqlite3")
        try:
            rows = store.authority_events(TASK_ID)
        finally:
            store.close()
        return derive_effective_authority(spec_for(root), rows), rows

    def test_an_acceptance_replayed_by_a_new_process_grants_once(self) -> None:
        # E-NC5, and B-NC1/B-NC9 across a real process boundary: P4-B proved this same-process
        # only, because the collision is a database constraint -- so it had to be re-measured
        # on a reopened connection.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            run_segment(fixture_scope, base, root, 0)
            first = self._accept(base)
            self.assertFalse(first["replayed"])
            reopened = open_store(base / "state.sqlite3")
            try:
                rows_now = reopened.authority_events(TASK_ID)
            finally:
                reopened.close()
            self.assertEqual(len([row for row in rows_now if row["kind"] == EventKind.CRITERION_ACCEPTED.value]), 1)
            replay = self._accept(base)
            self.assertTrue(replay["replayed"], "a second process re-granted the same decision")
            self.assertEqual(replay["event_id"], first["event_id"])
            authority, _ = self._authority(base, root)
            self.assertEqual(authority.revision, 1, "one decision applied twice bumped the revision")
            self.assertEqual(
                [c.criterion_id for c in authority.spec.success_conditions], ["C1", "accepted-1"]
            )

    def test_a_new_process_cannot_put_other_content_behind_one_event_id(self) -> None:
        # E-NC6: fail-hard is a durable property, not a per-process memory.
        from veritas.runner import AuthorityConflict

        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            run_segment(fixture_scope, base, root, 0)
            self._accept(base)
            with self.assertRaises(AuthorityConflict):
                self._accept(base, payload_overrides={"criterion_id": "accepted-conflicting"})

    def test_the_spec_never_rolls_back_and_the_new_name_is_what_a_resume_derives(self) -> None:
        # E-NC7 (§7.3): authority is rebuilt from base + valid events, so a resumed segment
        # sees the widened name; the old digest stays in history but cannot be re-bound as
        # current. Criterion count is the monotone signal, and it is measured twice.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            before = run_segment(fixture_scope, base, root, 0)
            before_authority, _ = self._authority(base, root)
            self._accept(base)
            after_authority, _ = self._authority(base, root)
            self.assertEqual(len(after_authority.spec.success_conditions), len(before_authority.spec.success_conditions) + 1)
            self.assertGreater(after_authority.revision, before_authority.revision)
            self.assertEqual(_spec_digest(before_authority.spec), before["authority_digest"])
            self.assertNotEqual(_spec_digest(after_authority.spec), before["authority_digest"])

    def test_a_stale_caller_cannot_finish_after_an_acceptance_landed_while_it_was_down(self) -> None:
        # E-NC8, the restart form of NC16 (§7.6 "old run never DONE after supersession"):
        # segment 1 died at C11, the human accepted a new criterion, and a caller that replays
        # the OLD spec object must be withdrawn rather than finish on its remembered verdict.
        # The reader is the product's own shape -- the digest of base + valid events, re-derived
        # from disk each time -- because "I checked an hour ago" is exactly what is not allowed.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            stale_spec = spec_for(root)

            def current_digest(task_id: str) -> str:
                store = open_store(base / "state.sqlite3")
                try:
                    rows = store.authority_events(task_id)
                finally:
                    store.close()
                return _spec_digest(derive_effective_authority(stale_spec, rows).spec)

            first = run_segment(fixture_scope, base, root, 0, spec=stale_spec, authority_reader=current_digest)
            self.assertEqual(first["authority_digest"], current_digest(TASK_ID))
            self._accept(base)
            self.assertNotEqual(first["authority_digest"], current_digest(TASK_ID))
            resumed = run_segment(fixture_scope, base, root, 1, spec=stale_spec, authority_reader=current_digest, crash=None)
            self.assertNotEqual(resumed["result"].terminal_status, "DONE")
            self.assertEqual(resumed["result"].terminal_status, "PAUSED")
            self.assertIn(
                "spec-superseded",
                " ".join(resumed["result"].unresolved_items or []),
                f"a replayed stale spec reached {resumed['result'].terminal_status}",
            )
            self.assertTrue(
                all(state.get("phase") != "DONE" for state in resumed["runs"].values()),
                "a superseded replay wrote a DONE run row",
            )


class UnfinishedRunSelectionTests(unittest.TestCase):
    """§7.4: attack the selection and the duplicated bookkeeping rather than trust them."""

    def test_recovery_reports_the_newest_unfinished_run_and_ignores_finished_ones(self) -> None:
        # §7.4's selection attack. Two crashed segments leave two unfinished rows, so the
        # answer must be the newest one; the predecessor it does NOT pick stays on the record,
        # which is what `exclude_run_id` is for. And once every row is terminal, "nothing to
        # recover" and "no history" must be the same answer.
        from veritas.recovery import find_unfinished_run

        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            first = run_segment(fixture_scope, base, root, 0)
            prior_id = next(iter(first["runs"]))
            second = run_segment(fixture_scope, base, root, 1)
            newest = [run for run in second["runs"] if run != prior_id][-1]
            store = open_store(base / "state.sqlite3")
            try:
                reported = find_unfinished_run(store, TASK_ID, exclude_run_id=newest)
                unexcluded = find_unfinished_run(store, TASK_ID)
                self.assertEqual(reported["run_id"], prior_id)
                self.assertEqual(unexcluded["run_id"], newest)
                store.connection.execute("UPDATE runs SET state_json = ?", ('{"phase":"DONE"}',))
                store.connection.commit()
                self.assertIsNone(find_unfinished_run(store, TASK_ID))
            finally:
                store.close()

    def test_each_segment_records_its_own_admission_and_the_authority_it_saw(self) -> None:
        # Measured, not fixed: every segment emits TASK_CREATED afresh. What P4-E requires is
        # that the duplication is legible -- each row names the digest that segment was
        # admitted under, so three segments are three admissions rather than one edited lie.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            segments = [run_segment(fixture_scope, base, root, index) for index in range(3)]
            store = open_store(base / "state.sqlite3")
            try:
                store_rows = store.connection.execute(
                    "SELECT kind, payload_json FROM events WHERE kind = 'TASK_CREATED' ORDER BY sequence"
                ).fetchall()
            finally:
                store.close()
            self.assertEqual(len(segments[-1]["runs"]), 3, "a segment did not create its own run row")
            self.assertTrue(
                all(state.get("phase") in {"VERIFYING", "BLOCKED", "DONE", "PAUSED"} for state in segments[-1]["runs"].values())
            )
            admitted = {
                str(json.loads(row["payload_json"]).get("spec_digest"))
                for row in store_rows
                if row["kind"] == "TASK_CREATED"
            }
            self.assertEqual(
                len(store_rows),
                3,
                f"three segments wrote {len(store_rows)} admissions",
            )
            self.assertEqual(admitted, {segments[0]["authority_digest"]}, "an admission did not name its authority")

    def test_state_saves_are_append_only_and_invisible_to_the_typed_stream(self) -> None:
        # The lane the demand ledger reuses: untyped bookkeeping. Pinned so a reader of the
        # audit stream is not surprised by rows that `typed_events` never returns.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            segment = run_segment(fixture_scope, base, root, 0)
            run_id = next(iter(segment["runs"]))
            store = open_store(base / "state.sqlite3")
            try:
                states = store.connection.execute(
                    "SELECT payload_json FROM events WHERE event_type = 'STATE' AND run_id = ?", (run_id,)
                ).fetchall()
                typed = store.typed_events(run_id)
            finally:
                store.close()
            self.assertGreater(len(states), 1, "a run that changed state wrote no STATE rows")
            self.assertTrue(all(json.loads(row["payload_json"])["phase"] for row in states))
            self.assertNotIn("STATE", {event["kind"] for event in typed})


class ShortRunContinuationTests(unittest.TestCase):
    """§7.5: the short-run continuation is a continuation of one Budget, not a new one."""

    def test_a_continuation_carries_the_spent_counters_instead_of_re_issuing_them(self) -> None:
        # Measured before the fix: the second segment's run row repeated the first segment's
        # count instead of continuing it, so the one Budget was in force per process and a
        # crash loop re-issued the whole allowance each time.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            first = run_segment(fixture_scope, base, root, 0)
            spent = max(state.get("tool_calls") or 0 for state in first["runs"].values())
            second = run_segment(fixture_scope, base, root, 1)
            newest = [run for run in second["runs"] if run not in first["runs"]][-1]
            carried = second["runs"][newest].get("tool_calls") or 0
            self.assertGreater(
                carried,
                spent,
                f"a continuation restarted the spent count at {carried} instead of {spent}",
            )

    def test_there_is_still_exactly_one_counter_and_it_is_not_obligation_shaped(self) -> None:
        # INV-9/INV-10 as a standing guard: the ledger and the re-observation must pay into the
        # run's existing counters. A second field to count against would be a second Budget
        # with a different reset rule, which is the thing a crash can exploit.
        from veritas.state import RunState

        fields = set(RunState.model_fields)
        self.assertEqual(len([name for name in fields if name == "tool_calls"]), 1)
        self.assertEqual(
            [name for name in fields if "obligation" in name or "demand" in name],
            [],
            f"obligation state grew its own ledger: {sorted(fields)}",
        )


if __name__ == "__main__":
    unittest.main()
