"""ADR-0040 P4-B -- the acceptance event, and the authority derived from it.

The claim under test is narrow and load-bearing: a human decision about what counts as
done becomes *durable, append-only, idempotent, replay-safe, spec-versioned and
fail-hard*, and a task's effective authority is then a pure function of its base spec
plus those events. Everything else here exists to make that claim refutable:

* B-NC1..B-NC10 are the negative controls §4.8 names, each with a reverse known-good, so
  a guard that cannot fail is not counted as a guard.
* The product-wiring classes go through ``VeritasApp`` and a real SQLite log rather than
  an injected fake. An authority path only the tests can walk protects nothing.

Payloads are built through their own published models, never hand-typed dicts, so a
schema change here and in ``events.py`` cannot quietly diverge.
"""

from __future__ import annotations

import inspect
import pytest
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from veritas.contracts import (
    CURRENT_SPEC_VERSION,
    CriterionProposal,
    TaskSpec,
    VERIFICATION_POLICY_VERSION,
)
from veritas.dailydriver import VeritasApp
from veritas.events import (
    CriterionAcceptedPayload,
    CriterionProposedPayload,
    EventKind,
    EventSchemaViolation,
    PAYLOAD_MODELS,
    validate_payload,
)
from veritas.runner import (
    AUTHORITY_PRINCIPALS,
    LOCAL_OPERATOR,
    SPEC_SUPERSEDED,
    AuthorityChainMissing,
    AuthorityConflict,
    AuthorityIntegrityFailure,
    AuthorityVersionCollision,
    InvalidPrincipal,
    StaleAuthorityBase,
    UnknownProposal,
    _now_iso,
    _spec_digest,
    acceptance_logical_key,
    append_authority_event,
    authority_event_id,
    criterion_proposal_digest,
    derive_effective_authority,
)
from veritas.store import StateStore

from tests.adr0040_harness import TASK_ID, Harness, ScriptedActor, finish, make_spec, read

PROPOSAL_ID = "prop-cli-still-starts"
PII_PROBE = "C:\\Users\\nobody@example"


def proposed(pid: str = PROPOSAL_ID, description: str = "the CLI still starts") -> CriterionProposal:
    return CriterionProposal(
        proposal_id=pid,
        description=description,
        evidence_method="command",
        evidence_paths=["src/cli.py"],
    )


def proposal_row(pid: str = PROPOSAL_ID, description: str = "the CLI still starts") -> dict:
    """One recorded proposal, in the shape ``StateStore.authority_events`` returns."""
    proposal = proposed(pid, description)
    payload = CriterionProposedPayload(
        proposal_id=proposal.proposal_id,
        description=proposal.description,
        evidence_method=proposal.evidence_method,
        evidence_paths=list(proposal.evidence_paths),
        proposal_digest=criterion_proposal_digest(proposal),
        raised_by=LOCAL_OPERATOR,
        reason="the upgrade claim is about compatibility",
    )
    return {
        "kind": EventKind.CRITERION_PROPOSED.value,
        "event_id": authority_event_id(EventKind.CRITERION_PROPOSED, f"criterion-proposed:{pid}"),
        "payload": payload.model_dump(mode="json"),
    }


def acceptance_payload(
    *,
    proposal: dict | None = None,
    task_id: str = TASK_ID,
    criterion_id: str = "accepted-1",
    base_revision: int = 0,
    resulting_revision: int = 1,
    accepted_by: str = LOCAL_OPERATOR,
    digest: str | None = None,
) -> dict:
    proposal = proposal if proposal is not None else proposal_row()
    return CriterionAcceptedPayload(
        proposal_id=proposal["payload"]["proposal_id"],
        proposal_digest=digest or proposal["payload"]["proposal_digest"],
        criterion_id=criterion_id,
        accepted_by=accepted_by,
        base_authority_revision=base_revision,
        resulting_authority_revision=resulting_revision,
        spec_version=CURRENT_SPEC_VERSION,
        policy_version=VERIFICATION_POLICY_VERSION,
        logical_key=acceptance_logical_key(task_id, proposal["payload"]["proposal_id"]),
    ).model_dump(mode="json")


def acceptance_row(**overrides) -> dict:
    payload = acceptance_payload(**overrides)
    return {
        "kind": EventKind.CRITERION_ACCEPTED.value,
        "event_id": authority_event_id(EventKind.CRITERION_ACCEPTED, payload["logical_key"]),
        "payload": payload,
    }


def canonical(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class DedicatedKindTests(unittest.TestCase):
    """§4.1-4.2: an acceptance is its own kind, with its own minimal payload."""

    def test_the_acceptance_has_its_own_kind_and_payload_model(self) -> None:
        self.assertIs(PAYLOAD_MODELS[EventKind.CRITERION_ACCEPTED], CriterionAcceptedPayload)
        self.assertIs(PAYLOAD_MODELS[EventKind.CRITERION_PROPOSED], CriterionProposedPayload)

    def test_an_acceptance_is_not_an_observation_wearing_a_new_name(self) -> None:
        """A permission event has no volatility, no environment binding, no ``fresh``.

        ``EvidenceRecord`` is the shape of "the world was seen to be this way". Reusing it
        for a decision would make an authority claim look like a measurement, and the
        freshness machinery would start deciding who is allowed to speak.
        """
        fields = set(CriterionAcceptedPayload.model_fields)
        for observation_only in ("volatility", "env_fingerprint", "observed_at", "max_age_s", "locator"):
            self.assertNotIn(observation_only, fields)

    def test_the_payload_is_the_minimal_sufficient_authority_set(self) -> None:
        self.assertEqual(
            set(CriterionAcceptedPayload.model_fields),
            {
                "proposal_id",
                "proposal_digest",
                "criterion_id",
                "accepted_by",
                "base_authority_revision",
                "resulting_authority_revision",
                "spec_version",
                "policy_version",
                "logical_key",
            },
        )

    def test_the_proposal_carries_the_form_and_no_authority(self) -> None:
        self.assertEqual(
            set(CriterionProposedPayload.model_fields),
            {
                "proposal_id",
                "description",
                "evidence_method",
                "evidence_paths",
                "proposal_digest",
                "raised_by",
                "reason",
                "authority_revision",
            },
        )

    def test_the_principal_is_an_abstract_role_and_no_machine_identity_is_persisted(self) -> None:
        """Ruling R6: v1 records that a local human decided, never *which* human."""
        self.assertEqual(AUTHORITY_PRINCIPALS, frozenset({LOCAL_OPERATOR}))
        stored = json.dumps(acceptance_row()["payload"], sort_keys=True)
        for leak in ("username", "home", "C:\\", "@", "getpass"):
            self.assertNotIn(leak, stored, f"an authority record must not carry {leak!r}")
        self.assertNotIn(PII_PROBE, stored)

    def test_neither_authority_record_can_carry_a_verdict_or_a_done(self) -> None:
        """The event decides *what counts as done*; it may never say it was done."""
        for kind, payload in (
            (EventKind.CRITERION_ACCEPTED, acceptance_row()["payload"]),
            (EventKind.CRITERION_PROPOSED, proposal_row()["payload"]),
        ):
            for smuggled in ("verdict", "verified", "passed", "done", "evidence"):
                with self.subTest(kind=kind.value, field=smuggled):
                    with self.assertRaises(EventSchemaViolation):
                        validate_payload(kind, {**payload, smuggled: True})

    def test_a_proposal_validated_as_a_criterion_is_refused_by_the_spec_contract(self) -> None:
        """§5.2's boundary is structural: a proposal has no ``criterion_id`` to be one."""
        dumped = make_spec("root").model_dump(mode="json")
        dumped["success_conditions"] = [proposed().model_dump(mode="json")]
        with self.assertRaises(Exception):
            TaskSpec.model_validate(dumped)


class DeriveTests(unittest.TestCase):
    """§4.5: pure, deterministic, order-safe, replay-safe -- and it refuses to guess."""

    def test_an_empty_chain_leaves_the_base_authority_alone(self) -> None:
        base = make_spec("root")
        derived = derive_effective_authority(base, [])
        self.assertEqual(derived.revision, 0)
        self.assertEqual(derived.spec.model_dump(mode="json"), base.model_dump(mode="json"))

    def test_one_acceptance_adds_the_accepted_name_and_reuses_the_proposed_form(self) -> None:
        derived = derive_effective_authority(make_spec("root"), [proposal_row(), acceptance_row()])
        self.assertEqual(derived.revision, 1)
        self.assertEqual([c.criterion_id for c in derived.spec.success_conditions], ["C1", "accepted-1"])
        added = derived.spec.success_conditions[1]
        self.assertEqual(added.description, "the CLI still starts")
        self.assertEqual(added.evidence_method, "command")
        self.assertEqual(added.evidence_paths, ["src/cli.py"])

    def test_the_base_spec_is_not_mutated_in_place(self) -> None:
        base = make_spec("root")
        before = base.model_dump(mode="json")
        derive_effective_authority(base, [proposal_row(), acceptance_row()])
        self.assertEqual(base.model_dump(mode="json"), before)

    def test_the_row_order_does_not_change_the_derived_authority(self) -> None:
        base = make_spec("root")
        rows = [proposal_row("p1", "first"), proposal_row("p2", "second")]
        rows += [
            acceptance_row(proposal=rows[0], criterion_id="accepted-1", base_revision=0, resulting_revision=1),
            acceptance_row(proposal=rows[1], criterion_id="accepted-2", base_revision=1, resulting_revision=2),
        ]
        forward = derive_effective_authority(base, rows)
        backward = derive_effective_authority(base, list(reversed(rows)))
        self.assertEqual(forward.spec.model_dump(mode="json"), backward.spec.model_dump(mode="json"))
        self.assertEqual(forward.revision, 2)

    def test_b_nc9_a_replayed_log_derives_an_equivalent_authority(self) -> None:
        """Deriving is reading: no state is cached, so re-reading is not re-deciding."""
        base = make_spec("root")
        rows = [proposal_row(), acceptance_row()]
        first = derive_effective_authority(base, rows)
        again = derive_effective_authority(base, list(rows) + list(rows))
        self.assertEqual(canonical(first.spec.model_dump(mode="json")), canonical(again.spec.model_dump(mode="json")))
        self.assertEqual(first.revision, again.revision)

    def test_an_acceptance_of_a_proposal_that_was_never_recorded_refuses(self) -> None:
        """B-NC3 at read time: a chain with no start is not authority."""
        with self.assertRaises(UnknownProposal):
            derive_effective_authority(make_spec("root"), [acceptance_row()])

    def test_an_acceptance_whose_digest_does_not_seal_the_proposal_it_cites_refuses(self) -> None:
        with self.assertRaises(AuthorityIntegrityFailure):
            derive_effective_authority(
                make_spec("root"), [proposal_row(), acceptance_row(digest="sha256:" + "0" * 64)]
            )

    def test_a_forged_identity_on_an_authority_row_refuses(self) -> None:
        """B-NC6 at read time: only the authority write path may mint a grant's id.

        A row whose ``event_id`` is not the one derived from its own ``logical_key``
        arrived by some other route -- the fail-soft telemetry emitter, a hand-written
        insert, a copied artifact. Honouring it is how a checkbox becomes an authority.
        """
        forged = acceptance_row()
        forged["event_id"] = "evt-" + "a" * 64
        with self.assertRaises(AuthorityIntegrityFailure):
            derive_effective_authority(make_spec("root"), [proposal_row(), forged])

    def test_two_links_minting_the_same_criterion_name_refuse(self) -> None:
        """One name, two owners: the chain cannot be settled by taking the second row."""
        rows = [proposal_row("p1"), proposal_row("p2")]
        rows += [
            acceptance_row(proposal=rows[0], criterion_id="accepted-1"),
            acceptance_row(proposal=rows[1], criterion_id="accepted-1", base_revision=1, resulting_revision=2),
        ]
        with self.assertRaises(AuthorityVersionCollision):
            derive_effective_authority(make_spec("root"), rows)

    def test_a_link_claiming_a_revision_that_is_already_taken_refuses(self) -> None:
        rows = [proposal_row("p1"), proposal_row("p2")]
        rows += [
            acceptance_row(proposal=rows[0], criterion_id="accepted-1"),
            acceptance_row(proposal=rows[1], criterion_id="accepted-2", base_revision=1, resulting_revision=1),
        ]
        with self.assertRaises(AuthorityVersionCollision):
            derive_effective_authority(make_spec("root"), rows)

    def test_a_link_that_skips_a_revision_refuses(self) -> None:
        """§4.4's "resulting version collision": a link may only be the next one."""
        with self.assertRaises(AuthorityVersionCollision):
            derive_effective_authority(
                make_spec("root"), [proposal_row(), acceptance_row(resulting_revision=7)]
            )

    def test_a_link_decided_against_a_chain_that_already_moved_refuses(self) -> None:
        """B-NC4's read-side twin: re-basing an acceptance onto a later revision is refused."""
        with self.assertRaises(StaleAuthorityBase):
            derive_effective_authority(
                make_spec("root"), [proposal_row(), acceptance_row(base_revision=1, resulting_revision=2)]
            )

    def test_a_principal_outside_the_closed_set_refuses(self) -> None:
        with self.assertRaises(InvalidPrincipal):
            derive_effective_authority(
                make_spec("root"), [proposal_row(), acceptance_row(accepted_by="whoever-asked")]
            )

    def test_deriving_takes_rows_and_returns_a_value_and_writes_nothing(self) -> None:
        """§4.5: no store in the signature, so no second ``current_authority`` record.

        An authority you can write is an authority you can forge. That is why ``derive``
        is given rows and returns a value, and why the database it reads from has no
        table for the result.
        """
        self.assertEqual(list(inspect.signature(derive_effective_authority).parameters), ["base_spec", "events"])
        self.assertNotIn("current_authority", _table_names())

    def test_the_derived_authority_never_widens_beyond_the_base_plus_accepted_names(self) -> None:
        base = make_spec("root")
        derived = derive_effective_authority(base, [proposal_row(), acceptance_row()])
        for field, base_value in base.model_dump(mode="json").items():
            if field != "success_conditions":
                self.assertEqual(derived.spec.model_dump(mode="json")[field], base_value)


def _table_names() -> set[str]:
    with tempfile.TemporaryDirectory() as tmp:
        store = StateStore(Path(tmp) / "state.sqlite3")
        try:
            rows = store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        finally:
            store.close()
    return {row["name"] for row in rows}


class StoreBackedWriteTests(unittest.TestCase):
    """The Core write path against real SQLite: identity, replay, conflict, no partial grant.

    Every case runs inside :class:`tests.adr0040_harness.Harness`, so the events land in a
    log a real run created -- the foreign key on ``events.run_id`` is satisfied by
    construction rather than by a fixture nobody ships.
    """

    def _append(self, runner, row: dict) -> dict:
        return append_authority_event(
            runner.store,
            kind=EventKind(row["kind"]),
            payload=row["payload"],
            logical_key=row["payload"].get("logical_key") or f"criterion-proposed:{PROPOSAL_ID}",
            correlation_id=runner._correlation_id,
            occurred_at=_now_iso(),
            run_id=runner._correlation_run_id,
            task_id=TASK_ID,
        )

    def test_a_written_acceptance_reads_back_as_the_tasks_chain_and_grants_once(self) -> None:
        def probe(runner, store):
            self._append(runner, proposal_row())
            self._append(runner, acceptance_row())
            rows = store.authority_events(TASK_ID)
            return [row["kind"] for row in rows], derive_effective_authority(make_spec(runner_root), rows).revision

        runner_root = None
        with tempfile.TemporaryDirectory() as tmp:
            runner_root = tmp
            harness = Harness()
            harness.run(tmp, probe=probe)
            kinds, revision = harness.probe_result
        self.assertEqual(kinds, ["CRITERION_PROPOSED", "CRITERION_ACCEPTED"])
        self.assertEqual(revision, 1)

    def test_b_nc1_a_replayed_acceptance_writes_one_row_and_grants_once(self) -> None:
        def probe(runner, store):
            self._append(runner, proposal_row())
            first = self._append(runner, acceptance_row())
            second = self._append(runner, acceptance_row())
            rows = store.authority_events(TASK_ID)
            return first, second, [row["kind"] for row in rows], derive_effective_authority(make_spec(runner_root), rows)

        runner_root = None
        with tempfile.TemporaryDirectory() as tmp:
            runner_root = tmp
            harness = Harness()
            harness.run(tmp, probe=probe)
            first, second, kinds, derived = harness.probe_result
        self.assertFalse(first["replayed"])
        self.assertTrue(second["replayed"], "a retry of the same intent must announce itself")
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(kinds, ["CRITERION_PROPOSED", "CRITERION_ACCEPTED"])
        self.assertEqual(derived.revision, 1)
        self.assertEqual([c.criterion_id for c in derived.spec.success_conditions], ["C1", "accepted-1"])

    def test_b_nc2_the_same_identity_carrying_other_content_raises(self) -> None:
        """A silent overwrite of what a human decided is the failure this guard exists for."""
        def probe(runner, store):
            self._append(runner, proposal_row())
            self._append(runner, acceptance_row())
            with self.assertRaises(AuthorityConflict):
                self._append(runner, acceptance_row(criterion_id="accepted-9"))
            return [row["payload"]["criterion_id"] for row in store.authority_events(TASK_ID) if row["kind"] == "CRITERION_ACCEPTED"]

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            harness.run(tmp, probe=probe)
            kept = harness.probe_result
        self.assertEqual(kept, ["accepted-1"])

    def test_a_proposal_recorded_twice_with_the_same_intent_is_one_row(self) -> None:
        """The reverse known-good for identity: asking twice is not proposing twice."""
        def probe(runner, store):
            first = self._append(runner, proposal_row())
            second = self._append(runner, proposal_row())
            return first["replayed"], second["replayed"], len(store.authority_events(TASK_ID))

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            harness.run(tmp, probe=probe)
            replayed, second_replayed, rows = harness.probe_result
        self.assertFalse(replayed)
        self.assertTrue(second_replayed)
        self.assertEqual(rows, 1)

    def test_b_nc10_a_failed_write_raises_and_leaves_no_partial_authority(self) -> None:
        def probe(runner, store):
            self._append(runner, proposal_row())
            with mock.patch.object(
                StateStore, "append_event", side_effect=sqlite3.OperationalError("disk I/O error")
            ):
                with self.assertRaises(sqlite3.OperationalError):
                    self._append(runner, acceptance_row())
            return store.authority_events(TASK_ID)

        runner_root = None
        with tempfile.TemporaryDirectory() as tmp:
            runner_root = tmp
            harness = Harness()
            harness.run(tmp, probe=probe)
            rows = harness.probe_result
        self.assertEqual([row["kind"] for row in rows], ["CRITERION_PROPOSED"])
        self.assertEqual(derive_effective_authority(make_spec(runner_root), rows).revision, 0)

    def test_an_authority_event_with_no_chain_raises_rather_than_being_skipped(self) -> None:
        def probe(runner, store):
            row = acceptance_row()
            with self.assertRaises(AuthorityChainMissing):
                append_authority_event(
                    store,
                    kind=EventKind(row["kind"]),
                    payload=row["payload"],
                    logical_key=row["payload"]["logical_key"],
                    correlation_id="",
                    occurred_at=_now_iso(),
                    run_id=runner._correlation_run_id,
                    task_id=TASK_ID,
                )
            return store.authority_events(TASK_ID)

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            harness.run(tmp, probe=probe)
            rows = harness.probe_result
        self.assertEqual(rows, [])

    def test_b_nc6_an_acceptance_written_by_the_fail_soft_emitter_grants_nothing(self) -> None:
        """A UI that posts the payload through telemetry -- not the Core action -- changes nothing.

        ``_typed`` is the fail-soft emitter, and it is the route a projection would take if
        it ever tried to be helpful. The row lands (that is what fail-soft means) with a
        uuid id, so ``derive`` refuses it. The known-good twin below writes the same payload
        through the authority path and the grant takes effect.
        """
        base = make_spec(TASK_ID)

        def forged(runner, store):
            runner.record_criterion_proposal(proposed(), reason="raised legitimately")
            runner._typed(EventKind.CRITERION_ACCEPTED, acceptance_payload(task_id=TASK_ID))
            rows = store.authority_events(TASK_ID)
            with self.assertRaises(AuthorityIntegrityFailure):
                derive_effective_authority(base, rows)
            return len([row for row in rows if row["kind"] == "CRITERION_ACCEPTED"])

        def genuine(runner, store):
            runner.record_criterion_proposal(proposed(), reason="raised legitimately")
            runner.append_authority_event(
                EventKind.CRITERION_ACCEPTED,
                acceptance_payload(task_id=TASK_ID),
                logical_key=acceptance_logical_key(TASK_ID, PROPOSAL_ID),
            )
            rows = store.authority_events(TASK_ID)
            return derive_effective_authority(base, rows).revision

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            harness.run(tmp, probe=forged)
            written_but_unhonoured = harness.probe_result
        self.assertEqual(written_but_unhonoured, 1, "the row was written, and still grants nothing")
        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            harness.run(tmp, probe=genuine)
            revision = harness.probe_result
        self.assertEqual(revision, 1)


@pytest.mark.legacy
class ProductAcceptanceTests(unittest.TestCase):
    """The Core action on the real driver: a task directory, a finished run, a log, a decision."""

    def _app(self, root) -> VeritasApp:
        repo = root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "README.md").write_text("demo\n", encoding="utf-8")
        return VeritasApp(repo, provider_factory=ScriptedActor, meta_root=root / "meta")

    def _task(self, root) -> tuple[VeritasApp, str]:
        app = self._app(root)
        try:
            result = app.run_task("read the readme", allowed_paths=["src"])
            self.assertEqual(result.terminal_status, "DONE", "the fixture must be a genuinely finished run")
        except BaseException:
            # B1: release the product memory handles BEFORE TemporaryDirectory
            # cleanup, otherwise WinError 32 masks the real primary exception.
            app.close()
            raise
        return app, result.task_id

    def _record_proposal(self, app: VeritasApp, task_id: str, pid: str = PROPOSAL_ID) -> None:
        """Raise a proposal through the Core authority writer, into the task's own log.

        Going through ``append_authority_event`` rather than ``record_criterion_proposal``
        keeps the test honest about what exists today: P4-B ships no out-of-band proposal
        verb, so a test that needed one would be testing code nobody wrote.
        """
        path = app._task_dir(task_id) / "state.sqlite3"
        store = StateStore(path)
        try:
            chain = store.connection.execute(
                "SELECT e.run_id AS run_id, e.correlation_id AS correlation_id"
                " FROM events e JOIN runs r ON r.run_id = e.run_id"
                " WHERE r.task_id = ? AND e.correlation_id IS NOT NULL ORDER BY e.sequence",
                (task_id,),
            ).fetchall()[-1]
            row = proposal_row(pid)
            append_authority_event(
                store,
                kind=EventKind.CRITERION_PROPOSED,
                payload=row["payload"],
                logical_key=row["payload"].get("logical_key", f"criterion-proposed:{pid}"),
                correlation_id=chain["correlation_id"],
                occurred_at=_now_iso(),
                run_id=chain["run_id"],
                task_id=task_id,
            )
        finally:
            store.close()

    def test_the_authority_moves_and_the_persisted_base_spec_does_not(self) -> None:
        """Acceptance appends. ``task.json`` stays the base spec it always was."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, task_id = self._task(root)
            try:
                self._record_proposal(app, task_id)
                spec_before = json.dumps(app._task_meta(task_id)["spec"], sort_keys=True)
                digest_before = app._authority_digest(task_id)
                receipt = app.accept_criterion_proposal(PROPOSAL_ID, expected_revision=0, task_id=task_id)
                derived = app._effective_authority(task_id)
                self.assertEqual(json.dumps(app._task_meta(task_id)["spec"], sort_keys=True), spec_before)
                self.assertEqual(receipt["success_conditions"], ["C1", "accepted-1"])
                self.assertEqual([c.criterion_id for c in derived.spec.success_conditions], ["C1", "accepted-1"])
                self.assertEqual(app._authority_digest(task_id), _spec_digest(derived.spec))
                self.assertNotEqual(app._authority_digest(task_id), digest_before)
            finally:
                app.close()

    def test_b_nc1_accepting_the_same_proposal_twice_grants_it_once(self) -> None:
        """A retried decision reports itself as a replay; it never becomes a second grant."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, task_id = self._task(root)
            try:
                self._record_proposal(app, task_id)
                first = app.accept_criterion_proposal(PROPOSAL_ID, expected_revision=0, task_id=task_id)
                second = app.accept_criterion_proposal(PROPOSAL_ID, expected_revision=0, task_id=task_id)
                store = StateStore(app._task_dir(task_id) / "state.sqlite3")
                try:
                    kinds = [row["kind"] for row in store.authority_events(task_id)]
                finally:
                    store.close()
            finally:
                app.close()
        self.assertFalse(first["replayed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["criterion_id"], second["criterion_id"])
        self.assertEqual(kinds.count("CRITERION_ACCEPTED"), 1)
        self.assertEqual(second["revision"], 1)
        self.assertEqual(second["success_conditions"], ["C1", "accepted-1"])

    def test_b_nc3_accepting_something_that_was_never_proposed_fails_and_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, task_id = self._task(root)
            try:
                with self.assertRaises(UnknownProposal):
                    app.accept_criterion_proposal("prop-never-recorded", expected_revision=0, task_id=task_id)
                self.assertEqual(app._effective_authority(task_id).revision, 0)
            finally:
                app.close()

    def test_b_nc4_accepting_against_a_superseded_revision_fails(self) -> None:
        """The caller states what it was shown; a chain that moved since then refuses."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, task_id = self._task(root)
            try:
                self._record_proposal(app, task_id)
                self._record_proposal(app, task_id, "prop-second")
                app.accept_criterion_proposal(PROPOSAL_ID, expected_revision=0, task_id=task_id)
                with self.assertRaises(StaleAuthorityBase):
                    app.accept_criterion_proposal("prop-second", expected_revision=0, task_id=task_id)
                accepted = app.accept_criterion_proposal("prop-second", expected_revision=1, task_id=task_id)
                self.assertEqual(accepted["success_conditions"], ["C1", "accepted-1", "accepted-2"])
            finally:
                app.close()

    def test_b_nc5_a_principal_outside_the_closed_set_is_refused_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, task_id = self._task(root)
            try:
                self._record_proposal(app, task_id)
                with self.assertRaises(InvalidPrincipal):
                    app.accept_criterion_proposal(
                        PROPOSAL_ID, expected_revision=0, task_id=task_id, accepted_by="CI bot"
                    )
                self.assertEqual(app._effective_authority(task_id).revision, 0)
                self.assertEqual(len(app._authority_events(task_id)), 1)
            finally:
                app.close()

    def test_a_task_with_no_event_log_has_no_chain_to_accept_into(self) -> None:
        """Missing durability is a refusal, not a grant written somewhere else."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = self._app(root)
            try:
                with self.assertRaises(AuthorityChainMissing):
                    app.accept_criterion_proposal(PROPOSAL_ID, expected_revision=0, task_id="task-never-ran")
            finally:
                app.close()

    def test_b_nc7_a_run_that_says_accepted_in_prose_changes_no_authority(self) -> None:
        """The model's own words about acceptance are not an acceptance.

        The scripted provider finishes legitimately against ``C1`` while declaring the new
        criterion accepted. Nothing observes that sentence, so the chain stays empty. The
        run reaching DONE is part of the claim: prose changes authority nowhere, and the
        ordinary proof still works.
        """
        saying_it = finish().model_copy(
            update={"rationale": "accepted: the CLI still starts, so the new criterion is satisfied"}
        )

        def probe(runner, store):
            return store.authority_events(TASK_ID)

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            result, _spec = harness.run(tmp, decisions=[read(), saying_it], probe=probe)
            rows = harness.probe_result
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(rows, [])


class SupersessionThroughDeriveTests(unittest.TestCase):
    """B-NC8 / §4.6-4.7: the real derive, the real comparison, a run that must not finish."""

    def _reader(self, base, rows, calls):
        def read_authority(task_id: str) -> str:
            calls["n"] += 1
            # The first reading is the admission check, against the authority the run was
            # let in under. The acceptance lands after that; the re-check adjacent to
            # ``state.finish()`` is the one that sees the derived digest.
            return _spec_digest(derive_effective_authority(base, rows if calls["n"] > 1 else []).spec)

        return read_authority

    def test_an_acceptance_landing_after_the_check_pauses_the_run_under_the_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = make_spec(tmp)
            rows: list[dict] = [proposal_row()]
            calls = {"n": 0}

            def accept() -> None:
                rows.append(acceptance_row())

            harness = Harness()
            result, _spec = harness.run(
                tmp, reader=self._reader(base, rows, calls), provider=AcceptingActor(accept)
            )
            self.assertEqual(result.terminal_status, "PAUSED", "a name that moved mid-run cannot be settled against")
            self.assertGreaterEqual(calls["n"], 2, "the reader must be consulted again adjacent to finish")
            self.assertIn(f"paused: {SPEC_SUPERSEDED}", result.summary)
            self.assertEqual(len(result.unresolved_items), 1, result.unresolved_items)
            token = result.unresolved_items[0]
            self.assertTrue(token.startswith("spec-superseded:"), token)
            bound, _, current = token.removeprefix("spec-superseded:").partition("!=")
            # The token carries both readings, so it proves *which* two values disagreed:
            # the authority the run was admitted under, and the derived one that replaced it.
            self.assertEqual(bound, _spec_digest(base))
            self.assertEqual(current, _spec_digest(derive_effective_authority(base, rows).spec))
            self.assertIn(
                "accepted-1", [c.criterion_id for c in derive_effective_authority(base, rows).spec.success_conditions]
            )

    def test_with_no_acceptance_the_same_run_still_finishes(self) -> None:
        """The reverse known-good: the guard above discriminates, it does not refuse everything."""
        with tempfile.TemporaryDirectory() as tmp:
            base = make_spec(tmp)
            calls = {"n": 0}
            harness = Harness()
            result, _spec = harness.run(tmp, reader=self._reader(base, [], calls))
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(calls["n"], 2)

    def test_an_unreadable_authority_chain_withholds_done_rather_than_inventing_one(self) -> None:
        """A contradictory chain is not "the authority is unchanged".

        If the reader could fall back to the base spec here, a run would finish against a
        name that may have moved -- and the failure mode would look exactly like success.
        """
        def poisoned(task_id: str) -> str:
            raise AuthorityIntegrityFailure("the chain contradicts itself")

        with tempfile.TemporaryDirectory() as tmp:
            harness = Harness()
            result, _spec = harness.run(tmp, reader=poisoned)
            self.assertEqual(result.terminal_status, "PAUSED")
            detail = result.unresolved_items[0]
        self.assertIn("unreadable:AuthorityIntegrityFailure", detail)

def d3_proposal(*, proposal_id: str, description: str) -> CriterionProposal:
    return CriterionProposal(
        proposal_id=proposal_id,
        description=description,
        evidence_method="file",
        evidence_paths=["README.md"],
    )


def d3_propose(proposal: CriterionProposal, *, reason: str = "the actor found an unmapped condition") -> ActorDecision:
    from veritas.contracts import ActorDecision, ActorDecisionKind

    return ActorDecision(
        kind=ActorDecisionKind.PROPOSE_CRITERION,
        criterion_proposal=proposal,
        rationale=reason,
    )


def d3_wait_for_input() -> ActorDecision:
    from veritas.contracts import ActorDecision, ActorDecisionKind

    return ActorDecision(kind=ActorDecisionKind.REQUEST_INPUT, question="continue")


class D3ProductProducerTests(unittest.TestCase):
    """D3 product wiring: actor proposals are durable, bounded and non-authoritative."""

    def _rows(self, root: str) -> list[dict]:
        store = StateStore(Path(root) / "state.sqlite3", read_only=True)
        try:
            return store.authority_events(TASK_ID)
        finally:
            store.close()

    def test_actor_proposal_is_recorded_by_the_real_runner_but_changes_no_authority(self) -> None:
        from veritas.contracts import ActorDecisionKind

        with tempfile.TemporaryDirectory() as tmp:
            result, base_spec = Harness().run(
                tmp,
                decisions=[
                    d3_propose(d3_proposal(proposal_id="model-chosen-id", description="the migration is reversible")),
                    d3_wait_for_input(),
                ],
            )
            rows = self._rows(tmp)
            proposed_rows = [row for row in rows if row["kind"] == EventKind.CRITERION_PROPOSED.value]
            self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
            self.assertEqual(len(proposed_rows), 1)
            self.assertEqual(proposed_rows[0]["payload"]["raised_by"], "actor")
            self.assertEqual(proposed_rows[0]["payload"]["authority_revision"], 0)
            self.assertTrue(proposed_rows[0]["correlation_id"])
            self.assertTrue(proposed_rows[0]["run_id"])
            derived = derive_effective_authority(base_spec, rows)
            self.assertEqual(derived.revision, 0)
            self.assertEqual([item.criterion_id for item in derived.spec.success_conditions], ["C1"])

    def test_same_content_with_different_actor_ids_is_deduplicated_across_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            description = "the migration is reversible"
            Harness().run(
                tmp,
                decisions=[d3_propose(d3_proposal(proposal_id="first-model-id", description=description)), d3_wait_for_input()],
            )
            Harness().run(
                tmp,
                decisions=[d3_propose(d3_proposal(proposal_id="replayed-model-id", description=description)), d3_wait_for_input()],
            )
            proposed_rows = [row for row in self._rows(tmp) if row["kind"] == EventKind.CRITERION_PROPOSED.value]
            self.assertEqual(len(proposed_rows), 1)
            self.assertTrue(proposed_rows[0]["payload"]["proposal_id"].startswith("actor-proposal-"))

    def test_semantically_identical_path_orders_are_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = d3_proposal(proposal_id="first", description="the migration is reversible")
            second = first.model_copy(
                update={
                    "proposal_id": "second",
                    "evidence_paths": ["docs/rollback.md", "README.md"],
                }
            )
            first = first.model_copy(update={"evidence_paths": list(reversed(second.evidence_paths))})
            Harness().run(tmp, decisions=[d3_propose(first), d3_propose(second), d3_wait_for_input()])
            proposed_rows = [
                row for row in self._rows(tmp) if row["kind"] == EventKind.CRITERION_PROPOSED.value
            ]
        self.assertEqual(len(proposed_rows), 1)

    def test_product_producer_is_bounded_by_three_durable_proposals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            decisions = [
                d3_propose(d3_proposal(proposal_id=f"model-id-{index}", description=f"candidate {index}"))
                for index in range(4)
            ] + [d3_wait_for_input()]
            result, _ = Harness().run(tmp, decisions=decisions)
            rows = self._rows(tmp)
            proposed_rows = [row for row in rows if row["kind"] == EventKind.CRITERION_PROPOSED.value]
            self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")
            self.assertEqual(len(proposed_rows), 3)
            store = StateStore(Path(tmp) / "state.sqlite3", read_only=True)
            try:
                state = store.load_state(result.run_id)
            finally:
                store.close()
            self.assertTrue(any("criterion proposal cap" in note for note in state.known_risks))

    def test_new_proposal_records_the_current_authority_revision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _first_result, base_spec = Harness().run(
                tmp,
                decisions=[d3_propose(d3_proposal(proposal_id="first", description="the migration is reversible")), d3_wait_for_input()],
            )
            store = StateStore(Path(tmp) / "state.sqlite3")
            try:
                first = next(row for row in store.authority_events(TASK_ID) if row["kind"] == EventKind.CRITERION_PROPOSED.value)
                accepted = CriterionAcceptedPayload(
                    proposal_id=first["payload"]["proposal_id"],
                    proposal_digest=first["payload"]["proposal_digest"],
                    criterion_id="accepted-1",
                    accepted_by=LOCAL_OPERATOR,
                    base_authority_revision=0,
                    resulting_authority_revision=1,
                    spec_version=CURRENT_SPEC_VERSION,
                    policy_version=VERIFICATION_POLICY_VERSION,
                    logical_key=acceptance_logical_key(TASK_ID, first["payload"]["proposal_id"]),
                ).model_dump(mode="json")
                append_authority_event(
                    store,
                    kind=EventKind.CRITERION_ACCEPTED,
                    payload=accepted,
                    logical_key=accepted["logical_key"],
                    correlation_id=first["correlation_id"],
                    occurred_at=_now_iso(),
                    run_id=first["run_id"],
                    task_id=TASK_ID,
                )
            finally:
                store.close()
            Harness().run(
                tmp,
                decisions=[d3_propose(d3_proposal(proposal_id="second", description="the rollback is documented")), d3_wait_for_input()],
            )
            rows = self._rows(tmp)
            product_proposals = [row for row in rows if row["kind"] == EventKind.CRITERION_PROPOSED.value]
            self.assertEqual(product_proposals[-1]["payload"]["authority_revision"], 1)
            self.assertEqual(derive_effective_authority(base_spec, rows).revision, 1)

    def test_same_content_after_authority_moves_gets_current_revision_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proposal = d3_proposal(proposal_id="first", description="the migration is reversible")
            _first_result, _base_spec = Harness().run(
                tmp, decisions=[d3_propose(proposal), d3_wait_for_input()]
            )
            store = StateStore(Path(tmp) / "state.sqlite3")
            try:
                first = next(
                    row
                    for row in store.authority_events(TASK_ID)
                    if row["kind"] == EventKind.CRITERION_PROPOSED.value
                )
                accepted = CriterionAcceptedPayload(
                    proposal_id=first["payload"]["proposal_id"],
                    proposal_digest=first["payload"]["proposal_digest"],
                    criterion_id="accepted-1",
                    accepted_by=LOCAL_OPERATOR,
                    base_authority_revision=0,
                    resulting_authority_revision=1,
                    spec_version=CURRENT_SPEC_VERSION,
                    policy_version=VERIFICATION_POLICY_VERSION,
                    logical_key=acceptance_logical_key(TASK_ID, first["payload"]["proposal_id"]),
                ).model_dump(mode="json")
                append_authority_event(
                    store,
                    kind=EventKind.CRITERION_ACCEPTED,
                    payload=accepted,
                    logical_key=accepted["logical_key"],
                    correlation_id=first["correlation_id"],
                    occurred_at=_now_iso(),
                    run_id=first["run_id"],
                    task_id=TASK_ID,
                )
            finally:
                store.close()

            replay = proposal.model_copy(update={"proposal_id": "second-model-label"})
            Harness().run(tmp, decisions=[d3_propose(replay), d3_wait_for_input()])
            rows = [
                row for row in self._rows(tmp) if row["kind"] == EventKind.CRITERION_PROPOSED.value
            ]

        self.assertEqual([row["payload"]["authority_revision"] for row in rows], [0, 1])

    def test_actor_proposal_text_is_finitely_bounded(self) -> None:
        with self.assertRaises(ValueError):
            CriterionProposal(
                proposal_id="path-too-long",
                description="bounded",
                evidence_method="file",
                evidence_paths=["x" * 501],
            )
        with self.assertRaises(ValueError):
            d3_propose(
                d3_proposal(proposal_id="reason-too-long", description="bounded"),
                reason="x" * 1001,
            )

    def test_product_proposal_refuses_an_invalid_acceptance_chain(self) -> None:
        """Provenance must use Core's authority derivation, not a revision-only shadow."""
        with tempfile.TemporaryDirectory() as tmp:
            first_result, _ = Harness().run(tmp, decisions=[d3_wait_for_input()])
            store = StateStore(Path(tmp) / "state.sqlite3")
            try:
                missing = proposal_row(pid="proposal-never-recorded")
                payload = acceptance_payload(proposal=missing)
                append_authority_event(
                    store,
                    kind=EventKind.CRITERION_ACCEPTED,
                    payload=payload,
                    logical_key=payload["logical_key"],
                    correlation_id="corr-forged-chain",
                    occurred_at=_now_iso(),
                    run_id=first_result.run_id,
                    task_id=TASK_ID,
                )
            finally:
                store.close()

            result, _ = Harness().run(
                tmp,
                decisions=[
                    d3_propose(
                        d3_proposal(
                            proposal_id="actor-label",
                            description="the rollback is documented",
                        )
                    ),
                    d3_wait_for_input(),
                ],
            )
            rows = self._rows(tmp)

        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertIn("criterion proposal was refused", result.summary)
        self.assertEqual(
            [row for row in rows if row["kind"] == EventKind.CRITERION_PROPOSED.value],
            [],
        )

    def test_daily_cli_reaches_the_product_producer_and_emits_the_durable_event(self) -> None:
        # G07/R61: `python -m veritas.daily_cli run` is now refused before the producer
        # (`CONTRACT_UNSUPPORTED` from the Native router, then `PRODUCTION_ACTOR_REFUSED`
        # inside the retired legacy runner). The sanctioned path that still exercises
        # the real product producer is the explicit disposable offline fixture scope,
        # driven through the verb implementation with the same argv and assertions.
        import contextlib
        import io
        from unittest import mock

        from veritas.owner_migration import DisposableFixtureScope
        from veritas.provider import ScriptedProvider
        import veritas.daily_cli as daily_cli_module

        with DisposableFixtureScope() as scope:
            repo = scope.root / "repo"
            repo.mkdir()
            (repo / "README.md").write_text("# demo project\n", encoding="utf-8")
            for args in (
                ("init", "-q"),
                ("config", "user.email", "veritas@example.invalid"),
                ("config", "user.name", "Veritas Test"),
                ("add", "."),
                ("commit", "-qm", "init"),
            ):
                subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
            decisions_path = scope.root / "decisions.json"
            decisions = [
                d3_propose(d3_proposal(proposal_id="cli-label", description="the rollback is documented")),
                d3_wait_for_input(),
            ]
            decisions_path.write_text(json.dumps([d.model_dump(mode="json") for d in decisions]), encoding="utf-8")
            provider = scope.bind_provider(ScriptedProvider(decisions))
            app = VeritasApp(repo, meta_root=scope.root / "meta",
                             provider_factory=lambda: provider, fixture_scope=scope)
            out, err = io.StringIO(), io.StringIO()
            try:
                with mock.patch.object(daily_cli_module, "_app", lambda args: app), \
                     mock.patch("veritas.provider.ScriptedProvider", lambda rows: provider):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = daily_cli_module._dispatch(
                            ["run", "--repo", str(repo), "--request", "find an unmapped safety condition",
                             "--success", "README.md declares the project name",
                             "--scripted-decisions", str(decisions_path), "--jsonl"]
                        )
            finally:
                app.close()
            self.assertEqual(code, 3, err.getvalue())
            events = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
            proposed_rows = [event for event in events if event.get("kind") == EventKind.CRITERION_PROPOSED.value]
            self.assertEqual(len(proposed_rows), 1, out.getvalue())
            self.assertEqual(proposed_rows[0]["payload"]["raised_by"], "actor")


class AcceptingActor(ScriptedActor):
    """A provider that acts like the world is racy: the acceptance lands before finish."""

    def __init__(self, hook) -> None:
        super().__init__([read(), finish()])
        self._hook = hook

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        if decision.kind == "propose_finish":
            self._hook()
        self.calls += 1
        from veritas.contracts import ProviderResponse

        return ProviderResponse(decision=decision)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
