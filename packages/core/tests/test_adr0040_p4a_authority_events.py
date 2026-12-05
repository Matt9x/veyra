"""ADR-0040 P4-A item 4 -- an authority write is deterministic and fails hard.

``AgentRunner._typed`` is fail-soft on purpose: these events decide nothing in this
wave, so a refused payload is captured in ``metrics["event_emission_errors"]`` and the
run continues. It also mints a fresh ``evt-{uuid4}`` per call and returns early when no
correlation chain exists, which means *no write on that path is idempotent today*.

That is the wrong shape for an authority event. A retried acceptance must either be
recognised as the same event or raise; a swallowed failure would leave the run believing
it granted something. P4-B registers the kind and payload; this pins the path.

``EventKind.TASK_CREATED`` stands in as the payload-carrying kind -- the property under
test is the write, not the vocabulary.
"""

from __future__ import annotations

import unittest

from veritas.events import EventKind
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner, AuthorityConflict, ToolRuntime, authority_event_id
from veritas.store import StateStore

from tests.adr0040_harness import ScriptedActor, make_spec

KIND = EventKind.TASK_CREATED
LOGICAL_KEY = "acceptance:task-supersede:c1@sha256:aa"


def _payload(task_id: str = "task-supersede") -> dict:
    return {"task_id": task_id, "task_class": "default", "spec_digest": "sha256:aa"}


def _count_rows(store: StateStore, run_id: str, event_id: str) -> int:
    cursor = store.connection.execute(
        "SELECT COUNT(*) FROM events WHERE run_id = ? AND event_id = ?", (run_id, event_id)
    )
    return int(cursor.fetchone()[0])


def _run_probe(probe):
    """Run one authority probe in its own explicitly scoped offline fixture."""
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        store = StateStore(root / "state.sqlite3")
        provider = ScriptedActor()
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(provider),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
            )
            runner.run(make_spec(str(root)))
            return probe(runner, store)
        finally:
            store.close()


class DeterministicIdTests(unittest.TestCase):
    def test_the_same_logical_key_yields_the_same_id(self) -> None:
        self.assertEqual(authority_event_id(KIND, LOGICAL_KEY), authority_event_id(KIND, LOGICAL_KEY))

    def test_a_different_intent_yields_a_different_id(self) -> None:
        self.assertNotEqual(
            authority_event_id(KIND, LOGICAL_KEY), authority_event_id(KIND, "acceptance:other")
        )

    def test_the_id_is_domain_separated_by_kind(self) -> None:
        """Otherwise two kinds sharing a logical key would collide into one authority."""
        self.assertNotEqual(authority_event_id(KIND, LOGICAL_KEY), authority_event_id(EventKind.RUN_TERMINAL, LOGICAL_KEY))


class ExactlyOnceWriteTests(unittest.TestCase):
    def test_a_replayed_grant_writes_one_row_and_a_conflicting_one_raises(self) -> None:
        """The module docstring's two allowed outcomes, both measured.

        P4-A pinned the second attempt as a raise; P4-B chose the *other* permitted option
        for an identical replay -- recognise it -- because crash-and-retry is the normal
        shape of an authority action (§4.3: one logical acceptance, one authority effect),
        and a caller that cannot tell "already granted" from "failed" has to fail a user
        who retried. A *different* payload under the same deterministic id still raises.
        """
        def probe(runner: AgentRunner, store: StateStore):
            run_id = runner._correlation_run_id
            event_id = authority_event_id(KIND, LOGICAL_KEY)
            first = runner.append_authority_event(KIND, _payload(), logical_key=LOGICAL_KEY)
            self.assertGreater(first, 0, "the append must report where it landed")
            second = runner.append_authority_event(KIND, _payload(), logical_key=LOGICAL_KEY)
            self.assertEqual(second, -1, "a recognised replay must say so rather than claim a new row")
            with self.assertRaises(AuthorityConflict):
                runner.append_authority_event(
                    KIND, {"task_id": "task-supersede", "task_class": "other", "spec_digest": "sha256:bb"},
                    logical_key=LOGICAL_KEY,
                )
            return _count_rows(store, run_id, event_id)

        self.assertEqual(_run_probe(probe), 1)

    def test_without_the_derived_id_a_replay_would_have_been_two_grants(self) -> None:
        """The reverse control: on the uuid path, the same intent becomes two rows.

        Measured rather than assumed -- the count is 2, not 3, because the run's own
        TASK_CREATED carries a different payload. What matters is that the second
        identical write landed at all, which is exactly what the derived id forbids.
        """
        def probe(runner: AgentRunner, store: StateStore):
            run_id = runner._correlation_run_id
            for _ in range(2):
                runner._typed(KIND, _payload())
            cursor = store.connection.execute(
                "SELECT COUNT(*) FROM events WHERE run_id = ? AND kind = ? AND payload_json LIKE ?",
                (run_id, KIND.value, '%"sha256:aa"%'),
            )
            return int(cursor.fetchone()[0])

        duplicates = _run_probe(probe)
        self.assertEqual(
            duplicates, 2, "uuid-per-call must duplicate the same intent; if it no longer does, this control is vacuous"
        )


class FailHardTests(unittest.TestCase):
    def test_a_refused_payload_raises_instead_of_being_recorded_and_carried_on(self) -> None:
        def probe(runner: AgentRunner, store: StateStore):
            with self.assertRaises(Exception) as caught:
                runner.append_authority_event(KIND, {"task_id": "only-one-field"}, logical_key="k")
            self.assertEqual(runner._event_errors, [], "an authority failure must never be filed as a soft error")
            return type(caught.exception).__name__

        result = _run_probe(probe)
        self.assertNotIn(result, ("TypeError", "AttributeError"), "raised the wrong thing")

    def test_an_authority_event_without_a_correlation_chain_raises_rather_than_being_skipped(self) -> None:
        """`_typed` returns early when the chain is missing; a grant cannot do that quietly."""
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(None),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                with self.assertRaises(RuntimeError):
                    runner.append_authority_event(KIND, _payload(), logical_key=LOGICAL_KEY)
            finally:
                store.close()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
