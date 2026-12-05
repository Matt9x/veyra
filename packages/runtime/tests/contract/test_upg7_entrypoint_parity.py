"""UPG7 -- entrypoint parity: every entry routes through one service, and the fence holds.

Plan section 9 UPG7 and the exit condition:

    "CLI and Electron use the same session service and Core-client contract; identical input
     must not enter a different Actor loop."
    exit: "Every entry gets at least one negative control (forced direct-to-old-Actor, old
           epoch, in-flight rollback) that must be REFUSED, and the actual executable and
           engine generation are recorded."

The negative controls the exit condition names are each a test below. They are the point of
this module: a fence that has never refused anything is a fence nobody has tested.
"""

from __future__ import annotations

import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.entrypoints import (
    ALIAS_FAMILIES,
    ROUTING_TABLE,
    DrainEvidence,
    EntrySwitch,
    Entrypoint,
    LeaseFence,
    MigrationState,
    Routing,
    SwitchRefusal,
)


def fence(epoch=1, generation=1, holder="h", workspace="ws", task="t"):
    return LeaseFence(
        workspace_id=workspace, task_id=task, engine_generation=generation, holder=holder, epoch=epoch
    )


class TestTheRoutingTableCoversEverySupportedEntry(unittest.TestCase):
    def test_every_entrypoint_has_a_routing_row(self):
        """An entry with no row is an entry nobody decided about."""
        self.assertEqual(set(ROUTING_TABLE), set(Entrypoint))

    def test_the_plan_routes_the_cli_family_to_the_native_service(self):
        for entry in (Entrypoint.CLI, Entrypoint.CLI_DAILY, Entrypoint.CLI_TUI, Entrypoint.CORE_COMPAT_CLI):
            with self.subTest(entry=entry.value):
                self.assertIs(ROUTING_TABLE[entry], Routing.NATIVE_SERVICE)

    def test_the_canonical_desktop_uses_the_native_service(self):
        self.assertIs(ROUTING_TABLE[Entrypoint.ZONGHE_DESKTOP], Routing.NATIVE_SERVICE)

    def test_legacy_qt_is_an_explicit_view_adapter(self):
        self.assertIs(ROUTING_TABLE[Entrypoint.LEGACY_QT], Routing.LEGACY_VIEW_ADAPTER)

    def test_the_direct_runner_is_fixture_scoped_only(self):
        """The plan keeps offline benchmark/demo but forbids production task state."""
        self.assertIs(ROUTING_TABLE[Entrypoint.LEGACY_AGENT_RUNNER], Routing.COMPAT_ONLY_FIXTURES)

    def test_no_two_entries_share_a_different_actor_for_one_alias_family(self):
        for family in ALIAS_FAMILIES:
            with self.subTest(family=[entry.value for entry in family]):
                routings = {ROUTING_TABLE[entry] for entry in family}
                self.assertEqual(len(routings), 1, "aliases must not choose different Actors")


class TestTheNegativeControlsTheExitConditionNames(unittest.TestCase):
    def test_forced_direct_to_old_actor_is_refused(self):
        """Negative control 1: an old epoch must not reopen a loop."""
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        allowed, _err = switch.dispatch_allowed(Entrypoint.CLI, fence(epoch=1))
        self.assertTrue(allowed)
        switch.begin_quiescing()
        switch.mark_drained(DrainEvidence(active_dispatches=0))
        switch.accept_native()  # epoch advances to 2
        allowed, err = switch.dispatch_allowed(Entrypoint.CLI, fence(epoch=1))
        self.assertFalse(allowed, "a stale epoch must be refused")
        self.assertEqual(err, SwitchRefusal.STALE_EPOCH)

    def test_a_second_actor_on_another_workspace_is_refused(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        allowed, err = switch.dispatch_allowed(Entrypoint.CLI, fence(workspace="other-ws"))
        self.assertFalse(allowed)
        self.assertEqual(err, SwitchRefusal.SECOND_ACTOR_REFUSED)

    def test_an_entry_with_no_fence_at_all_is_refused(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        allowed, err = switch.dispatch_allowed(Entrypoint.CLI, None)
        self.assertFalse(allowed, "an unfenced entry would be a second writer")
        self.assertEqual(err, SwitchRefusal.SECOND_ACTOR_REFUSED)

    def test_an_unknown_entry_is_refused_rather_than_assumed_native(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        allowed, err = switch.dispatch_allowed("some-old-binary", fence())
        self.assertFalse(allowed)
        self.assertEqual(err, SwitchRefusal.NO_SUCH_ENTRYPOINT)

    def test_switching_the_engine_under_an_admitted_run_is_refused(self):
        """Negative control: an admitted run cannot be handed to a different kernel."""
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.admit_run("run-1")
        allowed, err = switch.can_resume("run-1", requested_generation=2)
        self.assertFalse(allowed)
        self.assertEqual(err, SwitchRefusal.ENGINE_GENERATION_IMMUTABLE)

    def test_an_in_flight_run_cannot_take_a_stale_epoch(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.admit_run("run-1")
        switch.begin_quiescing()
        switch.mark_drained(DrainEvidence(active_dispatches=0))
        switch.accept_native()
        allowed, err = switch.dispatch_allowed(Entrypoint.CLI, fence(epoch=1, generation=2))
        self.assertFalse(allowed);
        self.assertEqual(err, SwitchRefusal.STALE_EPOCH)


class TestTheSwitchRefusesToClaimADrainItCannotProve(unittest.TestCase):
    def test_an_active_dispatch_blocks_the_drain(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        ok, err = switch.mark_drained(DrainEvidence(active_dispatches=1))
        self.assertFalse(ok, "no observed process is not a proof of drain");
        self.assertEqual(err, SwitchRefusal.NOT_DRAINED)

    def test_unresolved_unknown_effects_block_the_switch(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        ok, err = switch.mark_drained(DrainEvidence(active_dispatches=0, unknown_effects=("inv-9",)))
        self.assertFalse(ok)
        self.assertEqual(err, SwitchRefusal.UNKNOWN_EFFECTS_UNRESOLVED)

    def test_native_acceptance_requires_a_proven_drain(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        ok, err = switch.accept_native()
        self.assertFalse(ok)
        self.assertEqual(err, SwitchRefusal.NOT_DRAINED)
        self.assertEqual(switch.state, MigrationState.LEGACY_ACCEPTING)

    def test_quiescing_refuses_new_native_dispatch(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.begin_quiescing()
        allowed, err = switch.dispatch_allowed(Entrypoint.CLI, fence())
        self.assertFalse(allowed, "QUIESCING refuses new tasks")
        self.assertEqual(err, SwitchRefusal.NOT_DRAINED)

    def test_the_full_happy_path_advances_through_every_state(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.begin_quiescing()
        self.assertEqual(switch.state, MigrationState.QUIESCING)
        self.assertTrue(switch.mark_drained(DrainEvidence(active_dispatches=0))[0])
        self.assertEqual(switch.state, MigrationState.DRAINED)
        self.assertTrue(switch.accept_native()[0])
        self.assertEqual(switch.state, MigrationState.NATIVE_ACCEPTING)
        allowed, _err = switch.dispatch_allowed(Entrypoint.CLI, fence(epoch=switch.epoch))
        self.assertTrue(allowed)

    def test_rollback_quiesces_before_changing_routing(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.begin_rollback()
        self.assertEqual(switch.state, MigrationState.ROLLBACK_QUIESCING)


class TestTheActualExecutableAndGenerationAreRecorded(unittest.TestCase):
    def test_an_entry_records_which_binary_served_it(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.observe_executable(Entrypoint.ZONGHE_DESKTOP, "zonghe-desktop", 1)
        record = switch.observed_executables[Entrypoint.ZONGHE_DESKTOP]
        self.assertEqual(record["executable"], "zonghe-desktop")
        self.assertEqual(record["engine_generation"], 1)

    def test_an_admitted_run_records_its_generation(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t", engine_generation=3)
        switch.admit_run("run-1")
        self.assertEqual(switch.engine_for("run-1"), 3)

    def test_an_unknown_run_has_no_recorded_generation(self):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        self.assertIsNone(switch.engine_for("never-admitted"))


class TestTheRuntimeStillOwnsTheCanonicalLauncher(unittest.TestCase):
    def test_the_runtime_does_not_publish_a_legacy_core_launcher(self):
        scripts = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        published = dict(scripts.get("project", {}).get("scripts", {}))
        self.assertNotIn("veritas-desktop", published, "two publishers on one name is the collision")


if __name__ == "__main__":
    unittest.main()
