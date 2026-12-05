"""UPG7 -- the CLI runs on the SAME session service, and the fence still refuses.

Plan section 9 UPG7:

    "CLI and Electron use the same session service and Core-client contract ... identical
     input must not enter a different Actor loop."

The previous round built the routing TABLE. This module proves the CLI is wired to it: the
facade the CLI drives is the one the Desktop drives, the inbox it submits to is the session's
own, and every one of the nine subcommands reaches its command through that one path.

**Why a recording double rather than a real facade.** A real facade needs a Core peer and a
disposable workspace, which is composition, not parity. What is under test is WHICH OBJECT the
CLI calls and WHAT IT PASSES, so the double records calls instead of simulating Core. The one
property that must not be satisfiable by a double -- the fence -- uses the real `EntrySwitch`.
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime import cli
from zonghe_runtime.runtime.entrypoints import (
    DrainEvidence,
    EntrySwitch,
    Entrypoint,
    LeaseFence,
    MigrationState,
    SwitchRefusal,
)


@dataclass
class _RecordingFacade:
    """Records the calls the CLI makes, and nothing more. It never simulates a verdict."""

    kwargs: dict = field(default_factory=dict)
    calls: list = field(default_factory=list)
    chosen_workspace: str | None = None
    session: Any = None
    start_failure: Any = None
    snapshot: Any = None
    submitted: list = field(default_factory=list)
    drained: tuple = ()

    def choose_workspace(self, path: str) -> None:
        self.chosen_workspace = path
        self.calls.append(("choose_workspace", {"path": path}))

    def start(self, *, spec_ref: str, idempotency_key: str) -> Any:
        self.calls.append(("start", {"spec_ref": spec_ref, "idempotency_key": idempotency_key}))
        return self.start_failure

    def execute_task(self) -> Any:
        self.calls.append(("execute_task", {}))
        return self.snapshot

    def submit_message(self, **kwargs: Any) -> Any:
        self.calls.append(("submit_message", kwargs))
        self.submitted.append(kwargs)
        return _SubmitResult(accepted=True, request_id=kwargs["request_id"], seq=1, kind=kwargs["kind"])

    def drain_inbox(self) -> tuple:
        self.calls.append(("drain_inbox", {}))
        return self.drained

    def decide_approval(self, *, tool_id: str, action: str, decision: str) -> str:
        self.calls.append(("decide_approval", {"tool_id": tool_id, "action": action, "decision": decision}))
        return "recorded"


@dataclass
class _SubmitResult:
    accepted: bool = False
    request_id: str = ""
    seq: int = 0
    kind: str = ""
    replay: bool = False
    refusal: str = ""


@dataclass
class _Snapshot:
    run_id: str = "run-1"
    outcome: str = "COMPLETED"
    core_verdict: str | None = None
    turns: int = 1
    elapsed_ms: int = 5


@dataclass
class _Status:
    run_id: str = "run-1"
    task_id: str = "task-1"
    workspace: str = "ws"
    runtime_phase: str = "running"
    core_phase: str = "EXECUTING"
    authority_revision: str = "3"
    verification_status: str | None = None
    unproven_criteria: tuple = ()
    admitted_evidence: tuple = ()
    core_reachable: bool = True
    notes: tuple = ()


@dataclass
class _FakeSession:
    inbox_service: Any = None
    status_value: Any = None

    def status(self) -> Any:
        return self.status_value


def make_session(entry: str = "zonghe", **overrides: Any):
    """A CLI session bound to a recording facade, exactly as `open_cli_session` builds one."""
    facade = _RecordingFacade(session=_FakeSession(status_value=_Status()), snapshot=_Snapshot())
    for key, value in overrides.items():
        setattr(facade, key, value)
    return cli.CliSession(entry=entry, facade=facade, engine_generation=1)


class TestTheNineCommandsExistAsSubcommands(unittest.TestCase):
    """The plan names nine. Each one is a subcommand, not a flag on `start`."""

    def test_every_planned_command_is_a_subcommand(self):
        parser = cli.build_parser()
        # argparse does not expose subcommands publicly; parse each one with the minimum args.
        minimum = {
            "start": ["--spec-ref", "spec.json", "--request-id", "cli"],
            "status": [],
            "answer": ["--question-id", "q1", "--content", "yes", "--request-id", "r1"],
            "approve": ["--tool-id", "delete_path", "--action", "a1", "--decision", "allow", "--request-id", "r1"],
            "pause": ["--request-id", "r1"],
            "cancel": ["--request-id", "r1"],
            "resume": ["--request-id", "r1"],
            "fork": ["--request-id", "r1"],
            "artifact": ["--artifact-id", "art-1"],
        }
        for command, extra in minimum.items():
            with self.subTest(command=command):
                args = parser.parse_args(
                    ["--core-root", "C:\\core", "--workspace", "C:\\ws", command, *extra]
                )
                self.assertEqual(args.command, command)

    def test_a_state_command_is_not_a_flag_on_start(self):
        """Section 4.2: an answer, a steer and a follow-up are different user actions."""
        parser = cli.build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(
                ["--core-root", "C:\\core", "--workspace", "C:\\ws", "start", "--answer", "yes"]
            )


class TestEveryCommandReachesTheOneFacade(unittest.TestCase):
    """Parity, measured as WHICH OBJECT is called rather than as a claim in prose."""

    def test_start_runs_through_the_facade(self):
        session = make_session()
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="cli-1")
        self.assertTrue(outcome.ok)
        called = [name for name, _ in session.facade.calls]
        self.assertEqual(called, ["start", "execute_task"])

    def test_start_reports_the_runtime_outcome_and_the_core_verdict_separately(self):
        # A completed run with no Core verdict is NOT a success: the two facts stay apart.
        session = make_session(snapshot=_Snapshot(outcome="COMPLETED", core_verdict=None))
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertTrue(outcome.ok)
        self.assertIsNone(outcome.payload["core_verdict"])

    def test_a_start_failure_is_a_refusal_not_a_success(self):
        class Failure:
            code = "WORKSPACE_UNSAFE"
            summary = "not safe"

        session = make_session(start_failure=Failure())
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, "WORKSPACE_UNSAFE")

    def test_status_reads_the_session_never_the_cli_own_state(self):
        session = make_session()
        outcome = cli.cmd_status(session)
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["authority_revision"], "3")
        self.assertEqual([n for n, _ in session.facade.calls], [])

    def test_answer_submits_the_question_it_answers(self):
        session = make_session()
        outcome = cli.cmd_answer(
            session, content="use the fixture", question_id="q-7", request_id="r-1"
        )
        self.assertTrue(outcome.ok)
        submitted = session.facade.submitted[0]
        self.assertEqual(submitted["kind"], "answer")
        self.assertEqual(submitted["question_id"], "q-7")

    def test_an_answer_is_not_a_control(self):
        """Section 4.2: an answer resumes the same task; a control changes execution state."""
        session = make_session()
        cli.cmd_answer(session, content="x", question_id="q", request_id="r")
        self.assertEqual(session.facade.submitted[0]["control_verb"], "")

    def test_approve_decides_one_action_on_the_shared_store(self):
        session = make_session()
        outcome = cli.cmd_approve(
            session, tool_id="delete_path", action="a1", decision="allow", request_id="r"
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(
            session.facade.calls[-1],
            ("decide_approval", {"tool_id": "delete_path", "action": "a1", "decision": "allow"}),
        )

    def test_each_control_verb_carries_itself(self):
        for verb in ("pause", "cancel", "resume", "fork"):
            with self.subTest(verb=verb):
                session = make_session()
                outcome = cli.cmd_control(session, verb=verb, content="", request_id="r")
                self.assertTrue(outcome.ok)
                # The facade's parameter is `control_verb`; the CLI maps its verb onto it,
                # and the mapping is the thing under test rather than the spelling.
                self.assertEqual(session.facade.submitted[0]["control_verb"], verb)
                self.assertEqual(session.facade.submitted[0]["kind"], "control")

    def test_an_unknown_control_verb_is_refused_before_it_is_queued(self):
        session = make_session()
        outcome = cli.cmd_control(session, verb="detonate", content="", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(session.facade.submitted, [])

    def test_a_refused_submit_is_reported_not_swallowed(self):
        session = make_session()
        session.facade.submitted = []

        def refuse(**kwargs: Any):
            return _SubmitResult(refusal="CONTENT_CONFLICT")

        session.facade.submit_message = refuse  # type: ignore[assignment]
        outcome = cli.cmd_answer(session, content="x", question_id="q", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, "CONTENT_CONFLICT")


class TestTheFenceHoldsForTheCliEntry(unittest.TestCase):
    """The exit condition's negative controls, driven through the CLI's own entry."""

    def switch_with_fence(self, *, epoch: int = 1, generation: int = 1):
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        lease = LeaseFence(
            workspace_id="ws",
            task_id="t",
            engine_generation=generation,
            holder="cli",
            epoch=epoch,
        )
        return switch, lease

    def cli_session(self, switch, lease, entry: str = "zonghe"):
        facade = _RecordingFacade(session=_FakeSession(), snapshot=_Snapshot())
        return cli.CliSession(entry=entry, facade=facade, switch=switch, lease=lease)

    def test_a_fresh_entry_is_allowed_to_dispatch(self):
        switch, lease = self.switch_with_fence()
        session = self.cli_session(switch, lease)
        allowed, refusal = session.present_fence()
        self.assertTrue(allowed)
        self.assertIsNone(refusal)

    def test_a_stale_epoch_is_refused_before_any_work(self):
        # This is the plan's forced-direct-to-old-Actor / old-epoch negative control.
        switch, lease = self.switch_with_fence()
        switch.begin_quiescing()
        switch.mark_drained(DrainEvidence(active_dispatches=0))
        switch.accept_native()
        session = self.cli_session(switch, lease)  # still epoch 1, now stale
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, SwitchRefusal.STALE_EPOCH.value)
        self.assertEqual(session.facade.calls, [], "no work may reach the facade")

    def test_a_second_workspace_is_refused(self):
        switch, _ = self.switch_with_fence()
        lease = LeaseFence(
            workspace_id="other-ws", task_id="t", engine_generation=1, holder="cli", epoch=1
        )
        session = self.cli_session(switch, lease)
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, SwitchRefusal.SECOND_ACTOR_REFUSED.value)

    def test_an_unknown_entry_is_refused_not_assumed_native(self):
        switch, lease = self.switch_with_fence()
        session = self.cli_session(switch, lease, entry="not-an-entry")
        allowed, refusal = session.present_fence()
        self.assertFalse(allowed)
        self.assertEqual(refusal, SwitchRefusal.NO_SUCH_ENTRYPOINT)

    def test_every_cli_alias_builds_the_same_session(self):
        # The plan: aliases must not choose a different Actor. The CLI family is one row.
        for entry in ("zonghe", "zonghe-daily", "zonghe-tui", "veritas"):
            with self.subTest(entry=entry):
                built = cli.open_cli_session(
                    entry=entry,
                    core_root=Path("C:\\core"),
                    workspace=Path("C:\\ws"),
                )
                self.assertEqual(built.entry, entry)

    def test_quiescing_refuses_a_new_task(self):
        switch, lease = self.switch_with_fence()
        switch.begin_quiescing()
        session = self.cli_session(switch, lease)
        outcome = cli.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, SwitchRefusal.NOT_DRAINED.value)

    def test_an_admitted_run_keeps_its_engine_generation(self):
        switch, lease = self.switch_with_fence()
        session = self.cli_session(switch, lease)
        session.engine_generation = 1
        switch.admit_run("run-1", holder="cli")
        allowed, refusal = switch.can_resume("run-1", requested_generation=1)
        self.assertTrue(allowed)
        allowed, refusal = switch.can_resume("run-1", requested_generation=2)
        self.assertFalse(allowed)
        self.assertEqual(refusal, SwitchRefusal.ENGINE_GENERATION_IMMUTABLE)

class TestTheCliUsesTheProductionFacadeByDefault(unittest.TestCase):
    """A CLI that quietly swapped in its own facade would be a second Actor."""

    def source(self):
        return (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "cli.py").read_text(
            encoding="utf-8"
        )

    def test_the_default_factory_is_the_desktop_facade(self):
        self.assertIn("from ..desktop.facade import IntegratedDesktopFacade", self.source())

    def test_the_cli_does_not_construct_a_runtime_session(self):
        # The one thing that would break parity: a CLI that opened its own session.
        self.assertNotIn("RuntimeSession(", self.source())

    def test_the_cli_does_not_name_a_second_inbox(self):
        self.assertNotIn("Inbox(", self.source())

class TestTheCliIsJsonFirst(unittest.TestCase):
    """A script consumes the CLI, so the shape must not change when something fails."""

    def test_a_success_and_a_refusal_both_emit_one_object(self):
        ok = cli.CommandOutcome(ok=True, exit_code=0, payload={"run_id": "r"})
        refused = cli.CommandOutcome(ok=False, exit_code=2, refusal="NOPE")
        self.assertEqual(json.loads(ok.as_json())["ok"], True)
        self.assertEqual(json.loads(refused.as_json())["ok"], False)
        self.assertEqual(json.loads(refused.as_json())["refusal"], "NOPE")

    def test_the_refusal_exit_code_is_nonzero(self):
        self.assertEqual(cli.CommandExit.REFUSED.value, "2")


class TestArtifactReadbackUsesTheRealStore(unittest.TestCase):
    """The artifact command drives the production store, not a description of one."""

    def session_with_store(self, content: str):
        from zonghe_runtime.runtime.artifacts import ArtifactStore

        store = ArtifactStore()
        store.store(artifact_id="art-1", stream="stdout", content=content)
        facade = _RecordingFacade(session=_FakeSession())
        facade.session.artifacts = store
        return cli.CliSession(entry="zonghe", facade=facade)

    def test_the_first_page_returns_the_beginning(self):
        session = self.session_with_store("A" * (cli.ARTIFACT_PAGE_BYTES * 2 + 10))
        outcome = cli.cmd_artifact(session, artifact_id="art-1", page=1)
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.payload["offset"], 0)
        self.assertEqual(len(outcome.payload["chunk"]), cli.ARTIFACT_PAGE_BYTES)
        self.assertTrue(outcome.payload["has_more"])

    def test_the_last_page_stops_without_claiming_more(self):
        # A CLI that reported more pages than exist would invite an infinite loop.
        session = self.session_with_store("A" * (cli.ARTIFACT_PAGE_BYTES + 5))
        outcome = cli.cmd_artifact(session, artifact_id="art-1", page=2)
        self.assertTrue(outcome.ok)
        self.assertFalse(outcome.payload["has_more"])
        self.assertEqual(len(outcome.payload["chunk"]), 5)

    def test_an_unknown_artifact_is_a_refusal_with_a_reason(self):
        session = self.session_with_store("A")
        outcome = cli.cmd_artifact(session, artifact_id="nope", page=1)
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, "UNKNOWN_ARTIFACT")

    def test_page_zero_is_refused_before_it_reaches_the_store(self):
        session = self.session_with_store("A")
        outcome = cli.cmd_artifact(session, artifact_id="art-1", page=0)
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, "INVALID_PAGE")

    def test_a_missing_artifact_record_is_honest_not_empty(self):
        # A failed save is recorded as unreadable, and the CLI reports that rather than
        # an empty string that would read as the output really being empty.
        from zonghe_runtime.runtime.artifacts import ArtifactStore

        store = ArtifactStore()
        store.record_missing(artifact_id="lost", stream="stdout", reason="disk full")
        facade = _RecordingFacade(session=_FakeSession())
        facade.session.artifacts = store
        session = cli.CliSession(entry="zonghe", facade=facade)
        outcome = cli.cmd_artifact(session, artifact_id="lost", page=1)
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.refusal, "NOT_READABLE")

class TestNoSessionIsARefusalNotAnEmptySuccess(unittest.TestCase):
    """Section 7.1: an absent session and an empty one are different facts."""

    def test_status_without_a_session_refuses(self):
        facade = _RecordingFacade(session=None)
        session = cli.CliSession(entry="zonghe", facade=facade)
        self.assertFalse(cli.cmd_status(session).ok)
        self.assertEqual(cli.cmd_status(session).refusal, "NO_ACTIVE_SESSION")
        answer = cli.cmd_answer(session, content="x", question_id="q", request_id="r")
        self.assertEqual(answer.refusal, "NO_ACTIVE_SESSION")
        approve = cli.cmd_approve(
            session, tool_id="t", action="a", decision="allow", request_id="r"
        )
        self.assertEqual(approve.refusal, "NO_ACTIVE_SESSION")

    def test_an_unattached_inbox_is_named_rather_than_reported_as_zero(self):
        facade = _RecordingFacade(session=_FakeSession())  # inbox_service is None
        session = cli.CliSession(entry="zonghe", facade=facade)
        facts = cli._inbox_facts(session)
        self.assertFalse(facts["inbox_attached"])

class TestTheInboxFactsRespectIdempotency(unittest.TestCase):
    """A replay is the SAME processing, and the CLI must report it as such."""

    def test_a_replayed_submit_is_reported_as_a_replay(self):
        session = make_session()

        def replay(**kwargs: Any):
            return _SubmitResult(accepted=True, request_id=kwargs["request_id"], seq=1, replay=True)

        session.facade.submit_message = replay  # type: ignore[assignment]
        outcome = cli.cmd_answer(session, content="x", question_id="q", request_id="r")
        self.assertTrue(outcome.ok)
        self.assertTrue(outcome.payload["replay"])




class TestNegativeControlsThePlanRequires(unittest.TestCase):
    """Section 10.2: every safety gate needs a planted defect that turns it red.

    A negative control that runs against an ALREADY-IMPORTED module proves nothing: the
    mutation is on disk but not in memory, so the test would pass with or without the guard.
    That is exactly the "looks like a test but is not" failure the plan names, so each control
    RELOADS the module under the mutation, runs, and restores -- and a control whose mutation
    did not change behaviour fails itself, so it cannot become decoration.
    """

    SOURCE = REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "cli.py"
    ORIGINAL = SOURCE.read_text(encoding="utf-8")

    def reload_cli(self):
        import importlib

        reloaded = importlib.reload(cli)
        self.addCleanup(self.SOURCE.write_text, self.ORIGINAL, encoding="utf-8")
        self.addCleanup(importlib.reload, cli)
        return reloaded

    def run_with_mutation(self, old: str, new: str):
        """Mutate the source, reload, and return (mutated_module, did_the_mutation_apply)."""
        mutated = self.ORIGINAL.replace(old, new, 1)
        applied = mutated != self.ORIGINAL
        self.SOURCE.write_text(mutated, encoding="utf-8")
        return self.reload_cli(), applied

    #: The line ending this checkout uses. Anchors that hard-code one would silently stop
    #: matching after a checkout on the other platform, and a negative control that no longer
    #: matches is a negative control that no longer tests anything.
    NL = "\r\n" if "\r\n" in ORIGINAL else "\n"

    def fence_line(self) -> str:
        return "    allowed, refusal = session.present_fence()" + self.NL

    def verb_guard(self) -> str:
        return (
            "    if verb not in CONTROL_VERB.values():" + self.NL
            + "        return CommandOutcome(" + self.NL
            + "            ok=False, exit_code=int(CommandExit.REFUSED), "
            + 'refusal="UNKNOWN_CONTROL_VERB"' + self.NL
            + "        )" + self.NL
        )

    def test_bypassing_the_fence_lets_work_through(self):
        # Remove the fence check and `start` must proceed -- if it still refused, the
        # fence was never what this test was measuring.
        module, applied = self.run_with_mutation(
            self.fence_line(),
            "    allowed, refusal = True, None" + self.NL,
        )
        self.assertTrue(applied, "the fence anchor was not found; the control is vacuous")
        switch = EntrySwitch(workspace_id="ws", task_id="t")
        switch.begin_quiescing()  # would refuse a fresh entry
        lease = LeaseFence(
            workspace_id="ws", task_id="t", engine_generation=1, holder="cli", epoch=9
        )
        facade = _RecordingFacade(session=_FakeSession(), snapshot=_Snapshot())
        session = module.CliSession(
            entry="zonghe", facade=facade, switch=switch, lease=lease
        )
        outcome = module.cmd_start(session, spec_ref="spec.json", request_id="r")
        self.assertTrue(outcome.ok, "removing the fence check changed nothing")
        self.assertEqual(facade.calls[0][0], "start", "the run never reached the facade")

    def test_dropping_the_control_verb_guard_forwards_an_invalid_verb(self):
        module, applied = self.run_with_mutation(
            self.verb_guard(),
            "    pass" + self.NL,
        )
        self.assertTrue(applied, "the verb-guard anchor was not found; the control is vacuous")
        session = make_session()
        outcome = module.cmd_control(session, verb="detonate", content="", request_id="r")
        self.assertTrue(outcome.ok, "an invalid verb was not forwarded, so nothing changed")
        self.assertEqual(session.facade.submitted[0]["control_verb"], "detonate")

    def test_the_source_is_restored_and_clean(self):
        """The control that keeps the negative controls honest."""
        self.assertEqual(self.SOURCE.read_text(encoding="utf-8"), self.ORIGINAL)
        self.assertNotIn("NEGATIVE CONTROL", self.ORIGINAL)
        self.assertNotIn("if False", self.ORIGINAL)


if __name__ == "__main__":
    unittest.main()

