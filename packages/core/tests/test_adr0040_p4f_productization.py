"""ADR-0040 P4-F(1) -- what is owed is durable, and the CLI only renders it.

Three things had to stop being true-by-hope:

* a demand's *reason* survives a restart, so the product can answer 为什么需要 this
  verification at all instead of making a surface guess;
* adding that reason cannot split a demand's identity, because P4-E's whole replay
  guarantee rests on the id coming from structure alone (§5.12);
* the CLI renders answers the Core already computed -- it holds no authority (INV-8),
  and its one vocabulary for "this was opened before reasons were recorded" is the
  Core's, not a string it invented.
"""

from __future__ import annotations

import pytest

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.test_adr0040_p4e_replay import (
    ledger_for,
    make_world,
    DisposableFixtureScope,
    run_segment,
)
from veritas import daily_cli, glossary
from veritas.contracts import VERIFICATION_POLICY_VERSION
from veritas.dailydriver import VeritasApp
from veritas.runner import StaleAuthorityBase
from veritas.state import RunState
from veritas.store import StateStore

STRUCTURAL = {
    "task_id": "task-1",
    "authority_digest": "sha256:authority",
    "criterion_id": "crit-a",
    "obligation_digest": "sha256:demand",
}


def _activation_payload(**extra: object) -> dict:
    return {
        **STRUCTURAL,
        "shape": "required_observation",
        "target": "src/app.py",
        "tool": "read_file",
        **extra,
    }


def _base_status(**extra: object) -> dict:
    return {
        "task_id": "task-1",
        "state": "已完成 done",
        "request": "升级依赖",
        "current_goal": "升级依赖",
        "pause_reason": None,
        **extra,
    }


def _authority_view(**extra: object) -> dict:
    """A view shaped the way the producer shapes one.

    The consequence sentences are read from ``VeritasApp`` rather than retyped, so a fixture
    that drifted from Core's wording shows up as a failing render instead of a passing lie.
    """
    return {
        "revision": 1,
        "criteria": [],
        "obligations": [],
        "proposals": [],
        "superseded": False,
        "proposal_effect": VeritasApp.PROPOSAL_EFFECT,
        "obligation_effect": VeritasApp.OBLIGATION_EFFECT,
        "superseded_reason": None,
        **extra,
    }


def _cjk_status() -> dict:
    """Every P4-F line at once, including the Core's own placeholder wording.

    Deliberately the worst case for a console codec: full-width punctuation from the Core
    strings, an em dash, brackets, and the superseded sentence, all in one render.
    """
    reason = VeritasApp.REASON_UNRECORDED
    return _base_status(
        pause_reason="SPEC_SUPERSEDED",
        authority=_authority_view(
            criteria=[{"criterion_id": "C1", "description": "旧 API 升级后仍可用"}],
            obligations=[
                {"criterion_id": "C1", "shape": "required_revalidation", "target": "app.py",
                 "tool": "read_file", "reason": reason, "raised_by": reason}
            ],
            proposals=[{"proposal_id": "prop-1", "description": "数据迁移也要检查", "reason": reason}],
            superseded=True,
            superseded_reason=VeritasApp.SUPERSEDED_EFFECT,
        ),
        last_result={"status": "证据不足", "summary": "还差一次观察", "files_changed": [],
                     "unresolved_items": ["C1: 没有新的观察"]},
    )


def _print(status: dict) -> str:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        daily_cli._print_status(status)
    return buffer.getvalue()


class DemandIdentityIgnoresTheDisplayedReason(unittest.TestCase):
    """The reason is display payload; the id is structure. Proof: a collision, not a guess."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.store = StateStore(Path(tmp.name) / "state.sqlite3")
        self.addCleanup(self.store.close)
        # An activation belongs to a run, so the ledger is written through the same
        # creation path the product uses rather than a hand-made row.
        self.store.create_run(RunState(run_id="run-1", task_id="task-1"))

    def _record(self, event_id: str, payload: dict) -> bool:
        return self.store.record_obligation_activation("run-1", event_id=event_id, payload=payload)

    def test_the_same_structural_demand_under_one_id_is_not_opened_twice(self) -> None:
        # Known-good half: the demand really is recorded, with its reason.
        first = _activation_payload(reason="为了证明旧 API 仍可用", raised_by="policy")
        self.assertTrue(self._record("evt-oblig-1", first))
        self.assertFalse(
            self._record("evt-oblig-1", _activation_payload(reason="换了一种说法")),
            "a replayed activation opened a second demand, so crashing would grow the cap",
        )
        rows = self.store.obligation_activations("task-1", "sha256:authority")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["reason"], "为了证明旧 API 仍可用")

    def test_a_replay_keeps_the_reason_it_first_recorded(self) -> None:
        self._record("evt-oblig-1", _activation_payload(reason="第一次记录的原因"))
        self._record("evt-oblig-1", _activation_payload(reason="重放带来的另一个原因"))
        rows = self.store.obligation_activations("task-1", "sha256:authority")
        self.assertEqual(
            [row["reason"] for row in rows],
            ["第一次记录的原因"],
            "an append-only ledger must not overwrite the reason it already gave the human",
        )


class TheCjkLinesSurviveTheRealConsoleCodec(unittest.TestCase):
    """§8.6: the lines this phase added are Chinese, and a Windows console is cp936.

    The hazard is writing, not rendering: a character outside the console codec raises
    ``UnicodeEncodeError`` from inside ``print()``, and an in-process test cannot see it because
    the test runner owns ``sys.stdout``. So each codec is forced in a real subprocess and the
    captured bytes are decoded back -- which is also what proves the lines are not silently
    replaced by ``?`` boxes.
    """

    SNIPPET = (
        "from tests.test_adr0040_p4f_productization import _cjk_status\n"
        "from veritas import daily_cli\n"
        "daily_cli._print_status(_cjk_status())\n"
    )

    def _run(self, encoding: str):
        repo_root = Path(daily_cli.__file__).resolve().parents[2]
        environment = dict(os.environ, PYTHONIOENCODING=encoding)
        completed = subprocess.run(
            [sys.executable, "-c", self.SNIPPET],
            cwd=str(repo_root),
            env=environment,
            capture_output=True,
        )
        return completed, completed.stdout.decode(encoding, errors="strict")

    def test_both_console_codecs_write_every_line(self) -> None:
        for encoding in ("gbk", "utf-8"):
            with self.subTest(encoding=encoding):
                completed, text = self._run(encoding)
                self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", "replace"))
                for line in ("完成条件已更新", "判据   旧 API 升级后仍可用", "核验义务 app.py",
                             "候选判据 数据迁移也要检查", "证据不足 C1"):
                    self.assertIn(line, text, f"{encoding} lost a P4-F line")

    def test_the_status_board_still_names_no_forbidden_word(self) -> None:
        # The §8.1 vocabulary is the point of the phase, so it is checked on rendered output
        # rather than only in help text: 判据 must not arrive as the looser word user help forbids.
        _, text = self._run("utf-8")
        for forbidden in glossary.FORBIDDEN_IN_USER_HELP:
            self.assertNotIn(forbidden, text)


class WhatARealRunRecords(unittest.TestCase):
    """The producer, not a hand-written row: the reason must survive because the runner wrote it.

    The two controls above only prove the ledger tolerates a display field. This one drives the
    canonical runner and reads the disk back, because 为什么需要 this verification is only a real
    product answer if the process that owed it is the process that recorded it.
    """

    def test_an_activation_written_by_the_runner_carries_provenance(self) -> None:
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            segment = run_segment(fixture_scope, base, root, 0)
            rows = ledger_for(segment)
            self.assertTrue(rows, "the segment opened no demand, so this control measures nothing")
            for row in rows:
                self.assertTrue(row.get("reason"), f"a demand was recorded without a reason: {row}")
                self.assertTrue(row.get("raised_by"), f"a demand was recorded without a raiser: {row}")
                self.assertNotEqual(row["reason"], VeritasApp.REASON_UNRECORDED)
                # INV-11: the version on the ledger is the one verification policy version,
                # not a per-surface string a display layer could drift from.
                self.assertEqual(row["policy_version"], VERIFICATION_POLICY_VERSION)

    def test_the_reason_names_the_criterion_it_answers_for(self) -> None:
        # §8.2: 为什么需要 and 关联哪个判据 are one record, so a surface cannot show a demand
        # that points at a criterion the current authority does not contain.
        with DisposableFixtureScope() as fixture_scope:
            base, root = make_world(fixture_scope)
            segment = run_segment(fixture_scope, base, root, 0)
            self.assertEqual({row["criterion_id"] for row in ledger_for(segment)}, {"C1"})


class TheAcceptVerbAsksAndDoesNotDecide(unittest.TestCase):
    """P4-F(2): accepting is an authority action, so the CLI's job is to route it and report.

    The Core-side guarantees (idempotence, stale-base refusal, fail-hard writes) belong to the
    P4-B and P4-E suites and are not restated. What is new here, and only testable from this
    side, is that the verb hands the decision to ``VeritasApp`` unchanged and that a refusal
    leaves the process non-zero -- an acceptance that was not persisted did not happen.
    """

    class Stub:
        def __init__(self, outcome=None, refusal=None):
            self.calls = []
            self.outcome = outcome or {
                "task_id": "task-1",
                "proposal_id": "prop-1",
                "criterion_id": "accepted-2",
                "event_id": "evt-accept-1",
                "replayed": False,
                "revision": 2,
                "success_conditions": ["C1", "accepted-2"],
            }
            self.refusal = refusal

        def accept_criterion_proposal(self, proposal_id, *, expected_revision, task_id=None):
            self.calls.append((proposal_id, expected_revision, task_id))
            if self.refusal is not None:
                raise self.refusal
            return self.outcome

        def close(self):
            pass

    def _main(self, stub, argv):
        buffer_out, buffer_err = io.StringIO(), io.StringIO()
        with patch.object(daily_cli, "_app", return_value=stub):
            with redirect_stdout(buffer_out), redirect_stderr(buffer_err):
                # G07/R61: `main()` now routes `daily run` into the Native service and
                # refuses every other legacy execution argv with CONTRACT_UNSUPPORTED.
                # The accept verb has no Native surface yet; its product implementation
                # is `_dispatch`, which is exactly what this class measures (the verb
                # hands the decision to VeritasApp unchanged and reports its refusal).
                code = daily_cli._dispatch(argv)
        return code, buffer_out.getvalue(), buffer_err.getvalue()

    def test_the_revision_and_the_decision_travel_to_the_core_unchanged(self) -> None:
        stub = self.Stub()
        code, out, _ = self._main(
            stub, ["accept", "--repo", "unused", "--proposal", "prop-1", "--expected-revision", "1"]
        )
        self.assertEqual(stub.calls, [("prop-1", 1, None)])
        self.assertEqual(code, 0)
        # §8.4: accepting names the completion definition, so it says so out loud.
        self.assertIn("这会改变完成条件", out)
        self.assertIn("判据   accepted-2", out)

    def test_a_stale_decision_exits_non_zero_and_says_nothing_was_granted(self) -> None:
        stub = self.Stub(refusal=StaleAuthorityBase("authority is at revision 3, decided against 1"))
        code, out, err = self._main(
            stub, ["accept", "--repo", "unused", "--proposal", "prop-1", "--expected-revision", "1"]
        )
        self.assertEqual(code, 2)
        self.assertIn("接纳未生效", err)
        self.assertNotIn("这会改变完成条件", out)

    def test_the_replay_case_reports_the_one_existing_grant(self) -> None:
        stub = self.Stub()
        stub.outcome = {**stub.outcome, "replayed": True}
        code, out, _ = self._main(
            stub, ["accept", "--repo", "unused", "--proposal", "prop-1", "--expected-revision", "2"]
        )
        self.assertEqual(code, 0)
        self.assertIn("没有第二次改变", out)
        self.assertNotIn("这会改变完成条件。当前判据", out)

    def test_the_cli_cannot_invent_the_revision_it_decides_against(self) -> None:
        # expected_revision is what the human was SHOWN. Omitting it is an argparse refusal,
        # not a default: a CLI that guessed it would be re-basing the human's decision.
        with self.assertRaises(SystemExit):
            daily_cli._parser().parse_args(["accept", "--repo", "unused", "--proposal", "prop-1"])

    def test_an_open_proposal_is_offered_as_a_change_and_a_demand_is_not(self) -> None:
        # The pair that gives both lines their meaning (§8.4): the same output must not read
        # the same for extra checking and for a new completion definition.
        out = _print(
            {
                **_base_status(),
                "authority": _authority_view(
                    criteria=[{"criterion_id": "C1", "description": "旧 API 仍可用"}],
                    obligations=[
                        {"criterion_id": "C1", "shape": "required_revalidation", "target": "app.py",
                         "tool": "read_file", "reason": "重新观察被改过的文件", "raised_by": "policy"}
                    ],
                    proposals=[{"proposal_id": "prop-1", "description": "数据迁移也要检查", "reason": "无法绑定现有判据"}],
                ),
            }
        )
        self.assertIn("核验义务 app.py —— 重新观察被改过的文件", out)
        self.assertNotIn("改变完成条件", out.split("候选判据")[0])
        offer = out.split("候选判据")[1]
        self.assertIn("—— 这会改变完成条件", offer)
        self.assertIn("--proposal prop-1", offer)
        self.assertIn("--expected-revision 1", offer)

    def test_the_items_the_core_left_open_are_named_as_missing_evidence(self) -> None:
        with_items = _print(
            {**_base_status(),
             "last_result": {"status": "证据不足", "summary": "s", "files_changed": [],
                             "unresolved_items": ["C1: no fresh observation"]}}
        )
        without = _print(
            {**_base_status(), "last_result": {"status": "已完成", "summary": "s", "files_changed": [],
                                               "unresolved_items": []}}
        )
        self.assertIn("证据不足 C1: no fresh observation", with_items)
        self.assertNotIn("证据不足", without)


class StatusRendersWhatTheCoreSaid(unittest.TestCase):
    """The CLI's lines are a rendering, so their content is decided by the dict it is given."""

    def _print(self, status: dict) -> str:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            daily_cli._print_status(status)
        return buffer.getvalue()

    def _base(self) -> dict:
        return {
            "task_id": "task-1",
            "state": "已完成 done",
            "request": "升级依赖",
            "current_goal": "升级依赖",
            "pause_reason": None,
        }

    def test_criteria_and_obligations_are_rendered_verbatim_with_their_reason(self) -> None:
        out = self._print(
            {
                **self._base(),
                "authority": _authority_view(
                    revision=2,
                    criteria=[{"criterion_id": "c1", "description": "旧 API 仍可用"}],
                    obligations=[
                        {
                            "criterion_id": "c1",
                            "shape": "required_observation",
                            "target": "src/app.py",
                            "tool": "read_file",
                            "reason": "为了证明兼容没有回退",
                            "raised_by": "policy",
                        }
                    ],
                ),
            }
        )
        self.assertIn("判据   旧 API 仍可用", out)
        self.assertIn("核验义务 src/app.py —— 为了证明兼容没有回退", out)
        self.assertNotIn("完成条件已更新", out)

    def test_a_superseded_run_says_so_because_the_core_flagged_it(self) -> None:
        # The pair that makes the sentence mean something: an ordinary pause must not say it.
        authority = _authority_view()
        superseded = self._print(
            {
                **self._base(),
                "pause_reason": "SPEC_SUPERSEDED",
                "authority": {**authority, "superseded": True, "superseded_reason": VeritasApp.SUPERSEDED_EFFECT},
            }
        )
        ordinary = self._print(
            {**self._base(), "pause_reason": "user pressed pause", "authority": {**authority, "superseded": False}}
        )
        self.assertIn("完成条件已更新，需要按新判据继续", superseded)
        self.assertNotIn("完成条件已更新", ordinary)
        self.assertIn("user pressed pause", ordinary)

    def test_a_task_the_authority_view_could_not_answer_for_keeps_the_old_output(self) -> None:
        out = self._print(self._base())
        self.assertNotIn("判据", out)
        self.assertNotIn("核验义务", out)


class TheCliHoldsNoAuthority(unittest.TestCase):
    """INV-8: the CLI may ask the Core for an authority action, never decide one."""

    FORBIDDEN = (
        "derive_effective_authority",
        "_spec_digest",
        "ObligationPolicy",
        "ObligationRegistry",
        "append_authority_event",
        "RuleVerifier",
        "can_auto_activate",
    )

    def test_the_cli_names_none_of_the_authority_deciders(self) -> None:
        source = (Path(daily_cli.__file__)).read_text(encoding="utf-8")
        stolen = [name for name in self.FORBIDDEN if name in source]
        self.assertEqual(
            stolen,
            [],
            "the CLI reached for an authority decision instead of asking the Core for it",
        )

    def test_the_unrecorded_reason_wording_is_the_cores_not_the_clis(self) -> None:
        source = Path(daily_cli.__file__).read_text(encoding="utf-8")
        self.assertNotIn(
            "未被记录",
            source,
            "the CLI invented its own wording for a reason the Core never recorded",
        )
        self.assertTrue(VeritasApp.REASON_UNRECORDED)


class TheVocabularyIsTheRuledOne(unittest.TestCase):
    """§8.1 / ADR-0040 R7: these four word forms were ruled before this phase; nothing here mints a fifth."""

    def test_the_ruled_forms_are_in_the_single_table(self) -> None:
        from veritas import glossary

        self.assertEqual(glossary.zh("criterion"), "判据")
        self.assertEqual(glossary.zh("proposal"), "候选判据")
        self.assertEqual(glossary.zh("obligation"), "核验义务")
        self.assertEqual(glossary.zh("acceptance"), "接纳")
        # R7: 完成声明 stays reserved for the Actor's completion assertion.
        self.assertEqual(glossary.zh("claim"), "完成声明")

    def test_the_ruled_forms_reach_a_user_reading_help(self) -> None:
        from veritas import glossary

        for term in ("proposal", "obligation", "acceptance"):
            self.assertIn(glossary.zh(term), glossary.describe("proposal", "obligation", "acceptance"))


class TheSupersededSignalOutlivesTheLongTaskRecord(unittest.TestCase):
    """P4-F(3a) / SS8.5: "why this run stopped" cannot depend on which run shape wrote it.

    ``_pause_as_superseded`` leaves two traces of one decision: the long-task pause token,
    and the digest-bearing receipt in ``unresolved_items``. A run with no long-task record
    has only the second, so a reader that consults the first alone shows a superseded pause
    as an ordinary one -- which is exactly the confusion SS8.5 forbids.
    """

    def _app(self, root: Path) -> VeritasApp:
        from tests.adr0040_harness import ScriptedActor

        repo = root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "README.md").write_text("demo\n", encoding="utf-8")
        return VeritasApp(repo, provider_factory=ScriptedActor, meta_root=root / "meta")

    def _superseded(self, root: Path):
        """One real product run whose authority moves just after the admission reading."""
        app = self._app(root)
        original = app._authority_digest
        readings = {"n": 0}

        def flipped(task_id: str) -> str:
            readings["n"] += 1
            return original(task_id) if readings["n"] <= 1 else "sha256:a-new-authority"

        try:
            with patch.object(app, "_authority_digest", flipped):
                result = app.run_task("read the readme", allowed_paths=["src"])
        except BaseException:
            # B1: see p4b above -- no WinError 32 masking on the failure path.
            app.close()
            raise
        return app, result, readings

    @pytest.mark.legacy
    def test_a_superseded_run_is_flagged_by_the_authority_view(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app, result, readings = self._superseded(Path(tmp))
            try:
                self.assertEqual(result.terminal_status, "PAUSED")
                self.assertGreaterEqual(readings["n"], 2, "nothing moved the authority mid-run")
                self.assertTrue(app.authority_view(result.task_id)["superseded"])
            finally:
                app.close()

    @pytest.mark.legacy
    def test_the_flag_survives_a_task_with_no_long_task_record(self) -> None:
        """The short-run shape: only the receipt remains, and it must still be enough."""
        with tempfile.TemporaryDirectory() as tmp:
            app, result, _readings = self._superseded(Path(tmp))
            try:
                state_path = app._controller(result.task_id).state_path
                self.assertTrue(state_path.exists(), "expected this run to leave a long-task record")
                state_path.unlink()
                self.assertIsNone(app._controller(result.task_id).load_state_for_status())
                view = app.authority_view(result.task_id)
            finally:
                app.close()
        self.assertTrue(view["superseded"], "the receipt alone must still say the name moved")

    @pytest.mark.legacy
    def test_a_pause_the_user_asked_for_is_not_supersession(self) -> None:
        """The reverse control: the same PAUSED reading, a different cause, stays False."""
        with tempfile.TemporaryDirectory() as tmp:
            app = self._app(Path(tmp))
            try:
                result = app.run_task("read the readme", allowed_paths=["src"])
                self.assertEqual(result.terminal_status, "DONE")
                app.pause("user request", task_id=result.task_id)
                view = app.authority_view(result.task_id)
            finally:
                app.close()
        self.assertFalse(view["superseded"], "a user pause and a moved name must not read alike")

    def test_the_supersession_prefix_is_declared_in_one_place(self) -> None:
        """The consumer names the Core's constant instead of copying its wording."""
        from veritas import dailydriver
        from veritas import runner as runner_module

        sources = {
            "runner": Path(runner_module.__file__).read_text(encoding="utf-8"),
            "driver": Path(dailydriver.__file__).read_text(encoding="utf-8"),
            "cli": Path(daily_cli.__file__).read_text(encoding="utf-8"),
        }
        self.assertEqual(sources["runner"].count('"spec-superseded:"'), 1)
        self.assertIn("SPEC_SUPERSEDED_DETAIL", sources["runner"])
        for name in ("driver", "cli"):
            self.assertNotIn("spec-superseded", sources[name], f"{name} holds its own copy of the token")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
