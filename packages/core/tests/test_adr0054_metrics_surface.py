"""ADR-0054 G2 -- the durable metrics become a first-class, machine-readable record.

The G2 census (outputs/G2-CENSUS-METRICS-EXIT-2026-10-09.md) measured the real gap:
metrics is assembled and durable (last-result.json, written atomically at both
terminal paths), but no CLI surface names it -- an external orchestrator had to know
the task-directory layout. VeritasApp.metrics_read reads that SAME record back;
veritas-daily status --metrics renders it as JSON. Nothing is re-derived and no
second copy is written: _save_last_result stays the single writer.

The load-bearing equality is the first test: the reader's output must equal the
file's own metrics dict, so any drift between the two -- a projection, a rename,
a "helpful" default -- turns red.
"""

from __future__ import annotations

import gc
import io
import json
import pytest
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import veritas.daily_cli as daily_cli_module
from veritas.contracts import ActorDecision
from veritas.daily_cli import main as daily_main
from veritas.dailydriver import UnknownTaskError, VeritasApp
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ScriptedProvider

_DECISIONS = [
    {"kind": "tool_call", "name": "read_file", "args": {"path": "README.md"}},
    {
        "kind": "propose_finish",
        "criterion_evidence_refs": {"C1": ["file:README.md"]},
        "rationale": "read_file returned evidence",
    },
]


class _G2Case(unittest.TestCase):
    def _cleanup_scope(self) -> None:
        gc.collect()
        self._scope.close()

    def setUp(self) -> None:
        self._scope = DisposableFixtureScope()
        self.addCleanup(self._cleanup_scope)
        self.base = self._scope.root
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_bytes(b"Veritas demo\n")
        self.decisions = self.base / "decisions.json"
        self.decisions.write_text(json.dumps(_DECISIONS), encoding="utf-8")

    def _run_task(self) -> None:
        decisions = [ActorDecision.model_validate(item) for item in _DECISIONS]
        provider = self._scope.bind_provider(ScriptedProvider(decisions))
        app = VeritasApp(self.repo, provider_factory=lambda: provider, fixture_scope=self._scope)
        out, err = io.StringIO(), io.StringIO()
        try:
            with (
                redirect_stdout(out),
                redirect_stderr(err),
                mock.patch.object(daily_cli_module, "_app", lambda _args: app),
                mock.patch("veritas.provider.ScriptedProvider", lambda _rows: provider),
            ):
                code = daily_cli_module._dispatch(
                    ["run", "--repo", str(self.repo), "--request", "Read README.md.",
                     "--success", "README was read", "--scripted-decisions", str(self.decisions),
                     "--jsonl"]
                )
        finally:
            app.close()
        self.assertEqual(code, 0, err.getvalue())

    def _app(self) -> VeritasApp:
        app = VeritasApp(self.repo)
        self.addCleanup(app.close)
        return app

    def _last_result_path(self, app: VeritasApp) -> Path:
        task_id = app.status()["task_id"]
        return app.meta_root / task_id / "last-result.json"


class MetricsReadReturnsTheDurableRecord(_G2Case):
    def test_metrics_read_equals_the_durable_records_metrics(self):
        self._run_task()
        app = self._app()
        path = self._last_result_path(app)
        file_metrics = json.loads(path.read_text(encoding="utf-8"))["metrics"]
        payload = app.metrics_read()
        self.assertTrue(payload["record_present"])
        self.assertEqual(
            payload["metrics"],
            file_metrics,
            "the reader re-derived or re-projected the durable record",
        )

    def test_the_reader_names_the_task_it_read(self):
        self._run_task()
        app = self._app()
        payload = app.metrics_read()
        self.assertEqual(payload["task_id"], app.status()["task_id"])


class AbsentAndUnreadableAreDifferentFacts(_G2Case):
    def test_a_workspace_without_any_task_is_a_loud_refusal(self):
        fresh = self.base / "fresh"
        fresh.mkdir()
        fresh_app = VeritasApp(fresh)
        try:
            with self.assertRaises(UnknownTaskError):
                fresh_app.metrics_read()
        finally:
            fresh_app.close()

    def test_a_task_directory_without_a_terminal_record_reads_as_absent(self):
        # a task that exists (it ran) versus its record: the record file is what
        # carries the terminal metrics, so remove it to name the "no terminal
        # result yet" fact -- pre-terminal crash paths never wrote one here.
        self._run_task()
        app = self._app()
        self._last_result_path(app).unlink()
        payload = app.metrics_read()
        self.assertFalse(payload["record_present"])
        self.assertIsNone(payload["metrics"])

    def test_an_unreadable_record_raises_instead_of_looking_empty(self):
        self._run_task()
        app = self._app()
        path = self._last_result_path(app)
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            app.metrics_read()
        self.assertIn("last-result.json", str(ctx.exception))

    def test_an_unknown_task_is_a_loud_failure_that_creates_no_directory(self):
        app = self._app()
        before = sorted(p.name for p in app.meta_root.iterdir())
        with self.assertRaises(UnknownTaskError):
            app.metrics_read("task-never-existed")
        after = sorted(p.name for p in app.meta_root.iterdir())
        self.assertEqual(before, after, "a failed read must not materialise a task directory")


class StatusMetricsSurface(_G2Case):
    def test_status_metrics_prints_a_parseable_json_record(self):
        self._run_task()
        out = io.StringIO()
        with redirect_stdout(out):
            code = daily_main(["status", "--repo", str(self.repo), "--metrics"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["record_present"])
        self.assertIn("provider_usage", payload["metrics"])

    def test_status_without_the_flag_is_the_unchanged_human_board(self):
        self._run_task()
        out = io.StringIO()
        with redirect_stdout(out):
            daily_main(["status", "--repo", str(self.repo)])
        text = out.getvalue()
        self.assertNotIn("record_present", text, "the machine record leaked into the human board")
        self.assertIn("Task", text)


class FrozenSurfacesUntouched(_G2Case):
    @pytest.mark.legacy
    def test_history_key_set_is_still_the_d2_frozen_set(self):
        from tests.test_desktop_d2 import CORE_HISTORY_KEYS

        self._run_task()
        app = self._app()
        for entry in app.history():
            self.assertLessEqual(set(entry), CORE_HISTORY_KEYS)


if __name__ == "__main__":
    unittest.main()
