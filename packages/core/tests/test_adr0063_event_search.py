"""ADR-0063 G4 increment 2 -- the literal event scan.

The DSH session-query contract splits text finding in two: a literal,
case-insensitive scan of extracted text (filterEvents), and a RANKED
full-text search (searchSessions, needs a backend). This suite pins the
literal half over the durable typed events: no new index, no schema
change, no ranking -- the needle matches the serialized payload, results
are typed events oldest-first.

Deliberate edges:
  - an empty/blank needle is refused (a scan for "everything" is what
    typed_events is for -- overloading it would blur the two verbs);
  - hits are capped by limit, and the cap is tested with a real second
    hit so the cap is proven to cut, not just declared;
  - the CLI verb renders one line per hit (sequence, kind, payload).
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from veritas.daily_cli import main as daily_main
from veritas.state import RunState
from veritas.store import StateStore


class _SearchCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "state.sqlite3"
        self.store = StateStore(self.path)
        self.addCleanup(self.store.close)
        self.store.create_run(RunState(run_id="run-1", task_id="task-1"))
        self.store.record_request_header("run-1", {"i": 1, "note": "the quick brown fox"}, {})
        self.store.record_request_header("run-1", {"i": 2, "note": "jumps over the lazy dog"}, {})
        self.store.record_request_header("run-1", {"i": 3, "note": "the QUICK brown fox again"}, {})


class LiteralScanSemantics(_SearchCase):
    def test_the_scan_is_case_insensitive_by_default(self):
        hits = self.store.search_events("run-1", "QUICK BROWN")
        self.assertEqual(
            [hit["payload"]["header"]["note"] for hit in hits],
            ["the quick brown fox", "the QUICK brown fox again"],
        )
        # legacy-path rows (kind IS NULL) are scanned too: they carry real recorded content
        self.assertTrue(all(hit["kind"] is None and hit["event_type"] == "REQUEST_HEADER" for hit in hits))

    def test_case_sensitive_mode_is_available_and_actually_differs(self):
        hits = self.store.search_events("run-1", "QUICK brown", case_sensitive=True)
        self.assertEqual(
            [hit["payload"]["header"]["note"] for hit in hits],
            ["the QUICK brown fox again"],
        )

    def test_results_are_oldest_first_and_carry_the_event_shape(self):
        hits = self.store.search_events("run-1", "brown fox")
        sequences = [hit["sequence"] for hit in hits]
        self.assertEqual(sequences, sorted(sequences))
        for hit in hits:
            self.assertIn("kind", hit)
            self.assertIn("event_type", hit)
            self.assertIn("payload", hit)
            self.assertIn("created_at", hit)

    def test_the_limit_actually_cuts(self):
        hits = self.store.search_events("run-1", "brown fox", limit=1)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["payload"]["header"]["note"], "the quick brown fox")

    def test_an_empty_needle_is_refused(self):
        with self.assertRaises(ValueError):
            self.store.search_events("run-1", "   ")

    def test_an_unknown_run_is_a_loud_failure(self):
        with self.assertRaises(Exception):
            self.store.search_events("run-never-was", "anything")

    def test_a_miss_returns_no_hits(self):
        self.assertEqual(self.store.search_events("run-1", "zebra crossing"), [])


class CliSearchVerb(unittest.TestCase):
    def test_the_search_verb_renders_hits_one_per_line(self):
        # drive a real daily task so the CLI layout matches the run layout
        from contextlib import redirect_stderr
        from unittest import mock

        import veritas.daily_cli as daily_cli_module
        from veritas.contracts import ActorDecision
        from veritas.dailydriver import VeritasApp
        from veritas.owner_migration import DisposableFixtureScope
        from veritas.provider import ScriptedProvider

        scope = DisposableFixtureScope()
        self.addCleanup(scope.close)
        base = scope.root
        repo = base / "repo"
        repo.mkdir()
        (repo / "README.md").write_text("greeting note here\n", encoding="utf-8")
        decision_rows = [
            {"kind": "tool_call", "name": "read_file", "args": {"path": "README.md"}},
            {"kind": "propose_finish", "criterion_evidence_refs": {"C1": ["file:README.md"]}, "rationale": "read"},
        ]
        decisions = base / "decisions.json"
        decisions.write_text(json.dumps(decision_rows), encoding="utf-8")

        parsed = [ActorDecision.model_validate(item) for item in decision_rows]
        provider = scope.bind_provider(ScriptedProvider(parsed))
        app = VeritasApp(repo, provider_factory=lambda: provider, fixture_scope=scope)
        out, err = io.StringIO(), io.StringIO()
        try:
            with (
                redirect_stdout(out),
                redirect_stderr(err),
                mock.patch.object(daily_cli_module, "_app", lambda _args: app),
                mock.patch("veritas.provider.ScriptedProvider", lambda _rows: provider),
            ):
                code0 = daily_cli_module._dispatch(["run", "--repo", str(repo), "--request", "read the greeting note here",
                                                    "--success", "README was read", "--scripted-decisions", str(decisions), "--jsonl"])
        finally:
            app.close()
        self.assertEqual(code0, 0, err.getvalue())
        out2 = io.StringIO()
        with redirect_stdout(out2):
            code = daily_main(["search", "--repo", str(repo), "--query", "greeting note"])
        self.assertEqual(code, 0)
        self.assertIn("None", out2.getvalue())  # legacy-path rows (kind=None) are scanned too
        self.assertIn("greeting note", out2.getvalue())


if __name__ == "__main__":
    unittest.main()
