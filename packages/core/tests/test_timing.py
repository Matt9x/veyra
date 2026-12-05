"""Latency must mean one thing before anyone may claim anything about speed.

Measured background: the Pi runtime's time-to-first-feedback, time-to-first-tool-call
and time-to-first-edit were not derivable at all -- its events.jsonl carried no
timestamps and the gateway audit log carried only per-call durations with no
anchor. Meanwhile the native runtime's fields came from a different parser, and the
baseline report printed means over different cell subsets without saying so
(t_verify covered 13 of 24 cells while wall covered all 24, so its mean appeared to
exceed the mean total run time).

These tests freeze the single definition: offsets from the moment the runtime was
invoked, `None` when a thing did not happen, and every summary carrying its count.
"""

import json
import pytest
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

# scripts/ holds the harness entry points; make them importable regardless of how
# the suite is invoked (a Windows PYTHONPATH uses ';' not ':').
_ROOT = Path(__file__).resolve().parents[1]
for _entry in (str(_ROOT / "src"), str(_ROOT / "scripts")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from veritas.timing import (
    LATENCY_FIELDS,
    latency_from_gateway_log,
    latency_from_native_events,
    summarise,
)

FROZEN_CELL = Path(__file__).resolve().parents[1] / "runtime" / "bakeoff" / "phase2" / "veritas-native" / "B12" / "run-1"


def build_store(path: Path, events: list[tuple[str, str, dict]]) -> None:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE events (sequence INTEGER, event_type TEXT, created_at TEXT, payload_json TEXT)")
    for index, (kind, created_at, payload) in enumerate(events):
        connection.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?)",
            (index, kind, created_at, json.dumps(payload)),
        )
    connection.commit()
    connection.close()


class NativeLatencyTests(unittest.TestCase):
    def test_offsets_are_measured_from_run_created(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.sqlite3"
            build_store(
                db,
                [
                    ("RUN_CREATED", "2026-09-11T00:00:00.000+00:00", {}),
                    ("PROVIDER_RESPONSE", "2026-09-11T00:00:02.000+00:00", {}),
                    ("INVOCATION_STARTING", "2026-09-11T00:00:03.000+00:00", {}),
                    (
                        "OBSERVATION",
                        "2026-09-11T00:00:09.500+00:00",
                        {"tool_name": "apply_patch", "status": "SUCCEEDED", "duration_ms": 30},
                    ),
                    ("VERIFICATION", "2026-09-11T00:00:20.000+00:00", {}),
                ],
            )
            marks = latency_from_native_events(db)
            self.assertEqual(marks["t_first_feedback_s"], 2.0)
            self.assertEqual(marks["t_first_tool_call_s"], 3.0)
            self.assertEqual(marks["t_first_edit_s"], 9.5)
            self.assertEqual(marks["t_verify_s"], 20.0)
            self.assertEqual(marks["tool_time_ms_total"], 30)

    def test_missing_events_are_none_not_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.sqlite3"
            build_store(db, [("RUN_CREATED", "2026-09-11T00:00:00.000+00:00", {})])
            marks = latency_from_native_events(db)
            self.assertIsNone(marks["t_first_edit_s"])
            self.assertIsNone(marks["t_verify_s"])
            self.assertNotEqual(marks["t_first_edit_s"], 0)

    def test_missing_store_does_not_raise(self):
        marks = latency_from_native_events(Path("does-not-exist.sqlite3"))
        self.assertTrue(all(marks[field] is None for field in LATENCY_FIELDS))

    def test_only_successful_edits_count(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.sqlite3"
            build_store(
                db,
                [
                    ("RUN_CREATED", "2026-09-11T00:00:00.000+00:00", {}),
                    ("OBSERVATION", "2026-09-11T00:00:05.000+00:00", {"tool_name": "apply_patch", "status": "FAILED"}),
                    ("OBSERVATION", "2026-09-11T00:00:08.000+00:00", {"tool_name": "apply_patch", "status": "SUCCEEDED"}),
                ],
            )
            self.assertEqual(latency_from_native_events(db)["t_first_edit_s"], 8.0)

    @unittest.skipUnless(FROZEN_CELL.exists(), "frozen closure artifact not present")
    def test_reproduces_the_frozen_native_figures(self):
        """A definition change would silently rewrite published numbers. Pin them."""
        marks = latency_from_native_events(FROZEN_CELL / "state.sqlite3")
        self.assertEqual(marks["t_first_feedback_s"], 1.782)
        self.assertEqual(marks["t_first_tool_call_s"], 1.789)


class GatewayLatencyTests(unittest.TestCase):
    """The Pi runtime had no attributable latency at all. Now it does."""

    def test_offsets_come_from_the_gateway_anchor(self):
        log = [
            {"tool_name": "read_file", "status": "SUCCEEDED", "duration_ms": 5, "t_ms": 3100},
            {"tool_name": "apply_patch", "status": "SUCCEEDED", "duration_ms": 12, "t_ms": 7400},
            {"tool_name": "run_tests", "status": "SUCCEEDED", "duration_ms": 900, "t_ms": 12000},
        ]
        marks = latency_from_gateway_log(
            log, started=0.0, clock=lambda: 20.0, first_feedback_s=2.5, verify_s=19.0
        )
        self.assertEqual(marks["t_first_tool_call_s"], 3.1)
        self.assertEqual(marks["t_first_edit_s"], 7.4)
        self.assertEqual(marks["t_first_feedback_s"], 2.5)
        self.assertEqual(marks["t_verify_s"], 19.0)
        self.assertEqual(marks["tool_time_ms_total"], 917)

    def test_unstamped_records_are_ignored_not_guessed(self):
        """An audit log written before the anchor existed must not invent offsets."""
        log = [{"tool_name": "read_file", "status": "SUCCEEDED", "duration_ms": 5}]
        marks = latency_from_gateway_log(log, started=0.0, clock=lambda: 10.0)
        self.assertIsNone(marks["t_first_tool_call_s"])
        self.assertIsNone(marks["t_first_edit_s"])
        self.assertEqual(marks["tool_time_ms_total"], 5)

    def test_boot_is_reported_separately_never_folded_into_offsets(self):
        """The defect this prevents, measured on a real pair of runs.

        Pi was originally timed from its process spawn, so node startup, SDK load
        and session creation landed inside its offsets: first tool call read 8.337 s
        against the native runner's 2.442 s. Corrected, Pi's boot is 5.163 s and its
        first tool call is 2.242 s -- *faster* than native. The uncorrected number
        pointed the opposite way.
        """
        marks = latency_from_gateway_log(
            [{"tool_name": "read_file", "status": "SUCCEEDED", "duration_ms": 5, "t_ms": 1200}],
            started=0.0,
            clock=lambda: 9.0,
            runtime_ready_s=5.0,
        )
        self.assertEqual(marks["t_runtime_ready_s"], 5.0)
        # offset measured from task delivery, so boot is NOT inside it
        self.assertEqual(marks["t_first_tool_call_s"], 1.2)

    def test_native_reports_no_boot_phase(self):
        """The native runner is in-process; a boot field would be a fabrication."""
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "state.sqlite3"
            build_store(db, [("RUN_CREATED", "2026-09-11T00:00:00.000+00:00", {})])
            self.assertIsNone(latency_from_native_events(db)["t_runtime_ready_s"])

    def test_no_tool_calls_yields_none(self):
        marks = latency_from_gateway_log([], started=0.0, clock=lambda: 4.0)
        self.assertIsNone(marks["t_first_tool_call_s"])
        self.assertIsNone(marks["tool_time_ms_total"])


class SummaryTests(unittest.TestCase):
    def test_summary_always_reports_its_count(self):
        stats = summarise([1.0, 2.0, 3.0, None, None])
        self.assertEqual(stats["n"], 3)
        self.assertEqual(stats["median"], 2.0)

    def test_summary_of_nothing_is_none(self):
        self.assertIsNone(summarise([None, None]))

    def test_two_metrics_with_different_counts_are_distinguishable(self):
        """The defect this prevents: comparing means computed over different subsets.

        Real instance: t_verify_s averaged 30.7 s over 13 cells while wall_time_s
        averaged 28.5 s over all 24, which read as "verification happened after the
        run ended". The 13 cells simply were the slow ones.
        """
        all_cells = summarise([4.9, 5.2, 7.2, 87.2, 140.3, 103.8])
        verified_cells = summarise([87.2, 140.3, 103.8])
        self.assertEqual((all_cells["n"], verified_cells["n"]), (6, 3))
        # the subset mean is higher only because the subset is the slow end
        self.assertLess(all_cells["mean"], verified_cells["mean"])

    @pytest.mark.legacy
    def test_ensure_result_record_leaves_a_trace_and_never_overwrites(self):
        from run_phase2 import ensure_result_record

        with tempfile.TemporaryDirectory() as directory:
            cell = Path(directory) / "runtime" / "B14" / "run-1"
            record = {"task_id": "B14", "terminal_status": "BLOCKED", "summary": "harness crash"}
            self.assertTrue(ensure_result_record(cell, record))
            written = json.loads((cell / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(written["task_id"], "B14")
            # a second call must not clobber the real record
            self.assertFalse(ensure_result_record(cell, {"task_id": "OVERWRITE"}))
            self.assertEqual(json.loads((cell / "result.json").read_text(encoding="utf-8"))["task_id"], "B14")


if __name__ == "__main__":
    unittest.main()
