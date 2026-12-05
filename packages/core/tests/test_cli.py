import io
import unittest
from contextlib import redirect_stdout

from veritas.cli import main


class CliTests(unittest.TestCase):
    def test_demo_runs_the_verified_loop(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("DONE", output.getvalue())

    def test_the_human_surface_is_a_reading_not_a_dump(self):
        """P5-G §11.2: the default answer must not require parsing the result object."""
        output = io.StringIO()
        with redirect_stdout(output):
            main(["demo"])
        text = output.getvalue()
        self.assertNotIn("terminal_status", text, "the raw field name means a dump is back")
        self.assertNotIn("注意", text, "an earned DONE must not carry a warning (measured: it did)")
        self.assertIn("核验 verification", text)
        self.assertIn("变更 changes", text)
        self.assertIn("还缺 what remains", text)

    def test_json_is_the_explicit_machine_surface_of_the_same_object(self):
        import json

        output = io.StringIO()
        with redirect_stdout(output):
            code = main(["demo", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["terminal_status"], "DONE")


class RunReportSurfaceTests(unittest.TestCase):
    """PG-1 and PG-3, measured on the renderer rather than through a subprocess.

    §11.3 is the negative control: a run that did not earn DONE must not be readable as
    one on the surface that used to dump JSON, and a claim the verifier refused has to
    be named there.
    """

    @staticmethod
    def _report(**fields):
        from veritas.application import render_run_report
        from veritas.contracts import TaskResult

        base = {"run_id": "r1", "task_id": "t1", "summary": "verified"}
        return render_run_report(TaskResult(**dict(base, **fields)))

    def test_a_gap_is_named_and_never_reads_as_done(self):
        report = self._report(
            terminal_status="BLOCKED",
            summary="MORE_EVIDENCE_REQUIRED",
            unresolved_items=["Evidence Gate: C1 has no admitted evidence"],
        )
        self.assertIn("BLOCKED", report)
        self.assertIn("C1 has no admitted evidence", report, "PG-1: the reason must be spoken")
        # PG-5: it has to be spoken in words. §11.2 refuses a reading that requires the
        # reader to know an internal check name.
        self.assertIn("有没有证据", report)
        self.assertNotIn("Evidence Gate", report, "PG-5: the internal name is not the user's")
        self.assertNotIn("DONE", report, "§11.3: a gap may not be rendered as success")

    def test_a_stopped_run_says_so_without_inventing_a_claim(self):
        report = self._report(terminal_status="PAUSED", summary="paused: user requested", unresolved_items=["pause:USER"])
        self.assertIn("PAUSED", report)
        self.assertIn("已暂停", report, "PG-5: the stop reason needs a word, not a token")
        self.assertIn("USER", report, "naming who stopped it is a fact, so it survives")
        self.assertNotIn("完成声明", report, "no completion was claimed, so none can be unsupported")

    def test_a_claim_the_verifier_refused_is_called_out(self):
        report = self._report(terminal_status="DONE", false_done=True)
        self.assertIn("完成声明", report)
        self.assertIn("not supported by verification", report)

    def test_negative_control_a_quiet_success_row_does_not_trigger_the_warning(self):
        report = self._report(terminal_status="DONE", verified_success=True)
        self.assertIn("DONE", report)
        self.assertNotIn("注意", report)


if __name__ == "__main__":
    unittest.main()
