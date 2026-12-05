"""P5-A -- Surface Truth: one producer per user-visible fact.

P4 answered "what may this agent assert?". P5 asks "can a user read those answers?". Neither
is answerable by a document, so this module is the executable half of
``outputs/P5-SURFACE-TRUTH-MATRIX-2026-09-21.md``: every fact the product shows must have
exactly one producer, and the two product surfaces -- CLI and desktop -- must consume that
producer rather than recompute the answer.

Two halves, deliberately different in kind:

* Behavioural -- a policy-capped obligation refusal must leave a durable, non-authoritative
  trace (the adjudication of residual R-P45-3), and that trace must be the only new record.
* Structural -- the surfaces are scanned for the two shapes that would create a second truth:
  re-deriving a Core verdict from a rendered string, and reaching past the projection to an
  authority writer.

The reverse controls are load-bearing. A trace that appeared whether or not the cap bit would
satisfy every "the note exists" assertion above and prove nothing.
"""

import ast
import re
import unittest
from pathlib import Path

from veritas.contracts import Criterion, TaskSpec
from veritas.obligations import ObligationPolicy, ObligationRegistry
from veritas.runner import OBLIGATION_CAP_REFUSED, AgentRunner
from veritas.state import RunState
from veritas.verifier import GATE_ORDER

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "veritas"
EVIDENCED = ("app.py", "a.py", "b.py")
CLI_SURFACES = (SRC / "cli.py", SRC / "daily_cli.py")
DESKTOP_SURFACE = SRC / "desktop"


def criterion(criterion_id: str = "C1") -> Criterion:
    return Criterion(
        criterion_id=criterion_id,
        description="value() is defined in the artifact",
        evidence_method="apply_patch",
        evidence_paths=list(EVIDENCED),
    )


def spec(criteria=()) -> TaskSpec:
    return TaskSpec(
        task_id="task-p5a",
        repo_root=str(ROOT),
        request="prove the requested behaviour is real",
        success_conditions=list(criteria) or [criterion()],
        allowed_paths=list(EVIDENCED),
    )


class _RecordingStore:
    def __init__(self):
        self.rows = []

    def record_obligation_activation(self, run_id, *, event_id, payload):
        self.rows.append((event_id, payload))


class _Runner:
    """Just the attributes `AgentRunner._obligation_requests` reads."""

    def __init__(self):
        self.runtime = type("R", (), {"allow_commands": False})()
        self._bound_authority_digest = "sha256:p5a-authority"
        self.store = _RecordingStore()


def run_state(files) -> RunState:
    return RunState(run_id="run-p5a", task_id="task-p5a", files_touched=list(files))


def refusal_notes(state: RunState) -> list[str]:
    return [note for note in state.known_risks if note.startswith(OBLIGATION_CAP_REFUSED)]


def surface_texts():
    return {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in (*CLI_SURFACES, *DESKTOP_SURFACE.rglob("*.py"))
    }


# --------------------------------------------------------------------------- #
# R-P45-3 adjudication, option B: the refusal is reported, and reports nothing else.
# --------------------------------------------------------------------------- #

class ObligationRefusalTraceTests(unittest.TestCase):
    def setUp(self):
        # Two criteria x two touched files = four candidates, all of which fit the policy
        # apart from the cap. `max_per_run=1` opens one and refuses three.
        self.s = spec([criterion("C1"), criterion("C2")])
        self.state = run_state(["a.py", "b.py"])

    def _derive(self, policy):
        self.runner = _Runner()
        return AgentRunner._obligation_requests(
            self.runner, self.s, self.state, ObligationRegistry(policy)
        )

    def test_a_capped_refusal_leaves_one_durable_note(self):
        requests = self._derive(ObligationPolicy(max_per_run=1, max_per_criterion=1))
        self.assertEqual(len(requests), 1, requests)
        self.assertEqual(len(self.runner.store.rows), 1, "only the opened demand gets a ledger row")
        notes = refusal_notes(self.state)
        self.assertEqual(len(notes), 1, notes)
        self.assertIn("refused=3", notes[0], notes[0])
        self.assertIn("per-run cap", notes[0], notes[0])

    def test_the_note_is_rewritten_not_appended_across_segments(self):
        # A resumed segment re-derives the same demands. An appended note would make the
        # explanation list grow with the restart count -- a mutable record whose size carries
        # meaning, which is the second-state shape P5 must not create.
        for _segment in range(3):
            self._derive(ObligationPolicy(max_per_run=1, max_per_criterion=1))
        self.assertEqual(len(refusal_notes(self.state)), 1, self.state.known_risks)

    def test_NC_the_reverse_control_opens_the_demand_and_records_no_refusal(self):
        requests = self._derive(ObligationPolicy())
        self.assertEqual(refusal_notes(self.state), [], self.state.known_risks)
        self.assertEqual(len(requests), 4, requests)
        self.assertEqual(len(self.runner.store.rows), 4, self.runner.store.rows)

    def test_NC_the_note_names_no_verdict_and_no_status(self):
        self._derive(ObligationPolicy(max_per_run=1, max_per_criterion=1))
        note = refusal_notes(self.state)[0]
        for forbidden in ("PASS", "DONE", "FAIL", "BLOCKED", "VERIF"):
            self.assertNotIn(forbidden, note, f"a refusal note may not speak about a verdict: {note}")

    def test_the_refusal_note_reaches_no_gate_and_adds_no_gate(self):
        # Authority impact of P5-A must be NONE: the note lives in known_risks, which no gate
        # reads, and the roster is the same 11 it was at the P4 exit.
        self.assertEqual(len(GATE_ORDER), 11, GATE_ORDER)
        verifier_source = (SRC / "verifier.py").read_text(encoding="utf-8")
        self.assertNotIn("known_risks", verifier_source)
        self.assertNotIn(OBLIGATION_CAP_REFUSED, verifier_source)


# --------------------------------------------------------------------------- #
# The producer side: one place per fact, and the surfaces hold to it.
# --------------------------------------------------------------------------- #

class OneProducerStructureTests(unittest.TestCase):
    def test_only_the_runner_writes_a_cap_refusal_note(self):
        note_shape = re.compile(r"f\"\{OBLIGATION_CAP_REFUSED\}")
        writers = [
            path.relative_to(ROOT).as_posix()
            for path in SRC.rglob("*.py")
            if note_shape.search(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(writers, ["src/veritas/runner.py"], writers)

    def test_INV3_exactly_one_callsite_finishes_a_run(self):
        callsites = [
            path.relative_to(ROOT).as_posix()
            for path in SRC.rglob("*.py")
            for _ in re.findall(r"\bstate\.finish\(\)", path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(len(callsites), 1, callsites)

    def test_INV8_no_surface_parses_a_rendered_freshness_or_supersession_label(self):
        offenders = [
            f"{name}: {needle}"
            for name, text in surface_texts().items()
            for needle in ('startswith("freshness', 'startswith("spec-superseded', '== "stale"')
            if needle in text
        ]
        self.assertEqual(offenders, [], offenders)

    def test_the_cli_asks_the_projection_about_staleness_once(self):
        text = (SRC / "daily_cli.py").read_text(encoding="utf-8")
        self.assertIn("projection_is_stale(", text)
        board = text.split("def _print_status", 1)[1].split("\ndef ", 1)[0]
        self.assertEqual(board.count("time.time()"), 1, board.count("time.time()"))

    def test_INV6_INV7_no_surface_names_an_authority_writer(self):
        forbidden = {"RuleVerifier", "derive_effective_authority", "record_obligation_activation"}
        offenders = []
        for name, text in surface_texts().items():
            tree = ast.parse(text)
            seen = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
            seen |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
            offenders += [f"{name}: {word}" for word in forbidden if seen & {word, f"veritas.{word}"}]
        self.assertEqual(offenders, [], offenders)

    def test_both_surfaces_consume_the_refusal_key_rather_than_wording_it(self):
        for name, text in surface_texts().items():
            if "daily_cli" in name or "inspector" in name:
                self.assertIn("obligation_refusals", text, name)
                self.assertIn("obligation_refusal_effect", text, name)
            self.assertNotIn("max_per_run", text, f"{name} must not re-implement the cap")

    def test_the_refusal_effect_sentence_has_one_home_in_core(self):
        """The consequence wording is Core's and travels as a value, so neither surface can
        paraphrase a refusal into an obligation."""
        core = (SRC / "dailydriver.py").read_text(encoding="utf-8")
        producers = [
            path.relative_to(ROOT).as_posix()
            for path in SRC.rglob("*.py")
            if "OBLIGATION_REFUSAL_EFFECT =" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(producers, ["src/veritas/dailydriver.py"], producers)
        sentence = re.search(r'OBLIGATION_REFUSAL_EFFECT = "(.+)"', core).group(1)
        duplicated = [name for name, text in surface_texts().items() if sentence in text]
        self.assertEqual(duplicated, [], duplicated)


if __name__ == "__main__":
    unittest.main()
