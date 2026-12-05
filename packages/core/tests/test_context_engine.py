import json
import tempfile
import unittest
from pathlib import Path

from veritas.context import ContextBuilder
from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec
from veritas.repomap import RepoMap
from veritas.state import RunState


def zone_payload(context: str, zone: str) -> dict:
    """Extract one zone's JSON payload from the compiled context."""
    for line in context.splitlines():
        if line.startswith(f"\u27e6{zone}:"):
            return json.loads(line.split("\u27e7 ", 1)[1])
    raise AssertionError(f"zone {zone} not found in context")


def make_spec() -> TaskSpec:
    return TaskSpec(
        task_id="task-ctx",
        repo_root=".",
        request="read the file",
        allowed_paths=["src"],
        must_not_modify=["tests"],
        success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
    )


#: Headroom over the measured floor, so the assertion is about SHRINKING
#: behaviour rather than about sitting on the exact boundary.
_TINY_BUDGET_HEADROOM = 256


def tiny_budget_with_headroom(spec: TaskSpec, state: RunState, observations: list) -> int:
    """The smallest budget that fits, plus a little -- MEASURED, not guessed.

    `ContextBuilder.build` refuses (`context.py` "context budget is too small for
    TaskSpec constraints") once all three shrink passes have failed; that is a
    real invariant -- it would rather refuse than emit a context that silently
    dropped the constraints. But the floor is a function of the Z0 prefix, which
    grows with the tool surface, so any hardcoded budget rots as tools are added.

    Binary-searching the floor keeps the test honest across future additions
    without ever weakening what it asserts.
    """
    low, high = 1, 16_384
    while low < high:
        mid = (low + high) // 2
        try:
            ContextBuilder(max_chars=mid).build(spec, state, observations)
            high = mid
        except ValueError:
            low = mid + 1
    return low + _TINY_BUDGET_HEADROOM


class RepoMapTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("def main():\n    pass\n\n\nclass Widget:\n    pass\n", encoding="utf-8")
        (self.root / ".env").write_text("KEY=1", encoding="utf-8")
        (self.root / "secrets.txt").write_text("x", encoding="utf-8")
        (self.root / "__pycache__").mkdir()
        (self.root / "runtime").mkdir()
        (self.root / "runtime" / "big.bin").write_text("y", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def test_digest_lists_tree_and_symbols_but_not_sensitive_or_excluded(self):
        digest = RepoMap(self.root).digest()
        self.assertIn("src/", digest["tree"])
        self.assertIn("app.py", digest["tree"])
        self.assertNotIn(".env", digest["tree"])
        self.assertNotIn("secrets.txt", digest["tree"])
        self.assertNotIn("__pycache__", digest["tree"])
        self.assertNotIn("runtime", digest["tree"])
        symbols = {item["file"]: item["definitions"] for item in digest["symbols"]}
        self.assertIn("src/app.py", symbols)
        self.assertTrue(any("def main" in d for d in symbols["src/app.py"]))
        self.assertTrue(any("class Widget" in d for d in symbols["src/app.py"]))

    def test_digest_is_cached_until_refresh(self):
        repo_map = RepoMap(self.root)
        first = repo_map.digest()
        (self.root / "new_file.py").write_text("x = 1\n", encoding="utf-8")
        # WP20: an ADDED file now invalidates the digest cache (the
        # change-fingerprint contract), so the new file IS visible without an
        # explicit refresh. The cache is only reused while the tree identity
        # (path+size+mtime) is unchanged.
        self.assertIn("new_file.py", repo_map.digest()["tree"])
        self.assertIn("new_file.py", repo_map.digest(refresh=True)["tree"])

    def test_entry_budget_is_respected(self):
        digest = RepoMap(self.root, max_entries=2, max_chars=100_000).digest()
        self.assertTrue(digest["tree_truncated"])
        self.assertLessEqual(len(digest["tree"].splitlines()), 2)


class ContextEngineTests(unittest.TestCase):
    def test_repo_digest_is_included_when_workspace_root_is_given(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            context = ContextBuilder(workspace_root=root).build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [])
            payload = zone_payload(context, "Z1")
            self.assertIn("repo_digest", payload)
            self.assertIn("app.py", payload["repo_digest"]["tree"])

    def test_old_observations_are_summarized_and_recent_kept_full(self):
        observations = [
            Observation(
                invocation_id=f"inv-{i}",
                tool="read_file",
                status=ObservationStatus.SUCCEEDED,
                evidence_refs=[f"file:a{i}.md#hash"],
            )
            for i in range(15)
        ]
        context = ContextBuilder(recent_full=3).build(make_spec(), RunState(run_id="r", task_id="task-ctx"), observations)
        self.assertIn("file:a14.md#hash", context)  # recent, full
        self.assertIn("summarized", context)
        payload = zone_payload(context, "Z2")
        summarized = [o for o in payload["entries"] if isinstance(o, dict) and o.get("summarized")]
        self.assertEqual(len(summarized), 12)
        # Summaries drop the payload but keep invocation ids and evidence refs
        # so the agent can still cite older evidence.
        self.assertTrue(all("data" not in o for o in summarized))
        self.assertTrue(all("invocation_id" in o and "evidence_refs" in o for o in summarized))

    def test_failed_observations_keep_error_payload_when_summarized(self):
        observations = [
            Observation(
                invocation_id=f"inv-{i}",
                tool="run_command",
                status=ObservationStatus.SUCCEEDED,
            )
            for i in range(5)
        ]
        failed = Observation(
            invocation_id="inv-fail",
            tool="run_command",
            status=ObservationStatus.FAILED,
            error_class="command_failed",
            data={"stderr": "boom"},
        )
        observations.append(failed)
        context = ContextBuilder(recent_full=2).build(
            make_spec(), RunState(run_id="r", task_id="task-ctx"), observations
        )
        self.assertIn("command_failed", context)
        self.assertIn("boom", context)

    def test_task_constraints_survive_tiny_budget(self):
        # The floor is the Z0 immutable prefix (~0.5 KB of protocol + the tool
        # inventory). That prefix is the POINT of the cache-aware layout: it is
        # bytes, not disposable, and it grows every time the tool surface does
        # (ADR-0048/0049/0050/0051 each moved it). Hardcoding a number here meant
        # the test silently rotted at each addition -- it had to be re-tuned
        # twice in one day -- so the budget is now DERIVED from the real floor
        # with headroom. The guarantee under test is unchanged in kind:
        # observations are sacrificed long before TaskSpec constraints.
        budget = tiny_budget_with_headroom(make_spec(), RunState(run_id="r", task_id="task-ctx"), ["x" * 400])
        context = ContextBuilder(max_chars=budget).build(
            make_spec(), RunState(run_id="r", task_id="task-ctx"), ["x" * 400]
        )
        self.assertLessEqual(len(context), budget)
        self.assertIn("must_not_modify", context)
        self.assertIn("truncated", context)

    def test_observations_shrink_before_the_repo_digest(self):
        """Inverted on purpose: dynamic zones shrink first, stable Z1 last.

        The old ladder dropped the repo digest first, which silently rewrote the
        most cache-valuable bytes. Now Z2 collapses before Z1 loses anything, and a
        Z1 loss is never silent -- it is a declared cache-epoch reason.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            observations = [Observation(invocation_id=f"inv-{i}", tool="read_file", status=ObservationStatus.SUCCEEDED, evidence_refs=[f"file:a{i}.md"]) for i in range(20)]
            builder = ContextBuilder(workspace_root=root, max_chars=2_500)
            context = builder.build(make_spec(), RunState(run_id="r", task_id="task-ctx"), observations)
            self.assertLessEqual(len(context), 2_500)
            z1 = zone_payload(context, "Z1")
            self.assertIn("repo_digest", z1, "the stable Z1 digest must outlive dynamic Z2 under pressure")
            z2 = zone_payload(context, "Z2")
            # WP11: the extreme collapse keeps the deterministic working set.
            self.assertEqual(len(z2["entries"]), 1)
            collapsed = z2["entries"][0]
            self.assertEqual(collapsed["count"], 20)
            self.assertTrue(collapsed["truncated"])
            working_set = collapsed["working_set"]
            self.assertEqual(working_set["recent_failures"], [])
            self.assertEqual(working_set["touched_files"], [])
            # the evidence pointers survive the collapse, most recent first
            self.assertEqual(working_set["evidence_refs"][:3], ["file:a19.md", "file:a18.md", "file:a17.md"])


if __name__ == "__main__":
    unittest.main()
