"""D9 regression locks: Windows-correct verification command parsing.

The previous POSIX-shlex parser silently corrupted the user's own Windows paths.
These cases are the ones that must never regress.
"""

import pytest
import unittest

from veritas.command_parser import split_command, split_verification_entry


class WindowsPathTests(unittest.TestCase):
    def test_1_an_unquoted_windows_absolute_path_is_preserved(self):
        argv = split_command(r"python C:\Users\me\repo\tests\test_x.py -q")
        self.assertEqual(argv, ["python", r"C:\Users\me\repo\tests\test_x.py", "-q"])
        # the old bug: backslashes were eaten as escapes
        self.assertNotIn("C:Users", argv[1])

    def test_2_a_quoted_windows_path_with_spaces_loses_only_its_outer_quotes(self):
        argv = split_command(r'python "C:\Program Files\app\t.py" -q')
        self.assertEqual(argv, ["python", r"C:\Program Files\app\t.py", "-q"])
        self.assertFalse(argv[1].startswith('"'), "outer quotes must not survive into argv")
        self.assertFalse(argv[1].endswith('"'))

    def test_3_a_quoted_relative_path_with_spaces_still_works(self):
        argv = split_command('python "tests/my suite/test_auth.py" -q')
        self.assertEqual(argv, ["python", "tests/my suite/test_auth.py", "-q"])

    def test_4_an_ordinary_invocation_is_unchanged(self):
        self.assertEqual(split_command("python -m pytest tests/ -q"), ["python", "-m", "pytest", "tests/", "-q"])
        self.assertEqual(split_command(""), [])
        self.assertEqual(split_command("   "), [])


class CriterionBindingTests(unittest.TestCase):
    def test_5_a_criterion_prefix_is_separated_before_argv_parsing(self):
        declared, argv = split_verification_entry("C1::python -m pytest tests/test_x.py -q")
        self.assertEqual(declared, ["C1"])
        self.assertEqual(argv, ["python", "-m", "pytest", "tests/test_x.py", "-q"])

        declared, argv = split_verification_entry(r'C1,C2::python "C:\work\a b\t.py" -q')
        self.assertEqual(declared, ["C1", "C2"])
        self.assertEqual(argv, ["python", r"C:\work\a b\t.py", "-q"])

    def test_5d_an_unquoted_path_with_a_space_is_not_silently_joined(self):
        """A space in an unquoted path is genuinely ambiguous; do not guess."""
        declared, argv = split_verification_entry(r"C1::python C:\work\a b\t.py -q")
        self.assertEqual(declared, ["C1"])
        self.assertEqual(argv, ["python", r"C:\work\a", r"b\t.py", "-q"])

    def test_5b_an_entry_without_a_mapping_declares_nothing(self):
        declared, argv = split_verification_entry("python -m pytest tests/ -q")
        self.assertEqual(declared, [])
        self.assertEqual(argv, ["python", "-m", "pytest", "tests/", "-q"])

    def test_5c_unbalanced_quotes_do_not_raise(self):
        self.assertEqual(split_command('python "unterminated -q'), ['python', '"unterminated', '-q'])


if __name__ == "__main__":
    unittest.main()


class PytestNodeIdTests(unittest.TestCase):
    """D9.1: `::` is a criterion separator only as an explicit mapping prefix.

    Deciding on the mere presence of `::` destroyed ordinary pytest invocations.
    """

    NODE = "tests/test_x.py::TestX::test_y"

    def test_a_a_node_id_without_a_mapping_is_left_alone(self):
        declared, argv = split_verification_entry(f"python -m pytest {self.NODE} -q")
        self.assertEqual(declared, [], "a pytest node id must not become a criterion id")
        self.assertEqual(argv, ["python", "-m", "pytest", self.NODE, "-q"])

    def test_b_a_mapped_node_id_keeps_the_node_id_intact(self):
        declared, argv = split_verification_entry(f"C1::python -m pytest {self.NODE} -q")
        self.assertEqual(declared, ["C1"])
        self.assertEqual(argv, ["python", "-m", "pytest", self.NODE, "-q"])

    def test_c_a_multi_criterion_mapping_keeps_both_node_ids(self):
        first = "tests/test_x.py::TestX::test_a"
        second = "tests/test_x.py::TestX::test_b"
        declared, argv = split_verification_entry(f"C1,C2::python -m pytest {first} {second} -q")
        self.assertEqual(declared, ["C1", "C2"])
        self.assertEqual(argv, ["python", "-m", "pytest", first, second, "-q"])

    def test_a_whitespace_prefix_is_never_a_mapping(self):
        declared, argv = split_verification_entry("python -m pytest tests/test_x.py::TestX::test_y -q")
        self.assertEqual(declared, [])
        self.assertNotIn("python -m pytest tests/test_x.py", declared)

    def test_an_empty_criterion_in_the_list_is_not_a_mapping(self):
        declared, argv = split_verification_entry("C1,,C2::python -m pytest tests/ -q")
        self.assertEqual(declared, [], "an empty id means this is not a mapping")
        self.assertEqual(argv[0], "C1,,C2::python")

    def test_an_arbitrary_criterion_id_shape_is_accepted(self):
        declared, _ = split_verification_entry("criterion.1::python -m pytest tests/ -q")
        self.assertEqual(declared, ["criterion.1"], "ids are not limited to C1/C2")


class TaskSpecConstructionTests(unittest.TestCase):
    """The parser must reach TaskSpec.verification_plan[].argv unchanged."""

    @pytest.mark.legacy
    def test_a_node_id_without_a_mapping_survives_into_the_taskspec(self):
        import json
        import tempfile
        from pathlib import Path

        from veritas.contracts import ActorDecision, ProviderResponse
        from veritas.dailydriver import VeritasApp

        class Scripted:
            provider_id = "scripted"
            model_id = "scripted"

            @property
            def manifest(self):
                return {"provider_id": "scripted", "model_id": "scripted"}

            def decide_response(self, context):
                return ProviderResponse(decision=ActorDecision(kind="request_input", question="stop?"))

        node = "tests/test_x.py::TestX::test_y"
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            repo.mkdir()
            app = VeritasApp(Path(repo))
            try:
                app.run_task(
                    "a task with a node-id check",
                    success_criteria=["the node passes"],
                    verify_commands=[f"python -m pytest {node} -q"],
                    provider=Scripted(),
                )
                task_json = sorted((Path(directory) / ".repo.veritas").glob("task-*/task.json"))[-1]
                spec = json.loads(task_json.read_text(encoding="utf-8"))["spec"]
            finally:
                app.close()

        check = spec["verification_plan"][0]
        self.assertEqual(check["argv"], ["python", "-m", "pytest", node, "-q"], "the node id must survive verbatim")
        self.assertEqual(check["criterion_ids"], ["C1"], "one criterion binds implicitly")

    @pytest.mark.legacy
    def test_a_mapped_node_id_also_survives(self):
        import json
        import tempfile
        from pathlib import Path

        from veritas.contracts import ActorDecision, ProviderResponse
        from veritas.dailydriver import VeritasApp

        class Scripted:
            provider_id = "scripted"
            model_id = "scripted"

            @property
            def manifest(self):
                return {"provider_id": "scripted", "model_id": "scripted"}

            def decide_response(self, context):
                return ProviderResponse(decision=ActorDecision(kind="request_input", question="stop?"))

        node = "tests/test_x.py::TestX::test_y"
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            repo.mkdir()
            app = VeritasApp(Path(repo))
            try:
                app.run_task(
                    "a task with a mapped node-id check",
                    success_criteria=["the node passes"],
                    verify_commands=[f"C1::python -m pytest {node} -q"],
                    provider=Scripted(),
                )
                task_json = sorted((Path(directory) / ".repo.veritas").glob("task-*/task.json"))[-1]
                spec = json.loads(task_json.read_text(encoding="utf-8"))["spec"]
            finally:
                app.close()

        check = spec["verification_plan"][0]
        self.assertEqual(check["argv"], ["python", "-m", "pytest", node, "-q"])
        self.assertEqual(check["criterion_ids"], ["C1"])
