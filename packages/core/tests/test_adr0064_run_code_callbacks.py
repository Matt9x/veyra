"""ADR-0064 F6 increment 2 -- run_code: the tool-call SDK (callbacks).

Increment 1 (ADR-0059) was a COMPUTATION channel: the child could not reach
the runtime at all. Increment 2 adds a callback channel, so model-written
code calls ``tools.call(name, args)`` and the PARENT executes it through the
same authorize decision point a direct call uses. This suite pins that
contract, and it pins the two defects the implementation actually had.

What is load-bearing here:
  - the channel rides the child's stdin/stdout, NOT a pair of raw OS
    handles. Measured: on Windows a non-std handle does not survive
    ``close_fds=True`` (an inheritable ``os.pipe`` end arrives as EBADF in
    the child), and ``close_fds=False`` would leak unrelated handles. The
    first implementation used raw handles AND closed a fd that ``os.fdopen``
    already owned -- every call raised ``OSError: [Errno 9]``. Both are
    pinned below by their observable consequence, not by their mechanism.
  - protocol frames and the model's own ``print()`` share stdout, so frames
    carry a sentinel prefix. If the framing is removed, model output and
    protocol collide -- pinned by a test that would go red.
  - READ-ONLY only: the parent refuses everything else and RECORDS the
    refusal in ``tool_callbacks`` (the parent owns the record; the child's
    local copy of the whitelist is a courtesy, not an authority).
  - the model is moved off the channel before its code runs, so a model
    ``sys.stdin.readline()`` cannot block on (or steal from) the channel --
    increment 1 promised a child with no usable stdin, and that promise
    survives the channel moving onto stdin.
"""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from veritas.tools import ToolRuntime, ObservationStatus


class _CallbackCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        # a file the child can genuinely read through the callback
        (self.root / "seed.txt").write_text("SEED-CONTENTS\n", encoding="utf-8")

    def _runtime(self, **kwargs) -> ToolRuntime:
        return ToolRuntime(self.root, allow_commands=True, **kwargs)


class TheChannelWorksAtAll(_CallbackCase):
    """The regression that started this: every call raised EBADF."""

    def test_a_plain_snippet_runs_and_returns_its_stdout(self):
        # Before the fix this raised OSError(9) from _run_code itself; a bare
        # computation is the cheapest possible proof the handler completes.
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": "print('hi')"})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "hi\n")
        self.assertEqual(obs.data["returncode"], 0)

    def test_repeated_calls_are_stable_not_a_one_shot_luck(self):
        runtime = self._runtime()
        for index in range(3):
            obs = runtime.call("run_code", {"code": "print(%d)" % index})
            self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
            self.assertEqual(obs.data["stdout"], "%d\n" % index)


class RealCallbacks(_CallbackCase):
    """The point of increment 2: the child reaches a real v1 tool."""

    def test_a_read_only_callback_returns_real_content_and_is_recorded(self):
        runtime = self._runtime()
        code = (
            "result = tools.call('read_file', {'path': 'seed.txt'})\n"
            "print(result['text'].strip())\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        # the child saw genuine bytes from the real file, not a stub
        self.assertIn("SEED-CONTENTS", obs.data["stdout"])
        callbacks = obs.data["tool_callbacks"]
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(callbacks[0]["tool"], "read_file")
        self.assertEqual(callbacks[0]["status"], "SUCCEEDED")
        self.assertNotIn("refused", callbacks[0])

    def test_the_parent_runs_the_callback_through_the_real_tool(self):
        # the child must not be handed a fabricated result: asking for a file
        # that does not exist has to fail the way the real tool fails.
        runtime = self._runtime()
        code = (
            "try:\n"
            "    tools.call('read_file', {'path': 'no-such-file.txt'})\n"
            "except Exception as exc:\n"
            "    print('RAISED', type(exc).__name__)\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertIn("RAISED", obs.data["stdout"])
        self.assertEqual(obs.data["tool_callbacks"][0]["tool"], "read_file")

    def test_a_non_read_only_name_is_refused_to_the_child_and_recorded(self):
        runtime = self._runtime()
        code = (
            "try:\n"
            "    tools.call('apply_patch', {'patch': 'x'})\n"
            "except Exception as exc:\n"
            "    print('REFUSED', exc)\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertIn("REFUSED", obs.data["stdout"])
        callbacks = obs.data["tool_callbacks"]
        self.assertEqual(callbacks, [{"tool": "apply_patch", "refused": True}])

    def test_a_write_capability_tool_is_refused_even_though_it_exists(self):
        # the rule is the CAPABILITY, not "does this tool exist": a registered
        # writer must still be refused.
        runtime = self._runtime()
        code = (
            "try:\n"
            "    tools.call('write_file', {'path': 'x', 'content': 'y'})\n"
            "except Exception as exc:\n"
            "    print('REFUSED')\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertIn("REFUSED", obs.data["stdout"])
        self.assertEqual(obs.data["tool_callbacks"][0]["refused"], True)


class FramingSurvivesModelNoise(_CallbackCase):
    """The load-bearing property of the stdio channel: stdout is shared."""

    def test_the_models_own_prints_do_not_break_the_channel(self):
        runtime = self._runtime()
        code = (
            "print('before')\n"
            "value = tools.call('read_file', {'path': 'seed.txt'})\n"
            "print('after')\n"
            "print('nested', {'k': [1, 2, 3]})\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        # every model line survives, in order, and no protocol frame leaks out
        self.assertEqual(
            obs.data["stdout"],
            "before\nafter\nnested {'k': [1, 2, 3]}\n",
        )
        self.assertNotIn("\x01sdk", obs.data["stdout"])
        self.assertEqual(obs.data["tool_callbacks"][0]["tool"], "read_file")

    def test_output_interleaved_with_many_callbacks_stays_ordered(self):
        runtime = self._runtime()
        code = (
            "for index in range(3):\n"
            "    tools.call('read_file', {'path': 'seed.txt'})\n"
            "    print('tick', index)\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "tick 0\ntick 1\ntick 2\n")
        self.assertEqual(len(obs.data["tool_callbacks"]), 3)

    def test_a_model_that_writes_the_sentinel_itself_cannot_forge_a_callback(self):
        # a model that prints something shaped like a frame must not be able to
        # make the parent execute a tool that the child never asked for.
        runtime = self._runtime()
        code = (
            "print(chr(1) + 'sdk ' + chr(123) + chr(34) + 'call' + chr(34) + ': ' + chr(34) + 'read_file' + chr(34) + chr(125))\n"
        )
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        # the forged line is still just model output, and no callback ran
        self.assertEqual(obs.data["tool_callbacks"], [])


class NoUsableStdin(_CallbackCase):
    """Increment 1 promised a child with no interactive stdin; keep it."""

    def test_a_model_read_of_stdin_returns_immediately_and_does_not_hang(self):
        # Before detaching the model from the channel this blocked forever and
        # turned a successful run into a spurious TIMEOUT.
        runtime = self._runtime()
        code = (
            "import sys\n"
            "data = sys.stdin.readline()\n"
            "print('GOT', repr(data))\n"
        )
        obs = runtime.call("run_code", {"code": code, "timeout_s": 20})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "GOT ''\n")

    def test_a_model_read_of_stdin_after_a_callback_still_does_not_block(self):
        # the channel has already carried a response by now: prove the model
        # cannot reach it once the SDK has consumed it.
        runtime = self._runtime()
        code = (
            "tools.call('read_file', {'path': 'seed.txt'})\n"
            "import sys\n"
            "print('GOT', repr(sys.stdin.readline()))\n"
        )
        obs = runtime.call("run_code", {"code": code, "timeout_s": 20})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "GOT ''\n")


class OutcomeClassification(_CallbackCase):
    def test_a_timeout_is_outcome_unknown_and_keeps_its_callback_record(self):
        runtime = self._runtime()
        code = (
            "tools.call('read_file', {'path': 'seed.txt'})\n"
            "while True:\n"
            "    pass\n"
        )
        obs = runtime.call("run_code", {"code": code, "timeout_s": 1})
        self.assertEqual(obs.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(obs.error_class, "TIMEOUT")
        # the callback that DID happen is still accounted for
        self.assertEqual(obs.data["tool_callbacks"][0]["tool"], "read_file")

    def test_a_cancellation_is_outcome_unknown_cancelled(self):
        stop = threading.Event()
        runtime = self._runtime(cancel_predicate=stop.is_set)
        timer = threading.Timer(1.0, stop.set)
        timer.start()
        self.addCleanup(timer.cancel)
        code = "import time\ntime.sleep(30)\n"
        obs = runtime.call("run_code", {"code": code, "timeout_s": 60})
        self.assertEqual(obs.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(obs.error_class, "CANCELLED")


class RepoUntouched(_CallbackCase):
    def test_a_write_from_the_child_lands_in_the_disposable_cwd(self):
        runtime = self._runtime()
        code = (
            "import os\n"
            "open('stray.txt', 'w').write('x')\n"
            "print(os.getcwd())\n"
        )
        before = sorted(p.name for p in self.root.iterdir())
        obs = runtime.call("run_code", {"code": code})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertFalse((self.root / "stray.txt").exists())
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))
        # and the cwd really was a throwaway directory, not the workspace
        self.assertNotEqual(obs.data["stdout"].strip(), str(self.root))


if __name__ == "__main__":
    unittest.main()
