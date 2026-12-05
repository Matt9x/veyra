"""D1 locks: the atomic JSON writer used by the config surfaces.

Only the four surfaces that were genuinely plain writes use it
(providers.json, tui.json, workspaces.json, credentials.json). task.json and
last-result.json were already temp+replace and are deliberately untouched.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from veritas.persistence import write_json_atomic


class AtomicWriteTests(unittest.TestCase):
    def test_it_round_trips_and_leaves_no_temp_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "providers.json"
            write_json_atomic(target, {"providers": [{"id": "x"}]})
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"providers": [{"id": "x"}]})
            leftovers = [p.name for p in Path(directory).iterdir() if p.name != "providers.json"]
            self.assertEqual(leftovers, [], "no .tmp file may survive a successful write")

    def test_a_failure_before_the_replace_leaves_the_previous_file_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "tui.json"
            write_json_atomic(target, {"last_model": "keep-me"})
            with mock.patch("os.replace", side_effect=OSError("simulated crash")):
                with self.assertRaises(OSError):
                    write_json_atomic(target, {"last_model": "never-lands"})
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"last_model": "keep-me"})
            leftovers = [p.name for p in Path(directory).iterdir() if p.name != "tui.json"]
            self.assertEqual(leftovers, [], "a failed write must clean up its temp file")

    def test_it_creates_the_parent_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "nested" / "deep" / "providers.json"
            write_json_atomic(target, {"ok": True})
            self.assertTrue(target.exists())

    def test_a_partial_write_is_never_observable(self):
        """The file is either the old bytes or the new bytes, never a prefix."""
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "workspaces.json"
            write_json_atomic(target, [{"name": "old"}])
            observed: list[object] = []
            real_replace = os.replace

            def spy(src, dst):
                # at the instant before the replace, the destination still holds
                # the previous complete document
                observed.append(json.loads(Path(dst).read_text(encoding="utf-8")))
                return real_replace(src, dst)

            with mock.patch("os.replace", side_effect=spy):
                write_json_atomic(target, [{"name": "new"}])
            self.assertEqual(observed, [[{"name": "old"}]])
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), [{"name": "new"}])


if __name__ == "__main__":
    unittest.main()
