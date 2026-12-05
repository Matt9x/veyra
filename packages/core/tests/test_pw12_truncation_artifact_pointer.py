"""PW-1.2: the artifact readback pointer reaches the model-facing truncation notice.

WP02 (merged 2026-10-30) built the full Runtime->Core paginated readback chain
and WP09.3 gave the truncation notice its recovery-protocol template with an
``artifact_id`` parameter -- but the six PRODUCTION ``_limit_output`` call
sites never pass one, because on the Core side the artifact record is owned by
the Runtime layer that calls into ToolRuntime. The seam this closes: the
runtime layer may inject an ``artifact_pointer_resolver``; when a command's
output is clipped, the resolver is asked (by invocation_id) whether a readable
artifact exists. Yes -> the notice names the artifact and the machine-readable
``output_truncation`` metadata carries its id; no (or no resolver) -> the
notice says ``full text unavailable`` exactly as before, byte for byte.

Fail-closed direction: the resolver returning None, raising, or being absent
all degrade to the frozen notice. A pointer only appears when the resolver
vouches for it.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.tools import ToolRuntime


class ArtifactPointerResolverTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw12-")
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "sample.py").write_bytes(b"alpha = 1\n")

    def tearDown(self):
        self._tmp.cleanup()

    def _runtime(self, resolver=None) -> ToolRuntime:
        return ToolRuntime(
            self.root,
            allow_commands=True,
            artifact_pointer_resolver=resolver,
            max_command_output_bytes=200,
        )

    def _noisy_command_args(self) -> dict:
        # python -c printing far more than the 200-byte command output budget
        return {"argv": ["python", "-c", "print('x' * 5000)"]}

    def test_without_resolver_the_notice_says_full_text_unavailable(self):
        runtime = self._runtime()
        observation = runtime.call("run_command", self._noisy_command_args())
        text = observation.data.get("stdout", "") + observation.data.get("stderr", "")
        self.assertTrue(observation.truncated, "run_command surfaces clipping on the observation flag")
        self.assertIn("full text unavailable", text)
        self.assertIsNone(observation.data["output_truncation"]["artifact_id"])

    def test_resolver_absent_answer_keeps_frozen_notice(self):
        runtime = self._runtime(resolver=lambda invocation_id: None)
        observation = runtime.call("run_command", self._noisy_command_args())
        text = observation.data.get("stdout", "") + observation.data.get("stderr", "")
        self.assertIn("full text unavailable", text)
        self.assertIsNone(observation.data["output_truncation"]["artifact_id"])

    def test_resolver_vouched_artifact_names_the_readback(self):
        seen = []

        def resolver(invocation_id: str) -> str | None:
            seen.append(invocation_id)
            return f"artifact:{invocation_id}"

        runtime = self._runtime(resolver=resolver)
        observation = runtime.call("run_command", self._noisy_command_args())
        invocation_id = observation.invocation_id
        self.assertIn(invocation_id, seen, "the resolver must be asked with the invocation id")
        text = observation.data.get("stdout", "") + observation.data.get("stderr", "")
        self.assertNotIn("full text unavailable", text)
        self.assertIn(f"full output artifact artifact:{invocation_id}", text)
        self.assertIn("request paginated readback (range)", text)
        self.assertEqual(
            observation.data["output_truncation"]["artifact_id"],
            f"artifact:{invocation_id}",
        )

    def test_resolver_exception_degrades_to_the_frozen_notice(self):
        def broken(invocation_id: str) -> str:
            raise RuntimeError("resolver outage")

        runtime = self._runtime(resolver=broken)
        observation = runtime.call("run_command", self._noisy_command_args())
        text = observation.data.get("stdout", "") + observation.data.get("stderr", "")
        self.assertIn("full text unavailable", text)
        self.assertEqual(observation.status.name, "SUCCEEDED")

    def test_untruncated_output_never_asks_the_resolver(self):
        asked = []

        runtime = self._runtime(resolver=lambda i: asked.append(i) or "artifact:x")
        runtime.call("run_command", {"argv": ["python", "-c", "print('small')"]})
        self.assertEqual(asked, [], "no clipping -> no resolver round trip")


if __name__ == "__main__":
    unittest.main()
