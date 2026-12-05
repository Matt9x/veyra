"""P1-2: the canonical system prompt is a PACKAGED resource.

The launch working directory must not be able to change it, the accepted V0.2
content must be preserved exactly, and a missing resource must fail explicitly
instead of silently degrading to a stub.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from veritas import prerequisites
from veritas.dailydriver import VeritasApp

REPO_ROOT = Path(__file__).resolve().parents[1]

# Frozen from the current canonical file `src/veritas/resources/system-v0.2.md`
# plus its mechanically rendered ToolRuntime apply_patch contract.
#
# PC-04 revision: the tool-call shape used to forbid `rationale` outright while
# `runner.py` advertised "retry this read with a one-line rationale starting
# 'BLOCKING_UNKNOWN:'" as the read-only gate's escape hatch -- a contradiction
# that made the advertised hatch unrepresentable. The accepted text now states
# that `rationale` is optional, normally omitted, and reserved for that one
# declaration. Re-frozen here on purpose; the change is not silent.
ACCEPTED_V0_2_TEXT_SHA256 = "6e42b18a2278c62e67e77cf337e3e98e3e85deac459006a3a078b0910b1f0ec0"
ACCEPTED_V0_2_TEXT_LENGTH = 6388
V0_2_MARKER = "# Veritas Agent System Prompt V0.2"

# The old silent fallback. It must be unreachable in normal product operation.
LEGACY_37_CHAR_STUB = "Return one JSON ActorDecision object."


def _prompt_fingerprint_from(cwd: Path) -> tuple[int, str]:
    """Resolve the product's system prompt from a fresh interpreter in `cwd`."""
    code = (
        "import hashlib;"
        "from veritas.dailydriver import VeritasApp;"
        "t = VeritasApp._system_prompt();"
        "print(len(t), hashlib.sha256(t.encode('utf-8')).hexdigest())"
    )
    environment = dict(os.environ)
    # make the probe independent of how the suite itself was launched
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "src"), environment.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(cwd),
        env=environment,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if completed.returncode != 0:
        raise AssertionError(f"system prompt probe failed in {cwd}: {completed.stderr}")
    length, digest = completed.stdout.split()
    return int(length), digest


class SystemPromptResourceTests(unittest.TestCase):
    def test_the_default_prompt_names_the_d3_actor_shape_without_contradiction(self):
        text = prerequisites.system_prompt_text()
        self.assertIn("Four shapes only", text)
        self.assertNotIn("Three shapes only", text)
        self.assertIn('"kind":"propose_criterion"', text)

    def test_repo_root_cwd_and_arbitrary_cwd_resolve_the_same_prompt(self):
        with tempfile.TemporaryDirectory(prefix="veritas-cwd-probe-") as directory:
            from_repo_root = _prompt_fingerprint_from(REPO_ROOT)
            from_unrelated_cwd = _prompt_fingerprint_from(Path(directory))
        self.assertEqual(from_repo_root, from_unrelated_cwd)
        self.assertEqual(from_unrelated_cwd[0], ACCEPTED_V0_2_TEXT_LENGTH)

    def test_the_accepted_v0_2_prompt_is_unchanged(self):
        text = prerequisites.system_prompt_text()
        self.assertEqual(len(text), ACCEPTED_V0_2_TEXT_LENGTH)
        self.assertEqual(hashlib.sha256(text.encode("utf-8")).hexdigest(), ACCEPTED_V0_2_TEXT_SHA256)
        self.assertTrue(text.startswith(V0_2_MARKER))
        # the silent 37-character stub is gone from the product path
        self.assertNotEqual(text, LEGACY_37_CHAR_STUB)
        self.assertGreater(len(text), len(LEGACY_37_CHAR_STUB))
        self.assertEqual(VeritasApp._system_prompt(), text)

    def test_a_missing_packaged_resource_fails_explicitly(self):
        # C-PREP-1: the locator is declared once, in packaged_resources, so that is what a test
        # redirects when it needs a prompt that cannot be read. Patching the authority still drives
        # this surface's refusal, which is the point -- prerequisites reaches it, not a copy.
        with mock.patch.object(
            prerequisites.packaged_resources, "SYSTEM_PROMPT_RESOURCE", ("resources", "no-such-prompt.md")
        ):
            with self.assertRaises(prerequisites.PromptResourceMissing):
                prerequisites.system_prompt_text()
            with self.assertRaises(prerequisites.PromptResourceMissing):
                VeritasApp._system_prompt()


if __name__ == "__main__":
    unittest.main()
