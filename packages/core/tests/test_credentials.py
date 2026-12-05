"""Credential sourcing is a permission decision, and these tests freeze the policy.

Measured background: `DEEPSEEK_API_KEY` was configured in the Windows user
environment and verified present there, yet the harness could not see it -- Git Bash
and other non-interactive shells do not inherit user-scope variables, so real-model
runs failed at authentication while the user's configuration was correct.

The first fix made the bridge automatic. That was wrong for a different reason than
it was useful: reading from a store the user did not point at is a **permission**
decision, so it must be approved. The order is now

    explicit process env  >  explicitly approved Windows user-env bridge  >  unavailable

and these tests pin every clause of it, plus the properties that make the capability
safe to hold: read-only, allowlisted, non-enumerating, and incapable of returning a
value.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _entry in (str(_ROOT / "src"), str(_ROOT / "scripts")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from veritas.credentials import (  # noqa: E402
    DISABLE_FLAG,
    SOURCE_APPROVED_BRIDGE,
    SOURCE_PROCESS_ENV,
    SOURCE_UNAVAILABLE,
    approval_granted,
    approval_hint,
    bridge_user_scope,
    describe_bridged,
    grant_approval,
    is_secret_name,
    resolve_source,
    revoke_approval,
)


class PrecedenceTests(unittest.TestCase):
    """explicit process env > approved bridge > unavailable"""

    def test_process_environment_wins_and_needs_no_approval(self):
        environ = {"DEEPSEEK_API_KEY": "explicitly-set"}
        source, missing = resolve_source(("DEEPSEEK_API_KEY",), environ=environ, platform="win32")
        self.assertEqual(source, SOURCE_PROCESS_ENV)
        self.assertEqual(missing, [])

    def test_unapproved_bridge_reports_unavailable(self):
        environ: dict = {}
        source, missing = resolve_source(("DEEPSEEK_API_KEY",), environ=environ, platform="win32", config={})
        self.assertEqual(source, SOURCE_UNAVAILABLE)
        self.assertEqual(missing, ["DEEPSEEK_API_KEY"])

    def test_approved_bridge_is_selected_without_reading_anything(self):
        environ: dict = {}
        config = {"credentials": {"windows_user_env_bridge": True}}
        source, missing = resolve_source(("DEEPSEEK_API_KEY",), environ=environ, platform="win32", config=config)
        self.assertEqual(source, SOURCE_APPROVED_BRIDGE)
        self.assertEqual(missing, ["DEEPSEEK_API_KEY"])
        self.assertNotIn("DEEPSEEK_API_KEY", environ, "resolution must not itself read the store")

    def test_no_bridge_off_windows_even_if_approved(self):
        config = {"credentials": {"windows_user_env_bridge": True}}
        source, _ = resolve_source(("DEEPSEEK_API_KEY",), environ={}, platform="linux", config=config)
        self.assertEqual(source, SOURCE_UNAVAILABLE)

    def test_opt_out_beats_approval(self):
        config = {"credentials": {"windows_user_env_bridge": True}}
        environ = {DISABLE_FLAG: "1"}
        source, _ = resolve_source(("DEEPSEEK_API_KEY",), environ=environ, platform="win32", config=config)
        self.assertEqual(source, SOURCE_UNAVAILABLE)


class BridgeGateTests(unittest.TestCase):
    def test_bridge_does_nothing_without_approval(self):
        environ: dict = {}
        self.assertEqual(bridge_user_scope(("DEEPSEEK_API_KEY",), approved=False, environ=environ, platform="win32"), [])
        self.assertEqual(environ, {})

    def test_explicitly_exported_value_is_never_replaced(self):
        environ = {"DEEPSEEK_API_KEY": "explicitly-set"}
        bridge_user_scope(("DEEPSEEK_API_KEY",), approved=True, environ=environ, platform="win32")
        self.assertEqual(environ["DEEPSEEK_API_KEY"], "explicitly-set")

    def test_not_enumerating_only_the_allowlist_is_consulted(self):
        environ: dict = {}
        bridged = bridge_user_scope(
            ("VERITAS_DEFINITELY_NOT_A_REAL_VARIABLE",), approved=True, environ=environ, platform="win32"
        )
        self.assertEqual(bridged, [])


class ApprovalStoreTests(unittest.TestCase):
    def test_approval_round_trips_through_a_non_secret_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config_file = Path(directory) / "config.json"
            self.assertFalse(approval_granted(path=config_file))
            written = grant_approval(path=config_file)
            self.assertEqual(written, config_file)
            self.assertTrue(approval_granted(path=config_file))
            body = json.loads(config_file.read_text(encoding="utf-8"))
            self.assertIs(body["credentials"]["windows_user_env_bridge"], True)
            # nothing secret-shaped may be persisted
            self.assertNotIn("key", json.dumps(body).lower().replace("windows_user_env_bridge", ""))

    def test_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            config_file = Path(directory) / "config.json"
            grant_approval(path=config_file)
            revoke_approval(path=config_file)
            self.assertFalse(approval_granted(path=config_file))

    def test_missing_or_corrupt_config_is_not_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            config_file = Path(directory) / "config.json"
            self.assertFalse(approval_granted(path=config_file))
            config_file.write_text("{not json", encoding="utf-8")
            self.assertFalse(approval_granted(path=config_file))


class DisclosureTests(unittest.TestCase):
    def test_secret_classification(self):
        self.assertTrue(is_secret_name("DEEPSEEK_API_KEY"))
        self.assertTrue(is_secret_name("OPENAI_TOKEN"))
        self.assertFalse(is_secret_name("DEEPSEEK_MODEL"))
        self.assertFalse(is_secret_name("DEEPSEEK_BASE_URL"))

    def test_description_names_variables_without_values(self):
        text = describe_bridged(["DEEPSEEK_API_KEY", "DEEPSEEK_MODEL"])
        self.assertIn("1 credential(s)", text)
        self.assertIn("1 setting(s)", text)

    def test_unavailable_hint_is_actionable_and_value_free(self):
        text = approval_hint(["DEEPSEEK_API_KEY"])
        self.assertIn("DEEPSEEK_API_KEY", text)
        self.assertIn("--approve-user-env-credentials", text)

    def test_only_a_private_function_touches_the_environment_store(self):
        """The narrow capability must not leak into the public surface.

        Checkable form of "no public callable can hand back a secret": exactly one
        function is allowed to consult the Windows environment store, and it is
        private. If someone adds a public API that reads values, this fails.
        """
        import ast
        import inspect

        import veritas.credentials as module

        source = inspect.getsource(module)
        tree = ast.parse(source)
        holders: list[str] = []

        def walk(node, scope: str) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    walk(child, child.name)
                elif isinstance(child, ast.Attribute) and child.attr in {"QueryValueEx", "EnumValue"}:
                    holders.append(scope)
                else:
                    walk(child, scope)

        walk(tree, "<module>")
        self.assertEqual(sorted(set(holders)), ["_read_user_scope"])

    def test_public_api_surface_is_explicitly_enumerated(self):
        """New public callables must be a deliberate decision, not an accident."""
        import veritas.credentials as module

        public = {
            name
            for name in dir(module)
            if not name.startswith("_")
            and callable(getattr(module, name))
            and getattr(getattr(module, name), "__module__", None) == module.__name__
        }
        expected = {
            "approval_granted",
            "approval_hint",
            "bridge_user_scope",
            "describe_bridged",
            "grant_approval",
            "is_secret_name",
            "load_config",
            "resolve_source",
            "revoke_approval",
            "config_path",
        }
        self.assertEqual(public, expected)


if __name__ == "__main__":
    unittest.main()
