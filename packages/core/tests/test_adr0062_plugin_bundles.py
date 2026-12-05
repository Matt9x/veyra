"""ADR-0062 I2 increment 1 -- the plugin bundle installer.

A bundle is a directory with a plugin.json manifest; the installer registers
every entry into ExtensionRuntime in ONE call, all DISABLED, with verified
hashes returned for the operator to enable per entry. Nothing in the
installer enables, trusts, subscribes or executes.

Pinned here:
  - happy path: skills + hooks + mcp all register disabled, hashes returned;
  - path escape (absolute or ..) is refused before anything registers;
  - a manifest with no entries is a manifest error, not a success;
  - a duplicate entry id (colliding with the registry) is refused;
  - enable() with a returned hash works -- the installer is the registration
    half only, and the trust half still answers to ADR-0030.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from veritas.extensions import ExtensionRuntime, TRUST_TRUSTED
from veritas.plugins import PluginBundleError, install_bundle


class _BundleCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _bundle(self, manifest: dict, files: dict[str, str] | None = None) -> Path:
        bundle = self.root / "my-plugin"
        bundle.mkdir()
        (bundle / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        for relative, content in (files or {}).items():
            target = bundle / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return bundle


class FullBundleRegistersDisabled(_BundleCase):
    def test_every_entry_registers_disabled_with_hashes(self):
        registry = ExtensionRuntime()
        bundle = self._bundle(
            {
                "id": "my-plugin",
                "version": "1.0",
                "skills": ["skills/greet.md"],
                "hooks": [{"id": "greet-hook", "file": "hooks/greet.py"}],
                "mcp": [{"id": "greet-mcp", "manifest": {"tools": [{"name": "t", "tool_class": "read", "channel": "read_file"}]}}],
            },
            {
                "skills/greet.md": "# Greet\nSay hi.",
                "hooks/greet.py": "def on_event(view):\n    return None\n",
            },
        )
        result = install_bundle(bundle, registry)
        self.assertEqual(result["plugin"], "my-plugin")
        self.assertEqual([entry["kind"] for entry in result["entries"]], ["skill", "hook", "mcp"])
        for entry in result["entries"]:
            found = registry._entries[entry["id"]]
            self.assertNotEqual(found.trust, TRUST_TRUSTED)
            self.assertEqual(entry["verified_hash"], found.verified_hash)

    def test_enable_with_a_returned_hash_reaches_trusted(self):
        registry = ExtensionRuntime()
        bundle = self._bundle(
            {"id": "p", "version": "1", "skills": ["a.md"]},
            {"a.md": "content"},
        )
        result = install_bundle(bundle, registry)
        entry = result["entries"][0]
        trusted = registry.enable(entry["id"], expected_hash=entry["verified_hash"])
        self.assertEqual(trusted.trust, TRUST_TRUSTED)


class Refusals(_BundleCase):
    def test_a_path_escaping_the_bundle_is_refused(self):
        registry = ExtensionRuntime()
        bundle = self._bundle(
            {"id": "p", "skills": ["../outside.md"]},
            {"outside.md": "content"},
        )
        with self.assertRaises(PluginBundleError) as caught:
            install_bundle(bundle, registry)
        self.assertIn("escapes", str(caught.exception))

    def test_an_absolute_path_is_refused(self):
        registry = ExtensionRuntime()
        bundle = self._bundle(
            {"id": "p", "skills": [str(self.root / "abs.md")]},
            {},
        )
        with self.assertRaises(PluginBundleError):
            install_bundle(bundle, registry)

    def test_an_empty_bundle_is_a_manifest_error_not_a_success(self):
        registry = ExtensionRuntime()
        bundle = self._bundle({"id": "p", "version": "1"})
        with self.assertRaises(PluginBundleError) as caught:
            install_bundle(bundle, registry)
        self.assertIn("empty plugin", str(caught.exception))

    def test_a_duplicate_entry_id_is_refused(self):
        registry = ExtensionRuntime()
        bundle = self._bundle(
            {"id": "p", "skills": ["a.md"], "hooks": [{"id": "a", "file": "b.py"}]},
            {"a.md": "content", "b.py": "x = 1\n"},
        )
        with self.assertRaises(PluginBundleError):
            install_bundle(bundle, registry)

    def test_a_missing_bundle_directory_is_refused(self):
        registry = ExtensionRuntime()
        with self.assertRaises(PluginBundleError):
            install_bundle(self.root / "nope", registry)


if __name__ == "__main__":
    unittest.main()
