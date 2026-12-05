"""D4a -- the approved package binding is served on the Runtime side, and only that body.

Three layers, each pinned where it lives:

* adapter + REAL Broker over a Core DOUBLE -- the approved binding's digest is re-checked over
  exactly the served bytes; digest drift and a body escaping its package root refuse with their
  exact codes before any byte enters the observation.
* session binding (unit) -- `_approved_package_skills()` returns the host.json map verbatim (the
  map Core reads) and `{}` when the file carries none, so the adapter cannot describe a
  different body than Core admitted.
* official entry (ONE real Core subprocess) -- the model's `skill` call for a package-only name
  is admitted by the real Core from host.json's map and the package body lands in the durable
  log. No network, no real model, no real profile; the transport is scripted.

Wiring is pinned structurally where a behavioural reproduction would need the whole desktop
backend: the two skill-adapter population sites call `_approved_package_skills()` (never the
loader's live answer), and the backend writes the map into `record["host"]` before host.json.
"""

from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import sys
import tempfile
import types
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))


def _tree() -> pathlib.Path:
    return pathlib.Path(tempfile.mkdtemp())


def _cleanup(root) -> None:
    import shutil
    shutil.rmtree(root, ignore_errors=True)


def _broker(root, package_skills):
    from fakecore import FakeCore
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.workspace_tool_family import workspace_registry

    registry, catalogue = workspace_registry(root)
    catalogue["skill"].package_skills = dict(package_skills)
    core = FakeCore.accepting_after(set(), permit_every_binding=True)
    return Broker(registry=registry, authorizer=ActionAuthorizer(core=core),
                  adapter=catalogue["read_file"], adapters=catalogue)


def _dispatch(broker, name, attempt):
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.tool_args import ToolCallArgs, args_digest_of

    args = {"name": name}
    return broker.dispatch(
        proposal=ActionProposal(tool_id="skill", args_digest=args_digest_of(args),
                                rationale="D4a package binding", call=ToolCallArgs(args=dict(args))),
        attempt_id=attempt, invocation_id=attempt + "-inv", authority_epoch=0,
        log=ExecutionLog(run_id=attempt, start_wall_time=0.0), wall_time=0.0,
    )


def _package_family(package_root, name="pkg.only", body="PACKAGE_BODY_MARKER", body_override=None):
    from test_upg5_extension_packages import package
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily

    markdown = "---\nname: %s\ndescription: package copy\n---\n%s\n" % (name, body)
    spec, _digest = package(package_root, resource_path="skills/%s/SKILL.md" % name,
                            resource_kind="skill_markdown", script_text=markdown,
                            resource_id=name, manifest_overrides={"kind": "SKILL"})
    family = ExtensionToolFamily.from_host_config(
        package_root, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={})
    return family


class TestTheAdapterServesOnlyTheAdmittedPackageBody(unittest.TestCase):
    def test_the_approved_binding_is_served_with_its_package_receipt(self):
        from zonghe_runtime.runtime.action import OutcomeVerdict
        root = _tree()
        self.addCleanup(_cleanup, root)
        package_root = _tree()
        self.addCleanup(_cleanup, package_root)
        family = _package_family(package_root)
        self.addCleanup(family.release)
        outcome = _dispatch(_broker(root, family.enabled_skill_paths()), "pkg.only", "d4a-served")
        assert not outcome.refused_before_start, outcome.refusal_reason
        assert outcome.observation is not None
        assert outcome.observation.verdict is OutcomeVerdict.SUCCEEDED, outcome.observation.payload
        assert "PACKAGE_BODY_MARKER" in outcome.observation.payload
        assert outcome.observation.effect_receipt.startswith("skill-package:reviewed-hook:pkg.only:")
        assert outcome.observation.effect_receipt.endswith("B")

    def test_digest_drift_refuses_with_the_exact_code_and_no_body(self):
        from zonghe_runtime.runtime.action import OutcomeVerdict
        root = _tree()
        self.addCleanup(_cleanup, root)
        package_root = _tree()
        self.addCleanup(_cleanup, package_root)
        family = _package_family(package_root)
        self.addCleanup(family.release)
        packaged = family.enabled_skill_paths()
        body_path = pathlib.Path(packaged["pkg.only"]["path"])
        body_path.write_text("# drifted\nDRIFTED_MARKER\n", encoding="utf-8")
        outcome = _dispatch(_broker(root, packaged), "pkg.only", "d4a-drift")
        assert outcome.observation is not None
        assert outcome.observation.verdict is OutcomeVerdict.FAILED, outcome.observation.payload
        assert "SKILL_PACKAGE_DIGEST_MISMATCH" in outcome.observation.payload
        assert "DRIFTED_MARKER" not in outcome.observation.payload
        assert "PACKAGE_BODY_MARKER" not in outcome.observation.payload

    def test_a_body_escaping_its_package_root_refuses(self):
        from zonghe_runtime.runtime.action import OutcomeVerdict
        root = _tree()
        self.addCleanup(_cleanup, root)
        package_root = _tree()
        self.addCleanup(_cleanup, package_root)
        outside = _tree()
        self.addCleanup(_cleanup, outside)
        body = outside / "SKILL.md"
        body.write_text("---\nname: pkg.only\n---\nOUTSIDE_MARKER\n", encoding="utf-8")
        packaged = {"pkg.only": {"extension_id": "reviewed-hook", "package_root": str(package_root),
                                 "path": str(body),
                                 "digest": "sha256:" + hashlib.sha256(body.read_bytes()).hexdigest()}}
        outcome = _dispatch(_broker(root, packaged), "pkg.only", "d4a-escape")
        assert outcome.observation is not None
        assert outcome.observation.verdict is OutcomeVerdict.FAILED, outcome.observation.payload
        assert "SKILL_PACKAGE_REFUSED" in outcome.observation.payload
        assert "OUTSIDE_MARKER" not in outcome.observation.payload

    def test_a_malformed_digest_refuses_without_reading(self):
        root = _tree()
        self.addCleanup(_cleanup, root)
        package_root = _tree()
        self.addCleanup(_cleanup, package_root)
        family = _package_family(package_root)
        self.addCleanup(family.release)
        packaged = family.enabled_skill_paths()
        packaged["pkg.only"]["digest"] = "sha256:nothex"
        outcome = _dispatch(_broker(root, packaged), "pkg.only", "d4a-baddigest")
        assert outcome.observation is not None
        assert "SKILL_PACKAGE_REFUSED" in outcome.observation.payload
        assert "PACKAGE_BODY_MARKER" not in outcome.observation.payload


class TestTheSessionConsumesTheHostExactMap(unittest.TestCase):
    def _session_method(self, host_path, live=None):
        from zonghe_runtime.runtime.session import RuntimeSession
        live = {} if live is None else live
        stub = types.SimpleNamespace(
            native_host_config=(None if host_path is None else str(host_path)),
            extension_tools=types.SimpleNamespace(enabled_skill_paths=lambda: dict(live)))
        return RuntimeSession._approved_package_skills(stub)

    def test_the_approved_map_is_returned_when_the_live_surface_agrees(self):
        root = _tree()
        self.addCleanup(_cleanup, root)
        host = root / "host.json"
        entry = {"extension_id": "reviewed-hook", "package_root": str(root),
                 "path": str(root / "SKILL.md"), "digest": "sha256:" + "0" * 64}
        host.write_text(json.dumps({"package_skills": {"alpha": entry}}), encoding="utf-8")
        self.assertEqual(self._session_method(host, live={"alpha": entry}), {"alpha": entry})

    def test_the_live_surface_still_gates_the_bindings(self):
        # Core's per-run map cannot change, so disable/swap must be enforced here: only the
        # intersection of host.json and the live loader answer is served.
        root = _tree()
        self.addCleanup(_cleanup, root)
        host = root / "host.json"
        entry = {"extension_id": "reviewed-hook", "package_root": str(root),
                 "path": str(root / "SKILL.md"), "digest": "sha256:" + "0" * 64}
        host.write_text(json.dumps({"package_skills": {"alpha": entry}}), encoding="utf-8")
        self.assertEqual(self._session_method(host, live={}), {})
        changed = dict(entry, digest="sha256:" + "1" * 64)
        self.assertEqual(self._session_method(host, live={"alpha": changed}), {})

    def test_a_host_without_the_field_yields_an_empty_map(self):
        root = _tree()
        self.addCleanup(_cleanup, root)
        host = root / "host.json"
        host.write_text(json.dumps({"task_id": "t"}), encoding="utf-8")
        self.assertEqual(self._session_method(host, live={"alpha": {}}), {})

    def test_a_missing_or_malformed_host_file_yields_an_empty_map(self):
        root = _tree()
        self.addCleanup(_cleanup, root)
        self.assertEqual(self._session_method(root / "absent.json"), {})
        broken = root / "host.json"
        broken.write_text("{not json", encoding="utf-8")
        self.assertEqual(self._session_method(broken), {})
        self.assertEqual(self._session_method(None, live={"alpha": {}}), {})

    def test_both_adapter_population_sites_use_the_host_map(self):
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py").read_text(
            encoding="utf-8")
        tree = ast.parse(source)
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute)
                 and node.func.attr == "_approved_package_skills"]
        self.assertGreaterEqual(len(calls), 2,
                                "both skill-adapter population sites must read the host map")
        live_loader = [node for node in ast.walk(tree)
                       if isinstance(node, ast.Call)
                       and isinstance(node.func, ast.Attribute)
                       and node.func.attr == "enabled_skill_paths"
                       and isinstance(node.func.value, ast.Attribute)
                       and node.func.value.attr in ("extension_tools", "family")]
        self.assertEqual(live_loader, [],
                         "the skill adapter must not be populated from the loader's live answer")

    def test_the_host_map_decision_is_behavioural(self):
        from zonghe_runtime.desktop.backend import host_package_skills
        self.assertIsNone(host_package_skills(None, {}),
                          "a run that never had a map must not gain the field")
        self.assertEqual(host_package_skills(None, {"package_skills": {"a": {}}}), {},
                         "a rebind with no package surface must clear the stale map")
        stub = types.SimpleNamespace(enabled_skill_paths=lambda: {"alpha": {"b": "c"}})
        self.assertEqual(host_package_skills(stub, {}), {"alpha": {"b": "c"}})

    def test_the_backend_writes_the_map_into_the_host_document(self):
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "desktop" / "backend.py").read_text(
            encoding="utf-8")
        tree = ast.parse(source)
        writes = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Subscript)
                          and isinstance(target.value, ast.Subscript)
                          and isinstance(target.value.value, ast.Name)
                          and target.value.value.id == "record"
                          and isinstance(target.value.slice, ast.Constant)
                          and target.value.slice.value == "host"
                          and isinstance(target.slice, ast.Constant)
                          and target.slice.value == "package_skills"
                          for target in node.targets)]
        self.assertEqual(len(writes), 1, "the backend assigns the map exactly once")
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "host_package_skills"]
        self.assertEqual(len(calls), 1, "the assignment consumes the behavioural decision helper")


class TestOfficialEntryServesThePackageSkill(unittest.TestCase):
    """ONE real Core subprocess; the package body crosses host.json -> Core -> adapter."""

    def _session(self, holder):
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
        from test_upg2_native_model_v2 import Transport, reply
        from zonghe_runtime.runtime.native_model import NativeModelAdapter
        from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        from zonghe_runtime.runtime.session import RuntimeSession

        workspace, host, profile = native_files(holder)
        package_root = _tree()
        self.addCleanup(_cleanup, package_root)
        family = _package_family(package_root, name="pkg.only")
        self.addCleanup(family.release)
        document = json.loads(host.read_text(encoding="utf-8"))
        document["tool_effects"]["skill"] = "PURE_READ"
        document["package_skills"] = family.enabled_skill_paths()
        host.write_text(json.dumps(document), encoding="utf-8")
        transport = Transport([
            reply("chat_completions", text="", calls=(("skill", {"name": "pkg.only"}),)),
            reply("chat_completions", text="done"),
        ])
        model = NativeModelAdapter(
            ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                         api_key_env="UNUSED_SYNTHETIC_TEST_KEY",
                         rate_limit=RateLimitProfile(max_retries=0)),
            protocol="chat_completions", transport=transport,
            credential_resolver=lambda _spec: "synthetic-only",
        )
        session = RuntimeSession(
            core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
            meta_root=holder / "meta", run_home=holder / "state",
            native_host_config=host, tool_call_bounds=bounds(),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                                output_bytes=8192, wall_seconds=30),
            model=model, permission_profile=profile, use_workspace_catalogue=True,
            extension_tools=family,
        )
        return session, family

    def test_the_official_entry_serves_an_approved_package_skill(self):
        holder = _tree()
        self.addCleanup(_cleanup, holder)
        session, family = self._session(holder)
        try:
            session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="d4a-package-e2e")
            self.assertEqual(session._approved_package_skills(), family.enabled_skill_paths())
            result = session.execute_loop()
            details = [str(getattr(chained.entry, "detail", "")) for chained in (session._log or ())]
        finally:
            session.close()
        self.assertEqual(result.outcome.value, "RESPONSE_ENDED",
                         (result.outcome.value, result.termination_reason))
        tool_results = [detail for detail in details if "MODEL_V2_TOOL_RESULT" in detail]
        self.assertTrue(any("PACKAGE_BODY_MARKER" in detail for detail in tool_results), tool_results)
        self.assertFalse(any("SKILL_NAME_UNAVAILABLE" in detail for detail in details), details)
        # The package receipt is asserted at the Broker layer above; this test's job is the
        # cross-layer join (host.json map -> real Core admission -> adapter bytes).


if __name__ == "__main__":
    unittest.main()
