"""D4a — Core package map: an approved package skill is admitted by identity + digest.

Positive: a package-only skill name resolves from the trusted `package_skills` map (the exact
entry the Runtime extension loader publishes: extension_id, absolute `package_root`, absolute
body `path`, reviewed `sha256:` digest), the body is read under the declared root, and the
admitted fact carries the declared digest. The official entry (`authorize_action`) admits that
read too, so the Runtime's skill adapter can consume exactly the bytes Core admitted.

Negatives (all refuse with exact codes, before any body is consumed):
* source drift  — the bytes no longer hash to the declared digest (`SKILL_PACKAGE_DIGEST_MISMATCH`);
* disabled      — the name is not in the map (`SKILL_NAME_UNAVAILABLE`, the default fail-closed);
* same-name conflict — a workspace skill of the name is also in scope
  (`SKILL_PACKAGE_WORKSPACE_SHADOWED`);
* unauthorised read — the declared body path escapes the package root (`SKILL_PACKAGE_REFUSED`).

Default-empty map keeps every pre-D4a admission byte-identical, and the map never touches the
wire schema (HostConfig is peer-init config, not an envelope operation).
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.contracts import Criterion, TaskSpec
from veritas.resource_admission import CoreResourceAdmission, ScopeRefused


def _spec(root: Path, allowed):
    return TaskSpec(
        task_id="d4a",
        repo_root=str(root),
        request="read an approved package skill",
        allowed_paths=list(allowed),
        must_not_modify=[],
        success_conditions=[Criterion(
            criterion_id="C1", description="ok", evidence_method="human_review",
            evidence_paths=["src/app.py"])],
    )


class _PackageFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.root = base / "workspace"
        self.root.mkdir()
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
        self.package = base / "pkg"
        (self.package / "alpha").mkdir(parents=True)
        self.body_path = self.package / "alpha" / "SKILL.md"
        self.body_path.write_text("# Alpha\n\npackage skill body\n", encoding="utf-8")
        # The admitted digest is over the file's actual bytes (as `_file_fact` reads them);
        # on Windows `write_text` translates newlines, so hash the written file, not the string.
        self.digest = hashlib.sha256(self.body_path.read_bytes()).hexdigest()
        self.spec = _spec(self.root, (".agents/skills", ".claude/skills", "skills", "src"))

    def binding(self, **overrides):
        return {"extension_id": "ext-1", "package_root": str(self.package),
                "path": str(self.body_path), "digest": "sha256:" + self.digest,
                **overrides}

    def _admission(self, **overrides):
        return CoreResourceAdmission(self.spec, package_skills={"alpha": self.binding(**overrides)})

    def _derive(self, admission, name="alpha"):
        return admission.derive("skill", {"name": name}, dict(effect_class="PURE_READ"))


class D4aPackageSkillMap(_PackageFixture):
    def test_package_only_skill_is_admitted_with_its_declared_digest(self):
        result = self._derive(self._admission())
        facts = result["resources"]
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["path"], "package:ext-1:alpha/SKILL.md")
        self.assertEqual(facts[0]["sha256"], self.digest)
        self.assertEqual(facts[0]["mode"], "read")
        self.assertEqual(result["requires_exact_approval"], False)
        self.assertIsNone(result["process_plan"])

    def test_digest_drift_is_refused(self):
        admission = self._admission()
        self.body_path.write_text("# Alpha\n\npackage skill body\ntampered\n", encoding="utf-8")
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(admission)
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_DIGEST_MISMATCH")

    def test_disabled_or_unknown_package_is_unavailable(self):
        admission = CoreResourceAdmission(self.spec)  # default empty map = pre-D4a behaviour
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(admission)
        self.assertEqual(caught.exception.code, "SKILL_NAME_UNAVAILABLE")

    def test_same_name_workspace_conflict_is_refused(self):
        shadow = self.root / "skills" / "alpha"
        shadow.mkdir(parents=True)
        (shadow / "SKILL.md").write_text("# Alpha\n\nworkspace body\n", encoding="utf-8")
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(self._admission())
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_WORKSPACE_SHADOWED")

    def test_a_shadow_outside_the_task_scope_still_refuses(self):
        # The adapter's workspace probe is scope-blind; Core mirrors that rule so both layers
        # refuse the same names (an in-workspace copy is a conflict even if not admitted).
        shadow = self.root / "skills" / "alpha"
        shadow.mkdir(parents=True)
        (shadow / "SKILL.md").write_text("# Alpha" + chr(10), encoding="utf-8")
        admission = CoreResourceAdmission(_spec(self.root, ("src",)),
                                          package_skills={"alpha": self.binding()})
        with self.assertRaises(ScopeRefused) as caught:
            admission.derive("skill", {"name": "alpha"}, dict(effect_class="PURE_READ"))
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_WORKSPACE_SHADOWED")

    def test_body_path_escaping_package_root_is_refused(self):
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (outside / "SKILL.md").write_text("# outside\n", encoding="utf-8")
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(self._admission(path=str(outside / "SKILL.md")))
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_REFUSED")

    def test_relative_body_path_is_refused(self):
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(self._admission(path="alpha/SKILL.md"))
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_REFUSED")

    def test_non_absolute_package_root_is_refused(self):
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(self._admission(package_root="pkg"))
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_REFUSED")

    def test_declared_digest_must_be_a_sha256_hex(self):
        with self.assertRaises(ScopeRefused) as caught:
            self._derive(self._admission(digest="not-a-digest"))
        self.assertEqual(caught.exception.code, "SKILL_PACKAGE_REFUSED")

    def test_workspace_only_skill_still_admits_like_before(self):
        # Regression: with no package binding, a workspace skill admits exactly as pre-D4a.
        skill = self.root / "skills" / "beta"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("# Beta\n", encoding="utf-8")
        result = self._derive(CoreResourceAdmission(self.spec), name="beta")
        self.assertEqual(result["resources"][0]["path"], "skills/beta/SKILL.md")


class D4aHostConfigBinding(_PackageFixture):
    def _host_config(self, **overrides):
        from veritas.authority import TaskAuthority
        from veritas.owner_migration import workspace_identity
        from veritas.zr_abi_v05 import HostConfig
        authority = TaskAuthority(task_id="t", authority_revision=1, spec=self.spec,
                                  admission_id="d4a-adm", intent_digest="d4a-intent")
        payload = dict(
            task_id="t", workspace_id=workspace_identity(self.root)["workspace_id"],
            authority=authority.model_dump(mode="json"),
            budget=dict(requests=10, tool_calls=10, tokens=100, output_bytes=100, wall_seconds=100),
            capabilities=["read"], holder="runtime", lease_expires_at="2999-01-01T00:00:00Z",
            entry_qualification="offline_disposable_v05",
            package_skills={"alpha": self.binding(**overrides)})
        return HostConfig.model_validate(payload)

    def test_host_config_carries_the_approved_binding_and_accepts_an_absent_map(self):
        bound = self._host_config()
        self.assertEqual(bound.package_skills["alpha"].digest, "sha256:" + self.digest)
        self.assertEqual(bound.package_skills["alpha"].extension_id, "ext-1")
        self.assertEqual(bound.model_dump()["package_skills"], {"alpha": self.binding()})
        from veritas.zr_abi_v05 import HostConfig
        payload = bound.model_dump()
        payload.pop("package_skills")
        self.assertEqual(HostConfig.model_validate(payload).package_skills, {})

    def test_host_config_refuses_a_malformed_digest(self):
        from pydantic import ValidationError
        with self.assertRaises(ValidationError):
            self._host_config(digest="sha256:nothex")

    def test_host_config_field_does_not_move_the_wire_schema(self):
        from veritas.zr_abi_v05 import SCHEMA_DIGEST, MODELS, RESPONSES
        # The pinned digest from test_gap_g01_repair_diagnostics: peer-init config is not wire.
        self.assertEqual(SCHEMA_DIGEST, "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756")
        self.assertNotIn("HostConfig", MODELS)
        self.assertNotIn("HostConfig", RESPONSES)


class D4aOfficialEntry(_PackageFixture):
    """The official ABI entry admits/refuses the package read with the exact codes."""

    def setUp(self):
        super().setUp()
        from veritas.authority import TaskAuthority
        from veritas.owner_migration import workspace_identity
        from veritas.zr_abi_v05 import PeerV05
        self.spec = _spec(self.root, (".", "src")).model_copy(update={"task_id": "t"})
        authority = TaskAuthority(task_id="t", authority_revision=1, spec=self.spec,
                                  admission_id="d4a-entry-adm", intent_digest="d4a-entry-intent")
        host = dict(
            task_id="t", workspace_id=workspace_identity(self.root)["workspace_id"],
            authority=authority.model_dump(mode="json"),
            budget=dict(requests=10, tool_calls=10, tokens=100, output_bytes=100, wall_seconds=100),
            capabilities=["read"], holder="runtime", lease_expires_at="2999-01-01T00:00:00Z",
            entry_qualification="offline_disposable_v05",
            workspace_registry_path=str(self.root.parent / "registry.sqlite3"),
            package_skills={"alpha": self.binding()})
        self.peer = PeerV05(meta_root=self.root.parent / "core", host_config=host)
        self.addCleanup(self.peer.close)
        self.run_id = self.peer.dispatch(
            "open_run", dict(task_id="t", idempotency_key="r", holder="runtime", owner_epoch=1),
            1)["run_id"]
        self.epoch = self.peer.owner["epoch"]
        self._counter = 0

    def bound(self, **kw):
        return dict(run_id=self.run_id, holder="runtime", owner_epoch=self.epoch, **kw)

    def authorize(self, action="skill", actual_args=None, name="alpha"):
        actual_args = {"name": name} if actual_args is None else actual_args
        digest = hashlib.sha256(json.dumps(
            actual_args, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()).hexdigest()[:32]
        from veritas.settlement_seam import expected_binding_digest
        reservation = self.peer.dispatch("reserve_budget", self.bound(
            idempotency_key="tool-%d" % self._counter, action_class="tool_call",
            bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=10, wall_seconds=10),
            expires_at="2999-01-01T00:00:00Z"), 1)
        self._counter += 1
        return self.peer.dispatch("authorize_action", self.bound(
            reservation_id=reservation["reservation_id"],
            invocation_id="inv-%d" % self._counter, action=action,
            args_digest=digest, binding_digest=expected_binding_digest(action, digest),
            effect_class="PURE_READ", actual_args=actual_args), 1)

    def test_official_entry_allows_the_approved_package_read(self):
        result = self.authorize()
        self.assertEqual(result["outcome"].upper(), "ALLOW")

    def test_official_entry_denies_drift_with_the_exact_code(self):
        self.body_path.write_text("# Alpha\n\ndrifted\n", encoding="utf-8")
        result = self.authorize()
        self.assertEqual(result["outcome"].upper(), "DENIED")
        self.assertEqual(result["scope_refusal"]["code"], "SKILL_PACKAGE_DIGEST_MISMATCH")

    def test_official_entry_denies_workspace_shadow_with_the_exact_code(self):
        shadow = self.root / "skills" / "alpha"
        shadow.mkdir(parents=True)
        (shadow / "SKILL.md").write_text("# Alpha\n\nworkspace body\n", encoding="utf-8")
        result = self.authorize()
        self.assertEqual(result["outcome"].upper(), "DENIED")
        self.assertEqual(result["scope_refusal"]["code"], "SKILL_PACKAGE_WORKSPACE_SHADOWED")

    def test_official_entry_denies_an_unapproved_name(self):
        result = self.authorize(name="beta")
        self.assertEqual(result["outcome"].upper(), "DENIED")
        self.assertEqual(result["scope_refusal"]["code"], "SKILL_NAME_UNAVAILABLE")

    def test_official_entry_denies_unsupported_arguments(self):
        result = self.authorize(actual_args={"name": "alpha", "path": "x"})
        self.assertEqual(result["outcome"].upper(), "DENIED")
        self.assertEqual(result["scope_refusal"]["code"], "SKILL_ARGUMENTS_UNSUPPORTED")


if __name__ == "__main__":
    unittest.main()
