"""Core coding-slice admission at the real filesystem boundary."""

import hashlib
from pathlib import Path
from types import SimpleNamespace
import os
import subprocess

import pytest

from veritas.resource_admission import CoreResourceAdmission, ScopeRefused
from veritas.durable_authority import AuthorityRefused, DurableAuthorityStore


@pytest.fixture
def scope(tmp_path):
    for name in ("src/a", "src/b", "src/protected", "src/checks"):
        (tmp_path / name).mkdir(parents=True)
        (tmp_path / name / "module.py").write_text(name, encoding="utf-8")
    spec = SimpleNamespace(repo_root=tmp_path, allowed_paths=["src"],
                           must_not_modify=["src/protected"], success_conditions=[])
    admission = CoreResourceAdmission(spec, private_roots=[tmp_path / "src/private"])
    admission.autonomy = dict(mode="full_auto", allowed_write_paths=["src"],
                              check_input_paths={"check": {"oracle_paths": ["src/checks"]}})
    return admission


def batch(admission, paths):
    return admission.coding_batch([
        {"objective": "First child", "writePaths": paths},
        {"objective": "Second child", "writePaths": ["src/b"]},
    ])


def test_freezes_disjoint_slice_and_content_digest(scope):
    first, second = batch(scope, ["src/a"])
    assert first["paths"] == ["src/a"]
    assert first["tree"]["src/a/module.py"] != second["tree"]["src/b/module.py"]
    assert len(first["base_tree_sha256"]) == 64
    (scope.root / "src/a/module.py").write_text("changed", encoding="utf-8")
    assert batch(scope, ["src/a"])[0]["base_tree_sha256"] != first["base_tree_sha256"]


@pytest.mark.parametrize(("paths", "code"), [
    (["src/b"], "CHILD_SCOPE_OVERLAP"),
    (["src/b/module.py"], "CHILD_SCOPE_OVERLAP"),
    (["src/B/MODULE.PY"], "CHILD_SCOPE_OVERLAP"),
    (["src"], "CHILD_SCOPE_PROTECTED"),
    (["src/protected/module.py"], "CHILD_SCOPE_PROTECTED"),
    (["src/checks/module.py"], "CHILD_SCOPE_PROTECTED"),
    (["src/private/new.py"], "CHILD_SCOPE_PROTECTED"),
    (["src/a/.git/config"], "CHILD_SCOPE_PROTECTED"),
    (["src/a/.env.local"], "CHILD_SCOPE_PROTECTED"),
    (["outside/file"], "CHILD_SCOPE_OUTSIDE_PARENT"),
    (["/src/a"], "CHILD_SCOPE_INVALID"),
    (["C:src/a"], "CHILD_SCOPE_INVALID"),
    (["//server/share/x"], "CHILD_SCOPE_INVALID"),
    (["src/a/../b"], "CHILD_SCOPE_INVALID"),
    (["src/a/file:stream"], "CHILD_SCOPE_INVALID"),
    (["src/a/COM1.txt"], "CHILD_SCOPE_INVALID"),
    (["src/a/trailing."], "CHILD_SCOPE_INVALID"),
    (["src/a/trailing "], "CHILD_SCOPE_INVALID"),
    (["src/a/FILE~1.PY"], "CHILD_SCOPE_INVALID"),
])
def test_refusal_leaves_tree_unchanged(scope, paths, code):
    before = sorted(p.relative_to(scope.root) for p in scope.root.rglob("*"))
    with pytest.raises(ScopeRefused, match=code):
        batch(scope, paths)
    assert sorted(p.relative_to(scope.root) for p in scope.root.rglob("*")) == before


def test_refuses_hardlink_inside_claimed_directory(scope):
    os.link(scope.root / "src/a/module.py", scope.root / "src/a/alias.py")
    with pytest.raises(ScopeRefused, match="CHILD_SCOPE_LINK_REFUSED"):
        batch(scope, ["src/a"])


def test_refuses_directory_link_before_any_write(scope, tmp_path):
    external = tmp_path / "external"
    external.mkdir()
    link = scope.root / "src/a/linked"
    if os.name == "nt":
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(external)],
                                capture_output=True, check=False)
        assert result.returncode == 0
    else:
        link.symlink_to(external, target_is_directory=True)
    with pytest.raises(ScopeRefused, match="CHILD_SCOPE_LINK_REFUSED"):
        batch(scope, ["src/a"])
    assert list(external.iterdir()) == []


def test_plan_and_missing_autonomy_refuse(scope):
    scope.autonomy["mode"] = "plan"
    with pytest.raises(ScopeRefused, match="CHILD_MODE_REFUSED"):
        batch(scope, ["src/a"])
    scope.autonomy = None
    with pytest.raises(ScopeRefused, match="CHILD_MODE_REFUSED"):
        batch(scope, ["src/a"])


def test_advisory_recipe_only_accepts_immutable_host_source_outside_parent(scope):
    script = scope.root.with_name(scope.root.name + "-checker.py")
    script.write_bytes(b"assert True\n")
    recipe = dict(source=str(script), sha256=hashlib.sha256(script.read_bytes()).hexdigest(), timeout_s=20)
    assert scope.coding_check_recipe(recipe) == recipe
    with pytest.raises(ScopeRefused, match="CHILD_CHECK_RECIPE_REFUSED"):
        scope.coding_check_recipe(dict(recipe, source=str(scope.root / "src/a/module.py")))
    script.write_bytes(b"assert False\n")
    with pytest.raises(ScopeRefused, match="CHILD_CHECK_RECIPE_CHANGED"):
        scope.coding_check_recipe(recipe)


def budget(n):
    return dict(requests=n, tool_calls=n, tokens=n, output_bytes=n, wall_seconds=n)


def test_cohort_ties_typed_child_budgets_to_authorized_run_and_distinct_slots(scope, tmp_path):
    store = DurableAuthorityStore(tmp_path / "authority.sqlite")
    store.register_task(task_id="task", workspace_id="workspace", authority_revision=1,
                        engine_generation=1, budget=budget(100), capabilities=["read", "write"])
    expires = "2999-01-01T00:00:00Z"
    store.acquire_owner("task", "owner", expires_at=expires)
    store.bind_run("task", "run", "owner", 1)
    run, holder, epoch = "run", "owner", 1

    def reserve(key, action, bound=10, **binding):
        return store.reserve(run_id=run, holder=holder, epoch=epoch, idempotency_key=key,
                             action_class=action, bounds=budget(bound), expires_at=expires, **binding)

    delegation = reserve("delegate", "tool_call")
    invocation = {"invocation_id": "inv", "action": "delegate_coding_batch", "effect_class": "PURE_READ"}
    coding = {"fork_seq": 1, "slices": batch(scope, ["src/a"]), "bounds": budget(10)}
    with pytest.raises(AuthorityRefused, match="CHILD_BATCH_AUTHORIZATION_REQUIRED"):
        store.bind_coding_batch(run, holder, epoch, invocation["invocation_id"], coding)
    store.claim_effect(delegation["reservation_id"], run, holder, epoch, invocation)
    cohort = store.bind_coding_batch(run, holder, epoch, invocation["invocation_id"], coding)
    store = DurableAuthorityStore(tmp_path / "authority.sqlite")
    assert cohort == store.bind_coding_batch(run, holder, epoch, invocation["invocation_id"], coding)
    first, second = cohort["children"]
    child = first["child_id"]
    slot = reserve(first["parent_key"], "subagent")["reservation_id"]
    with pytest.raises(AuthorityRefused, match="DEPTH_EXCEEDED"):
        store.allocate_coding_child(slot, run, holder, epoch, child_session_id=child,
                                    bounds=budget(10), capabilities=["read", "write"], depth=2)
    for attempted_child, attempted_bounds in [(second["child_id"], budget(10)), (child, budget(11))]:
        with pytest.raises(AuthorityRefused, match="CHILD_COHORT_BINDING_REQUIRED"):
            store.allocate_coding_child(slot, run, holder, epoch, child_session_id=attempted_child,
                                        bounds=attempted_bounds, capabilities=["read", "write"], depth=1)
    store.allocate_coding_child(slot, run, holder, epoch, child_session_id=child,
                                bounds=budget(10), capabilities=["read", "write"], depth=1)
    binding = dict(parent_reservation_id=slot, child_session_id=child)
    action = reserve("child-tool", "tool_call", bound=6, **binding)
    assert store.coding_child_for_reservation(run, holder, epoch, action["reservation_id"])["paths"] == ["src/a"]
    with pytest.raises(AuthorityRefused, match="BUDGET_EXHAUSTED"):
        reserve("second-tool", "tool_call", bound=5, **binding)
    with pytest.raises(AuthorityRefused, match="CHILD_SCOPE_OVERLAP"):
        store.check_coding_conflicts(run, holder, epoch, "another-invocation", ["src/a/module.py"])
    store.check_coding_conflicts(run, holder, epoch, "another-invocation", ["src/protected"])


def test_staged_action_and_named_merge_use_separate_physical_resource_roots(scope, tmp_path):
    member = dict(batch(scope, ["src/a"])[0], child_id="coding-" + "a" * 64 + "-0")
    artifact_root = tmp_path.with_name(tmp_path.name + "-artifacts")
    stage = artifact_root / "coding-staging" / member["child_id"]
    (stage / "src/a").mkdir(parents=True)
    staged_file = stage / "src/a/module.py"
    staged_file.write_text("updated", encoding="utf-8")
    args = {"op": "replace", "path": "src/a/module.py", "content": "updated"}
    result = scope.derive_coding_child("apply_patch", args, {}, member, artifact_root)
    assert result["resources"][0]["physical_path"] == str(staged_file)
    assert (scope.root / "src/a/module.py").read_text(encoding="utf-8") == "src/a"
    with pytest.raises(ScopeRefused, match="CHILD_SCOPE_OUTSIDE_SLICE"):
        scope.derive_coding_child("apply_patch", dict(args, path="src/b/module.py"), {}, member, artifact_root)
    with pytest.raises(ScopeRefused, match="CHILD_TOOL_REFUSED"):
        scope.derive_coding_child("run_command", args, {}, member, artifact_root)

    merge = dict(changes=[dict(args, op="update")], coding_merge={})
    assert scope.derive_coding_merge(merge, {}, member, artifact_root)["resources"][0]["physical_path"] == str(
        scope.root / "src/a/module.py"
    )
    false_change = dict(merge, changes=[dict(merge["changes"][0], content="forged")])
    with pytest.raises(ScopeRefused, match="CHILD_MERGE_SCOPE_CHANGED"):
        scope.derive_coding_merge(false_change, {}, member, artifact_root)
    (scope.root / "src/a/module.py").write_text("user change", encoding="utf-8")
    with pytest.raises(ScopeRefused, match="CHILD_MERGE_BASE_CHANGED"):
        scope.derive_coding_merge(merge, {}, member, artifact_root)
    assert (scope.root / "src/a/module.py").read_text(encoding="utf-8") == "user change"
