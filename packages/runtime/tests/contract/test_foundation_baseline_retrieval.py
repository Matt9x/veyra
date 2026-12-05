"""Foundation — grep / list_dir 经真实 Runtime→Core 授权路径可达。

本测试是 Milestone B 的 RED→GREEN 契约。验收标准**不是**"单元测试里从 DENIED 变成 ALLOWED"，
而是"普通 Agent 提出 list_dir / grep → Core 授权与资源检查 → Runtime 真正执行 →
结果回到模型 → 模型继续处理"。

**为什么需要 Core-action 名映射。** Runtime 的模型面契约（DD1）用 `grep` / `list_dir`
这两个 id，`workspace_tool_registrations()` 与 `tool_catalog.CATALOG` 都这样声明，
适配器（`NativeGrepAdapter` / `NativeListDirAdapter`）也已按这两个 id 装好。
但 Core 的 `tools.py` `ToolRuntime._definitions` 与 `resource_admission.derive()`
只认识 `search` / `list_files` / `read_file` / `list_tree`，
对 `grep` / `list_dir` 一律落 `else` 分支要求 `plugin_hook` 进程契约
（`TOOL_RESOURCE_CONTRACT_REQUIRED`），而 `zr_abi_v05._tool_descriptor`
在没有任何声明时先抛 `TOOL_EFFECT_UNREGISTERED`。

所以 Runtime 必须把自己对模型呈现的词汇，对译成 Core 已授权的同义词汇。
**这是词汇对译，不是权限扩大**：Core 仍完整执行 effect class 校验、资源规划、
路径绑定、owner、budget 与 permission profile，一项不减；
Runtime 对模型仍呈现 `grep` / `list_dir`，模型契约不变。

`binding_digest = sha256(f"{tool}|{args_digest}")`，因此 authorize 与 settle
必须用同一个 Core-action 名，否则 Core 拒绝结算（`SETTLEMENT_CONFLICT`）。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"
if str(CORE / "src") not in sys.path:
    sys.path.insert(0, str(CORE / "src"))

from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_wiring import core_action_for
from zonghe_runtime.runtime.tool_contracts import ToolEffectClass


# ======================================================================================
# 1. The mapping is explicit, closed and semantic-equivalent
# ======================================================================================


def test_the_mapping_is_explicit_and_closed():
    """Only the two DD1 ids that Core does not know are mapped; nothing else moves.

    A mapping that covered every tool would be a second tool table; a mapping that
    covered a *write* or *command* tool would be a permission change wearing a
    vocabulary costume. Both are refused here by naming the exact closed set.
    """
    mapped = {"grep": "search", "list_dir": "list_files"}
    for runtime_id, core_action in mapped.items():
        assert core_action_for(runtime_id) == core_action, runtime_id

    # Every other catalog id maps to itself: no silent second translation.
    manifest = build_catalog()
    for tool_id in manifest.tool_ids():
        if tool_id in mapped:
            continue
        assert core_action_for(tool_id) == tool_id, tool_id


def test_a_mapped_tool_is_still_pure_read_on_both_sides():
    """The translation may not change the effect class, because Core grades it.

    `core_action_for` exists to name a tool Core knows; if the Runtime's declared
    class and Core's declared class disagreed, the call would fail at
    `_tool_descriptor` with `TOOL_EFFECT_MISMATCH` rather than silently pass.
    """
    from veritas.tools import ToolRuntime

    manifest = build_catalog()
    for runtime_id, core_action in {"grep": "search", "list_dir": "list_files"}.items():
        descriptor = manifest.get(runtime_id)
        assert descriptor.effect_class is ToolEffectClass.PURE_READ, runtime_id
        core_definition = ToolRuntime.declared_definition(core_action)
        assert core_definition is not None, core_action
        assert core_definition.effect_class == "read", core_action


def test_the_mapping_cannot_be_used_to_name_a_write_or_command_tool():
    """A translation target must be a READ-class tool, or the mapping launders a write.

    This is the negative control that makes the mapping safe to have at all: the
    table is data, so a future edit that pointed `grep` at `apply_patch` would be
    caught here rather than at a security incident.
    """
    from veritas.tools import ToolRuntime, TOOL_POLICY
    from veritas.contracts import Capability

    for core_action in core_action_for("grep"), core_action_for("list_dir"):
        policy = TOOL_POLICY[core_action]
        assert policy.capability is Capability.READ, core_action
        assert ToolRuntime.declared_definition(core_action).effect_class == "read"


# ======================================================================================
# 2. Core authorizes the translated name (real peer, no mock)
# ======================================================================================


@pytest.fixture()
def core_peer(tmp_path):
    """A real Core peer over a real workspace, exactly as a native session opens one."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_upg1_session_v05_composition import native_files
    from veritas.zr_abi_v05 import PeerV05
    from veritas.contracts import PermissionProfileV2

    ws, host, profile = native_files(tmp_path)
    host_config = json.loads(host.read_text(encoding="utf-8"))
    # The host must name the effect for the Core action the Runtime will send. This is
    # the host's own declaration, the same one every native tool already carries.
    host_config["tool_effects"]["search"] = "PURE_READ"
    host_config["tool_effects"]["list_files"] = "PURE_READ"
    host.write_text(json.dumps(host_config), encoding="utf-8")
    peer = PeerV05(
        meta_root=tmp_path / "meta",
        host_config=host_config,
        profile=PermissionProfileV2.model_validate_json(profile.read_text(encoding="utf-8")),
    )
    opened = peer._serialized_dispatch(
        "open_run",
        dict(task_id="T-NATIVE-SESSION", idempotency_key="foundation-a1",
             holder="runtime-session-test", owner_epoch=1),
        1,
    )
    return peer, opened["run_id"], ws


def _authorize(peer, run_id, key, action, args):
    from veritas.settlement_seam import expected_binding_digest
    from zonghe_runtime.runtime.tool_args import args_digest_of

    reserved = peer._serialized_dispatch(
        "reserve_budget",
        dict(run_id=run_id, holder="runtime-session-test", owner_epoch=1,
             action_class="tool_call",
             bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30),
             idempotency_key=key, expires_at="2999-01-01T00:00:00Z"),
        1,
    )
    digest = args_digest_of(args)
    return peer._serialized_dispatch(
        "authorize_action",
        dict(run_id=run_id, holder="runtime-session-test", owner_epoch=1,
             reservation_id=reserved["reservation_id"], invocation_id="inv-" + key,
             action=action, args_digest=digest,
             binding_digest=expected_binding_digest(action, digest),
             effect_class="PURE_READ", actual_args=args),
        1,
    )


@pytest.mark.parametrize(
    "runtime_id,args",
    [
        ("grep", {"pattern": "native", "path": "."}),
        ("list_dir", {"path": "."}),
    ],
)
def test_core_authorizes_the_translated_name(core_peer, runtime_id, args):
    """The Core-action name the Runtime sends is ALLOWED, with a resource plan.

    This is the RED test for Milestone B: before the mapping existed, the Runtime sent
    `grep` / `list_dir` and Core refused with `TOOL_EFFECT_UNREGISTERED`.
    """
    peer, run_id, _ws = core_peer
    action = core_action_for(runtime_id)
    result = _authorize(peer, run_id, "found-" + runtime_id, action, args)
    assert result["outcome"] == "allow", result
    assert result["scope_refusal"] is None, result


def test_the_untranslated_name_is_still_refused(core_peer):
    """The negative control: sending the DD1 id directly is still refused.

    Without this the test would pass even if the mapping had been implemented by
    *renaming the tool in Core*, which is a different and unauthorized change. Core
    refuses the unknown name at the descriptor stage -- `TOOL_EFFECT_UNREGISTERED` when no
    effect is declared for it -- so the refusal is a raised authority refusal, not a
    returned denial. Either shape is a refusal; what matters is that it is not an allow.
    """
    from veritas.durable_authority import AuthorityRefused

    peer, run_id, _ws = core_peer
    with pytest.raises(AuthorityRefused) as refused:
        _authorize(peer, run_id, "found-raw-grep", "grep", {"pattern": "native", "path": "."})
    assert getattr(refused.value, "code", None) == "TOOL_EFFECT_UNREGISTERED", refused.value


def test_a_path_outside_the_scope_is_refused_by_core(core_peer):
    """A path Core did not admit is refused, so the mapping cannot widen the scope.

    The resource plan is derived from the args the Runtime actually sends, so an
    escaping path is a Core refusal rather than an adapter-only concern.
    """
    peer, run_id, _ws = core_peer
    result = _authorize(peer, run_id, "found-escape", core_action_for("grep"),
                        {"pattern": "x", "path": "../../outside"})
    assert result["outcome"] == "denied", result
    assert result["scope_refusal"] is not None, result


# ======================================================================================
# 2b. Negative controls the user's approval requires
# ======================================================================================


def test_a_malformed_pattern_is_refused_before_any_read(core_peer):
    """A bad argument is a refusal, not a crash and not an empty success."""
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    _peer, _run_id, ws = core_peer
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    adapter = NativeGrepAdapter(workspace_root=ws, policy=policy)
    for bad in (None, "", "x" * 2000, 17):
        observed = adapter.invoke(ToolInvocation(
            attempt_id="att-bad", tool_id="grep", args_digest="d",
            args={"pattern": bad, "path": "."}))
        assert observed.failed is True, bad
        assert "PATTERN_INVALID" in observed.payload, bad


def test_a_malformed_glob_is_refused_before_any_read(core_peer):
    """glob is bounded and typed; an oversized one cannot become a wider search."""
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    _peer, _run_id, ws = core_peer
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    adapter = NativeGrepAdapter(workspace_root=ws, policy=policy)
    observed = adapter.invoke(ToolInvocation(
        attempt_id="att-glob", tool_id="grep", args_digest="d",
        args={"pattern": "alpha", "path": ".", "glob": "g" * 300}))
    assert observed.failed is True
    assert "GLOB_INVALID" in observed.payload


def test_a_missing_path_argument_lists_the_workspace_root_not_its_parent(core_peer):
    """The one real behavioural difference between the two vocabularies, recorded honestly.

    Core's `list_files` branch reads `args.get('path', '.')` (resource_admission.py:125) and
    would default; the Runtime registration declares `path` as REQUIRED
    (tool_catalog.py:66-68). The ADAPTER, however, also defaults to '.'
    (native_paths.py:199), so a call with no path lists the workspace root.

    That is a real asymmetry and this test pins it rather than asserting the stricter
    behaviour the descriptor advertises. It is not a security difference: the default is
    the workspace root, which is inside the admitted read scope, and a path outside it is
    still refused (see the traversal test). What it means is that the descriptor's
    `required=True` is not enforced by the adapter -- a documented gap, not a grant.
    """
    from zonghe_runtime.runtime.native_paths import NativeListDirAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    _peer, _run_id, ws = core_peer
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    adapter = NativeListDirAdapter(workspace_root=ws, policy=policy)
    observed = adapter.invoke(ToolInvocation(
        attempt_id="att-nopath", tool_id="list_dir", args_digest="d", args={}))
    document = json.loads(observed.payload)
    assert observed.failed is False
    assert document["entries"] == ["notes.txt", "spec.json"]
    # and the default never reaches above the workspace root
    assert all(not entry.startswith("..") for entry in document["entries"])


def test_a_path_traversal_is_refused_by_the_adapter_and_by_core(core_peer):
    """Both layers refuse an escaping path: Core at admission, the adapter at execution."""
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    peer, run_id, ws = core_peer
    escaping = {"pattern": "x", "path": "../../etc/passwd"}
    authorized = _authorize(peer, run_id, "found-traverse", core_action_for("grep"), escaping)
    assert authorized["outcome"] == "denied", authorized
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    observed = NativeGrepAdapter(workspace_root=ws, policy=policy).invoke(ToolInvocation(
        attempt_id="att-traverse", tool_id="grep", args_digest="d", args=dict(escaping)))
    assert observed.failed is True
    assert "NATIVE_PATH_REFUSED" in observed.payload


def test_an_absolute_path_outside_the_workspace_is_refused(core_peer):
    """An absolute path is not a way around the workspace boundary."""
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    _peer, _run_id, ws = core_peer
    outside = ws.parent / "outside-secret.txt"
    outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    observed = NativeGrepAdapter(workspace_root=ws, policy=policy).invoke(ToolInvocation(
        attempt_id="att-abs", tool_id="grep", args_digest="d",
        args={"pattern": "SECRET_OUTSIDE", "path": str(outside)}))
    assert "SECRET_OUTSIDE" not in observed.payload
    assert observed.failed is True


def test_a_private_host_directory_is_refused_even_inside_the_workspace(core_peer):
    """Host-selected private state is an extra denial, never a read grant."""
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    _peer, _run_id, ws = core_peer
    private = ws / "run-home"
    private.mkdir()
    (private / "state.sqlite3").write_text("PRIVATE_STATE", encoding="utf-8")
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=(),
                              host_private_paths=("run-home",))
    observed = NativeGrepAdapter(workspace_root=ws, policy=policy).invoke(ToolInvocation(
        attempt_id="att-private", tool_id="grep", args_digest="d",
        args={"pattern": "PRIVATE_STATE", "path": "."}))
    assert "PRIVATE_STATE" not in observed.payload
    document = json.loads(observed.payload)
    assert any(o["reason"] == "PRIVATE_HOST_PATH" for o in document["omissions"])


def test_the_mapping_cannot_be_redirected_by_a_caller():
    """The mapping is module data. Nothing a caller supplies can add or change an entry."""
    import zonghe_runtime.runtime.tool_wiring as wiring

    before = dict(wiring.CORE_ACTION_NAME)
    try:
        assert not hasattr(wiring, "register_core_action")
        assert not hasattr(wiring, "add_core_action")
        assert wiring.core_action_for("grep") == "search"
        assert wiring.core_action_for("list_dir") == "list_files"
        for name in ("web_fetch", "web_search", "apply_patch", "run_command",
                     "delegate_subagent"):
            assert wiring.core_action_for(name) == name, name
    finally:
        assert wiring.CORE_ACTION_NAME == before


def test_a_reparse_point_is_refused_on_windows(tmp_path):
    """A junction that escapes the workspace is refused before any byte is read."""
    import os
    import subprocess

    from zonghe_runtime.runtime.native_paths import (
        NativeGrepAdapter,
        NativeListDirAdapter,
        NativePathPolicy,
    )
    from zonghe_runtime.runtime.tools import ToolInvocation

    if os.name != "nt":
        pytest.skip("Windows reparse-point contract")
    root = tmp_path / "workspace"
    root.mkdir()
    target = tmp_path / "outside"
    target.mkdir()
    (target / "escape.txt").write_text("ESCAPED_CONTENT", encoding="utf-8")
    linked = root / "linked"
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(linked), str(target)],
                          capture_output=True)
    assert made.returncode == 0
    policy = NativePathPolicy(root, read_scopes=(".",), write_scopes=())
    for tool, adapter, args in (
        ("grep", NativeGrepAdapter(workspace_root=root, policy=policy),
         {"pattern": "ESCAPED_CONTENT", "path": "linked"}),
        ("list_dir", NativeListDirAdapter(workspace_root=root, policy=policy),
         {"path": "linked"}),
    ):
        observed = adapter.invoke(ToolInvocation(
            attempt_id="att-junction", tool_id=tool, args_digest="d", args=args))
        assert observed.failed is True, tool
        assert "REPARSE_PATH" in observed.payload, tool
        assert "ESCAPED_CONTENT" not in observed.payload, tool

# ======================================================================================
# 3. The adapter really executes and the result is a bounded document
# ======================================================================================


def test_the_translated_call_really_executes_and_returns_a_bounded_document(core_peer):
    """Authorize → adapt → observe: the closed loop, on the translated name."""
    from zonghe_runtime.runtime.native_paths import (
        NativeGrepAdapter,
        NativeListDirAdapter,
        NativePathPolicy,
    )
    from zonghe_runtime.runtime.tools import ToolInvocation

    peer, run_id, ws = core_peer
    (ws / "README.md").write_text("# foundation\nalpha token\n", encoding="utf-8")
    (ws / "src").mkdir()
    (ws / "src" / "app.py").write_text("# alpha\n", encoding="utf-8")
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())

    grep = _authorize(peer, run_id, "found-exec-grep", core_action_for("grep"),
                      {"pattern": "alpha", "path": "."})
    assert grep["outcome"] == "allow", grep
    observed = NativeGrepAdapter(workspace_root=ws, policy=policy).invoke(
        ToolInvocation(attempt_id="att-grep", tool_id="grep", args_digest="d",
                       args={"pattern": "alpha", "path": "."})
    )
    assert observed.failed is False
    document = json.loads(observed.payload)
    assert {hit["path"] for hit in document["hits"]} == {"README.md", "src/app.py"}

    listing = _authorize(peer, run_id, "found-exec-list", core_action_for("list_dir"),
                         {"path": "."})
    assert listing["outcome"] == "allow", listing
    observed = NativeListDirAdapter(workspace_root=ws, policy=policy).invoke(
        ToolInvocation(attempt_id="att-list", tool_id="list_dir", args_digest="d",
                       args={"path": "."})
    )
    assert observed.failed is False
    document = json.loads(observed.payload)
    assert "README.md" in document["entries"] and "src/" in document["entries"]


def test_a_secret_path_is_refused_by_the_adapter_even_when_core_authorized(core_peer):
    """The mapping grants nothing extra: the adapter's own deny guards still bite.

    Core authorizes the *directory*; the adapter still refuses the secret file inside
    it, so a grep cannot be used to read what a direct read_file would refuse.
    """
    from zonghe_runtime.runtime.native_paths import NativeGrepAdapter, NativePathPolicy
    from zonghe_runtime.runtime.tools import ToolInvocation

    peer, run_id, ws = core_peer
    (ws / ".env").write_text("SYNTHETIC_ONLY=no-real-key\n", encoding="utf-8")
    (ws / "notes.txt").write_text("ordinary\n", encoding="utf-8")
    policy = NativePathPolicy(ws, read_scopes=(".",), write_scopes=())
    authorized = _authorize(peer, run_id, "found-secret", core_action_for("grep"),
                            {"pattern": "SYNTHETIC", "path": "."})
    assert authorized["outcome"] == "allow", authorized
    observed = NativeGrepAdapter(workspace_root=ws, policy=policy).invoke(
        ToolInvocation(attempt_id="att-secret", tool_id="grep", args_digest="d",
                       args={"pattern": "SYNTHETIC", "path": "."})
    )
    assert "SYNTHETIC_ONLY" not in observed.payload
    assert observed.failed is False  # the search itself succeeded; the file was omitted
    document = json.loads(observed.payload)
    assert any(omission["reason"] == "SENSITIVE_PATH" for omission in document["omissions"])
