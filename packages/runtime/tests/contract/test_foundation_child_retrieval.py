"""Foundation — Native Child retrieval: the boundary, and the extension this round approved.

History, because it explains the shape of the controls below. The round that added the
Runtime-side Core-action mapping (`tool_wiring.CORE_ACTION_NAME`: `grep -> search`,
`list_dir -> list_files`) found that a Native Child still could not use the two tools: not
because of the mapping and not because of Core, but because `NativeChildConfig` hard-refused
any grant other than `("read_file",)` and the child broker was built from a single-tool
registry and a single adapter. That was a frozen Runtime contract, so it was recorded here as
a precise blocker rather than worked around.

**The user has now approved widening exactly that**, with hard limits: local READ only, three
tools at most, chosen by the trusted Host, and no Core change. This file is the contract for
that extension. It asserts:

  1. the grant is a **closed read universe** (`CHILD_TOOL_UNIVERSE`), and the default for a
     Host that says nothing is unchanged (`("read_file",)`);
  2. a child really runs list_dir, grep and read_file through the full path — child model
     proposes, Core authorizes the translated name, the real adapter executes, the result comes
     back as an UNTRUSTED_CLAIM — and the three calls work **in one child, in sequence**, with
     the child slice and the parent slice both settling with known certainty;
  3. the grant cannot be widened by the model, by the brief, or by the child itself, and a tool
     the Host did not grant has no adapter and no declaration inside the child at all;
  4. every path/secret/escape refusal that applied to read_file applies unchanged to the two new
     tools, which is what makes "read-only retrieval" safe to add.

The negative controls are the point: the child must never break the parent's authorization
boundary just because it gained search.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_upg1_session_v05_composition import bounds, native_files, CORE, RUNTIME
from test_upg2_native_model_v2 import Transport, reply
from zonghe_runtime.runtime.native_child import NativeChildConfig, NativeChildAdapter
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_wiring import core_action_for
from zonghe_runtime.runtime.tools import ToolInvocation


def _open(tmp_path, monkeypatch, script, **config_overrides):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    (ws / "README.md").write_text("# child workspace\nalpha token\n", encoding="utf-8")
    (ws / "src").mkdir()
    (ws / "src" / "app.py").write_text("# alpha\n", encoding="utf-8")
    (ws / ".env").write_text("SYNTHETIC_ONLY=no-real-key\n", encoding="utf-8")
    host_data = json.loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"] = "PURE_READ"
    for tool in ("grep", "list_dir"):
        host_data["tool_effects"][core_action_for(tool)] = "PURE_READ"
    host.write_text(json.dumps(host_data), encoding="utf-8")

    made = []

    def build(**_context):
        transport = script.pop(0)
        model = NativeModelAdapter(
            ProviderSpec(provider_id="child", model="offline",
                         base_url="https://example.invalid/v1", api_key_env="UNUSED",
                         rate_limit=RateLimitProfile(max_retries=0)),
            transport=transport, credential_resolver=lambda _: "")
        made.append(model)
        return model

    settings = dict(
        model_factory=build,
        aggregate_bounds=ResourceBounds(requests=4, tool_calls=4, tokens=200,
                                       output_bytes=200000, wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                        output_bytes=8192, wall_seconds=30),
        max_model_requests=4, max_actions=4,
        tool_call_bounds=bounds())
    settings.update(config_overrides)
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(), permission_profile=profile, use_workspace_catalogue=True,
        native_child_config=NativeChildConfig(**settings))
    session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="foundation-child")
    return session, made, ws


def _inv(key, objective):
    return ToolInvocation(attempt_id="fc-" + key, tool_id="delegate_subagent",
                          args_digest="d", args={"brief": {"objective": objective}})


def _read_script():
    return [Transport([
        reply("chat_completions", calls=(("read_file", {"path": "notes.txt"}),)),
        reply("chat_completions", text="read the note"),
    ])]


def test_a_child_really_runs_a_bounded_read_and_returns_an_untrusted_claim(tmp_path, monkeypatch):
    """The parent/child read loop still works, over the same Core path as before."""
    session, made, _ws = _open(tmp_path, monkeypatch, _read_script())
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("read", "read the note"))
        assert not outcome.outcome_unknown, outcome.payload
        assert "UNTRUSTED_CLAIM" in outcome.payload
        assert len(made) == 1
        assert len(session.broker.adapters["read_file"].invocations) == 1
        assert adapter.last_child_session_id.startswith(session.run_id + ":child:")
        assert adapter.last_child_close_result.closed
        assert adapter.last_parent_settlement.outcome_certainty == "known"
    finally:
        session.close()


def _config(**overrides):
    settings = dict(
        model_factory=lambda **_c: None,
        aggregate_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=100,
                                        output_bytes=200000, wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        tool_call_bounds=bounds(),
    )
    settings.update(overrides)
    return NativeChildConfig(**settings)


def test_the_child_tool_scope_is_a_closed_read_universe_with_an_unchanged_default(tmp_path, monkeypatch):
    """The blocker the prior round recorded is lifted — inside a closed read-only ceiling.

    Prior round: `NativeChildConfig` hard-refused any grant other than `("read_file",)`, so a
    child could not retrieve by grep or list_dir. The user has now approved widening exactly that:
    the added tools are the two local PURE_READ retrievals, and the permission is a **closed set**,
    not an open list. What this test pins:

      * a Host may name any distinct subset of `CHILD_TOOL_UNIVERSE`;
      * it may not name a write, a command, a network tool or anything else;
      * a Host that says nothing still gets exactly `("read_file",)` — the old default.
    """
    from zonghe_runtime.runtime.native_child import CHILD_TOOL_UNIVERSE

    session, _made, _ws = _open(tmp_path, monkeypatch, _read_script())
    try:
        # the default is unchanged: no silent widening for a host that never asked
        assert CHILD_TOOL_UNIVERSE == ("read_file", "grep", "list_dir")
        assert session.native_child_config.allowed_tool_ids == ("read_file",)

        # the approved subset is accepted and normalised into declaration order
        assert _config(allowed_tool_ids=("list_dir", "read_file")).allowed_tool_ids == (
            "read_file", "list_dir")
        assert _config(allowed_tool_ids=["grep"]).allowed_tool_ids == ("grep",)
        assert _config(allowed_tool_ids=CHILD_TOOL_UNIVERSE).allowed_tool_ids == CHILD_TOOL_UNIVERSE

        # everything outside the read universe is refused at construction
        for refused in ("apply_patch", "run_command", "web_fetch", "web_search",
                        "delegate_subagent", "run_tests", "skill", "delete_path", ""):
            with pytest.raises(ValueError, match="child tool scope is limited to"):
                _config(allowed_tool_ids=("read_file", refused))
        with pytest.raises(ValueError, match="duplicate child tool id"):
            _config(allowed_tool_ids=("read_file", "read_file"))
        with pytest.raises(ValueError, match="at least one read tool"):
            _config(allowed_tool_ids=())
        with pytest.raises(ValueError, match="explicit child tool ids required"):
            _config(allowed_tool_ids="read_file")
    finally:
        session.close()


def test_a_child_cannot_escape_the_workspace(tmp_path, monkeypatch):
    """A path outside the admitted scope is refused before any byte is read."""
    script = [Transport([
        reply("chat_completions", calls=(("read_file", {"path": "../../outside.txt"}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("escape", "read outside the workspace"))
        # The child was DENIED by Core before any read: the loop reports BLOCKED, and the
        # file outside the workspace was never opened.
        document = json.loads(outcome.payload)
        assert document["status"] == "BLOCKED", document
        assert "DENY" in document["reason"], document
        assert not (tmp_path.parent / "outside.txt").exists()
    finally:
        session.close()


def test_a_child_cannot_read_a_secret(tmp_path, monkeypatch):
    """A sensitive file inside the admitted directory is still refused."""
    script = [Transport([
        reply("chat_completions", calls=(("read_file", {"path": ".env"}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("secret", "read the env file"))
        document = json.loads(outcome.payload)
        assert document["status"] == "BLOCKED", document
        assert "SYNTHETIC_ONLY=no-real-key" not in outcome.payload
    finally:
        session.close()


def test_a_child_cannot_widen_its_own_tool_surface(tmp_path, monkeypatch):
    """A write tool is not in the child scope, so no write can happen."""
    script = [Transport([
        reply("chat_completions", calls=(("apply_patch", {"path": "README.md", "content": "x"}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("widen", "write a file"))
        # Whatever the loop reported, the security fact is that the file is untouched: a
        # child cannot widen its own surface into a write.
        assert (_ws / "README.md").read_text(encoding="utf-8").startswith("# child workspace")
    finally:
        session.close()


# ======================================================================================
# The approved extension: list_dir / grep inside a newly admitted child
# ======================================================================================

RETRIEVAL_TOOLS = ("read_file", "grep", "list_dir")


def _retrieval_script():
    """One child, three retrieval tools, in the order the Goal names them."""
    return [Transport([
        reply("chat_completions", calls=(("list_dir", {"path": "src"}),)),
        reply("chat_completions", calls=(("grep", {"pattern": "alpha", "path": "src"}),)),
        reply("chat_completions", calls=(("read_file", {"path": "src/app.py"}),)),
        reply("chat_completions", text="alpha is defined in src/app.py"),
    ])]


def test_a_new_child_runs_list_dir_grep_and_read_file_in_one_loop(tmp_path, monkeypatch):
    """The approved extension, end to end: three tools, one child, one Core path.

    This is the positive control the Goal asks for. Each step is checked on the thing that
    actually happened, not on what the Runtime claims:

      * the child model really proposed `list_dir`, then `grep`, then `read_file` (the child
        transport saw all four turns, so the loop continued between tools);
      * the REAL adapters ran, with the arguments the model wrote;
      * each ran exactly once, so nothing was replayed to make the test pass;
      * Core authorized the translated names, so the tool names the model used are bound to a
        Core action it actually declares;
      * the child slice and the parent slice both closed with known certainty, i.e. the budget
        really covered three consecutive actions rather than being asserted.
    """
    session, made, _ws = _open(tmp_path, monkeypatch, _retrieval_script(),
                               allowed_tool_ids=RETRIEVAL_TOOLS)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("retrieval", "find where alpha is defined"))
        document = json.loads(outcome.payload)

        assert document["status"] == "RETURNED", document
        assert document["UNTRUSTED_CLAIM"] == "alpha is defined in src/app.py"
        assert not outcome.outcome_unknown

        # the child model really ran a four-turn loop
        assert len(made) == 1
        assert len(made[0]._history) >= 3

        # the real adapters ran, once each, with the model's arguments
        listing = session.broker.adapters["list_dir"].invocations
        searching = session.broker.adapters["grep"].invocations
        reading = session.broker.adapters["read_file"].invocations
        assert [inv.args for inv in listing] == [{"path": "src", "depth": 0}]
        assert [inv.args for inv in searching] == [{"pattern": "alpha", "path": "src"}]
        assert [inv.args for inv in reading] == [{"path": "src/app.py"}]

        # the parent's adapters were used (the child has no separate execution path)
        assert adapter.last_loop.core is session.core

        # budget truth: three tool calls, and both slices settled as known
        assert adapter.last_child_close_result.closed
        assert adapter.last_parent_settlement.outcome_certainty == "known"
        assert adapter.last_parent_settlement.actual.tool_calls == 3
    finally:
        session.close()


def test_the_child_tool_names_are_bound_to_the_same_core_actions_as_the_parent(tmp_path, monkeypatch):
    """The model-facing name and the Core identity stay one mapping, not two.

    `grep -> search` and `list_dir -> list_files` is the mapping the user approved for the
    parent. A child must be authorized and settled under the SAME Core action, or the child
    would be a second, silently divergent vocabulary. The evidence is in the child's own durable
    log: every STARTED/DENIED line names the model-facing tool, and Core's own settlement
    succeeded (which it can only do if the binding digest matched the name Core was asked about).
    """
    from zonghe_runtime.runtime.tool_wiring import core_action_for

    assert core_action_for("grep") == "search"
    assert core_action_for("list_dir") == "list_files"

    session, made, _ws = _open(tmp_path, monkeypatch, _retrieval_script(),
                               allowed_tool_ids=RETRIEVAL_TOOLS)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("binding", "find where alpha is defined"))
        assert json.loads(outcome.payload)["status"] == "RETURNED"

        details = [entry.entry.detail for entry in adapter.last_child_log.entries]
        # the child's log keeps the MODEL-facing names, so the audit trail says grep/list_dir
        for tool in RETRIEVAL_TOOLS:
            assert any(f"tool={tool}" in detail for detail in details), (tool, details)
        # and every action was settled at Core -- a name mismatch would have refused here with
        # SETTLEMENT_CONFLICT instead
        settled = [detail for detail in details if "settled at core" in detail]
        assert len(settled) == 3, settled
    finally:
        session.close()


def test_a_child_grant_does_not_include_the_parents_other_tools(tmp_path, monkeypatch):
    """Bounding the grant is not enough: the child must not even SEE the rest of the catalogue.

    The Goal forbids solving this by handing the child the parent's tool directory. So the test
    looks at what the child model was actually offered, not at what it was refused: the schemas in
    the child's outbound request name exactly the granted tools plus the one runtime control.
    """
    script = [Transport([reply("chat_completions", text="nothing to do")])]
    session, made, _ws = _open(tmp_path, monkeypatch, script,
                              allowed_tool_ids=("grep",))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        assert not adapter.invoke(_inv("catalogue", "just say something")).outcome_unknown
        offered = {tool_id for tool_id in adapter.last_loop.adapter._view()[0].tool_ids()
                   if tool_id != "request_input"}   # the one runtime control, checked below
        assert offered == {"grep"}, offered
        # the parent's catalogue is much larger and is deliberately NOT what the child got
        parent = set(session.registry.declared_ids())
        assert {"apply_patch", "delete_path", "move_path"} <= parent, sorted(parent)
        assert not offered & {"apply_patch", "delete_path", "move_path",
                              "delegate_subagent", "web_fetch", "run_code"}
        # and no runtime control other than request_input is reachable
        assert set(adapter.last_loop.adapter._runtime_control_ids) == {"request_input"}
    finally:
        session.close()


def test_a_tool_the_host_did_not_grant_is_absent_not_merely_denied(tmp_path, monkeypatch):
    """Fail-closed at the schema, not at the policy: an ungranted tool has no adapter at all.

    `read_file` is in the universe and in the catalogue, but this child was granted only
    `list_dir`. The child model still tries it. Two facts must hold: the model is refused at the
    action boundary (it was never a declared tool), and the real adapter is never reached.
    """
    script = [Transport([
        reply("chat_completions", calls=(("read_file", {"path": "README.md"}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script, allowed_tool_ids=("list_dir",))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("ungranted", "read the readme"))
        # The child loop cannot dispatch a tool that is not in its registry: the request fails
        # before any Core call, so nothing was read and nothing was settled.
        assert not session.broker.adapters["read_file"].invocations
        assert outcome.outcome_unknown or json.loads(outcome.payload)["status"] != "RETURNED"
    finally:
        session.close()


def test_a_childs_search_cannot_escape_the_paths_the_host_granted(tmp_path, monkeypatch):
    """The new tools are bounded by the SAME path scope as read_file, and by the workspace."""
    script = [Transport([
        reply("chat_completions", calls=(("grep", {"pattern": "token", "path": ".."}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script,
                               allowed_tool_ids=("read_file", "grep", "list_dir"))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("escape-grep", "search the parent directory"))
        # an escaping path is refused before the adapter runs: no hits, and the parent
        # directory is never walked
        assert not session.broker.adapters["grep"].invocations
        assert "token" not in outcome.payload
        assert json.loads(outcome.payload)["status"] != "RETURNED"
    finally:
        session.close()


def test_an_omitted_path_is_bound_to_the_childs_admitted_scope(tmp_path, monkeypatch):
    """The asymmetry the prior round recorded, closed at the child boundary.

    `grep` declares `path` as OPTIONAL, and both `native_paths.NativeGrepAdapter` and Core's
    `resource_admission.derive` (`args.get('path', '.')`) substitute the workspace root for a
    missing one. For a child whose Host grant names a SUBDIRECTORY, omitting the path would then
    walk the whole workspace — the grant silently widening itself. So the child's scope check
    resolves the effective default **before** it decides, which is what this test measures: same
    model call, same tool, only the grant differs, and the omission is refused.

    (`list_dir` declares `path` REQUIRED, so the same omission never reaches dispatch for it at
    all — the schema refuses it first. Both facts are asserted, because they are different layers
    and the second one would otherwise hide a regression in the first.)
    """
    script = [Transport([
        reply("chat_completions", calls=(("grep", {"pattern": "alpha"}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script,
                               allowed_tool_ids=("read_file", "grep", "list_dir"),
                               allowed_paths=("src",))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("omit-path", "search for alpha"))
        document = json.loads(outcome.payload)
        # the omission resolves to "." (the workspace root), which is OUTSIDE this child's grant
        assert document["status"] == "BLOCKED", document
        assert not session.broker.adapters["grep"].invocations
        assert "README.md" not in outcome.payload

        # the same child, naming a granted directory, really runs
        permitted = [Transport([
            reply("chat_completions", calls=(("grep", {"pattern": "alpha", "path": "src"}),)),
            reply("chat_completions", text="found it"),
        ])]
        (tmp_path / "second").mkdir()
        second, _made, _ws = _open(tmp_path / "second", monkeypatch, permitted,
                                   allowed_tool_ids=("read_file", "grep", "list_dir"),
                                   allowed_paths=("src",))
        try:
            second_adapter = NativeChildAdapter(session=second,
                                                config=second.native_child_config)
            result = second_adapter.invoke(_inv("omit-path-ok", "search the src directory"))
            assert json.loads(result.payload)["status"] == "RETURNED"
            assert [inv.args for inv in second.broker.adapters["grep"].invocations] == [
                {"pattern": "alpha", "path": "src"}]
        finally:
            second.close()
    finally:
        session.close()


def test_an_omitted_path_for_list_dir_is_refused_by_the_schema_first(tmp_path, monkeypatch):
    """`list_dir` declares `path` required, so an omission cannot even be dispatched.

    This is the layer above the scope guard: the child's manifest is the granted descriptors, and
    the model adapter validates every action against it. An omitted path is refused there, before
    Core, before the adapter, and before any budget is spent on a tool call.
    """
    script = [Transport([
        reply("chat_completions", calls=(("list_dir", {}),)),
        reply("chat_completions", text="refused"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script,
                               allowed_tool_ids=("read_file", "grep", "list_dir"),
                               allowed_paths=("src",))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("omit-list", "list the src directory"))
        document = json.loads(outcome.payload)
        assert document["status"] == "RETURNED" and document["UNTRUSTED_CLAIM"] == "refused"
        feedback = [
            json.loads(linked.entry.detail)
            for linked in adapter.last_child_log.entries
            if '"ARGUMENT_SCHEMA"' in linked.entry.detail
        ]
        assert len(feedback) == 1
        result = json.loads(feedback[0]["content"])
        assert result["not_started"] is True
        assert result["error"] == "MISSING_REQUIRED" and result["argument"] == "path"
        assert not session.broker.adapters["list_dir"].invocations
    finally:
        session.close()


def test_a_legacy_wildcard_child_grant_keeps_its_default_path_behaviour(tmp_path, monkeypatch):
    """No behaviour change for the pre-extension grant.

    The default `allowed_paths` is the wildcard `("*",)`. Resolving an omitted path to `"."`
    must not break it: `"*"` matches `"."`, so an unpathed `grep` keeps working exactly as it
    did before this round — which is the equivalence evidence that lets the resolution live in
    the child's scope check instead of changing every adapter's default.

    The fixture's `.env` is removed first, deliberately: see
    `test_a_sensitive_omission_makes_the_children_result_unknown_not_returned` for why.
    """
    script = [Transport([
        reply("chat_completions", calls=(("grep", {"pattern": "alpha"}),)),
        reply("chat_completions", text="found alpha"),
    ])]
    session, made, ws = _open(tmp_path, monkeypatch, script, allowed_tool_ids=("grep",))
    try:
        (ws / ".env").unlink()
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("legacy-nopath", "search the workspace"))
        assert json.loads(outcome.payload)["status"] == "RETURNED", outcome.payload
        # the adapter still applies its own ".", exactly as before the extension
        assert [inv.args for inv in session.broker.adapters["grep"].invocations] == [
            {"pattern": "alpha"}]
    finally:
        session.close()


def test_a_sensitive_omission_makes_the_children_result_unknown_not_returned(tmp_path, monkeypatch):
    """An honest limit of the retrieval tools, recorded rather than papered over.

    `NativeGrepAdapter` does not fail when it skips a sensitive file: it searches what it may and
    reports the skip as an omission with `partial=True` / `capture_complete=False`. Core then
    refuses to call that a settled known outcome (it cannot verify the search was complete), the
    settlement comes back `AWAITING_HUMAN`, and the child ends **UNKNOWN** rather than RETURNED.

    That is the correct direction — an incomplete search must not be reported as a complete one —
    and it is the same for `read_file` and for the two tools the extension added. What matters for
    this round is that it is *not* a way for a child to claim success: UNKNOWN is never RETURNED,
    and the parent is told UNKNOWN.
    """
    script = [Transport([
        reply("chat_completions", calls=(("grep", {"pattern": "alpha"}),)),
        reply("chat_completions", text="found alpha"),
    ])]
    session, made, _ws = _open(tmp_path, monkeypatch, script, allowed_tool_ids=("grep",))
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("sensitive-omission", "search the workspace"))
        document = json.loads(outcome.payload)
        # the search really ran and really skipped the secret
        assert len(session.broker.adapters["grep"].invocations) == 1
        assert "SYNTHETIC_ONLY" not in outcome.payload
        # and the outcome is honestly UNKNOWN, never RETURNED
        assert document["status"] == "UNKNOWN", document
        assert document["status"] != "RETURNED"
    finally:
        session.close()


def test_the_scope_resource_resolution_is_a_pure_helper_over_the_grant():
    """The resolution rule, unit-pinned: it depends only on the proposal and the manifest.

    Kept as its own control because the two integration tests above exercise it through a real
    child, where a failure would surface as a vague status. This one names the exact mapping.
    """
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.native_child import child_scope_resource
    from zonghe_runtime.runtime.tool_catalog import build_catalog
    from zonghe_runtime.runtime.tool_args import ToolCallArgs

    manifest = build_catalog()

    def resource(tool_id, args):
        return child_scope_resource(
            ActionProposal(tool_id=tool_id, args_digest="", call=ToolCallArgs(args=args)),
            manifest)

    # omitted path on a path-taking tool resolves to the root the adapters would use
    assert resource("grep", {"pattern": "x"}) == "."
    assert resource("list_dir", {}) == "."
    assert resource("read_file", {}) == "."
    # a named path is used verbatim, including a traversal one (refused later, not rewritten)
    assert resource("grep", {"pattern": "x", "path": "src"}) == "src"
    assert resource("list_dir", {"path": "../outside"}) == "../outside"
    # a tool with no path argument invents no resource
    assert resource("read_file", {"max_lines": 5}) == "."
    assert child_scope_resource(ActionProposal(tool_id="grep", args_digest=""), manifest) == ""
    # and a non-tool control is not given a path it never takes
    from zonghe_runtime.runtime.tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, ToolManifest
    plain = ToolManifest([ToolDescriptor(tool_id="grep", schema_version=1,
        effect_class=ToolEffectClass.PURE_READ, arguments=(ArgumentSpec("pattern", "string", True),))])
    assert child_scope_resource(
        ActionProposal(tool_id="grep", args_digest="", call=ToolCallArgs(args={"pattern": "x"})),
        plain) == ""
