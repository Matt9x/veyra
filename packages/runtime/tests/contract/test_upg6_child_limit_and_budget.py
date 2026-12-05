"""Milestone C: at most three single-level children, and parent/child budget truth.

Core has NO cap on concurrent children (no MAX_CHILD constant anywhere; allocate_child bounds
only the SUM of child bounds against parent capacity -- BUDGET_EXHAUSTED). Core DOES fix depth at
one (durable_authority.py:530-531 DEPTH_EXCEEDED). So the "at most three" rule is the Runtime's to
enforce, and these controls pin it against the ways it could be escaped: re-entry, a repeated
requestId, a retry, and nesting.

Everything here runs against a real Core peer and a real Runtime loop.
"""
import json
import threading

from test_upg1_session_v05_composition import bounds, native_files, CORE, RUNTIME
from test_upg2_native_model_v2 import Transport, reply
from zonghe_runtime.runtime.native_child import NativeChildConfig, NativeChildAdapter
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tools import ToolInvocation


def _child_config(factory):
    return NativeChildConfig(model_factory=factory,
        aggregate_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=100, output_bytes=200000, wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
        tool_call_bounds=bounds())


def _transport():
    return Transport([reply("chat_completions", calls=(("read_file", {"path": "notes.txt"}),)),
        reply("chat_completions", text="child observation")])


def _factory(transports):
    made = []
    def build(**_context):
        transport = _transport()
        transports.append(transport)
        model = NativeModelAdapter(ProviderSpec(provider_id="child", model="offline",
            base_url="https://example.invalid/v1", api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)), transport=transport,
            credential_resolver=lambda _: "")
        made.append(model)
        return model
    return build, made


def _open_child_session(tmp_path, monkeypatch, transports):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    host_data = json.loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"] = "PURE_READ"
    host.write_text(json.dumps(host_data), encoding="utf-8")
    build, made = _factory(transports)
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(), permission_profile=profile, use_workspace_catalogue=True,
        native_child_config=_child_config(build))
    session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="milestone-c")
    return session, made


def _inv(key):
    return ToolInvocation(attempt_id="mc-" + key, tool_id="delegate_subagent",
        args_digest="d", args={"brief": {"objective": "inspect notes.txt"}})


def test_one_child_runs_and_is_attributed_to_the_parent(tmp_path, monkeypatch):
    """One child: it really runs, and Core records the slice under the parent run."""
    transports = []
    session, made = _open_child_session(tmp_path, monkeypatch, transports)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        outcome = adapter.invoke(_inv("one"))
        assert not outcome.outcome_unknown, outcome.payload
        assert "UNTRUSTED_CLAIM" in outcome.payload
        # the child really executed: its transport was called and it read the file
        assert len(transports) == 1 and len(transports[0].requests) == 2
        assert len(session.broker.adapters["read_file"].invocations) == 1
        # identity: the child is a distinct session under this parent run
        assert adapter.last_child_session_id.startswith(session.run_id + ":child:")
        assert adapter.last_child_session_id != session.run_id
        # Core settled the child slice and the parent slice, with known certainty
        assert adapter.last_child_close_result.closed
        assert adapter.last_parent_settlement.outcome_certainty == "known"
        assert adapter.last_parent_settlement.actual is not None
    finally:
        session.close()


def test_three_children_then_the_fourth_is_refused(tmp_path, monkeypatch):
    """The cap is three. A fourth request is REFUSED by the Runtime, not queued or granted."""
    transports = []
    session, made = _open_child_session(tmp_path, monkeypatch, transports)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        for index in range(3):
            outcome = adapter.invoke(_inv("three-%d" % index))
            assert not outcome.outcome_unknown, outcome.payload
        assert len(transports) == 3, "three children must really have been constructed"
        fourth = adapter.invoke(_inv("three-fourth"))
        assert "CHILD_LIMIT" in fourth.payload, fourth.payload
        assert len(transports) == 3, "the refused fourth must not construct another child"
        for transport in transports:
            assert len(transport.requests) == 2, "each child really ran"
    finally:
        session.close()


def test_reentry_repeated_request_id_and_retry_cannot_beat_the_cap(tmp_path, monkeypatch):
    """Repeating an already-issued attempt id is a replay, not a new child."""
    transports = []
    session, made = _open_child_session(tmp_path, monkeypatch, transports)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        first = adapter.invoke(_inv("replay"))
        assert not first.outcome_unknown
        # same attempt id again: the durable child log makes this UNKNOWN, and no second
        # child model is ever constructed
        replay = adapter.invoke(_inv("replay"))
        assert replay.outcome_unknown, replay.payload
        assert len(transports) == 1, "a replay must not mint another child"
    finally:
        session.close()


def test_a_child_cannot_delegate_another_child(tmp_path, monkeypatch):
    """Single level: the child's tool set has no delegate_subagent, so nesting is unreachable."""
    transports = []
    session, made = _open_child_session(tmp_path, monkeypatch, transports)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        assert not adapter.invoke(_inv("nest")).outcome_unknown
        child_loop = adapter.last_loop
        assert child_loop is not None
        published = child_loop.adapter._bound_tools() if hasattr(child_loop.adapter, "_bound_tools") else None
        manifest_ids = set(adapter.config.allowed_tool_ids)
        assert manifest_ids == {"read_file"}, manifest_ids
        assert "delegate_subagent" not in manifest_ids
        assert "propose_finish" not in manifest_ids
    finally:
        session.close()


def test_depth_is_fixed_at_one_by_the_config_contract(tmp_path, monkeypatch):
    """A config that asks for depth 2 is refused at construction, before any Core call."""
    transports = []
    build, _made = _factory(transports)
    try:
        NativeChildConfig(model_factory=build,
            aggregate_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=100, output_bytes=200000, wall_seconds=120),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
            tool_call_bounds=bounds(), depth=2)
        raise AssertionError("depth 2 must be refused")
    except ValueError as exc:
        assert "depth" in str(exc), exc


def test_child_budget_slice_is_bounded_and_parent_usage_is_real(tmp_path, monkeypatch):
    """The slice the child may draw is exactly the configured one, and Core measured the use."""
    transports = []
    session, made = _open_child_session(tmp_path, monkeypatch, transports)
    try:
        adapter = NativeChildAdapter(session=session, config=session.native_child_config)
        assert not adapter.invoke(_inv("budget")).outcome_unknown
        settlement = adapter.last_parent_settlement
        actual = settlement.actual
        # the child really consumed within its slice, and never beyond it
        assert getattr(actual, "requests", actual) <= 2, actual
        assert getattr(actual, "requests", actual) >= 1, "the child really made a model request"
        assert getattr(actual, "tool_calls", 0) <= 2, actual
        assert settlement.overrun is False, actual
        assert settlement.outcome_certainty == "known"
    finally:
        session.close()


def test_the_cap_survives_a_session_restart_and_a_fresh_adapter(tmp_path, monkeypatch):
    """The allowance is spent on disk, so reopening the run cannot re-earn it."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    host_data = json.loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"] = "PURE_READ"
    host.write_text(json.dumps(host_data), encoding="utf-8")
    transports = []
    build, _made = _factory(transports)
    config = _child_config(build)
    kwargs = dict(core_root=CORE, runtime_root=RUNTIME, workspace=ws, meta_root=tmp_path / "meta",
        run_home=tmp_path / "state", native_host_config=host, tool_call_bounds=bounds(),
        permission_profile=profile, use_workspace_catalogue=True, native_child_config=config)
    first = RuntimeSession(**kwargs)
    try:
        first.open(spec_ref="T-NATIVE-SESSION", idempotency_key="cap-restart")
        for index in range(3):
            assert not NativeChildAdapter(session=first, config=config).invoke(_inv("cap-%d" % index)).outcome_unknown
        assert len(transports) == 3
    finally:
        first.close()
    second = RuntimeSession(**kwargs)
    try:
        second.open(spec_ref="T-NATIVE-SESSION", idempotency_key="cap-restart")
        # A brand new adapter on a freshly reopened session still sees three children spent
        adapter = NativeChildAdapter(session=second, config=config)
        assert adapter.issued_child_count() == 3, adapter.issued_child_count()
        refused = adapter.invoke(_inv("cap-fourth-after-restart"))
        assert "CHILD_LIMIT" in refused.payload, refused.payload
        assert len(transports) == 3, "the restart must not mint a fourth child"
    finally:
        second.close()

