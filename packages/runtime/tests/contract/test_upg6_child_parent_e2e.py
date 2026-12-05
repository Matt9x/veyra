"""Milestone E: one user task, split across two real children, integrated by the main agent.

The task is the shape the Goal describes: inspect three INDEPENDENT areas of an isolated repo.
The main agent delegates two of them to read-only children, receives each child's real result
with its source attached, and then produces the integrated answer itself.

What is asserted is the whole chain, not the pieces:
  1. the main agent really proposed the delegations (they are in its outbound requests);
  2. Core admitted each one and recorded a parent identity and a child identity
     (child_session_id is derived from the parent run id);
  3. the children really executed (their transports were called, the file was really read);
  4. each result came back carrying its source, as UNTRUSTED_CLAIM -- never as a verdict;
  5. the main agent used them in a follow-up turn and produced the integrated answer;
  6. Core still decided acceptance independently (core_decision is None on a plain response).

And the counter-example: when a child fails, the main agent must NOT render the missing result
as completed. The run ends without an integrated answer, and nothing is fabricated.

Deterministic local transports only: no network, no paid provider, no credentials.
"""
import json

from test_upg1_session_v05_composition import bounds, native_files, CORE, RUNTIME
from test_upg2_native_model_v2 import Transport, reply
from zonghe_runtime.runtime.native_child import NativeChildConfig, NativeChildAdapter
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession


def _model(provider_id, transport):
    return NativeModelAdapter(ProviderSpec(provider_id=provider_id, model="offline",
        base_url="https://example.invalid/v1", api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)), transport=transport,
        credential_resolver=lambda _: "")


def _child_config(factory):
    return NativeChildConfig(model_factory=factory,
        aggregate_bounds=ResourceBounds(requests=2, tool_calls=2, tokens=100, output_bytes=200000, wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
        tool_call_bounds=bounds())


def _host_with_delegation(host):
    data = json.loads(host.read_text(encoding="utf-8"))
    data["tool_effects"]["delegate_subagent"] = "PURE_READ"
    host.write_text(json.dumps(data), encoding="utf-8")
    return host


def test_main_agent_splits_a_task_across_two_children_and_integrates(tmp_path, monkeypatch):
    """One user task -> two real children -> real results with sources -> integrated answer."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    # three independent areas of the isolated repo
    (ws / "area_alpha.py").write_text("# alpha: 3 public functions\n", encoding="utf-8")
    (ws / "area_beta.py").write_text("# beta: 1 public function\n", encoding="utf-8")
    (ws / "area_gamma.py").write_text("# gamma: 5 public functions\n", encoding="utf-8")
    _host_with_delegation(host)

    # The main agent proposes two delegations in one batch, then integrates.
    parent_transport = Transport([
        reply("chat_completions", calls=(
            ("delegate_subagent", {"brief": {"objective": "count public functions in area_alpha.py"}}),
            ("delegate_subagent", {"brief": {"objective": "count public functions in area_beta.py"}}),
        )),
        reply("chat_completions", text="alpha=3 beta=1 total=4"),
    ])
    parent_model = _model("parent", parent_transport)

    # Each child reads its own area. Real transports, real tool dispatch, real Core.
    alpha_transport = Transport([reply("chat_completions", calls=(("read_file", {"path": "area_alpha.py"}),)),
        reply("chat_completions", text="alpha has 3 public functions")])
    beta_transport = Transport([reply("chat_completions", calls=(("read_file", {"path": "area_beta.py"}),)),
        reply("chat_completions", text="beta has 1 public function")])
    child_transports = [alpha_transport, beta_transport]
    cursor = {"index": 0}
    child_models = []

    def child_factory(**_context):
        transport = child_transports[cursor["index"]]
        cursor["index"] += 1
        model = _model("child", transport)
        child_models.append(model)
        return model

    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
        model=parent_model, permission_profile=profile, use_workspace_catalogue=True,
        native_child_config=_child_config(child_factory))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="milestone-e-split")
        result = session.execute_loop()

        # 1. the main agent really proposed both delegations. The outbound body carries the
        #    reviewed tool schemas; the delegation itself is recorded in the adapter, so that is
        #    where the objectives are checked -- not by string-matching the schema payload.
        adapter = session.broker.adapters["delegate_subagent"]
        assert len(adapter.invocations) == 2, adapter.invocations
        objectives = sorted(inv.args["brief"]["objective"] for inv in adapter.invocations)
        assert objectives == ["count public functions in area_alpha.py",
                              "count public functions in area_beta.py"], objectives

        # 2+3. both children really executed: two models built, each transport really called
        assert len(child_models) == 2, "two children must really have been constructed"
        for transport in child_transports:
            assert len(transport.requests) == 2, "each child really ran a full turn pair"
        # the children really read their own areas through the real read adapter
        assert len(session.broker.adapters["read_file"].invocations) == 2

        # 3. Core recorded a parent identity and distinct child identities under it
        assert adapter.last_child_session_id.startswith(session.run_id + ":child:")
        assert adapter.last_child_session_id != session.run_id

        # 4. results came back carrying their source, as UNTRUSTED_CLAIM, never as a verdict
        followup = parent_transport.requests[1].body.decode()
        assert "UNTRUSTED_CLAIM" in followup
        assert "alpha has 3 public functions" in followup
        assert "beta has 1 public function" in followup

        # 5. the main agent used them: a second turn happened and produced the integrated answer
        assert len(parent_transport.requests) == 2
        assert result.outcome.value == "RESPONSE_ENDED"
        assert result.public_text == "alpha=3 beta=1 total=4"

        # 6. Core still decides acceptance: a plain response carries no Core verdict
        assert result.core_decision is None
    finally:
        session.close()


def test_a_failed_child_is_not_reported_as_completed(tmp_path, monkeypatch):
    """COUNTER-EXAMPLE: when a child fails, the main agent must not fabricate its result."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    ws, host, profile = native_files(tmp_path)
    (ws / "area_alpha.py").write_text("# alpha\n", encoding="utf-8")
    _host_with_delegation(host)

    parent_transport = Transport([
        reply("chat_completions", calls=(
            ("delegate_subagent", {"brief": {"objective": "inspect area_alpha.py"}}),
        )),
        # If the loop wrongly continued, this turn would render a finished answer.
        reply("chat_completions", text="INTEGRATED: alpha complete"),
    ])
    parent_model = _model("parent", parent_transport)

    class ExplodingChild:
        """A child that dies before producing anything: the failure this test is about."""
        contract_version = 2
        def __init__(self):
            self._cancelled = __import__("threading").Event()
            self._transport = None
        def bind_tools(self, *_a, **_k):
            raise RuntimeError("child model binding failed")
        def propose(self, turn):
            raise RuntimeError("child model failed")
        def cancel(self):
            self._cancelled.set()

    made = []
    def child_factory(**_context):
        child = ExplodingChild()
        made.append(child)
        return child

    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=ws,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50, output_bytes=8192, wall_seconds=30),
        model=parent_model, permission_profile=profile, use_workspace_catalogue=True,
        native_child_config=_child_config(child_factory))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="milestone-e-failure")
        result = session.execute_loop()
        adapter = session.broker.adapters["delegate_subagent"]

        # the child really was attempted
        assert len(made) == 1
        assert len(adapter.invocations) == 1

        # the failure is reported as UNKNOWN, not as a result
        assert result.outcome.value != "RESPONSE_ENDED", "a failed child must not end as a response"

        # the main agent did NOT get to render an integrated answer: no second model turn
        assert len(parent_transport.requests) == 1, "the loop must not continue past a failed child"
        assert result.public_text != "INTEGRATED: alpha complete"

        # and Core never recorded a verdict for this run
        assert result.core_decision is None
    finally:
        session.close()

