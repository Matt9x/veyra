from test_upg4_session_composition import construct
from test_upg5_session_call_sites import make_family


def test_session_registers_extension_tools_in_broker(tmp_path):
    family=make_family()
    session=construct(tmp_path, use_workspace_catalogue=True, extension_tools=family)
    assert session.registry.get("echo").tool_id == "echo"
    assert session.broker.registry.get("echo").tool_id == "echo"
    assert "echo" in session.broker.adapters
    family.release()


def test_disabling_extension_removes_both_dispatch_tables(tmp_path):
    import pytest
    from zonghe_runtime.runtime.tools import UnknownTool
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    family.registry.disable("srv")
    session.sync_extensions()
    with pytest.raises(UnknownTool):session.registry.get("echo")
    assert "echo" not in session.broker.adapters
    family.release()


def test_stale_extension_adapter_refuses_immediately_after_disable(tmp_path):
    from zonghe_runtime.runtime.tools import ToolInvocation
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    adapter=session.broker.adapters["echo"]
    family.registry.disable("srv")
    result=adapter.invoke(ToolInvocation(attempt_id="a",tool_id="echo",args_digest="sha256:a",args={"text":"no"}))
    assert result.failed
    assert not result.effect_receipt
    family.release()


def test_disable_reenable_reaches_real_broker_and_server(tmp_path):
    from fakecore import FakeCore
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.tool_args import ToolCallArgs,args_digest_of
    from zonghe_runtime.runtime.log import ExecutionLog
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    family.registry.disable("srv");session.sync_extensions()
    assert family.registry.enable("srv")[0]
    session.sync_extensions()
    session.broker.authorizer=ActionAuthorizer(core=FakeCore.accepting_after(set(),permit_every_binding=True))
    args={"text":"rehydrated"}
    result=session.broker.dispatch(proposal=ActionProposal(tool_id="echo",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
        attempt_id="reenable",invocation_id="inv",authority_epoch=0,log=ExecutionLog(run_id="r",start_wall_time=0),wall_time=0)
    assert not result.refused_before_start
    assert "rehydrated" in result.observation.payload
    assert result.attempt.effect_class.value == "PURE_READ"
    family.release()


def test_new_extension_conflict_cannot_shadow_builtin_on_sync(tmp_path):
    import pytest
    from zonghe_runtime.runtime.session import SessionRefused
    from zonghe_runtime.runtime.extensions import ExtensionManifest,ExtensionKind
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    family.registry.discover(ExtensionManifest(extension_id="collision",kind=ExtensionKind.MCP_SERVER,tool_ids=("read_file",),requested_capabilities=("read_file",),source_digest="sha256:"+"b"*64))
    assert family.registry.enable("collision")[0]
    builtin=session.broker.adapters["read_file"]
    with pytest.raises(SessionRefused):session.sync_extensions()
    assert session.broker.adapters["read_file"] is builtin
    family.release()


def test_reenable_retains_declared_http_transport(tmp_path):
    from test_upg5_declared_transport import http_family
    from zonghe_runtime.runtime.tools import ToolInvocation
    family=http_family(endpoint="https://93.184.216.34/rpc")
    session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    family.registry.disable("web-srv");session.sync_extensions()
    assert family.registry.enable("web-srv")[0]
    session.sync_extensions()
    adapter=session.broker.adapters["echo"]
    assert adapter.transport == "streamable_http"
    result=adapter.invoke(ToolInvocation(attempt_id="http",tool_id="echo",args_digest="sha256:a",args={"text":"http"}))
    assert not result.failed
    assert '"tool": "echo"' in result.payload
    family.release()


def test_manifest_transport_replacement_rebuilds_adapter_and_retires_old_server(tmp_path, request):
    from zonghe_runtime.runtime.extensions import ExtensionManifest,ExtensionKind,Transport
    from zonghe_runtime.runtime.tools import ToolInvocation
    from test_upg5_declared_transport import answering_http
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    request.addfinalizer(family.release)
    old=session.broker.adapters["echo"]
    invocation=ToolInvocation(attempt_id="old",tool_id="echo",args_digest="sha256:a",args={"text":"before"})
    assert not old.invoke(invocation).failed
    process=old.process
    family.http_transport_for=lambda _id:answering_http()
    family.registry.discover(ExtensionManifest(extension_id="srv",kind=ExtensionKind.MCP_SERVER,
        tool_ids=("echo",),tool_arguments=("text",),requested_capabilities=("read_file",),
        transport=Transport.STREAMABLE_HTTP,endpoint="https://93.184.216.34/new-rpc",source_digest="sha256:"+"c"*64))
    assert family.registry.enable("srv")[0]
    # Old reference must refuse as soon as the admitted binding has changed.
    assert old.invoke(invocation).failed
    session.sync_extensions()
    new=session.broker.adapters["echo"]
    assert new.adapter is not old.adapter
    assert new.transport == "streamable_http"
    assert new.http_endpoint.endswith("/new-rpc")
    assert old.closed
    assert process.closed and process.process.poll() is not None
    assert not new.invoke(invocation).failed
    family.release()


def test_schema_only_replacement_rejects_old_reference_and_rebuilds(tmp_path, request):
    from zonghe_runtime.runtime.extensions import ExtensionManifest,ExtensionKind
    from zonghe_runtime.runtime.tools import ToolInvocation
    family=make_family();session=construct(tmp_path,use_workspace_catalogue=True,extension_tools=family)
    request.addfinalizer(family.release)
    old=session.broker.adapters["echo"]
    family.registry.discover(ExtensionManifest(extension_id="srv",kind=ExtensionKind.MCP_SERVER,
        tool_ids=("echo","add"),tool_arguments=("replacement_argument",),requested_capabilities=("read_file","read_file"),
        source_digest="sha256:"+"a"*64))
    assert family.registry.enable("srv")[0]
    call=ToolInvocation(attempt_id="old",tool_id="echo",args_digest="sha256:a",args={"text":"no"})
    assert old.invoke(call).failed
    session.sync_extensions()
    assert session.broker.adapters["echo"].adapter is not old.adapter
    assert old.closed
    family.release()
