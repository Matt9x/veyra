"""Real Session/Broker/native adapter/Loop composition; all transport/Core calls mocked."""
from types import SimpleNamespace
import pytest
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.native_mcp import NativeMcpAdapter, NativeMcpProducer
from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract,McpResponse,RealCoreClientV05
from zonghe_runtime.runtime.action import ActionAuthorization
from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration
from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass

def test_real_loop_running_boundary_logs_without_generic_settlement_or_usage(tmp_path,monkeypatch):
    import socket,subprocess
    def forbidden(*a,**k):raise AssertionError('NO_CORE_OR_OS_OR_USAGE')
    monkeypatch.setattr(subprocess.Popen,'__init__',forbidden);monkeypatch.setattr(socket,'create_connection',forbidden)
    contract=HostMcpContract(extension_id='ext',resource_id='server',startup_action='start',startup_descriptor={},package_root=str(tmp_path),
        manifest_path='manifest.json',package_digest='sha256:'+'a'*64,
        package_files=[dict(resource_id='server',kind='mcp_stdio_server',path='server.py',sha256='b'*64)],
        transport='stdio',executable='reviewed',executable_sha256='c'*64,argv=['reviewed'],cwd=str(tmp_path))
    arguments={'extension_id':'ext','resource_id':'server'}
    core=SimpleNamespace(prepare_tool_budget=lambda *a,**k:None,tool_budget_binding=lambda _:dict(reservation_id='res',actual_args=arguments),
        mcp_public_receipt=RealCoreClientV05.mcp_public_receipt,pending_approval_for=lambda _:SimpleNamespace(status='CONSUMED'),
        dispatch_started=lambda *a,**k:None,settle_tool_usage=forbidden,settle_effect=forbidden)
    producer=NativeMcpProducer(core=core,contract=contract,artifact_root=tmp_path,transport_factory=forbidden)
    def start(action):producer.start_action=action;producer.session_id='original-core-session'
    def initialize():
        producer.protocol_ready=True
        producer.protocol_state='READY'
        return McpResponse(state='OBSERVED',run_id='run',session_id=producer.session_id,protocol_state='READY')
    producer.start=start;producer.initialize=initialize
    adapter=NativeMcpAdapter(contract,tool_id='start',enabled=lambda:True);adapter.bind(producer)
    class Authorizer:
        def request_authorization(self,request,*,authority_epoch):
            return ActionAuthorization(decision='ALLOW',decided_under_authority_epoch=authority_epoch,binding_digest=request.identity.body_digest())
    broker=Broker(registry=ToolRegistry((ToolRegistration(tool_id='start',effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,permission_class=PermissionClass.COMMAND),)),
        authorizer=Authorizer(),adapter=adapter,adapters={'start':adapter})
    broker.budget_core=core
    session=object.__new__(RuntimeSession);session._native_mcp_starts={};session._native_mcp_phase_counts={}
    session.run_id='run';session._epoch=1;session.core=core;session.broker=broker
    session.extension_tools=SimpleNamespace(internal_mcp_adapters={'start':adapter});events=[]
    session._log=SimpleNamespace(append=lambda **event:events.append(event))
    loop=object.__new__(RuntimeLoop);loop.broker=broker;loop.core=core
    assert session._start_native_mcp(loop) is None
    assert producer.protocol_ready and adapter.lifecycle_pending(producer.start_action.invocation_id)
    assert any(e.get('attempt') is not None and e['attempt'].phase=='STARTED' for e in events)
    assert loop._last_core_process_known is False and loop._last_core_settlement_known is False
    import json
    running=[json.loads(e['detail']) for e in events if e['detail'].startswith('{') and 'NATIVE_LIFECYCLE' in e['detail']]
    assert len(running)==1 and running[0]['state']=='RUNNING' and running[0]['budget_known'] is False
