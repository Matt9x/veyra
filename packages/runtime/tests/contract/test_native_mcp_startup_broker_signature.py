"""Original Session path uses the real keyword-only Broker method; no transport/Core."""
from types import SimpleNamespace
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration
from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass
from zonghe_runtime.runtime.action import ActionAuthorization
from zonghe_runtime.runtime.loop import RunOutcome

def test_startup_reaches_real_broker_ask_without_positional_signature_stub():
    calls=[];events=[]
    def forbidden(*a,**k):raise AssertionError('NO_CORE_OR_TRANSPORT')
    class Authorizer:
        def request_authorization(self,request,*,authority_epoch):
            calls.append(request)
            return ActionAuthorization(decision='REQUIRE_HUMAN',decided_under_authority_epoch=authority_epoch,binding_digest=request.identity.body_digest())
    session=object.__new__(RuntimeSession);session.run_id='run';session._epoch=1;session._native_mcp_starts={}
    session._log=SimpleNamespace(append=lambda **event:events.append(event))
    producer=SimpleNamespace(protocol_ready=False,session_id=None)
    session.extension_tools=SimpleNamespace(internal_mcp_adapters={'startup':SimpleNamespace(
        enabled=lambda:True,producer=producer,contract=SimpleNamespace(extension_id='ext',resource_id='server',transport='stdio'))})
    session.core=SimpleNamespace(pending_approval_for=lambda _:SimpleNamespace(status='PENDING'))
    session.broker=Broker(registry=ToolRegistry((ToolRegistration(tool_id='startup',effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        permission_class=PermissionClass.COMMAND),)),authorizer=Authorizer(),adapter=SimpleNamespace(invoke=forbidden))
    result=session._start_native_mcp(SimpleNamespace(_settle_core_effect=forbidden))
    assert result.outcome is RunOutcome.ASKED_HUMAN and len(calls)==1
    assert producer.session_id is None
    assert calls[0].invocation_id.startswith('run:mcp-startup:')
    assert any(event['attempt'].phase=='DENIED' for event in events if event.get('attempt') is not None)
