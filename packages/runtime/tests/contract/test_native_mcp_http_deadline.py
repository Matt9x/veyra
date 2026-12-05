"""No-socket original-deadline regression; retains late-read facts without accepting EOF."""
from datetime import datetime,timedelta,timezone
from types import SimpleNamespace
import hashlib
import pytest
import zonghe_runtime.runtime.native_mcp as module
from zonghe_runtime.runtime.real_core_client_v05 import McpResponse

@pytest.mark.parametrize('scenario',['trickle','late_eof','normal'])
def test_original_http_deadline_is_shared_by_every_phase(monkeypatch,scenario):
    elapsed=[0];reads=[];timeouts=[];closed=[]
    class Clock(datetime):
        @classmethod
        def now(cls,tz=None):return datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=elapsed[0])
    class Response:
        status=200
        original_headers=SimpleNamespace(raw=b'HTTP/1.1 200 ok\r\nContent-Type: application/json\r\n\r\n')
        def read1(self,size):
            reads.append(elapsed[0])
            elapsed[0]+=1 if scenario=='normal' else 4
            if scenario=='late_eof':return b'' if len(reads)==2 else b'x'
            return b'x' if len(reads)<4 else b''
    class Connection:
        def __init__(self,*a,**k):
            timeouts.append(k['timeout']);self.sock=SimpleNamespace(settimeout=lambda n:timeouts.append(n))
        def request(self,*a,**k):pass
        def getresponse(self):return Response()
        def close(self):closed.append(True)
    monkeypatch.setattr(module,'datetime',Clock)
    monkeypatch.setattr(module.time,'monotonic',lambda:elapsed[0])
    monkeypatch.setattr(module.http.client,'HTTPConnection',Connection)
    contract=SimpleNamespace(endpoint='http://127.0.0.1:7/mcp',endpoint_policy='numeric_loopback_fixture',limits=SimpleNamespace(max_raw_bytes=65536))
    transport=module.ExactMcpHttp(contract)
    claim=McpResponse(state='CLAIMED',run_id='run',claim_id='claim',sendable=True,endpoint=contract.endpoint,
        request_hex=b'{"jsonrpc":"2.0","id":"r","method":"ping"}'.hex(),headers={},deadline='2026-01-01T00:00:05Z')
    if scenario=='normal':
        result=transport.exchange(claim,operation='post_rpc')
        assert result.eof and result.body==b'xxx' and elapsed[0]==4
    else:
        with pytest.raises(module.NativeMcpRefused,match='MCP_DEADLINE_EXPIRED'):transport.exchange(claim,operation='post_rpc')
        assert elapsed[0]==8 and reads==[0,4]
        assert transport.last_transfer.eof is False
        expected=b'x' if scenario=='late_eof' else b'xx'
        assert transport.last_transfer.body==expected
        assert transport.last_transfer.observed_size==len(expected)
        assert transport.last_transfer.observed_sha256==hashlib.sha256(expected).hexdigest()
    assert closed and transport.connection is None
    assert min(timeouts)<5 and max(timeouts)==5
