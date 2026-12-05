"""Every transport attempt, including retries, consumes a real Core reservation."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import threading

from zonghe_runtime.abi import OpenRunRequest
from zonghe_runtime.runtime.provider_transport import HttpRequest,HttpResponse,StreamResponse

CORE_ROOT=Path(__file__).resolve().parents[2].parent/'core'
# Core is a sibling checkout, not an installed dependency of this venv; the authority
# and workspace-identity helpers it owns are needed to build a legal host config.
if str(CORE_ROOT/'src') not in sys.path:sys.path.insert(0,str(CORE_ROOT/'src'))
from veritas.authority import TaskDraft
from veritas.owner_migration import workspace_identity


class BudgetWiringTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('zonghe_runtime.runtime.budgeted_model'),
                             'Provider requests need a per-attempt budget wrapper')
        from zonghe_runtime.runtime.budgeted_model import BudgetedTransport,NormalizedModelUsage
        from zonghe_runtime.runtime.real_core_client_v05 import RealCoreClientV05,ResourceBounds,CoreV05Refused
        self.Wrapper,self.Usage,self.Refused=BudgetedTransport,NormalizedModelUsage,CoreV05Refused
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        # A host config must name ONE authority source (Core: HOST_AUTHORITY_SOURCE_REQUIRED).
        # The old spec_ref route stores the raw spec as the authority record, which carries no
        # schema_version/admission_id, so a qualified Core refuses every non-view operation.
        # The legal route is Core's own draft admission (authority.admit_task), the same route
        # production uses; it yields a schema_version=3 authority with an admission id.
        draft=dict(draft_id='budget-wiring-draft',schema_version=3,user_intent='ask',
            request=dict(value='ask',origin='user'),
            success_conditions=[dict(value=dict(criterion_id='manual',description='user checks',
                evidence_method='human_review'),origin='user')],
            allowed_paths=[dict(value='.',origin='user')],repo_root=str(self.root))
        confirmation=dict(confirmation_id='budget-wiring-confirmation',
            draft_digest=TaskDraft.model_validate(draft).digest(),
            confirmed_by='fixture-operator',confirmed_by_user=True)
        budget=dict(requests=4,tool_calls=0,tokens=40,output_bytes=1200,wall_seconds=400)
        host=dict(task_id='task',workspace_id=workspace_identity(str(self.root))['workspace_id'],
                  draft=draft,confirmation=confirmation,
                  workspace_registry_path=str(self.root/'workspace-registry.sqlite3'),
                  entry_qualification='offline_disposable_v05',runtime_source_root=None,
                  budget=budget,capabilities=['read'],holder='native',
                  lease_expires_at='2999-01-01T00:00:00Z')
        path=self.root/'host.json';path.write_text(json.dumps(host),encoding='utf-8')
        self.client=RealCoreClientV05(core_root=CORE_ROOT,meta_root=self.root/'state',host_config=path)
        self.addCleanup(self.client.close)
        self.client.open_run(OpenRunRequest(spec_ref='task',idempotency_key='native'))
        self.bounds=ResourceBounds(requests=1,tool_calls=0,tokens=10,output_bytes=100,wall_seconds=100)
        self.request=HttpRequest(url='https://offline.invalid/',headers={},body=b'{}')

    def wrapper(self,transport):
        return self.Wrapper(transport=transport,core=self.client,bounds=self.bounds)

    def test_missing_usage_is_unknown_and_each_retry_reserves_again(self):
        class OfflineTransport:
            calls=0
            def send(inner,request,*,timeout_s):
                inner.calls+=1
                self.assertEqual(self.client.budget_view()['occupied']['requests'],inner.calls)
                return HttpResponse(status=503 if inner.calls==1 else 200,body=b'{}')
        transport=OfflineTransport(); wrapped=self.wrapper(transport)
        first=wrapped.send(self.request,timeout_s=1)
        second=wrapped.send(self.request,timeout_s=1)
        wrapped.finish_request(second,usage=self.Usage(tokens=3,source='adapter:reported_usage'))
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],13)
        self.assertEqual(self.client.budget_view()['occupied']['requests'],2)
        wrapped.fail_request(first)  # identical terminal ack cannot refund it
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],13)

    def test_exception_after_request_is_unknown_not_refunded(self):
        class OfflineTransport:
            def send(inner,request,*,timeout_s): raise TimeoutError('offline timeout')
        wrapped=self.wrapper(OfflineTransport())
        with self.assertRaises(TimeoutError): wrapped.send(self.request,timeout_s=1)
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],10)
        wrapped.fail_current_request()
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],10)

    def test_stream_exhaustion_waits_for_normalized_decoder_usage(self):
        class OfflineTransport:
            def stream(inner,request,*,timeout_s):
                return StreamResponse(200,{},iter([b'data: x',b'data: [DONE]']))
        wrapped=self.wrapper(OfflineTransport())
        response=wrapped.stream(self.request,timeout_s=1)
        self.assertEqual(list(response.lines),[b'data: x',b'data: [DONE]'])
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],10)
        wrapped.finish_request(response,usage=self.Usage(tokens=2,source='adapter:usage'))
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],2)

    def test_stream_early_close_and_cancel_keep_unknown(self):
        class OfflineTransport:
            cancelled=False
            def stream(inner,request,*,timeout_s): return StreamResponse(200,{},iter([b'one',b'two']))
            def cancel(inner): inner.cancelled=True
        transport=OfflineTransport();wrapped=self.wrapper(transport)
        response=wrapped.stream(self.request,timeout_s=1)
        self.assertEqual(next(response.lines),b'one');response.lines.close()
        wrapped.cancel();self.assertTrue(transport.cancelled)
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],10)

    def test_budget_exhaustion_prevents_next_transport_attempt(self):
        class OfflineTransport:
            calls=0
            def send(inner,request,*,timeout_s): inner.calls+=1; return HttpResponse(200,{},b'{}')
        transport=OfflineTransport();wrapped=self.wrapper(transport)
        for _ in range(4):
            response=wrapped.send(self.request,timeout_s=1)
            wrapped.finish_request(response,usage=self.Usage(tokens=None,source='adapter:usage_missing'))
        with self.assertRaises(self.Refused): wrapped.send(self.request,timeout_s=1)
        self.assertEqual(transport.calls,4)

    def test_cross_thread_cancel_never_writes_core_from_input_thread(self):
        started=threading.Event();cancelled=threading.Event();writes=[];errors=[]
        original=self.client.settle_usage
        def recorded(*args,**kwargs):
            writes.append(threading.get_ident());return original(*args,**kwargs)
        self.client.settle_usage=recorded
        class OfflineTransport:
            def send(inner,request,*,timeout_s):
                started.set()
                if not cancelled.wait(5):raise TimeoutError('test cancellation did not arrive')
                raise TimeoutError('cancelled offline request')
            def cancel(inner):cancelled.set()
        wrapped=self.wrapper(OfflineTransport())
        def request():
            try:wrapped.send(self.request,timeout_s=5)
            except TimeoutError:pass
            except BaseException as error:errors.append(error)
        owner=threading.Thread(target=request);owner.start()
        self.assertTrue(started.wait(5))
        input_thread=threading.get_ident();wrapped.cancel();owner.join(10)
        self.assertFalse(owner.is_alive());self.assertEqual(errors,[])
        self.assertNotIn(input_thread,writes)
        self.assertEqual(writes,[owner.ident])
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],10)

    def test_stream_assembled_response_alias_keeps_exact_request_usage(self):
        class OfflineTransport:
            def stream(inner,request,*,timeout_s):return StreamResponse(200,{},iter([b'data:x']))
        wrapped=self.wrapper(OfflineTransport())
        response=wrapped.stream(self.request,timeout_s=1);list(response.lines)
        assembled=HttpResponse(200,{},b'{"usage":{}}')
        wrapped.alias_response(response,assembled)
        wrapped.finish_request(assembled,usage=self.Usage(tokens=3,source='decoder:stream'))
        self.assertEqual(self.client.budget_view()['occupied']['tokens'],3)

    def _actual_decoder(self,*,streamed,retry=False):
        from types import SimpleNamespace
        from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
        from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
        message=dict(content=json.dumps(dict(kind='PROPOSE_FINISH',rationale='reply')))
        usage=dict(prompt_tokens=5,completion_tokens=2,total_tokens=7)
        class OfflineWire:
            calls=0
            def send(inner,request,*,timeout_s):
                inner.calls+=1
                if retry and inner.calls==1:return HttpResponse(503,{},b'{}')
                return HttpResponse(200,{},json.dumps(dict(choices=[dict(message=message,finish_reason='stop')],usage=usage)).encode())
            def stream(inner,request,*,timeout_s):
                inner.calls+=1
                return StreamResponse(200,{},iter([b'data: '+json.dumps(dict(choices=[dict(delta=message,finish_reason='stop')],usage=usage)).encode()+b'\n',b'data: [DONE]\n']))
        wire=OfflineWire()
        wrapped=self.Wrapper(transport=wire,core=self.client,
            bounds=ResourceBounds(requests=1,tool_calls=0,tokens=10,output_bytes=300,wall_seconds=100))
        spec=ProviderSpec(provider_id='offline',model='test',base_url='https://offline.invalid',api_key_env='UNUSED',
            streaming=streamed,rate_limit=RateLimitProfile(max_retries=1))
        adapter=OpenAICompatibleAdapter(spec,transport=wrapped,credential_resolver=lambda _:'synthetic',sleep=lambda _:None)
        result=adapter.propose(SimpleNamespace(text='explain'))
        self.assertEqual(result.kind.value,'PROPOSE_FINISH')
        measured=self.client.budget_view()['occupied']
        self.assertEqual(measured['tokens'],17 if retry else 7)
        self.assertEqual(measured['requests'],2 if retry else 1)
        self.assertEqual(wire.calls,2 if retry else 1)

    def test_actual_plain_decoder_and_real_core_share_normalized_usage(self):
        self._actual_decoder(streamed=False)

    def test_actual_stream_decoder_and_real_core_share_exact_alias_usage(self):
        self._actual_decoder(streamed=True)

    def test_actual_adapter_internal_retry_counts_every_provider_request(self):
        self._actual_decoder(streamed=False,retry=True)
