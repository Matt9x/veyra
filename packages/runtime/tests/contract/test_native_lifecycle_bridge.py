"""Lifecycle bridge component controls; actual Core qualification is separate."""
from types import SimpleNamespace
from pathlib import Path
import sys, time
from datetime import datetime,timezone,timedelta
from zonghe_runtime.runtime.tool_args import args_digest_of


def test_job_started_binds_core_id_and_terminal_settles_once(tmp_path):
    from zonghe_runtime.runtime.native_lifecycle import NativeLifecycleBridge
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry, NativeJobConfig, NativeJobBinding
    events=[]
    class Core:
        def host_job_started(self, **kw):
            events.append(('started',kw)); return SimpleNamespace(job_id='core-id')
        def host_job_alive(self, **kw): events.append(('alive',kw))
        def host_job_terminal(self, **kw):
            events.append(('terminal',kw)); return SimpleNamespace(state='KNOWN',effect_closed=True,output_bytes_floor=6)
        def settle_tool_usage(self, *args, **kw):
            events.append(('usage',kw)); return SimpleNamespace(outcome_certainty='known',overrun=False)
    bridge=NativeLifecycleBridge(core=Core(),artifact_root=tmp_path/'artifacts')
    registry=NativeJobRegistry(root=tmp_path/'jobs',workspace=tmp_path,run_id='run',
        config=NativeJobConfig((('python',sys.executable),),max_lifetime_s=3,max_output_bytes=4096),reporter=bridge.report_job)
    bridge.registry=registry
    args={'argv':['python','-I','-u','-c','print("bytes")']}
    binding=NativeJobBinding('run','inv','res',args_digest_of(args),1,'owner','attempt')
    bridge.bind_job(binding,args,'binding')
    record=registry.start(binding,args)
    until=time.monotonic()+3
    while registry._owned(record['job_id']).state=='RUNNING' and time.monotonic()<until:
        registry.catalogue(); time.sleep(.02)
    registry.catalogue(); registry.catalogue()
    assert registry.runtime_job_for('core-id')==record['job_id']
    assert [event for event,_ in events].count('terminal')==1
    assert [event for event,_ in events].count('usage')==1
    terminal=next(value['terminal'] for event,value in events if event=='terminal')
    assert terminal.phase=='terminal' and terminal.process_ref.owned_pid>0
    assert terminal.stdout_artifact_id!=terminal.stderr_artifact_id
    assert bridge.completions['inv'].state=='KNOWN'
    registry.shutdown()


def test_git_uses_core_selection_program_and_original_distinct_raw_pairs(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_lifecycle import NativeLifecycleBridge
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    from zonghe_runtime.runtime.native_commands import NativeCommandCapture
    from zonghe_runtime.runtime.real_core_client_v05 import ExecutionPlan
    from zonghe_runtime.runtime.tools import ToolInvocation
    calls=[]
    metadata_plan=ExecutionPlan(execution_argv=[sys.executable,'metadata'],execution_cwd=str(tmp_path),timeout_s=3,deadline_utc=None)
    final_plan=ExecutionPlan(execution_argv=[sys.executable,'CORE-EXACT-FINAL','allowed.txt'],execution_cwd=str(tmp_path),timeout_s=3,
        deadline_utc=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
    class Core:
        def host_git_select_paths(self,**kw):
            calls.append(('selection',kw));return SimpleNamespace(invocation_id='inv',plan_id='plan',reservation_id='res',
                state='READY',final=final_plan,selection_id='selected')
        def host_submit_git_result(self,**kw):
            calls.append(('final',kw));return SimpleNamespace(invocation_id='inv',reservation_id='res',state='KNOWN',effect_closed=True,output_bytes_floor=18)
        def settle_tool_usage(self,*args,**kw):
            calls.append(('usage',kw));return SimpleNamespace(outcome_certainty='known',overrun=False)
    bridge=NativeLifecycleBridge(core=Core(),artifact_root=tmp_path/'artifacts')
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64),
        path_policy=lambda: (_ for _ in ()).throw(AssertionError('Runtime must not select authorization paths')),lifecycle=bridge)
    adapter.dispatch_bindings['attempt']='inv'
    adapter.plans['inv']=SimpleNamespace(plan_id='plan',invocation_id='inv',reservation_id='res',metadata=metadata_plan,
        limits=SimpleNamespace(max_metadata_bytes=1024))
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *a,**kw: {})
    def run(invocation,plan,maximum):
        body=b'allowed.txt\0' if plan is metadata_plan else b'output'
        capture=NativeCommandCapture('attempt',body,b'',True,True,0,'SUCCEEDED',len(body),1,
            123 if plan is metadata_plan else 456,'owned','',tuple(plan.execution_argv),plan.execution_cwd,'windows_job',True)
        adapter.last_capture=capture;adapter.phase_captures.append(capture);adapter.last_total_observed_bytes+=len(body)
        calls.append(('run',plan));return capture
    monkeypatch.setattr(adapter,'_run_plan',run)
    result=adapter.invoke(ToolInvocation('attempt','git_diff','digest',{}))
    assert result.capture_complete and not result.outcome_unknown
    assert [value for kind,value in calls if kind=='run']==[metadata_plan,final_plan]
    selection=next(value['metadata'] for kind,value in calls if kind=='selection')
    final=next(value['final'] for kind,value in calls if kind=='final')
    assert selection.process_ref.owned_pid!=final.process_ref.owned_pid
    assert selection.stdout_artifact_id!=final.stdout_artifact_id
    assert next(value['actual'].output_bytes for kind,value in calls if kind=='usage')==18
    assert len(list((tmp_path/'artifacts'/'raw').glob('*.bin')))==4


def test_owner_ticker_polls_after_reply_and_never_publishes_other_selected_task():
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    import threading
    backend=NativeDesktopBackend.__new__(NativeDesktopBackend)
    owner=threading.get_ident();poll=[];publish=[]
    backend._facade=SimpleNamespace(has_native_live_jobs=True,native_job_tick=lambda:poll.append(threading.get_ident()) or True)
    backend._facade_task='old';backend._lock=threading.RLock()
    backend._snapshot={'activeSessionId':'old','header':{'execution':'FINISHED'}}
    backend._publish=lambda execution:publish.append(execution)
    backend._tick_native_jobs()
    assert poll==[owner] and publish==['FINISHED']
    backend._snapshot['activeSessionId']='another'
    backend._tick_native_jobs()
    assert poll==[owner,owner] and publish==['FINISHED']


def test_related_task_and_select_are_refused_while_owned_job_remains():
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.contracts import DesktopRequest
    from zonghe_runtime.desktop.service import ServiceError
    import threading,pytest
    backend=NativeDesktopBackend.__new__(NativeDesktopBackend)
    backend._lock=threading.RLock();backend._facade=SimpleNamespace(has_native_live_jobs=True)
    backend._snapshot={'activeSessionId':'current'};backend._tasks={'current':{},'other':{}}
    request=DesktopRequest('follow','workbench.submitMessage',dict(kind='follow_up',content='follow'))
    with pytest.raises(ServiceError,match='NATIVE_JOBS_ACTIVE'):backend._create_related_task(request,'follow_up')
    with pytest.raises(ServiceError,match='NATIVE_JOBS_ACTIVE'):backend._select('other')


def test_running_native_job_loop_never_generic_settles():
    from zonghe_runtime.runtime.loop import RuntimeLoop
    from zonghe_runtime.runtime.native_lifecycle import LifecycleSettlement
    loop=RuntimeLoop.__new__(RuntimeLoop)
    def forbidden(*args,**kwargs):raise AssertionError('Running must not generic settle')
    loop.core=SimpleNamespace(settle_effect=forbidden)
    adapter=SimpleNamespace(lifecycle_settlement=lambda inv:LifecycleSettlement(False,None,'JOB_RUNNING_RESERVATION_HELD'))
    loop.broker=SimpleNamespace(adapters={'job_start':adapter},settle_budget_usage=forbidden)
    records=[]
    loop._settle_to_core(SimpleNamespace(attempt=SimpleNamespace(proposal=SimpleNamespace(tool_id='job_start')),refused_before_start=False,lifecycle_pending=True),
        invocation_id='inv',epoch=1,log=SimpleNamespace(append=lambda **row:records.append(row)),wall_time=1)
    assert not loop._last_core_settlement_known and 'RUNNING' in records[0]['detail']


def test_unknown_git_metadata_does_not_dispatch_final_and_holds_unknown_usage(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_lifecycle import NativeLifecycleBridge
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    from zonghe_runtime.runtime.native_commands import NativeCommandCapture
    from zonghe_runtime.runtime.tools import ToolInvocation
    calls=[]
    class Core:
        def host_git_select_paths(self,**kw):
            calls.append('selection');assert not kw['metadata'].capture_complete
            return SimpleNamespace(invocation_id='inv',plan_id='plan',reservation_id='res',state='UNKNOWN',final=None)
        def host_submit_git_result(self,**kw):raise AssertionError('Unknown metadata cannot dispatch final')
        def settle_tool_usage(self,*args,**kw):calls.append(kw['actual'])
        def settle_usage(self,*args,**kw):raise AssertionError('Post-STARTED metadata cannot use zero release')
    bridge=NativeLifecycleBridge(core=Core(),artifact_root=tmp_path/'artifacts')
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64),path_policy=lambda:None,lifecycle=bridge)
    adapter.dispatch_bindings['attempt']='inv';adapter.plans['inv']=SimpleNamespace(plan_id='plan',reservation_id='res',metadata='original',limits=SimpleNamespace(max_metadata_bytes=1024))
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *a,**kw:{})
    def run(inv,plan,maximum):
        calls.append('metadata')
        capture=NativeCommandCapture('attempt',b'partial',b'',False,True,None,'OUTCOME_UNKNOWN',7,1,123,'owned','TIMEOUT',
            (sys.executable,'metadata'),str(tmp_path),'windows_job',True)
        adapter.phase_captures.append(capture);adapter.last_total_observed_bytes=7;return capture
    monkeypatch.setattr(adapter,'_run_plan',run)
    result=adapter.invoke(ToolInvocation('attempt','git_status','digest',{}))
    assert result.outcome_unknown and not result.capture_complete and calls==['metadata','selection',None]
    assert len(list((tmp_path/'artifacts'/'raw').glob('*.bin')))==2


def test_unapproved_git_metadata_cannot_be_published_or_read_by_guessing(tmp_path):
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.service import ServiceError
    import pytest
    facade=IntegratedDesktopFacade.__new__(IntegratedDesktopFacade)
    bridge=SimpleNamespace(completions={})
    facade._session=SimpleNamespace(broker=SimpleNamespace(adapters={'git_status':SimpleNamespace(lifecycle=bridge)}))
    artifact='native:task:inv:metadata:stdout'
    assert not facade.native_raw_public(artifact)
    bridge.completions['task:inv']=SimpleNamespace(state='UNKNOWN')
    assert not facade.native_raw_public(artifact)
    bridge.completions['task:inv']=SimpleNamespace(state='KNOWN')
    assert facade.native_raw_public(artifact)
    backend=NativeDesktopBackend.__new__(NativeDesktopBackend)
    backend._snapshot={'activeSessionId':'task','artifacts':[]}
    backend._starts={'start':dict(task_id='task',payload={'workspacePath':str(tmp_path)},host={'capabilities':['read'],'artifact_root':str(tmp_path/'artifacts')})}
    backend.config=SimpleNamespace(workspace_allowlist=(tmp_path,))
    with pytest.raises(ServiceError,match='UNKNOWN_ARTIFACT'):backend._read_artifact({'artifactId':artifact})


def test_idle_owner_lost_lease_only_signals_owned_tree_and_submits_terminal_facts():
    from zonghe_runtime.runtime.session import RuntimeSession
    import threading
    events=[]
    job=SimpleNamespace(terminal_reported=False,tree=SimpleNamespace(reclaimed_known=False,_process=SimpleNamespace(poll=lambda:0)))
    registry=SimpleNamespace(closed=False,jobs={'owned':job},lock=threading.RLock(),
        _record=lambda job:job.terminal_reported,_signal=lambda job,reason:events.append(('signal',reason)),
        _refresh=lambda job:events.append(('terminal',None)),catalogue=lambda:events.append(('ALIVE-disallowed',None)))
    session=RuntimeSession.__new__(RuntimeSession)
    session.native_jobs=registry;session._require_owner_thread=lambda:None
    session._heartbeat_writer=lambda:events.append(('heartbeat',None)) or False
    session.poll_native_jobs()
    assert events==[('heartbeat',None),('signal','OWNER_LEASE_LOST'),('terminal',None)]


def test_core_deterministic_preplan_refusal_requests_verified_zero_release():
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration
    from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused,ResourceBounds,UsageSettlementResult
    events=[]
    class BudgetCore:
        def prepare_tool_budget(self,*args,**kw):events.append('reserved')
        def tool_budget_binding(self,invocation):return {'reservation_id':'original','actual_args':{}}
        def settle_usage(self,reservation_id,**kw):
            assert reservation_id=='original' and kw['actual']==ResourceBounds(requests=0,tool_calls=0,tokens=0,output_bytes=0,wall_seconds=0)
            assert kw['outcome_certainty']=='known' and kw['release'] is True
            events.append('Core-verified-release')
            return UsageSettlementResult(reservation_id='original',actual=kw['actual'],outcome_certainty='known',released=True,overrun=False)
    def prepare(**kw):raise CoreV05Refused('GIT_SCOPE_REFUSED')
    def forbidden(**kw):raise AssertionError('No authorization or process after refused plan')
    adapter=SimpleNamespace(prepare_dispatch=prepare,invoke=forbidden)
    broker=Broker(registry=ToolRegistry((ToolRegistration('git_status',EffectClass.PURE_READ,PermissionClass.READ),)),
        authorizer=SimpleNamespace(request_authorization=forbidden),adapter=adapter)
    broker.budget_core=BudgetCore();broker.tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=1024,wall_seconds=3)
    result=broker.dispatch(proposal=ActionProposal('git_status','digest'),attempt_id='attempt',invocation_id='inv',authority_epoch=1,
        log=ExecutionLog(run_id='run',start_wall_time=0),wall_time=0)
    assert result.refused_before_start and events==['reserved','Core-verified-release']


def test_preplan_transport_or_contract_failure_never_requests_zero_release():
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration
    from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.real_core_client_v05 import CoreContractViolation,ResourceBounds
    for error in (TimeoutError('transport missing'),CoreContractViolation('invalid contract')):
        events=[]
        def prepare(**kw):raise error
        def release(*args,**kw):events.append('forbidden-release')
        core=SimpleNamespace(prepare_tool_budget=lambda *a,**kw:None,settle_usage=release)
        adapter=SimpleNamespace(prepare_dispatch=prepare)
        broker=Broker(registry=ToolRegistry((ToolRegistration('git_status',EffectClass.PURE_READ,PermissionClass.READ),)),
            authorizer=None,adapter=adapter)
        broker.budget_core=core;broker.tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=1024,wall_seconds=3)
        result=broker.dispatch(proposal=ActionProposal('git_status','digest'),attempt_id='attempt',invocation_id='inv',authority_epoch=1,
            log=ExecutionLog(run_id='run',start_wall_time=0),wall_time=0)
        assert result.refused_before_start and not events


def test_git_program_deadline_prevents_final_spawn_without_one_second_left(tmp_path,monkeypatch):
    adapter,events,clock=deadline_git_fixture(tmp_path,monkeypatch,metadata_seconds=4.1,core_wait=0)
    from zonghe_runtime.runtime.tools import ToolInvocation
    result=adapter.invoke(ToolInvocation('attempt','git_status','digest',{}))
    assert result.outcome_unknown and events==[('spawn','metadata',5),('usage',None)]
    assert len(adapter.phase_captures)==1 and adapter.last_total_observed_bytes==11


def test_git_known_usage_measures_whole_program_elapsed_once(tmp_path,monkeypatch):
    adapter,events,clock=deadline_git_fixture(tmp_path,monkeypatch,metadata_seconds=.2,core_wait=.1)
    from zonghe_runtime.runtime.tools import ToolInvocation
    result=adapter.invoke(ToolInvocation('attempt','git_status','digest',{}))
    assert result.capture_complete and not result.outcome_unknown
    actual=next(event[1] for event in events if event[0]=='usage')
    assert actual.wall_seconds==1 # 0.2 + Core0.1 + 0.2 + Core0.1, rounded once.
    assert [event for event in events if event[0]=='spawn']==[('spawn','metadata',5),('spawn','final',4)]


def deadline_git_fixture(tmp_path,monkeypatch,*,metadata_seconds,core_wait):
    from zonghe_runtime.runtime.native_lifecycle import NativeLifecycleBridge
    from zonghe_runtime.runtime.native_git import NativeGitAdapter,NativeGitConfig
    from zonghe_runtime.runtime.native_commands import NativeCommandCapture
    from zonghe_runtime.runtime.real_core_client_v05 import ExecutionPlan
    events=[];clock=[0.]
    metadata_plan=ExecutionPlan(execution_argv=[sys.executable,'metadata'],execution_cwd=str(tmp_path),timeout_s=5,deadline_utc=None)
    final_plan=ExecutionPlan(execution_argv=[sys.executable,'final'],execution_cwd=str(tmp_path),timeout_s=5,
        deadline_utc=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
    class Core:
        def host_git_select_paths(self,**kw):
            clock[0]+=core_wait
            return SimpleNamespace(invocation_id='inv',plan_id='plan',reservation_id='res',state='READY',final=final_plan,selection_id='selection')
        def host_submit_git_result(self,**kw):
            clock[0]+=core_wait
            return SimpleNamespace(invocation_id='inv',reservation_id='res',state='KNOWN',effect_closed=True,output_bytes_floor=17)
        def settle_tool_usage(self,*args,**kw):
            events.append(('usage',kw['actual']));return SimpleNamespace(outcome_certainty='known' if kw['actual'] else 'unknown',overrun=False)
    class Runner:
        def __init__(self,**kw):self.timeout=kw['config'].max_timeout_s;self.last_capture=None
        def invoke(self,invocation):
            phase=invocation.args['argv'][-1]
            events.append(('spawn',phase,self.timeout));clock[0]+=metadata_seconds if phase=='metadata' else .2
            body=b'answer.txt\0' if phase=='metadata' else b'output'
            self.last_capture=NativeCommandCapture('attempt',body,b'',True,True,0,'SUCCEEDED',len(body),1,
                123 if phase=='metadata' else 456,'owned','',tuple(invocation.args['argv']),str(tmp_path),'windows_job',True)
        def cancel(self):pass
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.repository_git_metadata',lambda *a,**kw:{})
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.NativeCommandAdapter',Runner)
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.time',SimpleNamespace(monotonic=lambda:clock[0]))
    bridge=NativeLifecycleBridge(core=Core(),artifact_root=tmp_path/'artifacts')
    adapter=NativeGitAdapter(workspace_root=tmp_path,config=NativeGitConfig(sys.executable,'a'*64,max_timeout_s=5),path_policy=lambda:None,lifecycle=bridge)
    adapter.dispatch_bindings['attempt']='inv';adapter.plans['inv']=SimpleNamespace(plan_id='plan',reservation_id='res',metadata=metadata_plan,limits=SimpleNamespace(max_metadata_bytes=1024))
    return adapter,events,clock


def test_delayed_ready_core_utc_deadline_never_restarts_relative_timeout(tmp_path,monkeypatch):
    adapter,events,clock=deadline_git_fixture(tmp_path,monkeypatch,metadata_seconds=.2,core_wait=.1)
    from zonghe_runtime.runtime.real_core_client_v05 import ExecutionPlan
    from zonghe_runtime.runtime.tools import ToolInvocation
    # The response was READY at Core, but its original deadline elapsed before delivery.
    stale=ExecutionPlan(execution_argv=[sys.executable,'final'],execution_cwd=str(tmp_path),timeout_s=5,
        deadline_utc='2026-10-14T00:00:01+00:00')
    def selection(**kw):
        return SimpleNamespace(invocation_id='inv',plan_id='plan',reservation_id='res',state='READY',final=stale,selection_id='selection')
    adapter.lifecycle.core.host_git_select_paths=selection
    class FrozenUtc(datetime):
        @classmethod
        def now(cls,tz=None):return cls(2026,10,14,0,0,2,tzinfo=timezone.utc)
    monkeypatch.setattr('zonghe_runtime.runtime.native_git.datetime',FrozenUtc,raising=False)
    result=adapter.invoke(ToolInvocation('attempt','git_status','digest',{}))
    assert result.outcome_unknown and events==[('spawn','metadata',5),('usage',None)]
    assert len(adapter.phase_captures)==1


def test_unknown_unreclaimed_owned_tree_still_occupies_live_limit(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobConfig,NativeJobBinding,NativeJobRefused
    import pytest
    config=NativeJobConfig((('python',sys.executable),),max_lifetime_s=5,max_output_bytes=4096,max_live_jobs=1)
    registry=NativeJobRegistry(root=tmp_path/'jobs',workspace=tmp_path,run_id='run',config=config)
    args={'argv':['python','-I','-c','import time;time.sleep(5)']}
    def binding(inv):return NativeJobBinding('run',inv,'res-'+inv,args_digest_of(args),1,'owner',inv)
    try:
        record=registry.start(binding('one'),args)
        owned=registry._owned(record['job_id']);owned.state='UNKNOWN'
        assert not owned.tree.reclaimed_known
        def forbidden():raise AssertionError('A protected UNKNOWN tree must consume its live slot before OS construction')
        with monkeypatch.context() as scoped:
            scoped.setattr(registry,'_refresh',lambda job:None)
            scoped.setattr('zonghe_runtime.runtime.native_jobs._OwnedProcessTree',forbidden)
            with pytest.raises(NativeJobRefused,match='LIVE_JOB_LIMIT'):registry.start(binding('two'),args)
    finally:registry.shutdown()


def test_native_read_with_no_declared_write_targets_reaches_adapter_with_edit_journal(tmp_path):
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration,ToolOutcome
    from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass
    from zonghe_runtime.runtime.log import ExecutionLog
    from zonghe_runtime.runtime.native_edit_journal import NativeEditJournal
    from zonghe_runtime.runtime.native_paths import NativePathPolicy
    from fakecore import FakeCore
    calls=[]
    def invoke(inv):calls.append(inv);return ToolOutcome(inv.attempt_id,'observed','digest')
    registry=ToolRegistry((ToolRegistration('git_status',EffectClass.PURE_READ,PermissionClass.READ),))
    journal=NativeEditJournal(tmp_path/'journal.json',policy=lambda:NativePathPolicy(tmp_path,read_scopes=('.',),write_scopes=()),task_id='task',run_id='run')
    from zonghe_runtime.runtime.action import ActionIdentity
    digest=ActionIdentity('attempt','git_status','digest').body_digest()
    broker=Broker(registry=registry,authorizer=ActionAuthorizer(core=FakeCore(authority_epoch=1,allow_actions={digest})),adapter=SimpleNamespace(invoke=invoke),workspace_root=tmp_path)
    result=broker.dispatch(proposal=ActionProposal('git_status','digest'),attempt_id='attempt',invocation_id='inv',authority_epoch=1,
        log=ExecutionLog(run_id='run',start_wall_time=0),wall_time=0,journal=journal)
    assert result.started and calls and not journal._records


def test_initial_opened_run_projects_without_repeating_heavy_core_view(tmp_path):
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.contracts import DesktopRequest
    from zonghe_runtime.desktop.service import empty_snapshot
    import threading
    backend=NativeDesktopBackend.__new__(NativeDesktopBackend);calls=[]
    record={'task_id':'task','payload':{'workspacePath':str(tmp_path)},'host':{'draft':{'verification_plan':[]}}}
    backend._lock=threading.RLock();backend._starts={'start':record};backend._tasks={'task':record}
    backend._rows=[];backend._snapshot=empty_snapshot(None);backend._snapshot['activeSessionId']='task'
    backend._snapshot['header']['taskId']='task';backend._snapshot['sessions']=[]
    backend.config=SimpleNamespace(provider_service=SimpleNamespace(catalogue=lambda:[SimpleNamespace(selected=True,configured=True)]),native_command_config=None)
    backend._write_start_locked=lambda record:None;backend._persist_projection_locked=lambda:None;backend._update_timeline_locked=lambda:None
    backend._facade=SimpleNamespace(_session=SimpleNamespace(_opened=True,admitted=True,run_id='Core-opened-run',closed=False));backend._facade_task='task'
    backend._bind_facade=lambda record:None;backend._execute=lambda:calls.append('execute')
    backend._activity_observer_stop=None;backend._activity_errors={} # seeded by __init__ (backend.py:128-129); this harness bypasses __init__, and _publish_opened_run's observational except-path accounts into _activity_errors
    backend._publish=lambda *a,**kw:calls.append('heavy-Core-view')
    backend._start(DesktopRequest('start','workbench.start',record['payload']))
    assert calls==['execute'] and backend._snapshot['header']['runId']=='Core-opened-run'
    assert backend._snapshot['header']['verdict']=='UNKNOWN'


def test_real_pending_ticket_projects_before_heavy_view_and_expired_ticket_does_not():
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.service import empty_snapshot
    import threading,pytest
    for expired in (False,True):
        backend=NativeDesktopBackend.__new__(NativeDesktopBackend)
        ticket=SimpleNamespace(request_id='real-Core-ticket',action='job_start',actual_args={'argv':['python','job.py']},args_digest='args',
            expires_at=(datetime.now(timezone.utc)+timedelta(seconds=-1 if expired else 30)).isoformat(),authority_revision=1,invocation_id='inv',status='PENDING')
        def heavy():raise RuntimeError('stop at deliberately heavy view')
        backend._facade=SimpleNamespace(native_approval_records=lambda:(ticket,),view=heavy)
        backend._facade_task='task';backend._snapshot=empty_snapshot(None);backend._snapshot['activeSessionId']='task'
        backend._snapshot['header']['verdict']='UNKNOWN'
        backend._lock=threading.RLock();backend._rows=[]
        backend._update_timeline_locked=lambda:None;backend._persist_projection_locked=lambda:None
        backend._approval_commands={} # seeded by __init__ (backend.py:158); this harness bypasses __init__, and _actionable_approvals_locked consumes this ledger before the heavy view
        run=SimpleNamespace(outcome='ASKED_HUMAN',termination_reason='APPROVAL_REQUIRED:real-Core-ticket')
        with pytest.raises(RuntimeError,match='heavy view'):backend._publish('ASKED_HUMAN',run)
        assert bool(backend._snapshot['pendingApprovals']) is (not expired)
        assert backend._snapshot['header']['verdict']=='UNKNOWN'


def test_windows_natural_exit_before_deadline_with_late_owner_poll_is_complete(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobConfig,NativeJobBinding,_owned_windows_tree_empty
    import pytest,os
    if os.name!='nt':pytest.skip('Windows Job Object accounting control')
    facts=[];registry=NativeJobRegistry(root=tmp_path/'jobs',workspace=tmp_path,run_id='run',
        config=NativeJobConfig((('python',sys.executable),),max_lifetime_s=1,max_output_bytes=4096),reporter=facts.append)
    args={'argv':['python','-I','-u','-c','import time;print("natural",flush=True);time.sleep(.1)']}
    try:
        record=registry.start(NativeJobBinding('run','inv','res',args_digest_of(args),1,'owner','attempt'),args)
        time.sleep(.4)
        assert _owned_windows_tree_empty(registry._owned(record['job_id']).tree)
        time.sleep(.9) # The original owner is deliberately unavailable past the timer.
        registry.catalogue();capture=registry.capture(record['job_id'])
        assert capture.exit_code==0 and capture.capture_complete and not capture.reason and capture.reclaimed
        assert facts[-1].event=='TERMINAL' and facts[-1].capture_complete
        print({'case':'natural-exit-late-owner','pid':capture.process_id,'exit':capture.exit_code,'complete':capture.capture_complete,'reclaimed':capture.reclaimed,'reason':capture.reason})
    finally:registry.shutdown()


def test_windows_exited_parent_with_live_descendant_still_times_out(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobConfig,NativeJobBinding,_owned_windows_tree_empty
    import pytest,os
    if os.name!='nt':pytest.skip('Windows Job Object accounting control')
    registry=NativeJobRegistry(root=tmp_path/'jobs',workspace=tmp_path,run_id='run',
        config=NativeJobConfig((('python',sys.executable),),max_lifetime_s=1,max_output_bytes=4096))
    source="import subprocess,sys;subprocess.Popen([sys.executable,'-I','-c',\"import pathlib,os,time;pathlib.Path('descendant-pid').write_text(str(os.getpid()));time.sleep(60)\"]);print('parent exited',flush=True)"
    args={'argv':['python','-I','-u','-c',source]}
    try:
        record=registry.start(NativeJobBinding('run','inv','res',args_digest_of(args),1,'owner','attempt'),args)
        time.sleep(.4)
        assert (tmp_path/'descendant-pid').is_file()
        owned=registry._owned(record['job_id'])
        assert owned.tree._process.poll()==0 and not _owned_windows_tree_empty(owned.tree)
        import ctypes
        from ctypes import wintypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];kernel.WaitForSingleObject.restype=wintypes.DWORD
        kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle.restype=wintypes.BOOL
        handle=kernel.OpenProcess(0x00100000,False,int((tmp_path/'descendant-pid').read_text()))
        assert handle
        try:
            assert kernel.WaitForSingleObject(handle,0)==258 # WAIT_TIMEOUT: descendant really lives.
            time.sleep(.9)
            capture=registry.capture(record['job_id'])
            assert capture.exit_code==0 and not capture.capture_complete and capture.reason=='DEADLINE' and capture.reclaimed
            assert kernel.WaitForSingleObject(handle,1000)==0
            print({'case':'exited-parent-live-descendant','parent_pid':capture.process_id,'descendant_pid':int((tmp_path/'descendant-pid').read_text()),'live_wait':258,'terminal_wait':0,'reason':capture.reason,'reclaimed':capture.reclaimed})
        finally:kernel.CloseHandle(handle)
    finally:registry.shutdown()


def test_deadline_unknown_tree_query_signals_and_never_clears_prior_reason(monkeypatch):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    import threading
    registry=NativeJobRegistry.__new__(NativeJobRegistry);registry.lock=threading.RLock();signals=[]
    registry._signal=lambda job,reason:signals.append(reason)
    job=SimpleNamespace(terminal_reported=False,stop_reason='',tree=object())
    monkeypatch.setattr('zonghe_runtime.runtime.native_jobs._owned_windows_tree_empty',lambda tree:False)
    registry._deadline(job);assert signals==['DEADLINE']
    job.stop_reason='OUTPUT_LIMIT'
    monkeypatch.setattr('zonghe_runtime.runtime.native_jobs._owned_windows_tree_empty',lambda tree:True)
    registry._deadline(job);assert job.stop_reason=='OUTPUT_LIMIT' and signals==['DEADLINE','DEADLINE']


def test_deadline_original_parent_poll_failure_remains_conservative():
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    import threading,pytest,os
    if os.name!='nt':pytest.skip('Windows original handle query boundary')
    def failed_poll():raise OSError('original process handle unavailable')
    registry=NativeJobRegistry.__new__(NativeJobRegistry);registry.lock=threading.RLock();signals=[]
    registry._signal=lambda job,reason:signals.append(reason)
    tree=SimpleNamespace(ownership_mechanism='windows_job',_job=123,_process=SimpleNamespace(poll=failed_poll))
    registry._deadline(SimpleNamespace(terminal_reported=False,stop_reason='',tree=tree))
    assert signals==['DEADLINE']


def test_deadline_original_job_query_failure_remains_conservative(monkeypatch):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    import threading,pytest,os,ctypes
    if os.name!='nt':pytest.skip('Windows original handle query boundary')
    def failed_query(*args,**kwargs):raise OSError('original job query unavailable')
    monkeypatch.setattr(ctypes,'WinDLL',failed_query)
    registry=NativeJobRegistry.__new__(NativeJobRegistry);registry.lock=threading.RLock();signals=[]
    registry._signal=lambda job,reason:signals.append(reason)
    tree=SimpleNamespace(ownership_mechanism='windows_job',_job=123,_process=SimpleNamespace(poll=lambda:0))
    registry._deadline(SimpleNamespace(terminal_reported=False,stop_reason='',tree=tree))
    assert signals==['DEADLINE']
