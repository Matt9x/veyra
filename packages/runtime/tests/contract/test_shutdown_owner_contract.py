"""Offline shutdown ordering; no Core peer, provider or child process starts."""
import threading,time
from types import SimpleNamespace
import pytest
from zonghe_runtime.desktop.backend import NativeBackendConfig,NativeDesktopBackend
from zonghe_runtime.desktop.service import DesktopService,ServiceError
from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds

def backend(tmp_path):
    c=NativeBackendConfig(core_root=tmp_path,runtime_root=tmp_path,state_root=tmp_path/'native',workspace_allowlist=(tmp_path,),
        task_budget=ResourceBounds(requests=10,tool_calls=10,tokens=4096,output_bytes=65536,wall_seconds=300),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=512,output_bytes=4096,wall_seconds=30),
        tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=4096,wall_seconds=30),
        provider_service=SimpleNamespace(catalogue=lambda:()))
    return NativeDesktopBackend(c)

def test_shutdown_ack_waits_for_actual_backend_close(tmp_path):
    entered=threading.Event();release=threading.Event();reply=[]
    def close():entered.set();assert release.wait(2)
    service=DesktopService(state_root=tmp_path,backend=SimpleNamespace(close=close))
    thread=threading.Thread(target=lambda:reply.append(service.handle(dict(requestId='shutdown',method='app.shutdown',payload={}))))
    try:
        thread.start();assert entered.wait(.5),'ACK returned without attempting owner close'
        assert not reply
        release.set();thread.join(2)
        assert reply[0]['ok'] and reply[0]['result']['closed'] is True
    finally:release.set();thread.join(2);service.close()

def test_shutdown_close_failure_is_negative_ack_not_accepted(tmp_path):
    def close():raise ServiceError('SHUTDOWN_OUTCOME_UNKNOWN')
    service=DesktopService(state_root=tmp_path,backend=SimpleNamespace(close=close))
    try:
        reply=service.handle(dict(requestId='shutdown',method='app.shutdown',payload={}))
        assert reply['ok'] is False and reply['error']['code']=='SHUTDOWN_OUTCOME_UNKNOWN'
    finally:
        with pytest.raises(ServiceError):service.close()

def test_owner_close_failure_and_repeat_close_never_ack_success(tmp_path):
    b=backend(tmp_path);owner=[]
    def stop():owner.append(threading.get_ident());raise OSError('fixture close failed')
    b._facade=SimpleNamespace(stop=stop,running=False)
    for _ in range(2):
        with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()
    # The owner publishes its outcome before returning from the worker loop.
    b._worker.join(timeout=2)
    assert owner==[b._worker.ident] and not b._worker.is_alive()

def test_duplicate_close_waits_on_same_owner_and_rejects_new_work(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();finished=[];owners=[]
    def stop():owners.append(threading.get_ident());entered.set();assert release.wait(2);return 0
    b._facade=SimpleNamespace(stop=stop,running=False)
    first=threading.Thread(target=lambda:(b.close(),finished.append('first')))
    second=threading.Thread(target=lambda:(b.close(),finished.append('second')))
    try:
        first.start();assert entered.wait(.5);second.start();time.sleep(.03)
        assert finished==[]
        with pytest.raises(ServiceError):b.handle(DesktopRequest('new','settings.providers',{}))
        release.set();first.join(2);second.join(2)
        assert set(finished)=={'first','second'} and owners==[b._worker.ident]
        b.close();assert owners==[b._worker.ident]
    finally:release.set();first.join(2);second.join(2)

def test_close_with_unreclaimed_native_tree_remains_unknown(tmp_path):
    b=backend(tmp_path)
    session=SimpleNamespace(closed=True,has_native_live_jobs=True)
    b._facade=SimpleNamespace(stop=lambda:0,running=False,_session=session)
    with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()

def test_close_preempts_queued_work_on_owner_boundary(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();started=[];stopped=[]
    def start(req):started.append(req.request_id);entered.set();assert release.wait(2)
    b._start=start;b._facade=SimpleNamespace(stop=lambda:(stopped.append(threading.get_ident()) or 0),running=False)
    b._jobs.put(('start',SimpleNamespace(request_id='first')));assert entered.wait(.5)
    b._jobs.put(('start',SimpleNamespace(request_id='must-stay-undispatched')))
    closer=threading.Thread(target=b.close)
    try:
        closer.start();time.sleep(.03);release.set();closer.join(2)
        assert not closer.is_alive() and started==['first'] and stopped==[b._worker.ident]
    finally:release.set();closer.join(2)

def test_hung_owner_timeout_is_sticky_unknown_even_after_late_close(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event()
    def stop():entered.set();assert release.wait(2);return 0
    b._facade=SimpleNamespace(stop=stop,running=False)
    b._close_wait_seconds=lambda:.02 # Deterministic component clock, never a product deadline.
    try:
        with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()
        assert entered.is_set() and b._worker.is_alive()
        release.set();b._worker.join(2)
        with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()
    finally:release.set();b._worker.join(2)

def test_nonzero_core_close_return_is_unknown(tmp_path):
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=lambda:-1,running=False)
    with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()

def test_idle_owner_close_and_restart_never_dispatch_old_queued_intent(tmp_path):
    b=backend(tmp_path);b.close()
    with pytest.raises(ServiceError,match='HOST_CLOSED'):
        b.handle(DesktopRequest('new','workbench.start',dict(workspacePath=str(tmp_path),prompt='must not start')))
    fresh=backend(tmp_path)
    try:assert fresh._starts=={} and fresh._facade is None
    finally:fresh.close()

def test_legacy_mcp_swallowed_wait_none_to_zero_cannot_prove_closed_tree(tmp_path):
    from zonghe_runtime.runtime.extension_processes import McpProcess
    from zonghe_runtime.runtime.extension_adapter import ExtensionToolAdapter
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    p=SimpleNamespace(returncode=None,poll=lambda:None)
    mcp=McpProcess(process=p);adapter=ExtensionToolAdapter(extension_id='fixture',workspace_root=tmp_path,process=mcp,session=mcp)
    family=ExtensionToolFamily(workspace_root=tmp_path,adapters={'tool':adapter})
    session=SimpleNamespace(closed=False,has_native_live_jobs=False,extension_tools=family,workspace=tmp_path)
    def stop():family.release();session.closed=True;return 0
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=stop,running=False,_session=session)
    with pytest.raises(ServiceError,match='SHUTDOWN_OUTCOME_UNKNOWN'):b.close()
    assert mcp.closed and mcp.process is p and p.poll() is None

def test_legacy_exited_mcp_parent_without_tree_proof_is_unknown(tmp_path):
    from zonghe_runtime.runtime.extension_processes import McpProcess
    from zonghe_runtime.runtime.extension_adapter import ExtensionToolAdapter
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    mcp=McpProcess(process=SimpleNamespace(returncode=0,poll=lambda:0))
    adapter=ExtensionToolAdapter(extension_id='fixture',workspace_root=tmp_path,process=mcp,session=mcp)
    family=ExtensionToolFamily(workspace_root=tmp_path,adapters={'tool':adapter})
    session=SimpleNamespace(closed=True,has_native_live_jobs=False,extension_tools=family,workspace=tmp_path)
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=lambda:(family.release() and 0),running=False,_session=session)
    with pytest.raises(ServiceError):b.close()

def test_legacy_registry_pop_cannot_erase_original_unproven_job(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.tool_adapters import _SHARED_JOB_REGISTRY
    from zonghe_runtime.runtime.jobs import JobRegistry,_Job
    registry=JobRegistry(workspace_root=tmp_path);p=SimpleNamespace(poll=lambda:0)
    registry._jobs['one']=_Job('one',[],p,0,job_object=object())
    key=str(tmp_path.resolve());monkeypatch.setitem(_SHARED_JOB_REGISTRY,key,registry)
    session=SimpleNamespace(closed=True,has_native_live_jobs=False,workspace=tmp_path)
    def stop():_SHARED_JOB_REGISTRY.pop(key,None);return 0
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=stop,running=False,_session=session)
    with pytest.raises(ServiceError):b.close()

@pytest.mark.parametrize('reclaimed',[False,True])
def test_native_original_tree_requires_reclamation_even_after_parent_exit(tmp_path,reclaimed):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,_Job,NativeJobBinding
    from zonghe_runtime.runtime.tool_adapters import _OwnedProcessTree
    tree=_OwnedProcessTree();tree._process=SimpleNamespace(poll=lambda:0);tree._owned_reclamation=False
    registry=NativeJobRegistry.__new__(NativeJobRegistry);registry.lock=threading.RLock()
    registry.jobs={'one':_Job('one',NativeJobBinding('run','inv','res','digest',1,'owner'),(),str(tmp_path),tree,0,30)}
    session=SimpleNamespace(closed=False,has_native_live_jobs=False,native_jobs=registry,workspace=tmp_path)
    def stop():tree._owned_reclamation=reclaimed;session.closed=True;return 0
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=stop,running=False,_session=session)
    if reclaimed:b.close();b.close()
    else:
        with pytest.raises(ServiceError):b.close()

def test_unknown_registry_shape_and_overflow_are_not_guessed(tmp_path):
    from zonghe_runtime.runtime.extension_adapter import ExtensionToolAdapter
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    adapter=ExtensionToolAdapter(extension_id='fixture',workspace_root=tmp_path)
    for family in (SimpleNamespace(adapters={}),ExtensionToolFamily(workspace_root=tmp_path,adapters={str(i):adapter for i in range(129)})):
        folder=tmp_path/('unknown' if not isinstance(family,ExtensionToolFamily) else 'overflow');folder.mkdir()
        b=backend(folder);session=SimpleNamespace(closed=True,has_native_live_jobs=False,extension_tools=family,workspace=folder)
        stopped=[];b._facade=SimpleNamespace(stop=lambda:(stopped.append(threading.get_ident()) or 0),running=False,_session=session)
        with pytest.raises(ServiceError):b.close()
        assert stopped==[b._worker.ident]

@pytest.mark.parametrize('http',[False,True])
def test_no_spawn_and_http_close_prove_only_local_disposal(tmp_path,http):
    from zonghe_runtime.runtime.extension_adapter import ExtensionToolAdapter
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    from zonghe_runtime.runtime.extension_http import HttpMcpSession
    transport=HttpMcpSession() if http else None
    adapter=ExtensionToolAdapter(extension_id='fixture',workspace_root=tmp_path,session=transport)
    family=ExtensionToolFamily(workspace_root=tmp_path,adapters={'alias-a':adapter,'alias-b':adapter})
    session=SimpleNamespace(closed=False,has_native_live_jobs=False,extension_tools=family,workspace=tmp_path)
    counts=[]
    def stop():counts.append(threading.get_ident());family.release();session.closed=True;return 0
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=stop,running=False,_session=session)
    b.close();b.close()
    assert adapter.closed and (transport is None or transport.closed) and counts==[b._worker.ident]

def test_internal_hook_tree_close_failure_is_not_hidden_by_closed_marker(tmp_path):
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    from zonghe_runtime.runtime.budgeted_hooks import BudgetedHookProcessAdapter
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter
    from zonghe_runtime.runtime.tool_adapters import _OwnedProcessTree
    hook=BudgetedHookProcessAdapter.__new__(BudgetedHookProcessAdapter);hook.closed=False
    command=NativeCommandAdapter.__new__(NativeCommandAdapter);command._lock=threading.RLock();command.last_capture=None
    tree=_OwnedProcessTree();tree._process=SimpleNamespace(poll=lambda:0);tree._owned_reclamation=False
    command._tree=tree;command.cancel=lambda:None;hook.command=command
    family=ExtensionToolFamily(workspace_root=tmp_path,internal_hook_adapters={'hook':hook})
    session=SimpleNamespace(closed=False,has_native_live_jobs=False,extension_tools=family,workspace=tmp_path)
    def stop():family.release();session.closed=True;return 0
    b=backend(tmp_path);b._facade=SimpleNamespace(stop=stop,running=False,_session=session)
    with pytest.raises(ServiceError):b.close()
    assert hook.closed


def test_close_wakes_active_model_before_waiting_for_owner(tmp_path):
    b = backend(tmp_path)
    entered, wake = threading.Event(), threading.Event()
    cancelled, stopped = [], []

    def cancel():
        cancelled.append(threading.get_ident())
        wake.set()

    session = SimpleNamespace(model=SimpleNamespace(cancel=cancel), closed=False,
                              has_native_live_jobs=False, workspace=tmp_path)

    def stop():
        stopped.append(threading.get_ident())
        session.closed = True
        return 0

    def start(_):
        entered.set()
        wake.wait(2)

    b._facade = SimpleNamespace(stop=stop, running=True, _session=session)
    b._start = start
    b._close_wait_seconds = lambda: .5
    b._jobs.put(("start", None))
    assert entered.wait(1)
    try:
        b.close()
        assert cancelled == [threading.get_ident()]
        assert stopped == [b._worker.ident]
    finally:
        wake.set()
        b._worker.join(2)
