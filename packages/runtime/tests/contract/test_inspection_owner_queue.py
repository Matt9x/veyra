"""Offline actual owner queue; no Core peer, provider or child process."""
import threading
from types import SimpleNamespace
import time
import pytest
from zonghe_runtime.desktop.service import ServiceError
from zonghe_runtime.desktop.contracts import DesktopRequest
from test_shutdown_owner_contract import backend

def settled(b,key):
    deadline=time.monotonic()+1
    while key not in b._inspector_cache and time.monotonic()<deadline:time.sleep(.005)
    assert key in b._inspector_cache


def test_busy_inspection_is_queued_once_and_finishes_on_original_owner(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();done=threading.Event();calls=[]
    b._tasks['task']={};b._snapshot['activeSessionId']='task'
    b._snapshot['availability']=dict(state='available',reason=None)
    def start(_):entered.set();assert release.wait(3)
    def query(rid,kind):calls.append((rid,kind,threading.get_ident()));done.set();return dict(available=True,items=[])
    b._start=start;b._facade_task='task';b._facade=SimpleNamespace(native_inspector_query=query,running=False,stop=lambda:0)
    try:
        b._busy=True;b._jobs.put(('start',None));assert entered.wait(1)
        req=DesktopRequest('original','workbench.files',{})
        assert b.handle(req)['reason']=='INSPECTION_PENDING'
        assert b.handle(DesktopRequest('retry','workbench.files',{}))['reason']=='INSPECTION_PENDING'
        assert b._inspector_pending[('task','files')]=='original'
        assert b._jobs.qsize()==1 and not calls
        release.set();assert done.wait(1)
        # The result is published after query returns; observe through the real lock.
        settled(b,('task','files'))
        assert b.handle(DesktopRequest('read-ready','workbench.files',{}))['available']
        assert calls==[('original','files',b._worker.ident)]
        state=b.handle(DesktopRequest('snapshot','workbench.snapshot',{}))['inspectionQueries']
        assert state==[dict(taskId='task',requestId='original',kind='files',state='READY',version=1)]
    finally:release.set();b.close()


def test_queued_old_session_query_does_not_bind_or_call_core(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();calls=[]
    b._tasks.update(old={},new={});b._snapshot['activeSessionId']='old'
    b._snapshot['availability']=dict(state='available',reason=None)
    def start(_):entered.set();assert release.wait(3)
    b._start=start;b._facade_task='old';b._facade=SimpleNamespace(native_inspector_query=lambda *a:calls.append(a),running=False,stop=lambda:0)
    try:
        b._busy=True;b._jobs.put(('start',None));assert entered.wait(1)
        b.handle(DesktopRequest('old-query','workbench.files',{}))
        with b._lock:b._snapshot['activeSessionId']='new'
        release.set()
        deadline=time.monotonic()+1
        while b._inspector_pending and time.monotonic()<deadline:time.sleep(.005)
        assert not calls and not b._inspector_cache
        assert not b.handle(DesktopRequest('snapshot','workbench.snapshot',{}))['inspectionQueries']
    finally:release.set();b.close()


def test_three_query_kinds_are_serial_and_repeat_inputs_never_reserve_twice(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();calls=[]
    b._tasks['task']={};b._snapshot.update(activeSessionId='task',availability=dict(state='available',reason=None))
    def start(_):entered.set();assert release.wait(3)
    def query(rid,kind):calls.append((rid,kind,threading.get_ident()));return dict(available=True,items=[])
    b._start=start;b._facade_task='task';b._facade=SimpleNamespace(native_inspector_query=query,running=False,stop=lambda:0)
    try:
        b._busy=True;b._jobs.put(('start',None));assert entered.wait(1)
        for kind in ('files','changes','rollbackPreview'):
            first=b.handle(DesktopRequest(kind,'workbench.'+kind,{}))
            repeat=b.handle(DesktopRequest(kind+'-retry','workbench.'+kind,{}))
            assert first['inspectionRequestId']==repeat['inspectionRequestId']==kind
        assert b._jobs.qsize()==3 and len(b._inspector_pending)==3 and not calls
        release.set()
        for kind in ('files','changes','rollbackPreview'):settled(b,('task',kind))
        assert calls==[(kind,kind,b._worker.ident) for kind in ('files','changes','rollbackPreview')]
        assert [x['version'] for x in b.handle(DesktopRequest('snapshot','workbench.snapshot',{}))['inspectionQueries']]==[1,2,3]
    finally:release.set();b.close()


@pytest.mark.parametrize('code',['CORE_UNAVAILABLE','FINITE_READ_SCOPE_REQUIRED','SOURCE_BINDING_CHANGED'])
def test_cached_failure_is_ready_metadata_but_not_success_or_empty(tmp_path,code):
    b=backend(tmp_path);calls=[]
    b._tasks['task']={};b._snapshot.update(activeSessionId='task',availability=dict(state='available',reason=None))
    def query(*args):calls.append(args);raise ServiceError(code)
    b._facade_task='task';b._facade=SimpleNamespace(native_inspector_query=query,running=False,stop=lambda:0)
    try:
        b.handle(DesktopRequest('query','workbench.files',{}));settled(b,('task','files'))
        result=b.handle(DesktopRequest('result','workbench.files',{}))
        assert result['available'] is False and result['reason']==code
        assert len(calls)==1
        assert b.handle(DesktopRequest('snapshot','workbench.snapshot',{}))['inspectionQueries'][0]['state']=='READY'
    finally:b.close()


def test_unavailable_no_session_and_queue_overflow_are_real_refusals(tmp_path):
    b=backend(tmp_path)
    try:
        assert b.handle(DesktopRequest('no-session','workbench.files',{}))['reason']=='NO_SESSION'
        b._tasks['task']={};b._snapshot['activeSessionId']='task'
        assert b.handle(DesktopRequest('unavailable','workbench.files',{}))['reason']=='INSPECTOR_UNAVAILABLE'
        b._snapshot['availability']=dict(state='available',reason=None)
        b._inspector_pending={('old',str(i)):str(i) for i in range(3)}
        assert b.handle(DesktopRequest('overflow','workbench.files',{}))['reason']=='INSPECTION_QUEUE_LIMIT'
        assert b._jobs.empty()
    finally:b.close()


def test_session_changed_during_original_query_cannot_publish_old_body(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event()
    b._tasks.update(old={},new={});b._snapshot.update(activeSessionId='old',availability=dict(state='available',reason=None))
    def query(*_):entered.set();assert release.wait(3);return dict(available=True,items=[dict(path='old')])
    b._facade_task='old';b._facade=SimpleNamespace(native_inspector_query=query,running=False,stop=lambda:0)
    try:
        b.handle(DesktopRequest('old-query','workbench.files',{}));assert entered.wait(1)
        with b._lock:b._snapshot['activeSessionId']='new'
        release.set();deadline=time.monotonic()+1
        while b._inspector_pending and time.monotonic()<deadline:time.sleep(.005)
        assert not b._inspector_cache and not b._inspector_pending
        assert b.handle(DesktopRequest('snapshot','workbench.snapshot',{}))['inspectionQueries']==[]
    finally:release.set();b.close()


def test_close_preempts_queued_inspection_and_never_dispatches_it(tmp_path):
    b=backend(tmp_path);entered=threading.Event();release=threading.Event();calls=[];closed=[]
    b._tasks['task']={};b._snapshot.update(activeSessionId='task',availability=dict(state='available',reason=None))
    def start(_):entered.set();assert release.wait(3)
    b._start=start;b._facade_task='task';b._facade=SimpleNamespace(native_inspector_query=lambda *a:calls.append(a),running=False,stop=lambda:0)
    thread=threading.Thread(target=lambda:(b.close(),closed.append(True)))
    try:
        b._busy=True;b._jobs.put(('start',None));assert entered.wait(1)
        b.handle(DesktopRequest('query','workbench.files',{}));thread.start()
        deadline=time.monotonic()+1
        while not b._closed and time.monotonic()<deadline:time.sleep(.005)
        with pytest.raises(ServiceError,match='HOST_CLOSED'):b.handle(DesktopRequest('late','workbench.files',{}))
        release.set();thread.join(2)
        assert closed==[True] and not calls and not b._inspector_cache
    finally:release.set();thread.join(2);b.close()
