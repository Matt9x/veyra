"""Actual Core/Broker/Windows owned processes; numeric loopback provider only."""
import hashlib,json,os,shutil,sqlite3,subprocess,sys,threading,time
from pathlib import Path
from contextlib import closing
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import pytest
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_git import git_environment
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from test_upg6_native_config import config_value,save_config
from test_upg6_native_backend import wait_snapshot


def preserve_evidence(tmp_path,case):
    """Retain only local synthetic ledger/raw facts; never publish Host credentials."""
    from uuid import uuid4
    destination=Path(__file__).resolve().parents[2]/'outputs'/'runtime-git-jobs-service'/f'{case}-{uuid4().hex[:10]}'
    destination.mkdir(parents=True)
    native=tmp_path/'native'
    for database in native.glob('tasks/*/authority-v05.sqlite3'):
        target=destination/database.parent.name/'authority-v05.sqlite3';target.parent.mkdir()
        # SQLite backup gives one coherent ledger without copying transient WAL handles.
        with sqlite3.connect(database) as source,sqlite3.connect(target) as backup:source.backup(backup)
    for database in native.glob('tasks/*/runtime/**/run.db'):
        target=destination/database.parents[2].name/'runtime-run.sqlite3';target.parent.mkdir(exist_ok=True)
        with sqlite3.connect(database) as source,sqlite3.connect(target) as backup:source.backup(backup)
    projection=native/'projection.json'
    if projection.is_file():shutil.copy2(projection,destination/'projection-after-close.json')
    for report in tmp_path.glob('diagnostic-*.json*'):shutil.copy2(report,destination/report.name)
    for raw in native.glob('tasks/*/artifacts/raw'):
        shutil.copytree(raw,destination/raw.parent.parent.name/'raw')
    # Trusted host artifact_root is separate from the Runtime presentation artifact store.
    for host in native.glob('tasks/*/host.json'):
        doc=json.loads(host.read_text(encoding='utf-8'));raw=Path(doc['artifact_root'])/'raw'
        target=destination/host.parent.name/'raw'
        if raw.is_dir() and not target.exists():shutil.copytree(raw,target)
    manifest={}
    root=Path(__file__).resolve().parents[2]
    for relative in ('runtime/native_git.py','runtime/native_jobs.py','runtime/native_lifecycle.py','runtime/session.py',
        'runtime/loop.py','runtime/broker.py','runtime/real_core_client_v05.py','desktop/backend.py','desktop/facade.py'):
        manifest[relative]=hashlib.sha256((root/'src'/'zonghe_runtime'/relative).read_bytes()).hexdigest()
    (destination/'source-manifest-after.json').write_text(json.dumps(manifest,sort_keys=True,indent=2))


def diagnostic_owner_steps(monkeypatch,tmp_path):
    """Test-only observer: no Core calls, timeout changes, source edits, or success overrides."""
    import functools
    from zonghe_runtime.desktop.backend import NativeDesktopBackend
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    from zonghe_runtime.runtime.session import RuntimeSession
    path=tmp_path/'diagnostic-owner-steps.jsonl';lock=threading.Lock()
    def record(event,name,**extra):
        with lock:
            with path.open('a',encoding='utf-8') as output:
                output.write(json.dumps(dict(event=event,method=name,monotonic=time.monotonic(),thread=threading.get_ident(),**extra),sort_keys=True)+'\n')
    for cls,names in ((NativeDesktopBackend,('_start','_bind_facade','_publish_opened_run','_publish','_decide_approval','_execute')),
        (IntegratedDesktopFacade,('execute_task','view','native_approval_records','native_output_reviews')),
        (RuntimeSession,('execute_loop','_snapshot_run','close'))):
        for name in names:
            original=getattr(cls,name)
            def wrapped(self,*args,__original=original,__name=cls.__name__+'.'+name,**kwargs):
                record('ENTER',__name)
                try:result=__original(self,*args,**kwargs)
                except BaseException as exc:
                    record('EXCEPTION',__name,type=type(exc).__name__,code=getattr(exc,'code',None));raise
                record('EXIT',__name);return result
            monkeypatch.setattr(cls,name,functools.wraps(original)(wrapped))


def fixture_provider(messages):
    calls=[]
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            message=messages[min(len(calls)-1,len(messages)-1)]
            if callable(message):message=message(calls[-1])
            body=json.dumps(dict(choices=[dict(message=message,finish_reason='tool_calls' if message.get('tool_calls') else 'stop')],
                usage=dict(prompt_tokens=8,completion_tokens=4,total_tokens=12))).encode()
            self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    return server,worker,calls


def tool(tool_id,args):
    return dict(role='assistant',content=None,tool_calls=[dict(id=tool_id,type='function',function=dict(name=tool_id,arguments=json.dumps(args)))])


def configured_jobs(value,tmp_path):
    value['capabilities']=['read','command'];value['tool_effects'].update(job_start='NON_IDEMPOTENT_COMMAND',
        job_list='PURE_READ',job_output='PURE_READ',job_kill='NON_IDEMPOTENT_COMMAND')
    value['jobs']=dict(enabled=True,executables=[dict(alias='python',path=sys.executable)],max_lifetime_s=5,max_output_bytes=65536)
    profile=tmp_path/'permissions.json'
    profile.write_text(json.dumps(dict(policy_version='v2',rules=[dict(capabilities=['read','command'],authorization='allow')])))
    value['permission_profile']=str(profile)


@pytest.mark.parametrize('operation',['git_status','git_diff'])
def test_service_git_core_selection_original_phases_and_total_floor(tmp_path,operation,request):
    request.addfinalizer(lambda:preserve_evidence(tmp_path,operation))
    executable=shutil.which('git')
    if executable is None:pytest.skip('Git unavailable')
    workspace=(tmp_path/'owned-git').resolve();workspace.mkdir()
    assert Path(__import__('tempfile').gettempdir()).resolve() in workspace.parents
    (workspace/'answer.txt').write_bytes(b'before\n')
    environment=git_environment(NativeCommandConfig((('git',executable),)))
    prefix=[executable,'-c','core.hooksPath=/dev/null','-c','user.name=Synthetic','-c','user.email=fixture@example.invalid']
    for args in (['init','--initial-branch=codex/fixture'],['add','--','answer.txt'],['commit','-m','owned synthetic fixture']):
        subprocess.run([*prefix,*args],cwd=workspace,env=environment,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,encoding='utf-8',errors='replace')
    (workspace/'answer.txt').write_bytes(b'after\n')
    server,worker,calls=fixture_provider([tool(operation,{'paths':['answer.txt']}),dict(role='assistant',content='Git output is available for human review.')])
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1')
        value['tool_effects'].update(git_status='PURE_READ',git_diff='PURE_READ')
        value['git']=dict(enabled=True,git_executable=executable,
            repo_local_config_sha256=hashlib.sha256((workspace/'.git/config').read_bytes()).hexdigest())
        with DesktopService(state_root=tmp_path/'service',backend=load_native_backend(save_config(tmp_path,value),tmp_path/'native')) as service:
            assert service.handle(dict(requestId='start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='只读查看工作区Git变化。')))['ok']
            final=wait_snapshot(service,lambda s:s['header']['responseEnded'] or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert final['header']['responseEnded'],final
            assert final['header']['verdict']=='UNKNOWN' and len(calls)==2
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            with sqlite3.connect(database) as db:
                result=json.loads(db.execute("SELECT result FROM native_git_phases WHERE phase='final'").fetchone()[0])
                assert result['state']=='KNOWN' and result['scope_state']=='UNPROVEN'
                phases=[json.loads(row[0])[row[1]] for row in db.execute('SELECT payload,phase FROM native_git_phases')]
                assert len(phases)==2
                assert len({phase['process_ref']['owned_pid'] for phase in phases})==2
                raws=[a for a in final['artifacts'] if a.get('storageKind')=='raw_bytes']
                assert len(raws)==4
                assert result['output_bytes_floor']==sum(a['sizeBytes'] for a in raws)
                streams=[]
                for raw in raws:
                    page=service.handle(dict(requestId='raw-'+raw['artifactId'],method='workbench.readArtifact',payload=dict(artifactId=raw['artifactId'])))
                    assert page['ok'];streams.append(__import__('base64').b64decode(page['result']['content_base64']))
                assert b'answer.txt\0' in streams
                if operation=='git_diff':assert any(b'-before' in data and b'+after' in data for data in streams)
    finally:server.shutdown();server.server_close();worker.join(2)


def test_service_job_ask_running_retains_budget_then_idle_owner_closes(tmp_path,request,monkeypatch):
    request.addfinalizer(lambda:preserve_evidence(tmp_path,'job-idle-terminal'))
    if os.environ.get('ZONGHE_GIT_JOBS_DIAGNOSTIC')=='1':diagnostic_owner_steps(monkeypatch,tmp_path)
    workspace=tmp_path/'workspace';workspace.mkdir()
    (workspace/'job.py').write_text("import time\nprint('owned job bytes',flush=True)\ntime.sleep(3)\n")
    server,worker,calls=fixture_provider([tool('job_start',dict(argv=['python','-I','-u','job.py'],timeout_s=5)),
        dict(role='assistant',content='The owned background job is running; its output remains unverified.')])
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1');configured_jobs(value,tmp_path)
        with DesktopService(state_root=tmp_path/'service',backend=load_native_backend(save_config(tmp_path,value),tmp_path/'native')) as service:
            assert service.handle(dict(requestId='start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='启动配置的后台任务并报告进程状态。')))['ok']
            pending=wait_snapshot(service,lambda s:bool(s['pendingApprovals']) or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            (tmp_path/'diagnostic-pending-snapshot.json').write_text(json.dumps(pending,sort_keys=True))
            assert pending['pendingApprovals'] and len(calls)==1,pending
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            with sqlite3.connect(database) as db:assert db.execute('SELECT COUNT(*) FROM native_jobs').fetchone()[0]==0
            approval=pending['pendingApprovals'][0]
            assert service.handle(dict(requestId='approve',method='workbench.approve',payload=dict(requestId=approval['requestId'],decision='allow')))['ok']
            response=wait_snapshot(service,lambda s:s['header']['responseEnded'] or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert response['header']['responseEnded'] and response['header']['verdict']=='UNKNOWN',response
            with sqlite3.connect(database) as db:
                row=db.execute('SELECT invocation_id,reservation_id,state FROM native_jobs').fetchone()
                assert row[2]=='RUNNING'
                assert db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(row[1],)).fetchone()[0] is None
            refused=service.handle(dict(requestId='follow',method='workbench.submitMessage',payload=dict(kind='follow_up',content='another task')))
            assert refused['error']['code']=='NATIVE_JOBS_ACTIVE'
            until=time.monotonic()+8
            while time.monotonic()<until:
                with sqlite3.connect(database) as db:terminal=db.execute('SELECT result FROM native_jobs WHERE result IS NOT NULL').fetchone()
                if terminal and terminal[0]:break
                time.sleep(.05)
            assert terminal
            receipt=json.loads(terminal[0]);assert receipt['state']=='KNOWN' and receipt['scope_state']=='UNPROVEN'
            # R55: the reservation settlement is written separately from the terminal fact;
            # poll briefly instead of reading it unguarded (same pattern as the terminal loop).
            until=time.monotonic()+8;settlement=None
            while time.monotonic()<until:
                with sqlite3.connect(database) as db:
                    raw=db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(row[1],)).fetchone()
                if raw and raw[0]:settlement=json.loads(raw[0]);break
                time.sleep(.05)
            assert settlement is not None,'reservation settlement must appear once the terminal fact exists'
            assert settlement['outcome_certainty']=='known' and settlement['actual']['output_bytes']>=len(b'owned job bytes\n')
            final=wait_snapshot(service,lambda s:len([a for a in s['artifacts'] if a.get('storageKind')=='raw_bytes'])==2)
            assert final['header']['verdict']=='UNKNOWN' and len(calls)==2
    finally:server.shutdown();server.server_close();worker.join(2)


def test_service_job_queries_and_exact_kill_close_only_control_invocation(tmp_path,request):
    request.addfinalizer(lambda:preserve_evidence(tmp_path,'job-queries-kill'))
    workspace=tmp_path/'workspace';workspace.mkdir()
    (workspace/'job.py').write_text("import time\nprint('owned control bytes',flush=True)\ntime.sleep(60)\n")
    def owned_id(body):
        try:outputs=[json.loads(message['content']) for message in body['messages'] if message.get('role')=='tool']
        except (KeyError,TypeError,ValueError):raise ValueError('FIXTURE_JOB_RESPONSE_INCOMPLETE') from None
        ids=set()
        for output in outputs:
            if type(output) is not dict:raise ValueError('FIXTURE_JOB_RESPONSE_INVALID')
            records=output.get('jobs',[output])
            if type(records) is not list or len(records)!=1 or type(records[0]) is not dict:
                raise ValueError('FIXTURE_UNIQUE_CORE_JOB_REQUIRED')
            value=records[0].get('job_id')
            if type(value) is not str or not value or value!=value.strip():
                raise ValueError('FIXTURE_CORE_JOB_ID_REQUIRED')
            ids.add(value)
        if len(ids)!=1:raise ValueError('FIXTURE_UNIQUE_CORE_JOB_REQUIRED')
        return next(iter(ids))
    server,worker,calls=fixture_provider([tool('job_start',dict(argv=['python','-I','-u','job.py'],timeout_s=6)),
        tool('job_list',{}),lambda body:tool('job_output',{'job_id':owned_id(body),'offset':0,'max_bytes':1024}),
        lambda body:tool('job_kill',{'job_id':owned_id(body)}),dict(role='assistant',content='The authorized owned stop completed; original job output remains partial.')])
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1');configured_jobs(value,tmp_path)
        value['task_max_turns']=6
        # R55 negative control: approve the kill only after observing the
        # original job's actual timeout settlement, independent of model turn speed.
        # timeout_s must stay inside max_lifetime_s (native_jobs.py:202 JOB_LIFETIME_INVALID).
        value['jobs']['max_lifetime_s']=6
        with DesktopService(state_root=tmp_path/'service',backend=load_native_backend(save_config(tmp_path,value),tmp_path/'native')) as service:
            assert service.handle(dict(requestId='start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='启动受信后台任务，查询输出，再终止自己创建的进程。')))['ok']
            pending=wait_snapshot(service,lambda s:bool(s['pendingApprovals']) or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert pending['pendingApprovals'],pending
            assert service.handle(dict(requestId='approve-start',method='workbench.approve',payload=dict(requestId=pending['pendingApprovals'][0]['requestId'],decision='allow')))['ok']
            kill=wait_snapshot(service,lambda s:any(a['toolId']=='job_kill' for a in s['pendingApprovals']) or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert any(a['toolId']=='job_kill' for a in kill['pendingApprovals']),kill
            assert len(calls)==4
            # Pre-kill proof: the original job was already reclaimed by its lifetime.
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            deadline = time.monotonic() + 12
            pre = None
            with closing(sqlite3.connect(database)) as db:
                while pre is None and time.monotonic() < deadline:
                    pre = db.execute(
                        'SELECT result,payload FROM native_jobs WHERE result IS NOT NULL'
                    ).fetchone()
                    if pre is None:
                        time.sleep(.05)
            assert pre, 'original job must be timeout-reclaimed before the kill is approved'
            pre_receipt=json.loads(pre[0]);pre_payload=json.loads(pre[1])
            assert pre_receipt['state']=='UNKNOWN' and pre_payload['terminal']['stop_reason']=='timeout' and pre_payload['terminal']['reclaimed'],(pre_receipt,pre_payload['terminal'])
            assert service.handle(dict(requestId='approve-kill',method='workbench.approve',payload=dict(requestId=next(a['requestId'] for a in kill['pendingApprovals'] if a['toolId']=='job_kill'),decision='allow')))['ok']
            # R55: the terminal criterion excludes the waiting states. responseEnded alone
            # misses a run that stops blocked, and terminationReason alone is wrong
            # (WAITING_FOR_APPROVAL carries a non-empty one); this set holds only the
            # execution values the backend publishes for an ended run.
            final=wait_snapshot(service,lambda s:s['header']['responseEnded'] or s['header']['execution'] in {'FINISHED','FAILED','CANCELLED','BLOCKED','UNKNOWN'})
            assert final['header']['verdict']=='UNKNOWN',final
            with sqlite3.connect(database) as db:
                original=json.loads(db.execute('SELECT result FROM native_jobs').fetchone()[0])
                controls=db.execute('SELECT result FROM native_job_controls').fetchall()
                assert len(controls)==1,controls
                control=json.loads(controls[0][0])
                # kill-after-reclaim: the control closes only the separately authorized
                # control invocation and cannot certify a cancelled stop, so both the
                # original job and the control settle UNKNOWN; the invocations differ.
                assert original['state']=='UNKNOWN' and control['state']=='UNKNOWN'
                assert original['invocation_id']!=control['invocation_id']
                original_usage=json.loads(db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(original['reservation_id'],)).fetchone()[0])
                control_usage=json.loads(db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(control['reservation_id'],)).fetchone()[0])
                assert original_usage['outcome_certainty']=='unknown' and original_usage['actual'] is None
                assert control_usage['outcome_certainty']=='unknown'
    finally:server.shutdown();server.server_close();worker.join(2)


@pytest.mark.parametrize('fault',['timeout','output_limit','parent_cancel'])
def test_service_job_partial_terminal_keeps_original_unknown_reservation(tmp_path,request,fault):
    request.addfinalizer(lambda:preserve_evidence(tmp_path,'job-'+fault))
    workspace=tmp_path/'workspace';workspace.mkdir()
    source="import time\nprint('partial bytes',flush=True)\ntime.sleep(60)\n"
    if fault=='output_limit':source="import os,time\nos.write(1,b'x'*1000000)\ntime.sleep(60)\n"
    (workspace/'job.py').write_text(source)
    lifetime=1 if fault=='timeout' else 20 if fault=='parent_cancel' else 8
    server,worker,calls=fixture_provider([tool('job_start',dict(argv=['python','-I','-u','job.py'],timeout_s=lifetime)),
        dict(role='assistant',content='The job status requires review; no task completion is asserted.')])
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1');configured_jobs(value,tmp_path)
        value['jobs'].update(max_lifetime_s=lifetime,max_output_bytes=4096)
        with DesktopService(state_root=tmp_path/'service',backend=load_native_backend(save_config(tmp_path,value),tmp_path/'native')) as service:
            assert service.handle(dict(requestId='start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='启动受信后台进程并保留实际输出。')))['ok']
            pending=wait_snapshot(service,lambda s:bool(s['pendingApprovals']) or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert pending['pendingApprovals'],pending
            assert service.handle(dict(requestId='allow',method='workbench.approve',payload=dict(requestId=pending['pendingApprovals'][0]['requestId'],decision='allow')))['ok']
            response=wait_snapshot(service,lambda s:s['header']['responseEnded'] or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert response['availability']['state']=='available',response
            if fault=='parent_cancel':
                assert service.handle(dict(requestId='cancel',method='workbench.control',payload=dict(verb='cancel')))['ok']
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            until=time.monotonic()+8;terminal=None
            while time.monotonic()<until:
                with sqlite3.connect(database) as db:row=db.execute('SELECT result,payload FROM native_jobs WHERE result IS NOT NULL').fetchone()
                if row:terminal=row;break
                time.sleep(.05)
            assert terminal
            receipt=json.loads(terminal[0]);payload=json.loads(terminal[1])
            assert receipt['state']=='UNKNOWN' and not receipt['effect_closed']
            assert not payload['terminal']['capture_complete'] and payload['terminal']['reclaimed']
            assert payload['terminal']['stop_reason']==('timeout' if fault=='timeout' else 'cancelled' if fault=='parent_cancel' else 'lost_handle')
            with sqlite3.connect(database) as db:
                settlement=json.loads(db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(receipt['reservation_id'],)).fetchone()[0])
                assert settlement['outcome_certainty']=='unknown' and settlement['actual'] is None
            final=wait_snapshot(service,lambda s:len([a for a in s['artifacts'] if a.get('storageKind')=='raw_bytes'])==2)
            assert final['header']['verdict']=='UNKNOWN' and all(a['partial'] for a in final['artifacts'] if a.get('storageKind')=='raw_bytes')
    finally:server.shutdown();server.server_close();worker.join(2)


def observe_owned_process(process, request):
    """Hold a kernel handle to the exact started process until the test returns."""
    pid = process["owned_pid"]
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        assert process["ownership_mechanism"] == "windows_job"
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        observed = kernel.OpenProcess(0x00100000, False, pid)
        assert observed
        request.addfinalizer(lambda: kernel.CloseHandle(observed))
        return lambda timeout_ms: kernel.WaitForSingleObject(observed, timeout_ms) == 0

    import select

    assert process["ownership_mechanism"] == "process_group"
    assert os.getpgid(pid) == pid
    observed = os.pidfd_open(pid)
    request.addfinalizer(lambda: os.close(observed))
    poll = select.poll()
    poll.register(observed, select.POLLIN)
    return lambda timeout_ms: bool(poll.poll(timeout_ms))


def test_service_live_job_queries_and_exact_kill_close_only_control_invocation(tmp_path,request):
    if os.name != "nt" and not hasattr(os, "pidfd_open"):
        pytest.skip("requires a Windows process handle or Linux pidfd for exact lifetime observation")
    request.addfinalizer(lambda:preserve_evidence(tmp_path,'job-live-queries-kill'))
    workspace=tmp_path/'workspace';workspace.mkdir()
    (workspace/'job.py').write_text("import time,pathlib\nprint('owned job bytes',flush=True)\ndeadline=time.monotonic()+120\nwhile not pathlib.Path('release.marker').exists() and time.monotonic()<deadline:time.sleep(.05)\n")
    def owned_id(body):
        try:outputs=[json.loads(message['content']) for message in body['messages'] if message.get('role')=='tool']
        except (KeyError,TypeError,ValueError):raise ValueError('FIXTURE_JOB_RESPONSE_INCOMPLETE') from None
        ids=set()
        for output in outputs:
            if type(output) is not dict:raise ValueError('FIXTURE_JOB_RESPONSE_INVALID')
            records=output.get('jobs',[output])
            if type(records) is not list or len(records)!=1 or type(records[0]) is not dict:
                raise ValueError('FIXTURE_UNIQUE_CORE_JOB_REQUIRED')
            value=records[0].get('job_id')
            if type(value) is not str or not value or value!=value.strip():
                raise ValueError('FIXTURE_CORE_JOB_ID_REQUIRED')
            ids.add(value)
        if len(ids)!=1:raise ValueError('FIXTURE_UNIQUE_CORE_JOB_REQUIRED')
        return next(iter(ids))
    server,worker,calls=fixture_provider([tool('job_start',dict(argv=['python','-I','-u','job.py'],timeout_s=120)),
        tool('job_list',{}),lambda body:tool('job_output',{'job_id':owned_id(body),'offset':0,'max_bytes':1024}),
        lambda body:tool('job_kill',{'job_id':owned_id(body)}),dict(role='assistant',content='The authorized owned stop completed; original job output remains partial.')])
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1');configured_jobs(value,tmp_path)
        value['task_max_turns']=6;value['jobs']['max_lifetime_s']=120;value['tool_call_bounds']['wall_seconds']=120
        from zonghe_runtime.desktop.native_config import NativeHostConfig
        checked=NativeHostConfig.model_validate(value)
        assert checked.task_budget.wall_seconds==300 and checked.jobs.max_lifetime_s==checked.tool_call_bounds.wall_seconds==120
        fixture=dict(script_sha256=hashlib.sha256((workspace/'job.py').read_bytes()).hexdigest(),config_sha256=hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest(),jobs=value['jobs'],tool_bounds=value['tool_call_bounds'],task_budget=value['task_budget'])
        receipt_path=tmp_path/'diagnostic-live-kill-receipt.json'
        receipt_path.write_text(json.dumps(fixture,sort_keys=True,indent=2))
        with DesktopService(state_root=tmp_path/'service',backend=load_native_backend(save_config(tmp_path,value),tmp_path/'native')) as service:
            assert service.handle(dict(requestId='start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='启动受信后台任务，查询输出，再终止自己创建的进程。')))['ok']
            pending=wait_snapshot(service,lambda s:bool(s['pendingApprovals']) or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert pending['pendingApprovals'],pending
            assert service.handle(dict(requestId='approve-start',method='workbench.approve',payload=dict(requestId=pending['pendingApprovals'][0]['requestId'],decision='allow')))['ok']
            kill=wait_snapshot(service,lambda s:any(a['toolId']=='job_kill' for a in s['pendingApprovals']) or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert any(a['toolId']=='job_kill' for a in kill['pendingApprovals']),kill
            assert len(calls)==4
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            with sqlite3.connect(database) as db:
                job_id,original_run,original_payload,state,start_res=db.execute('SELECT job_id,run_id,payload,state,reservation_id FROM native_jobs').fetchone()
                assert state=='RUNNING' and db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(start_res,)).fetchone()[0] is None
            process=json.loads(original_payload)['process_ref']
            ticket=next(a for a in kill['pendingApprovals'] if a['toolId']=='job_kill')
            assert json.loads(ticket['summary'][len('job_kill '):])=={'job_id':job_id}
            assert not (workspace/'release.marker').exists()
            exited = observe_owned_process(process, request)
            assert not exited(0)
            fixture.update(start_ticket=pending['pendingApprovals'][0],kill_ticket=ticket,core_job_id=job_id,run_id=original_run,process_ref=process,process_active=True,marker_released=False)
            receipt_path.write_text(json.dumps(fixture,sort_keys=True,indent=2))
            assert service.handle(dict(requestId='approve-kill',method='workbench.approve',payload=dict(requestId=next(a['requestId'] for a in kill['pendingApprovals'] if a['toolId']=='job_kill'),decision='allow')))['ok']
            final=wait_snapshot(service,lambda s:s['header']['responseEnded'] or s['header']['execution']=='BLOCKED' or s['availability']['state']=='unavailable' and s['availability']['reason']!='CORE_ADMISSION_PENDING')
            assert final['header']['responseEnded'] and final['header']['verdict']=='UNKNOWN',final
            database=next((tmp_path/'native'/'tasks').glob('*/authority-v05.sqlite3'))
            with sqlite3.connect(database) as db:
                original=json.loads(db.execute('SELECT result FROM native_jobs').fetchone()[0])
                control=json.loads(db.execute('SELECT result FROM native_job_controls').fetchone()[0])
                assert original['state']=='UNKNOWN' and control['state']=='KNOWN'
                assert original['invocation_id']!=control['invocation_id']
                original_usage=json.loads(db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(original['reservation_id'],)).fetchone()[0])
                control_usage=json.loads(db.execute('SELECT settlement FROM reservations WHERE reservation_id=?',(control['reservation_id'],)).fetchone()[0])
                assert original_usage['outcome_certainty']=='unknown' and original_usage['actual'] is None
                assert control_usage['outcome_certainty']=='known'
                assert not original_usage['released']
                assert original['output_bytes_floor'] == len(('owned job bytes' + os.linesep).encode('ascii'))
                assert db.execute('SELECT run_id FROM native_job_controls').fetchone()[0]==original_run
                assert original['scope_state']==control['scope_state']=='UNPROVEN'
                assert exited(1000)
                fixture.update(original_completion=original,control_completion=control,original_usage=original_usage,control_usage=control_usage,process_exited=True)
                receipt_path.write_text(json.dumps(fixture,sort_keys=True,indent=2))
    finally:server.shutdown();server.server_close();worker.join(2)
