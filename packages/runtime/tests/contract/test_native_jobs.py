import sys,time,json,os
from pathlib import Path
import pytest
from zonghe_runtime.runtime.tool_args import args_digest_of


def config():
    from zonghe_runtime.runtime.native_jobs import NativeJobConfig
    return NativeJobConfig(executables=(("python",sys.executable),),max_lifetime_s=3,max_output_bytes=4096)


def binding(arguments,number="one"):
    from zonghe_runtime.runtime.native_jobs import NativeJobBinding
    return NativeJobBinding(run_id="fixture-run",invocation_id="inv-"+number,reservation_id="reservation-"+number,
        args_digest=args_digest_of(arguments),authority_epoch=1,holder="offline-mock-owner")


def test_actual_owned_job_stdout_and_terminal_fact_are_not_task_done(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    facts=[]
    registry=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config(),reporter=lambda fact:facts.append(fact))
    arguments={"argv":["python","-I","-u","-c","import time;print('owned bytes',flush=True);time.sleep(.1)"]}
    started=registry.start(binding(arguments),arguments)
    assert started["state"] in ("RUNNING","EXITED")
    until=time.monotonic()+3
    while time.monotonic()<until:
        state=registry.output(started["job_id"],max_bytes=1024)
        if state["state"]=="EXITED":break
        time.sleep(.02)
    assert state["exit_code"]==0 and state["stdout_base64"]
    assert facts[0].event=="STARTED" and any(f.event=="TERMINAL" for f in facts)
    final=facts[-1]
    assert final.stdout==("owned bytes"+os.linesep).encode() and final.capture_complete
    assert final.ownership_mechanism in ("windows_job","process_group") and final.reclaimed
    assert registry.capture(started["job_id"]).execution_argv[0]==sys.executable
    assert all("done" not in registry.catalogue()[0] for _ in [0])
    registry.shutdown()


def test_unknown_restart_never_replays_or_adopts_pid(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobRefused
    arguments={"argv":["python","-I","-c","import time;time.sleep(1)"]}
    first=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config())
    record=first.start(binding(arguments),arguments)
    first.shutdown()
    # A new host cannot adopt the prior PID or replay its durable intent.
    restored=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config())
    assert restored.catalogue()[0]["state"]=="UNKNOWN"
    replay=restored.start(binding(arguments),arguments)
    assert replay["state"]=="UNKNOWN" and not replay["owned"]
    with pytest.raises(NativeJobRefused,match="OWNED_HANDLE_REQUIRED"):restored.kill(record["job_id"])
    first.shutdown();restored.shutdown()


def test_job_input_environment_limit_and_corrupt_state_are_fail_closed(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobRefused
    monkeypatch.setenv("NATIVE_JOB_SYNTHETIC_PROVIDER_SECRET","do-not-inherit")
    registry=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config())
    args={"argv":["python","-I","-c","import os;print(os.environ.get('NATIVE_JOB_SYNTHETIC_PROVIDER_SECRET','ABSENT'))"]}
    started=registry.start(binding(args),args)
    end=time.monotonic()+2
    while time.monotonic()<end:
        record=registry.output(started["job_id"])
        if record["state"]!="RUNNING":break
        time.sleep(.02)
    assert __import__("base64").b64decode(record["stdout_base64"]).strip()==b"ABSENT"
    with pytest.raises(NativeJobRefused,match="OWNED_HANDLE_REQUIRED"):registry.kill("pid-12345")
    wrong={"argv":["unconfigured", "-c","print(1)"]}
    with pytest.raises(NativeJobRefused,match="HOST_JOB_EXECUTABLE"):registry.start(binding(wrong,"bad"),wrong)
    registry.shutdown()
    (tmp_path/"state"/"jobs.json").write_text('{"partial":')
    with pytest.raises(NativeJobRefused,match="JOB_STATE_CORRUPT"):NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config())


def test_large_stdout_is_partial_and_bounded_and_owned_tree_is_reclaimed(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    facts=[];registry=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config(),reporter=lambda fact:facts.append(fact))
    args={"argv":["python","-I","-u","-c","import os;os.write(1,b'x'*1000000)"]}
    record=registry.start(binding(args),args)
    end=time.monotonic()+3
    while time.monotonic()<end:
        output=registry.output(record["job_id"])
        if output["state"]!="RUNNING":break
        time.sleep(.02)
    capture=registry.capture(record["job_id"])
    assert capture is not None and len(capture.stdout)+len(capture.stderr)<=4096
    assert not capture.capture_complete and capture.reason=="OUTPUT_LIMIT" and capture.reclaimed
    assert facts[-1].event=="TERMINAL" and not facts[-1].capture_complete
    registry.shutdown()


def test_cancel_reclaims_grandchild_and_restart_does_not_attach_it(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    registry=NativeJobRegistry(root=tmp_path/"state",workspace=tmp_path,run_id="fixture-run",config=config())
    marker=tmp_path/"grandchild-started"
    code="import subprocess,sys,time,pathlib;subprocess.Popen([sys.executable,'-I','-c',\"import pathlib,time,os;pathlib.Path('grandchild-started').write_text(str(os.getpid()));time.sleep(60)\"]);time.sleep(60)"
    args={"argv":["python","-I","-c",code]}
    record=registry.start(binding(args),args)
    until=time.monotonic()+2
    while not marker.exists() and time.monotonic()<until:time.sleep(.02)
    assert marker.exists()
    killed=registry.kill(record["job_id"])
    assert killed["state"]=="KILLED"
    capture=registry.capture(record["job_id"])
    assert capture.reclaimed and capture.reason=="CANCELLED"
    child_pid=int(marker.read_text())
    if os.name=="nt":
        import ctypes
        from ctypes import wintypes
        kernel=ctypes.WinDLL("kernel32",use_last_error=True)
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];kernel.OpenProcess.restype=wintypes.HANDLE
        handle=kernel.OpenProcess(0x00100000,False,child_pid)
        if handle:
            kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
            assert kernel.WaitForSingleObject(handle,1000)==0
            kernel.CloseHandle.argtypes=[wintypes.HANDLE];kernel.CloseHandle(handle)
    assert not capture.capture_complete
    registry.shutdown()

def test_second_job_writer_is_refused_and_shutdown_releases_lease(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobRefused
    first=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    with pytest.raises(NativeJobRefused,match='JOB_WRITER_ALREADY_ACTIVE'):
        NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    first.shutdown()
    second=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    second.shutdown()

def test_digest_correct_job_state_with_empty_identity_is_not_recovered(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobRefused
    import hashlib
    root=tmp_path/'state';root.mkdir()
    body={'version':1,'run_id':'fixture-run','records':[{'job_id':'','invocation_id':'x','args_digest':'x','state':'RUNNING'}]}
    encoded=lambda value:json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
    (root/'jobs.json').write_bytes(encoded({'body':body,'sha256':hashlib.sha256(encoded(body)).hexdigest()}))
    with pytest.raises(NativeJobRefused,match='JOB_STATE_CORRUPT'):
        NativeJobRegistry(root=root,workspace=tmp_path,run_id='fixture-run',config=config())

def test_failed_started_report_stops_owned_process_and_retains_unknown(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry
    def reporter(fact):raise RuntimeError('synthetic unavailable Core reporter')
    registry=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config(),reporter=reporter)
    args={'argv':['python','-I','-c','import time;time.sleep(2)']}
    record=registry.start(binding(args),args)
    until=time.monotonic()+2
    while time.monotonic()<until:
        record=registry.output(record['job_id'])
        if record['state']!='RUNNING':break
        time.sleep(.01)
    assert record['state']=='UNKNOWN' and record['stop_reason']=='CORE_REPORT_UNKNOWN'
    assert registry.capture(record['job_id']).reclaimed
    registry.shutdown()

def test_core_job_identity_binding_is_owner_only_unique_and_durable(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobRefused
    registry=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    args={'argv':['python','-I','-c','import time;time.sleep(.2)']}
    record=registry.start(binding(args),args)
    registry.bind_core_job(record['job_id'],'core-job-one')
    assert registry.runtime_job_for('core-job-one')==record['job_id']
    with pytest.raises(NativeJobRefused,match='CORE_JOB_BINDING_CHANGED'):
        registry.bind_core_job(record['job_id'],'core-job-other')
    registry.shutdown()
    restored=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    assert restored.catalogue()[0]['core_job_id']=='core-job-one'
    with pytest.raises(NativeJobRefused,match='OWNED_HANDLE_REQUIRED'):
        restored.runtime_job_for('core-job-one')
    restored.shutdown()

def test_job_adapter_controls_require_same_registry_core_id_and_do_not_mint_settlement(tmp_path):
    from zonghe_runtime.runtime.native_jobs import NativeJobRegistry,NativeJobAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    registry=NativeJobRegistry(root=tmp_path/'state',workspace=tmp_path,run_id='fixture-run',config=config())
    arguments={'argv':['python','-I','-c','import time;print("synthetic",flush=True);time.sleep(.5)']}
    adapter=NativeJobAdapter(registry=registry,binding_for=lambda inv:binding(inv.args),core_job_for=lambda runtime_id:'core-owned-one')
    result=adapter.invoke(ToolInvocation('start','job_start',args_digest_of(arguments),arguments))
    assert result.outcome_unknown and 'core-owned-one' in result.payload
    output=adapter.invoke(ToolInvocation('output','job_output','d',{'job_id':'core-owned-one','max_bytes':1024}))
    assert not output.failed and output.outcome_unknown
    wrong=adapter.invoke(ToolInvocation('wrong','job_kill','d',{'job_id':'another-task-core-id'}))
    assert wrong.failed and 'OWNED_HANDLE_REQUIRED' in wrong.payload
    killed=adapter.invoke(ToolInvocation('kill','job_kill','d',{'job_id':'core-owned-one'}))
    assert killed.outcome_unknown and adapter.last_capture.reclaimed
    registry.shutdown()
