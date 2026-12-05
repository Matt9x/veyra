"""Prepared actual Desktop/Core/MCP groups. Run only in Root's frozen serial window.

No fixture executes at import/collection. Each run retains owned TEMP state, including failures.
"""
from pathlib import Path
from dataclasses import asdict
import hashlib,json,sqlite3,tempfile,sys,time
from contextlib import closing
import pytest
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.extension_packages import canonical_extension_package_digest
from zonghe_runtime.runtime.tool_contracts import ToolDescriptor,ArgumentSpec,ToolEffectClass,Visibility
from test_upg6_native_config import config_value,save_config
from test_upg6_native_backend import wait_snapshot
from test_native_git_jobs_service_e2e import fixture_provider

ROOT=Path(__file__).resolve().parents[2]
FIXTURE=ROOT/'work/harness-upgrade-20261014/mcp-native-actual-fixture/fixture.py'
FIXTURE_SHA='d9eab8020ba3a0353ecda32d72e478c80eb1cd69edb0ef9349346643164e3d8b'

def prepare_package(root,mode='json'):
    package=root/'package';package.mkdir();source=FIXTURE.read_bytes()
    assert hashlib.sha256(source).hexdigest()==FIXTURE_SHA,'Root fixture changed; obtain a fresh frozen reference'
    (package/'fixture.py').write_bytes(source)
    manifest=dict(schema_version=1,extension_id='fixture-mcp',kind='MCP_SERVER',version='1.0',tool_ids=['echo'],
        tool_arguments=['text'],requested_capabilities=['read_file'],transport='stdio',endpoint='',transport_configured=True,
        resources=[dict(resource_id='server',kind='mcp_stdio_server',path='fixture.py')],source_digest='')
    resources=[dict(resource_id='server',kind='mcp_stdio_server',path='fixture.py',sha256=FIXTURE_SHA)]
    digest=canonical_extension_package_digest(manifest,resources);manifest['source_digest']=digest
    (package/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
    startup=ToolDescriptor(tool_id='fixture_mcp_start',schema_version=1,effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
        arguments=(ArgumentSpec('extension_id','string',True),ArgumentSpec('resource_id','string',True)),
        capabilities=('command','spawn_process'),visibility=Visibility.HIDDEN,source='extension:fixture-mcp',timeout_s=120,max_output_bytes=65536)
    echo=ToolDescriptor(tool_id='echo',schema_version=1,effect_class=ToolEffectClass.PURE_READ,arguments=(ArgumentSpec('text','string',True),),
        capabilities=('read',),source='extension:fixture-mcp')
    def wire(descriptor):
        value=asdict(descriptor);return json.loads(json.dumps(value))
    descriptors={startup.tool_id:wire(startup),echo.tool_id:wire(echo)}
    executable=str(Path(sys.executable).resolve())
    contract=dict(extension_id='fixture-mcp',resource_id='server',startup_action=startup.tool_id,startup_descriptor=descriptors[startup.tool_id],
        package_root=str(package),manifest_path='manifest.json',package_digest=digest,package_files=resources,transport='stdio',
        executable=executable,executable_sha256=hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        argv=[executable,str(package/'fixture.py'),'--transport','stdio','--mode',mode,'--owned-temp',str(root),'--wall-seconds','120'],cwd=str(package),
        reviewed_tools=[dict(name='echo',action='echo',descriptor=descriptors['echo'],effect_class='PURE_READ',operation_scope='echo_no_workspace',
            input_schema=dict(type='object',properties=dict(text=dict(type='string')),required=['text'],additionalProperties=False))],
        limits=dict(max_lifetime_s=120,max_raw_bytes=65536,max_exchange_s=15,max_chunks=256,max_spool_bytes=1048576))
    return dict(package_root=str(package),manifest_path=str(package/'manifest.json'),approved_source_digest=digest),descriptors,contract

def preserve(root,phase):
    destination=root/'private-evidence'/phase;destination.mkdir(parents=True,exist_ok=True);manifest={}
    for path in (root/'native').rglob('*'):
        if not path.is_file() or path.suffix in ('.wal','.shm') or path.name.endswith(('-wal','-shm')):continue
        if path.suffix not in ('.sqlite3','.db','.json','.jsonl','.bin','.txt'):continue
        relative=path.relative_to(root/'native');target=destination/relative;target.parent.mkdir(parents=True,exist_ok=True)
        if path.suffix in ('.db','.sqlite3'):
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as source,closing(sqlite3.connect(target)) as backup:source.backup(backup)
        else:target.write_bytes(path.read_bytes())
        manifest[str(relative)]=hashlib.sha256(target.read_bytes()).hexdigest()
    (destination/'preservation-manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')

@pytest.mark.skipif(sys.platform!='win32',reason='genuine Windows owned-tree case')
@pytest.mark.parametrize('mode',['json','batch'])
def test_actual_stdio_start_exact_ask_call_and_original_tree_close(mode):
    root=Path(tempfile.mkdtemp(prefix='zonghe-mcp-native-stdio-'));workspace=root/'workspace';workspace.mkdir()
    package,descriptors,contract=prepare_package(root,mode)
    messages=[dict(role='assistant',content=None,tool_calls=[dict(id='echo-call',type='function',function=dict(name='echo',arguments=json.dumps(dict(text='synthetic-echo'))))]),
        dict(role='assistant',content='Synthetic MCP response received; task outcome is unproven.')]
    server,provider_thread,provider_calls=fixture_provider(messages);service=None;close_receipt={'state':'NOT_ATTEMPTED'}
    try:
        value=config_value(workspace,f'http://127.0.0.1:{server.server_port}/v1')
        profile=root/'permissions.json';profile.write_text(json.dumps(dict(policy_version='v2',rules=[dict(capabilities=['read','command','spawn_process'],authorization='allow')])))
        value.update(capabilities=['read','command','spawn_process'],permission_profile=str(profile),extension_packages=[package],
            enabled_extensions=['fixture-mcp'],tool_descriptors=descriptors,mcp_contracts=[contract])
        value['tool_effects'].update(echo='PURE_READ',fixture_mcp_start='NON_IDEMPOTENT_COMMAND')
        service=DesktopService(state_root=root/'desktop',backend=load_native_backend(save_config(root,value),root/'native'))
        ack=service.handle(dict(requestId='native-mcp-start',method='workbench.start',payload=dict(workspacePath=str(workspace),prompt='Use the reviewed echo tool; do not alter workspace files.')))
        assert ack['ok'] and ack['result']['accepted']
        pending=wait_snapshot(service,lambda s:bool(s['pendingApprovals']))
        assert not provider_calls and not (root/'fixture-transcript.jsonl').exists(),'startup ran before exact ASK'
        ticket=pending['pendingApprovals'][0];assert ticket['toolId']=='fixture_mcp_start'
        allowed=service.handle(dict(requestId='allow-original',method='workbench.approve',payload=dict(requestId=ticket['requestId'],decision='allow')))
        assert allowed['ok']
        ended=wait_snapshot(service,lambda s:s['header']['responseEnded'])
        assert ended['header']['verdict']=='UNKNOWN' and len(provider_calls)==2
        transcript=[json.loads(x) for x in (root/'fixture-transcript.jsonl').read_text().splitlines()]
        assert [x['method'] for x in transcript]==['initialize','notifications/initialized','tools/call']
        assert 'synthetic-echo' in json.dumps(provider_calls[1])
        assert not any(row['kind']=='RAW_ARTIFACT_UNAVAILABLE' for row in ended['timeline']['rows'])
        assert not any(item['artifactId'].startswith('mcp-raw:') for item in ended['artifacts'])
        raw_root=Path(next(iter(service.backend._starts.values()))['host']['artifact_root'])/'raw'
        private_ids=[json.loads(path.read_bytes())['artifact_id'] for path in raw_root.glob('*.raw.meta.json')]
        assert private_ids and all(identifier.startswith('mcp-raw:') for identifier in private_ids)
        for index,identifier in enumerate(private_ids):
            denied=service.handle(dict(requestId='private-raw-read-'+str(index),method='workbench.readArtifact',
                payload=dict(artifactId=identifier,offset=0,limit=64)))
            assert not denied['ok'] and denied['error']['code']=='UNKNOWN_ARTIFACT'
        preserve(root,'before-close')
        family=service.backend._facade._session.extension_tools
        producer=next(iter(family.native_mcp_producers.values()));tree=producer.transport.tree;original=tree._process
        started=time.monotonic();service.close();close_receipt={'state':'CLOSED_RETURNED','elapsed_s':time.monotonic()-started}
        assert close_receipt['elapsed_s']<=15
        assert original.poll()==0 and tree.reclaimed_known is True
        buffers,observed,eof,lost=producer.transport.snapshot()
        assert all(eof) and not lost
        database=next((root/'native/tasks').glob('*/authority-v05.sqlite3'))
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            binding=db.execute("select * from native_mcp_bindings where kind='startup'").fetchone()
            slot=db.execute('select state from native_mcp_slots where invocation_id=?',(binding['invocation_id'],)).fetchone()
            assert slot['state']=='KNOWN_RECLAIMED'
            session=db.execute('select state,payload from native_mcp_sessions where session_id=?',(producer.session_id,)).fetchone()
            assert session['state']=='KNOWN_RECLAIMED'
            assert json.loads(session['payload'])['process_ref']['owned_pid']==original.pid
            intent=db.execute('select payload,phase from native_mcp_completion_intents where invocation_id=?',(binding['invocation_id'],)).fetchone()
            assert intent['phase']=='DONE'
            fact=json.loads(intent['payload'])['fact']
            assert fact['stdout_eof'] is True and fact['stderr_eof'] is True and fact['reclaimed'] is True and fact['exit_code']==0
            assert db.execute('select state from native_completion_finality where invocation_id=?',(binding['invocation_id'],)).fetchone()[0]=='KNOWN'
            usage=json.loads(db.execute('select settlement from reservations where reservation_id=?',(binding['reservation_id'],)).fetchone()[0])
            assert usage['outcome_certainty']=='known' and usage['actual']['output_bytes']==sum(observed)
            assert usage['actual']['tool_calls']==1 and usage['actual']['wall_seconds']>=1
        close_receipt.update(state='KNOWN',original_pid=original.pid,exit_code=original.poll(),dual_eof=True,reclaimed=True,observed_bytes=sum(observed))
    except BaseException:
        close_receipt.update(state='UNKNOWN')
        raise
    finally:
        if service is not None:
            try:service.close()
            except Exception as exc:close_receipt={'state':'UNKNOWN','type':type(exc).__name__,'code':getattr(exc,'code',None)}
        server.shutdown();server.server_close();provider_thread.join(2)
        preserve(root,'after-close')
        (root/'normal-close-receipt.json').write_text(json.dumps(close_receipt),encoding='utf-8')
        # Owned TEMP is deliberately not deleted, even on failure. Root runner records its path.
        print('MCP_PRIVATE_EVIDENCE',str(root))
