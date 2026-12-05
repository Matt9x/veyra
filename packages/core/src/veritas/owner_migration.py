"""Shared workspace owner registry; qualification is measured, not a caller bool."""
import ast
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import uuid

from .durable_authority import AuthorityRefused, _json


def workspace_identity(path):
    root=Path(path).resolve(strict=True)
    if not root.is_dir():raise AuthorityRefused('WORKSPACE_DIRECTORY_REQUIRED')
    info=root.stat()
    if not info.st_ino:raise AuthorityRefused('PHYSICAL_ID_UNAVAILABLE')
    physical=dict(device=str(info.st_dev),file_id=str(info.st_ino))
    return dict(workspace_id='workspace-'+hashlib.sha256(_json(physical).encode()).hexdigest()[:32],
                canonical_path=os.path.normcase(str(root)),**physical)


def workspace_route(registry_path,workspace):
    identity=workspace_identity(workspace);path=Path(registry_path)
    if not path.is_absolute():raise AuthorityRefused('WORKSPACE_REGISTRY_REQUIRED')
    if not path.exists():return dict(**identity,qualified=False,migration_state='UNQUALIFIED',route_revision=0,engine_generation=1,qualification_digest=None)
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
    try:row=db.execute('SELECT * FROM workspaces WHERE id=?',(identity['workspace_id'],)).fetchone()
    finally:db.close()
    if row is None:return dict(**identity,qualified=False,migration_state='UNQUALIFIED',route_revision=0,engine_generation=1,qualification_digest=None)
    return dict(**identity,qualified=True,migration_state=row['state'],route_revision=row['revision'],engine_generation=row['generation'],qualification_digest=hashlib.sha256(row['qualification'].encode()).hexdigest())


@lru_cache(maxsize=4)
def _validate_runtime_entrypoints(client_body, cli_body, schema_digest):
    try:
        tree = ast.parse(client_body.decode('utf-8-sig'))
        constants = {target.id: node.value.value for node in tree.body if isinstance(node, ast.Assign)
                     for target in node.targets if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant)}
        if constants.get('PROTOCOL') != 'ZR-ABI/0.5' or constants.get('SCHEMA_DIGEST') != schema_digest:
            raise AuthorityRefused('ENTRY_CONTRACT_MISMATCH')
        cli_tree = ast.parse(cli_body.decode('utf-8-sig'))
        calls = {node.func.id for node in ast.walk(cli_tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        if 'local_request' not in calls or calls.intersection(('AgentRunner', 'Session', 'Loop')):
            raise AuthorityRefused('ENTRY_ROUTE_UNQUALIFIED')
    except (OSError, SyntaxError, UnicodeError) as exc:
        raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc


def source_qualification(kind,runtime_source_root,schema_digest):
    root=Path(__file__).absolute().parent
    from .qualification_sources import (core_source_bytes,runtime_source_bytes,source_module_manifest,
        CORE_REQUIRED_SOURCES,RUNTIME_REQUIRED_SOURCES,CORE_ENTRYPOINT_TARGETS,RUNTIME_ENTRYPOINT_TARGETS,SOURCE_MANIFEST_VERSION)
    core_paths, runtime_paths = {}, {}
    core_bodies=core_source_bytes(root,resolved_paths=core_paths)
    runtime_bodies={}
    if kind=='native_common_service_v05':
        if runtime_source_root is None or not Path(runtime_source_root).is_absolute():raise AuthorityRefused('ENTRY_SOURCE_REQUIRED')
        runtime=Path(runtime_source_root).resolve(strict=True)/'zonghe_runtime'
        client='runtime/real_core_client_v05.py';cli='runtime/native_cli.py'
        runtime_bodies=runtime_source_bytes(runtime,resolved_paths=runtime_paths)
        _validate_runtime_entrypoints(runtime_bodies[client], runtime_bodies[cli], schema_digest)
    elif kind!='offline_disposable_v05':raise AuthorityRefused('ENTRY_NOT_QUALIFIED')
    try:
        sources={str(core_paths[name]):hashlib.sha256(data).hexdigest() for name,data in core_bodies.items()}
        sources.update({str(runtime_paths[name]):hashlib.sha256(data).hexdigest() for name,data in runtime_bodies.items()})
        executable=Path(sys.executable).resolve(strict=True);stat=executable.stat()
    except OSError as exc:raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc
    groups={'veritas':list(CORE_REQUIRED_SOURCES)}
    topology={'veritas':source_module_manifest('veritas',CORE_REQUIRED_SOURCES)}
    entrypoints=dict(CORE_ENTRYPOINT_TARGETS)
    if runtime_bodies:
        groups['zonghe_runtime']=list(RUNTIME_REQUIRED_SOURCES)
        topology['zonghe_runtime']=source_module_manifest('zonghe_runtime',RUNTIME_REQUIRED_SOURCES)
        entrypoints.update(RUNTIME_ENTRYPOINT_TARGETS)
    return dict(kind=kind,protocol='ZR-ABI/0.5',schema_digest=schema_digest,sources=sources,
                source_manifest_version=SOURCE_MANIFEST_VERSION,owned_source_groups=groups,
                package_topology=topology,bootstrap_entrypoints=entrypoints,
                executable=str(executable),executable_device=str(stat.st_dev),executable_file_id=str(stat.st_ino))


def _temporary_pair(workspace,state):
    temporary=Path(tempfile.gettempdir()).resolve()
    try:
        work=Path(workspace).resolve(strict=True);db=Path(state).resolve()
        common=Path(os.path.commonpath((work,db.parent)))
        if common==temporary or not common.is_relative_to(temporary):return False
        if not work.is_relative_to(common) or not db.is_relative_to(common):return False
        for path in (work,db,*work.parents,*db.parents):
            if path.is_symlink() or (hasattr(path,'is_junction') and path.is_junction()):return False
        # A fixture cannot attach the authority ledger of a real Native task.
        if (common/'authority-v05.sqlite3').exists() or (db.parent/'authority-v05.sqlite3').exists():return False
        return True
    except (OSError,ValueError):return False


MCP_NEW_EXECUTION_OPERATIONS=('host_mcp_plan','host_mcp_claim_dispatch','host_mcp_started','host_mcp_exchange_plan','host_mcp_claim_exchange','host_mcp_control')
MCP_RECEIPT_OPERATIONS=('host_mcp_alive','host_mcp_import_raw','host_mcp_exchange_result','host_mcp_terminal','host_mcp_recover_completion','host_mcp_revoke')

class DisposableFixtureScope:
    """Host-only opaque grant bound to a newly allocated temporary tree and provider."""
    def __init__(self):
        self._temporary=tempfile.TemporaryDirectory(prefix='veritas-offline-')
        self.root=Path(self._temporary.name).resolve(strict=True);self._providers={};self._token=uuid.uuid4().hex
    def bind_provider(self,provider):self._providers[id(provider)]=provider;return provider
    def close(self):self._temporary.cleanup();self._token=None
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def permits(self,provider,workspace,state):
        return bool(self._token and self._providers.get(id(provider)) is provider and _temporary_pair(workspace,state)
                    and Path(workspace).resolve().is_relative_to(self.root) and Path(state).resolve().is_relative_to(self.root))


def guard_legacy_runner(provider,runtime,store,fixture_scope=None):
    path=getattr(store,'path',None)
    if path is None and hasattr(store,'store'):path=getattr(store.store,'path',None)
    if path is not None:
        if type(fixture_scope) is DisposableFixtureScope and fixture_scope.permits(provider,runtime.repo_root,path):return
    raise AuthorityRefused('PRODUCTION_ACTOR_REFUSED','Use the common Native service; legacy runner is disposable offline only')


class OwnerMigrationService:
    def __init__(self,path,workspace,qualification,*,task_id,task_store,engine_generation,runtime_source_root=None):
        self._context=ContextVar("owner_registry_transaction",default=None)
        self.runtime_source_root=runtime_source_root
        self.path=Path(path)
        if not self.path.is_absolute():raise AuthorityRefused('WORKSPACE_REGISTRY_REQUIRED')
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.identity=workspace_identity(workspace);self.qualification=qualification
        self.task_id=task_id;self.task_store=Path(task_store).resolve();self.generation=engine_generation
        if qualification['kind']=='offline_disposable_v05' and not _temporary_pair(workspace,self.path):raise AuthorityRefused('FIXTURE_SCOPE_REQUIRED')
        with self._tx() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS workspaces(id TEXT PRIMARY KEY,identity TEXT,qualification TEXT,state TEXT,revision INTEGER,generation INTEGER);
                CREATE TABLE IF NOT EXISTS workspace_tasks(task_id TEXT PRIMARY KEY,workspace_id TEXT,store_path TEXT,generation INTEGER,qualification TEXT);
                CREATE TABLE IF NOT EXISTS migration_imports(import_id TEXT PRIMARY KEY,workspace_id TEXT,ledger TEXT,digest TEXT,qualification TEXT,facts TEXT);
                CREATE TABLE IF NOT EXISTS qualified_ledgers(path TEXT PRIMARY KEY,workspace_id TEXT,file_id TEXT,qualification TEXT);
                CREATE TABLE IF NOT EXISTS migration_receipts(idem TEXT PRIMARY KEY,workspace_id TEXT,request TEXT,result TEXT);''')
            db.execute('BEGIN IMMEDIATE')
            columns={r[1] for r in db.execute('PRAGMA table_info(workspace_tasks)')}
            if 'qualification' not in columns:db.execute("ALTER TABLE workspace_tasks ADD COLUMN qualification TEXT DEFAULT '{}'")
            db.execute('CREATE TABLE IF NOT EXISTS workspace_runs(run_id TEXT PRIMARY KEY,task_id TEXT,generation INTEGER,state TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS migration_evolutions(import_id TEXT,previous_digest TEXT,digest TEXT,facts TEXT,runs TEXT,PRIMARY KEY(import_id,digest))')
            import_columns={r[1] for r in db.execute('PRAGMA table_info(migration_imports)')}
            for name in ('file_id','runs','source_qualification'):
                if name not in import_columns:db.execute(f'ALTER TABLE migration_imports ADD COLUMN {name} TEXT')
            # Older imports can retain origin only when the two recorded old
            # qualification facts still agree; never infer it from new source.
            for imported in db.execute("SELECT * FROM migration_imports WHERE source_qualification IS NULL AND qualification='CURRENT_CORE_LEDGER'"):
                ledger=db.execute('SELECT * FROM qualified_ledgers WHERE path=? AND workspace_id=?',(imported['ledger'],imported['workspace_id'])).fetchone()
                workspace_row=db.execute('SELECT qualification FROM workspaces WHERE id=?',(imported['workspace_id'],)).fetchone()
                origin_tasks={row['task_id']:row['qualification'] for row in db.execute('SELECT task_id,qualification FROM workspace_tasks WHERE workspace_id=?',(imported['workspace_id'],))}
                origin_runs=json.loads(imported['runs'] or '[]')
                old_task_origin=bool(ledger and origin_runs and all(origin_tasks.get(run['task_id'])==ledger['qualification'] for run in origin_runs))
                if ledger and workspace_row and ledger['file_id']==imported['file_id'] and (ledger['qualification']==workspace_row['qualification'] or old_task_origin):
                    db.execute('UPDATE migration_imports SET source_qualification=? WHERE import_id=?',(ledger['qualification'],imported['import_id']))
            old=db.execute('SELECT * FROM workspaces WHERE id=?',(self.identity['workspace_id'],)).fetchone()
            if old:
                if old['identity']!=_json(self.identity):raise AuthorityRefused('WORKSPACE_IDENTITY_CHANGED')
            else:
                db.execute('INSERT INTO workspaces VALUES(?,?,?,?,1,?)',(self.identity['workspace_id'],_json(self.identity),_json(qualification),'NATIVE_ACCEPTING',engine_generation))
            previous=db.execute('SELECT * FROM workspace_tasks WHERE task_id=?',(task_id,)).fetchone()
            values=(task_id,self.identity['workspace_id'],str(self.task_store),engine_generation,_json(qualification))
            if previous:
                if tuple(previous)[:4]!=values[:4]:raise AuthorityRefused('TASK_SOURCE_IMMUTABLE')
                self.task_qualification=previous['qualification']
            else:
                row=self._workspace(db)
                if row['qualification']!=_json(qualification):raise AuthorityRefused('WORKSPACE_REQUALIFICATION_REQUIRED')
                if row['state']!='NATIVE_ACCEPTING' or row['generation']!=engine_generation:raise AuthorityRefused('WORKSPACE_QUIESCING')
                db.execute('INSERT INTO workspace_tasks VALUES(?,?,?,?,?)',values)
                self.task_qualification=_json(qualification)

    @contextmanager
    def _tx(self):
        active=self._context.get()
        if active is not None:
            yield active;return
        db=sqlite3.connect(self.path,timeout=30,isolation_level=None);db.row_factory=sqlite3.Row
        token=self._context.set(db)
        try:
            db.execute('BEGIN IMMEDIATE');yield db;db.commit()
        except BaseException:db.rollback();raise
        finally:self._context.reset(token);db.close()

    def _workspace(self,db):return db.execute('SELECT * FROM workspaces WHERE id=?',(self.identity['workspace_id'],)).fetchone()
    def _current_source(self,row):
        current=source_qualification(self.qualification['kind'],self.runtime_source_root,self.qualification['schema_digest'])
        if row['qualification']!=_json(current):raise AuthorityRefused('WORKSPACE_REQUALIFICATION_REQUIRED')

    @contextmanager
    def guard(self,operation,run_id=None):
        with self._tx() as db:
            row=self._workspace(db)
            cleanup=operation in ('settle_usage','settle_effect','close_child_budget','close_parent_budget','host_submit_process_result','host_submit_git_result','host_job_terminal',*MCP_RECEIPT_OPERATIONS)
            if not cleanup:self._current_source(row)
            if self.task_qualification!=_json(self.qualification) and operation!='view' and not cleanup:raise AuthorityRefused('TASK_SOURCE_READ_ONLY')
            if operation=='open_run' and (row['state']!='NATIVE_ACCEPTING' or row['generation']!=self.generation):raise AuthorityRefused('WORKSPACE_QUIESCING')
            if operation in ('reserve_budget','authorize_action','dispatch_started','resume_approval',*MCP_NEW_EXECUTION_OPERATIONS) and row['state']!='NATIVE_ACCEPTING':
                raise AuthorityRefused('WORKSPACE_DISPATCH_HALTED')
            if operation in ('reserve_budget','authorize_action','dispatch_started','resume_approval',*MCP_NEW_EXECUTION_OPERATIONS) and run_id is not None:
                lifecycle=db.execute('SELECT state FROM workspace_runs WHERE run_id=?',(run_id,)).fetchone()
                if lifecycle is None or lifecycle['state']!='ACTIVE':raise AuthorityRefused('RUN_RETIRED')
            yield

    def register_run(self,run_id):
        with self._tx() as db:
            row=db.execute('SELECT * FROM workspace_runs WHERE run_id=?',(run_id,)).fetchone()
            if row is not None:
                if row['task_id']!=self.task_id or row['generation']!=self.generation:raise AuthorityRefused('TASK_SOURCE_IMMUTABLE')
                if row['state']!='ACTIVE':raise AuthorityRefused('RUN_RETIRED')
            else:db.execute('INSERT INTO workspace_runs VALUES(?,?,?,?)',(run_id,self.task_id,self.generation,'ACTIVE'))

    def snapshot(self,db):
        tasks=[];blocked=[];process_proofs={}
        for task in db.execute('SELECT * FROM workspace_tasks WHERE workspace_id=?',(self.identity['workspace_id'],)):
            path=Path(task['store_path'])
            if not path.is_file():raise AuthorityRefused('TASK_LEDGER_UNAVAILABLE')
            source=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True);source.row_factory=sqlite3.Row
            try:
                admitted=source.execute('SELECT task_id FROM tasks WHERE task_id=?',(task['task_id'],)).fetchone()
                if admitted is None:blocked.append('unadmitted:'+task['task_id'])
                reservations=[dict(r) for r in source.execute('SELECT * FROM reservations')]
                effects=[dict(r) for r in source.execute('SELECT * FROM effect_bindings')]
                runs=[dict(r) for r in source.execute('SELECT * FROM runs')]
                if source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_process_results'").fetchone():
                    for fact in source.execute('SELECT * FROM native_process_results'):
                        payload=json.loads(fact['payload']);result=json.loads(fact['result'])
                        reservation=next((r for r in reservations if r['reservation_id']==fact['reservation_id']),None)
                        effect=next((r for r in effects if r['invocation_id']==fact['invocation_id']),None)
                        run=next((r for r in runs if r['run_id']==fact['run_id']),None)
                        if self._known_process_proof(task,fact,payload,result,reservation,effect,run):
                            process_proofs[fact['invocation_id']]=dict(payload=payload,task=dict(task))
                lifecycle_proofs,lifecycle_blocked=self._lifecycle_projections(source,task,reservations,effects,runs,db)
                process_proofs.update(lifecycle_proofs);blocked.extend(lifecycle_blocked)
                for run in runs:
                    lifecycle=db.execute('SELECT state FROM workspace_runs WHERE run_id=?',(run['run_id'],)).fetchone()
                    if lifecycle is None or lifecycle['state']!='RETIRED':blocked.append('active-run:'+run['run_id'])
                for r in reservations:
                    settled=json.loads(r['settlement']) if r['settlement'] else None
                    if settled is None or settled['outcome_certainty']=='unknown':blocked.append(r['reservation_id'])
                blocked.extend(r['invocation_id'] for r in effects if not r['settled'])
                tasks.append(dict(task=dict(task),reservations=reservations,effects=effects,runs=runs))
            finally:source.close()
        imports=[]
        for row in db.execute('SELECT * FROM migration_imports WHERE workspace_id=?',(self.identity['workspace_id'],)):
            imports.append(dict(row));facts=json.loads(row['facts'])
            ledger=Path(row['ledger'])
            if not ledger.is_file():raise AuthorityRefused('LEGACY_LEDGER_UNAVAILABLE')
            reader=sqlite3.connect(ledger.as_uri()+'?mode=ro',uri=True);reader.row_factory=sqlite3.Row
            try:
                live=[dict(r) for r in reader.execute('SELECT * FROM tool_invocations ORDER BY invocation_id')]
                runs=[dict(r) for r in reader.execute('SELECT * FROM runs ORDER BY run_id')]
            finally:reader.close()
            qualified=db.execute('SELECT * FROM qualified_ledgers WHERE path=? AND workspace_id=?',(str(ledger),self.identity['workspace_id'])).fetchone()
            physical=bool(qualified and row['file_id']==str(ledger.stat().st_ino) and qualified['file_id']==row['file_id'] and row['source_qualification'] is not None and qualified['qualification']==row['source_qualification'])
            if row['qualification']=='CURRENT_CORE_LEDGER' and not physical:blocked.append('provenance:'+row['import_id'])
            latest=db.execute('SELECT * FROM migration_evolutions WHERE import_id=? ORDER BY rowid DESC LIMIT 1',(row['import_id'],)).fetchone()
            prior_facts=json.loads(latest['facts']) if latest else facts
            prior_runs=json.loads(latest['runs']) if latest else json.loads(row['runs'] or '[]')
            live_digest=hashlib.sha256(_json(dict(facts=live,runs=runs)).encode()).hexdigest()
            previous_digest=latest['digest'] if latest else row['digest']
            if live_digest!=previous_digest:
                if not physical or not self._legal_evolution(prior_facts,live,prior_runs,runs):blocked.append('changed:'+row['import_id'])
                else:
                    db.execute('INSERT INTO migration_evolutions VALUES(?,?,?,?,?)',(row['import_id'],previous_digest,live_digest,_json(live),_json(runs)))
                    facts=live
            elif latest:facts=prior_facts
            if row['qualification']!='CURRENT_CORE_LEDGER':blocked.append('unqualified:'+row['import_id'])
            for fact in facts:
                if fact['state'] in ('SETTLED','DENIED') and fact['outcome']!='OUTCOME_UNKNOWN':continue
                proof=process_proofs.get(fact['invocation_id'])
                action=proof['payload']['action'] if proof else {}
                qualifies=bool(physical and proof and fact['outcome']!='OUTCOME_UNKNOWN'
                    and proof['payload']['source_qualification']==row['source_qualification']
                    and proof['task']['workspace_id']==row['workspace_id']
                    and proof['payload']['run_id']==fact['run_id']
                    and action.get('action')==fact['tool'] and action.get('args_digest')==fact['args_digest']
                    and action.get('effect_class')==fact['effect_class'])
                if not qualifies:blocked.append(fact['invocation_id'])
        return dict(tasks=tasks,legacy_imports=imports,blocked=sorted(set(blocked)))

    @staticmethod
    def _lifecycle_identity(task,result,intent,reservation,effect,run):
        """An existing Core terminal closes only its original authorized effect."""
        if not reservation or not effect or not run:return False
        usage=json.loads(reservation['settlement']) if reservation['settlement'] else None
        action=intent['action'];content=json.loads(effect['content'])
        identity=(task['task_id'],task['workspace_id'],task['generation'],run['revision'],run['holder'],run['epoch'])
        asserted=(intent['task_id'],intent['workspace_id'],intent['engine_generation'],intent['authority_revision'],intent['holder'],intent['owner_epoch'])
        return bool(_json(identity)==_json(asserted) and task['task_id']==run['task_id']
            and intent['source_qualification']==task['qualification']
            and result['state']=='KNOWN' and result['effect_closed'] is True
            and result['scope_state']=='UNPROVEN' and result['verification_source']=='HOST_ATTESTED'
            and result['run_id']==run['run_id']==effect['run_id']==reservation['run_id']
            and result['invocation_id']==effect['invocation_id']==action['invocation_id']
            and result['reservation_id']==effect['reservation_id']==reservation['reservation_id']==action['reservation_id']
            and run['generation']==task['generation'] and reservation['owner_epoch']==run['epoch']
            and reservation['started']==1 and effect['settled']==1
            and json.loads(reservation['content'])['action_class']=='tool_call'
            and usage and usage['outcome_certainty']=='known' and usage['released'] is False
            and type(result['output_bytes_floor']) is int and result['output_bytes_floor']>=0
            and type(usage['actual']['output_bytes']) is int
            and usage['actual']['output_bytes']>=result['output_bytes_floor']
            and action['action'] not in ('run_code','sdk.run_code') and not action['action'].startswith('sdk.')
            and all(_json(action[key])==_json(content[key]) for key in ('action','invocation_id','args_digest','binding_digest','actual_args','effect_class'))
            and hashlib.sha256(_json(action['actual_args']).encode()).hexdigest()[:32]==action['args_digest']
            and hashlib.sha256((action['action']+'|'+action['args_digest']).encode()).hexdigest()[:32]==action['binding_digest'])

    @staticmethod
    def _closed_phase(fact,pairs,plan,phase,*,zero_exit=False):
        ref=fact['process_ref']
        if (fact['phase']!=phase or fact['capture_complete'] is not True or fact['reclaimed'] is not True
            or fact['stop_reason']!='normal_exit' or type(fact['exit_code']) is not int
            or fact['status'] not in ('SUCCEEDED','FAILED') or (fact['status']=='SUCCEEDED')!=(fact['exit_code']==0)
            or zero_exit and fact['exit_code']!=0
            or type(ref['owned_pid']) is not int or ref['owned_pid']<=0
            or ref['ownership_mechanism'] not in ('windows_job','process_group')
            or ref['execution_argv']!=plan['execution_argv'] or ref['execution_cwd']!=plan['execution_cwd']
            or len(pairs)!=2 or {p['stream'] for p in pairs}!={'stdout','stderr'}):return None
        for pair in pairs:
            if (set(pair)!={'artifact_id','sha256','size_bytes','capture_complete','stream'}
                or pair['artifact_id']!=fact[pair['stream']+'_artifact_id'] or pair['capture_complete'] is not True
                or type(pair['size_bytes']) is not int or pair['size_bytes']<0
                or type(pair['sha256']) is not str or len(pair['sha256'])!=64
                or any(char not in '0123456789abcdef' for char in pair['sha256'])):return None
        return sum(pair['size_bytes'] for pair in pairs)

    @classmethod
    def _known_job_proof(cls,task,row,intent_row,fence,reservation,effect,run):
        try:
            if row['state']!='KNOWN' or not row['result'] or not intent_row or not fence:return None
            payload=json.loads(row['payload']);result=json.loads(row['result']);intent=json.loads(intent_row['payload'])
            if _json(payload['intent'])!=_json(intent) or not cls._lifecycle_identity(task,result,intent,reservation,effect,run):return None
            action=intent['action'];terminal=payload['terminal'];pairs=payload['raw_pair']
            if (action['action']!='job_start' or action['effect_class']!='NON_IDEMPOTENT_COMMAND'
                or (row['run_id'],row['invocation_id'],row['reservation_id'])!=(result['run_id'],result['invocation_id'],result['reservation_id'])
                or _json(payload['owner_epoch'])!=_json(run['epoch']) or _json(payload['engine_generation'])!=_json(task['generation'])
                or any(_json(payload[key])!=_json(action[key]) for key in ('invocation_id','reservation_id','args_digest','binding_digest','actual_args'))
                or _json(terminal['process_ref'])!=_json(payload['process_ref'])):return None
            size=cls._closed_phase(terminal,pairs,intent['admission']['process_plan'],'terminal')
            canonical=dict(job_id=row['job_id'],terminal=terminal,artifacts=pairs)
            if (size is None or type(row['observed']) is not int or row['observed']<0
                or result['output_bytes_floor']!=max(row['observed'],size)
                or (fence['run_id'],fence['reservation_id'],fence['state'])!=(row['run_id'],row['reservation_id'],'KNOWN')
                or fence['fact']!=_json(canonical)):return None
            return dict(action=action,run_id=row['run_id'],source_qualification=intent['source_qualification'])
        except (KeyError,TypeError,ValueError):return None

    @classmethod
    def _known_git_proof(cls,task,row,metadata,final,intent_row,fence,reservation,effect,run):
        try:
            if not metadata or not final or not intent_row or not fence:return None
            original=json.loads(row['payload']);plan=json.loads(row['result']);intent=json.loads(intent_row['payload'])
            meta=json.loads(metadata['payload']);selection=json.loads(metadata['result'])
            submitted=json.loads(final['payload']);result=json.loads(final['result']);action=intent['action']
            if not cls._lifecycle_identity(task,result,intent,reservation,effect,run):return None
            if (action['action'] not in ('git_status','git_diff') or action['effect_class']!='PURE_READ'
                or (row['run_id'],row['invocation_id'])!=(result['run_id'],result['invocation_id'])
                or any(_json(original[key])!=_json(action[key]) for key in ('action','invocation_id','reservation_id','args_digest','binding_digest','actual_args'))
                or any(_json(original[key])!=_json(intent[key]) for key in ('task_id','authority_revision','engine_generation','holder','owner_epoch','source_qualification'))
                or original['resources']!=intent['admission']['resources']
                or intent['admission']['git_plan_id']!=row['id']
                or intent['admission']['process_plan']!=dict(plan['metadata'],kind='git_read')
                or plan['plan_id']!=row['id'] or selection['state']!='READY'
                or meta['plan_id']!=row['id'] or submitted['selection_id']!=row['id']
                or selection['plan_id']!=row['id'] or selection['selection_id']!=row['id']
                or any(plan[key]!=result[key] or selection[key]!=result[key] for key in ('run_id','invocation_id','reservation_id'))):return None
            meta_size=cls._closed_phase(meta['metadata'],meta['raw_pair'],plan['metadata'],'metadata',zero_exit=True)
            final_size=cls._closed_phase(submitted['final'],submitted['raw_pair'],selection['final'],'final',zero_exit=True)
            canonical=dict(git_final=submitted['final'],artifacts=submitted['raw_pair'],selection=selection,
                           metadata_fact=meta['metadata'],metadata_artifacts=meta['raw_pair'],original_binding=original)
            if (meta_size is None or final_size is None or selection['total_observed_output_bytes']!=meta_size
                or result['output_bytes_floor']!=meta_size+final_size
                or (fence['run_id'],fence['reservation_id'],fence['state'])!=(row['run_id'],result['reservation_id'],'KNOWN')
                or fence['fact']!=_json(canonical)):return None
            return dict(action=action,run_id=row['run_id'],source_qualification=intent['source_qualification'])
        except (KeyError,TypeError,ValueError):return None

    def _lifecycle_projections(self,source,task,reservations,effects,runs,registry_db=None):
        tables={row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        proofs={};blocked=[]
        for table in ('native_jobs','native_git_plans'):
            if table not in tables:continue
            for row in source.execute('SELECT * FROM '+table):
                invocation=row['invocation_id']
                try:reservation_id=row['reservation_id'] if table=='native_jobs' else json.loads(row['result'])['reservation_id']
                except (KeyError,TypeError,ValueError):
                    blocked.append('lifecycle-proof:'+invocation);continue
                reservation=next((r for r in reservations if r['reservation_id']==reservation_id),None)
                effect=next((e for e in effects if e['invocation_id']==invocation),None)
                run=next((r for r in runs if r['run_id']==row['run_id']),None)
                intent=source.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(invocation,row['run_id'])).fetchone() if 'resource_intents' in tables else None
                fence=source.execute('SELECT * FROM native_completion_finality WHERE invocation_id=?',(invocation,)).fetchone() if 'native_completion_finality' in tables else None
                if table=='native_jobs':proof=self._known_job_proof(task,row,intent,fence,reservation,effect,run)
                else:
                    phases={p['phase']:p for p in source.execute('SELECT * FROM native_git_phases WHERE plan_id=?',(row['id'],))} if 'native_git_phases' in tables else {}
                    proof=self._known_git_proof(task,row,phases.get('metadata'),phases.get('final'),intent,fence,reservation,effect,run)
                    # An unused plan is not executed work; existing no-dispatch
                    # reservation/effect/legacy checks remain authoritative.
                    if not phases and reservation and not reservation['started']:continue
                if proof:proofs[invocation]=dict(payload=proof,task=dict(task))
                else:blocked.append('lifecycle-proof:'+invocation)
        if 'native_mcp_bindings' in tables:
            from .native_mcp import NativeMcpService
            for binding in source.execute('SELECT * FROM native_mcp_bindings'):
                invocation=binding['invocation_id'];proof=None
                reservation=next((r for r in reservations if r['reservation_id']==binding['reservation_id']),None)
                effect=next((e for e in effects if e['invocation_id']==invocation),None)
                run=next((r for r in runs if r['run_id']==binding['run_id']),None)
                completion=source.execute('SELECT * FROM native_mcp_completion_intents WHERE invocation_id=?',(invocation,)).fetchone() if 'native_mcp_completion_intents' in tables else None
                fence=source.execute('SELECT * FROM native_completion_finality WHERE invocation_id=?',(invocation,)).fetchone() if 'native_completion_finality' in tables else None
                original=json.loads(binding['payload'])
                identity=bool(run and reservation and task['generation']==run['generation']==original['engine_generation']
                              and reservation['owner_epoch']==run['epoch']==original['owner_epoch'])
                candidate=NativeMcpService.known_projection(source,task,binding,completion,fence,reservation,effect,run) if identity else None
                if candidate and registry_db is not None:
                    origin=candidate['legacy_origin']
                    qualified=registry_db.execute('SELECT * FROM qualified_ledgers WHERE path=? AND workspace_id=?',(origin['path'],task['workspace_id'])).fetchone()
                    if qualified and qualified['file_id']==str(Path(origin['path']).stat().st_ino) and qualified['qualification']==task['qualification']:
                        action=json.loads(binding['action'])
                        proof=dict(action=action,run_id=binding['run_id'],source_qualification=task['qualification'])
                if proof:proofs[invocation]=dict(payload=proof,task=dict(task))
                elif reservation and not reservation['started'] and reservation['settlement'] and json.loads(reservation['settlement'])['outcome_certainty']=='known':
                    continue
                else:blocked.append('lifecycle-proof:'+invocation)
        return proofs,blocked

    @staticmethod
    def _known_process_proof(task,fact,payload,result,reservation,effect,run):
        if not reservation or not effect or not run:return False
        try:
            usage=json.loads(reservation['settlement']) if reservation['settlement'] else None
            content=json.loads(effect['content']);action=payload['action'];ref=payload['process_ref'];plan=payload['process_plan'];artifacts=payload['artifacts']
            identity=(task['task_id'],task['workspace_id'],task['generation'],run['revision'],run['holder'],run['epoch'])
            asserted=(payload['task_id'],payload['workspace_id'],payload['engine_generation'],payload['authority_revision'],payload['holder'],payload['owner_epoch'])
            return bool(result['state']=='KNOWN' and result['effect_closed'] is True and result['scope_state']=='UNPROVEN'
                and result['verification_source']=='HOST_ATTESTED' and asserted==identity
                and payload['source_qualification']==task['qualification']
                and result['engine_generation']==run['generation']==task['generation']
                and result['owner_epoch']==run['epoch']==reservation['owner_epoch']
                and result['run_id']==fact['run_id']==effect['run_id']==reservation['run_id']==run['run_id']
                and result['reservation_id']==fact['reservation_id']==effect['reservation_id']==reservation['reservation_id']==action['reservation_id']
                and result['invocation_id']==fact['invocation_id']==effect['invocation_id']==action['invocation_id']
                and effect['settled'] and reservation['started'] and usage and usage['outcome_certainty']=='known' and not usage['released']
                and usage['actual']['output_bytes']>=result['output_bytes']
                and json.loads(reservation['content'])['action_class']=='tool_call'
                and action['action'] not in ('run_code','sdk.run_code') and not action['action'].startswith('sdk.')
                and all(_json(action[key])==_json(content[key]) for key in ('action','args_digest','binding_digest','actual_args','effect_class','invocation_id'))
                and payload['args_digest']==action['args_digest'] and payload['binding_digest']==action['binding_digest'] and _json(payload['actual_args'])==_json(action['actual_args'])
                and payload['stop_reason']=='normal_exit' and payload['reclaimed'] is True and payload['capture_complete'] is True
                and type(payload['exit_code']) is int and payload['status'] in ('SUCCEEDED','FAILED') and (payload['status']=='SUCCEEDED')==(payload['exit_code']==0)
                and type(ref['owned_pid']) is int and ref['owned_pid']>0 and ref['ownership_mechanism'] in ('windows_job','process_group')
                and ref['execution_argv']==plan['execution_argv'] and ref['execution_cwd']==plan['execution_cwd']
                and len(artifacts)==2 and {a['stream'] for a in artifacts}=={'stdout','stderr'}
                and all(a['source_kind']=='command' and a['capture_complete'] is True and a['source_invocation_id']==fact['invocation_id'] and a['reservation_id']==fact['reservation_id'] and a['process_ref']==ref for a in artifacts))
        except (KeyError,TypeError,ValueError):return False

    @staticmethod
    def _legal_evolution(before,after,before_runs,after_runs):
        if {r['run_id'] for r in before_runs}!={r['run_id'] for r in after_runs}:return False
        old_runs={r['run_id']:r for r in before_runs}
        for run in after_runs:
            old=old_runs[run['run_id']]
            if set(old)!=set(run) or any(old[k]!=run[k] for k in old if k!='state_json'):return False
            old_state=json.loads(old['state_json']);new_state=json.loads(run['state_json'])
            mutable_state={'phase','state_version','observations','files_touched','commands_executed','test_results','verification_status','tool_calls','model_requests','known_risks','open_questions','overlap_conflicts'}
            if set(old_state)!=set(new_state):return False
            for key in old_state:
                if key not in mutable_state and old_state[key]!=new_state[key]:return False
            if new_state.get('phase') not in ('CREATED','RUNNING','WAITING_FOR_INPUT','VERIFYING','DONE','BLOCKED','STOPPED','PAUSED'):return False
            if old_state.get('phase') in ('DONE','BLOCKED','STOPPED','PAUSED') and new_state.get('phase')!=old_state['phase']:return False
            for key in ('state_version','tool_calls','model_requests'):
                if type(new_state.get(key)) is not int or new_state[key]<old_state[key]:return False
            for key in ('observations','files_touched','commands_executed','test_results','known_risks','open_questions','overlap_conflicts'):
                before_list=old_state.get(key);after_list=new_state.get(key)
                if type(before_list) is not list or type(after_list) is not list or after_list[:len(before_list)]!=before_list:return False
            if old_state.get('verification_status') is not None and old_state['verification_status']!=new_state.get('verification_status'):return False
        if {r['invocation_id'] for r in before}!={r['invocation_id'] for r in after}:return False
        originals={r['invocation_id']:r for r in before}
        mutable={'state','authorization_decision','outcome','outcome_reason','updated_at'}
        for fact in after:
            old=originals[fact['invocation_id']]
            if any(value!=fact.get(key) for key,value in old.items() if key not in mutable):return False
            if fact==old:continue
            if old['state'] in ('SETTLED','DENIED') or old['outcome']=='OUTCOME_UNKNOWN':return False
            if old['authorization_decision'] is not None and old['authorization_decision']!=fact['authorization_decision']:return False
            if fact['state'] not in ('SETTLED','DENIED','AWAITING_HUMAN'):return False
        return True

    def register_owned_legacy_ledger(self,path):
        path=Path(path).resolve(strict=True);info=path.stat()
        with self._tx() as db:
            values=(str(path),self.identity['workspace_id'],str(info.st_ino),_json(self.qualification))
            prior=db.execute('SELECT * FROM qualified_ledgers WHERE path=?',(str(path),)).fetchone()
            if prior is not None and tuple(prior)!=values:raise AuthorityRefused('LEGACY_LEDGER_SOURCE_IMMUTABLE')
            if prior is None:db.execute('INSERT INTO qualified_ledgers VALUES(?,?,?,?)',values)

    def _import(self,db,data):
        path=Path(data.get('ledger_ref') or '')
        if not path.is_absolute() or not path.is_file() or path.is_symlink():raise AuthorityRefused('EXPLICIT_LEGACY_LEDGER_REQUIRED')
        path=path.resolve(strict=True)
        source=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True);source.row_factory=sqlite3.Row
        try:
            facts=[dict(row) for row in source.execute('SELECT * FROM tool_invocations ORDER BY invocation_id')]
            runs=[dict(row) for row in source.execute('SELECT * FROM runs ORDER BY run_id')]
        except sqlite3.DatabaseError as exc:raise AuthorityRefused('LEGACY_LEDGER_UNSUPPORTED') from exc
        finally:source.close()
        if len(facts)>10000 or len(runs)>10000:raise AuthorityRefused('LEGACY_IMPORT_LIMIT')
        digest=hashlib.sha256(_json(dict(facts=facts,runs=runs)).encode()).hexdigest()
        # Old unsafe PURE_READ classification never turns unknown writes into drain proof.
        from .tools import ToolRuntime
        for fact in facts:
            definition=ToolRuntime.declared_definition(fact['tool'])
            if fact['effect_class']=='PURE_READ' and (definition is None or definition.effect_class!='read'):
                fact['outcome']='OUTCOME_UNKNOWN';fact['state']='AWAITING_HUMAN'
        qualified=db.execute('SELECT * FROM qualified_ledgers WHERE path=? AND workspace_id=?',(str(path),self.identity['workspace_id'])).fetchone()
        proven=bool(qualified and qualified['file_id']==str(path.stat().st_ino) and qualified['qualification']==_json(self.qualification))
        import_id='legacy-'+hashlib.sha256(str(path).encode()).hexdigest()[:32]
        old=db.execute('SELECT * FROM migration_imports WHERE import_id=?',(import_id,)).fetchone()
        values=(import_id,self.identity['workspace_id'],str(path),digest,'CURRENT_CORE_LEDGER' if proven else 'UNQUALIFIED_OLD_SOURCE',_json(facts),str(path.stat().st_ino),_json(runs),qualified['qualification'] if proven else None)
        if old:
            if tuple(old)!=values:raise AuthorityRefused('LEGACY_IMPORT_CHANGED')
        else:db.execute('INSERT INTO migration_imports VALUES(?,?,?,?,?,?,?,?,?)',values)
        return dict(import_id=import_id,ledger=str(path),digest=digest,qualification=values[4],facts=facts)

    def transition(self,data):
        with self._tx() as db:
            row=self._workspace(db)
            if data['op'] not in ('requalify','retire_runs','quiesce','rollback_quiesce'):self._current_source(row)
            request=_json(data);prior=db.execute('SELECT * FROM migration_receipts WHERE idem=?',(data['idempotency_key'],)).fetchone()
            if prior:
                if prior['workspace_id']!=self.identity['workspace_id'] or prior['request']!=request:raise AuthorityRefused('IDEMPOTENCY_CONFLICT')
                return json.loads(prior['result'])
            if data['expected_revision']!=row['revision'] or data['expected_generation']!=row['generation']:raise AuthorityRefused('WORKSPACE_CAS_STALE')
            op=data['op'];state=row['state'];generation=row['generation'];imported=None
            if op=='import_legacy':
                if state!='NATIVE_ACCEPTING':raise AuthorityRefused('INVALID_MIGRATION')
                imported=self._import(db,data);state='LEGACY_ACCEPTING'
            evidence=self.snapshot(db)
            if op=='requalify':
                if evidence['blocked']:raise AuthorityRefused('REQUALIFICATION_NOT_DRAINED')
                if data.get('expected_old_qualification_digest')!=hashlib.sha256(row['qualification'].encode()).hexdigest():raise AuthorityRefused('QUALIFICATION_CAS_STALE')
                if row['qualification']==_json(self.qualification):raise AuthorityRefused('ALREADY_QUALIFIED')
                generation+=1
                state='DRAINED'
                db.execute('UPDATE workspaces SET qualification=?,generation=? WHERE id=?',(_json(self.qualification),generation,self.identity['workspace_id']))
            elif op=='retire_runs':
                if state not in ('QUIESCING','ROLLBACK_QUIESCING','DRAINED'):raise AuthorityRefused('INVALID_MIGRATION')
                if any(not item.startswith('active-run:') for item in evidence['blocked']):raise AuthorityRefused('UNKNOWN_OR_ACTIVE_EFFECTS_UNRESOLVED')
                for task in evidence['tasks']:
                    for run in task['runs']:
                        db.execute('INSERT INTO workspace_runs VALUES(?,?,?,?) ON CONFLICT(run_id) DO UPDATE SET state=excluded.state',(run['run_id'],task['task']['task_id'],run['generation'],'RETIRED'))
                evidence=self.snapshot(db)
            elif op in ('verify','import_legacy'):pass
            elif op in ('quiesce','rollback_quiesce'):
                if state not in ('NATIVE_ACCEPTING','LEGACY_ACCEPTING'):raise AuthorityRefused('INVALID_MIGRATION')
                state='QUIESCING' if op=='quiesce' else 'ROLLBACK_QUIESCING'
            elif op=='drain':
                if state not in ('QUIESCING','ROLLBACK_QUIESCING'):raise AuthorityRefused('INVALID_MIGRATION')
                if evidence['blocked']:raise AuthorityRefused('UNKNOWN_OR_ACTIVE_EFFECTS_UNRESOLVED')
                state='DRAINED'
            elif op=='accept_native':
                if state!='DRAINED' or evidence['blocked']:raise AuthorityRefused('NOT_DRAINED')
                state='NATIVE_ACCEPTING'
            else:raise AuthorityRefused('UNKNOWN_MIGRATION_OPERATION')
            revision=row['revision']+(op!='verify')
            db.execute('UPDATE workspaces SET state=?,revision=? WHERE id=?',(state,revision,self.identity['workspace_id']))
            result=dict(**self.identity,migration_state=state,route_revision=revision,engine_generation=generation,qualification=self.qualification,qualification_digest=hashlib.sha256(_json(self.qualification).encode()).hexdigest(),evidence=evidence,legacy_import=imported)
            db.execute('INSERT INTO migration_receipts VALUES(?,?,?,?)',(data['idempotency_key'],self.identity['workspace_id'],request,_json(result)))
            return result
