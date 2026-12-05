"""Fixed readonly Git program and two distinct host-attested raw phases."""
import configparser
from datetime import datetime,timedelta,timezone
import hashlib
import json
import math
import os
from pathlib import Path
import uuid

from .durable_authority import AuthorityRefused,_json
from .native_jobs import phase_pair
from .completion_finality import record


class NativeGitService:
    def __init__(self,store,acceptance,resources,contract):
        self.store,self.acceptance,self.resources,self.contract=store,acceptance,resources,contract
        with store._tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS native_git_plans(id TEXT PRIMARY KEY,run_id TEXT,invocation_id TEXT UNIQUE,payload TEXT,result TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS native_git_phases(plan_id TEXT,phase TEXT,payload TEXT,result TEXT,PRIMARY KEY(plan_id,phase))')

    def _implicit_path(self,relative):
        """Only program-derived ignore/attributes ancestors; never a Guest path."""
        value=Path(relative)
        if value.is_absolute() or '..' in value.parts or value.name not in ('.gitignore','.gitattributes'):raise AuthorityRefused('GIT_IMPLICIT_PATH_REFUSED')
        if self.resources._secret(str(value.parent)):raise AuthorityRefused('GIT_IMPLICIT_PARENT_REFUSED')
        target=self.resources.root/value
        self.resources._links(target);target=target.resolve()
        if not target.is_relative_to(self.resources.root):raise AuthorityRefused('GIT_IMPLICIT_PATH_REFUSED')
        if any(target==private or target.is_relative_to(private) for private in self.resources.private):raise AuthorityRefused('GIT_IMPLICIT_PRIVATE_REFUSED')
        if target.exists() and (not target.is_file() or target.stat().st_nlink!=1 or target.stat().st_size>65536):raise AuthorityRefused('GIT_IMPLICIT_FILE_REFUSED')
        return target,target.relative_to(self.resources.root).as_posix()

    def _implicit_facts(self,scopes):
        parents=set();count=0
        for scope in scopes:
            target=self.resources.root/scope
            base=target if target.is_dir() else target.parent
            for parent in (base,*base.parents):
                if not parent.is_relative_to(self.resources.root):break
                parents.add(parent)
            if target.is_dir():
                for base,dirs,files in os.walk(target,followlinks=False):
                    dirs[:]=[d for d in dirs if d!='.git']
                    parents.add(Path(base))
                    for name in dirs+files:
                        count+=1
                        if count>2048:raise AuthorityRefused('GIT_SCOPE_INCOMPLETE')
                        item=Path(base)/name;self.resources._links(item)
                        relative=item.relative_to(self.resources.root).as_posix()
                        if name not in ('.gitignore','.gitattributes') and self.resources._secret(relative):raise AuthorityRefused('GIT_SCOPE_REFUSED')
                        if any(item==p or item.is_relative_to(p) for p in self.resources.private):raise AuthorityRefused('GIT_SCOPE_REFUSED')
        if len(parents)>1024:raise AuthorityRefused('GIT_SCOPE_INCOMPLETE')
        facts=[]
        for parent in sorted(parents):
            for name in ('.gitignore','.gitattributes'):
                relative=(parent/name).relative_to(self.resources.root).as_posix()
                target,relative=self._implicit_path(relative)
                facts.append(self.resources._file_fact(target,relative,'git_metadata'))
        return facts

    def _config(self):
        if self.contract is None:raise AuthorityRefused('GIT_CONTRACT_REQUIRED')
        root=self.resources.root;git=root/'.git';config=git/'config'
        self.resources._links(git);self.resources._links(config)
        if not git.is_dir() or config.stat().st_size>65536:raise AuthorityRefused('GIT_STORAGE_UNSUPPORTED')
        for name in ('config.worktree','commondir','objects/info/alternates'):
            if (git/name).exists():raise AuthorityRefused('GIT_STORAGE_UNSUPPORTED')
        count=0
        for base,dirs,files in os.walk(git,followlinks=False):
            for name in dirs+files:
                count+=1
                if count>4096:raise AuthorityRefused('GIT_STORAGE_UNSUPPORTED')
                self.resources._links(Path(base)/name)
        body=config.read_bytes()
        if hashlib.sha256(body).hexdigest()!=self.contract['repo_local_config_sha256']:raise AuthorityRefused('GIT_CONFIG_CHANGED')
        parser=configparser.RawConfigParser(strict=True)
        try:parser.read_string(body.decode('utf-8'))
        except (ValueError,UnicodeError,configparser.Error) as exc:raise AuthorityRefused('GIT_CONFIG_UNSUPPORTED') from exc
        for section in parser.sections():
            head=section.lower().split(' ',1)[0].split('.',1)[0]
            if head in ('include','includeif','filter'):raise AuthorityRefused('GIT_CONFIG_UNSUPPORTED')
            for key,value in parser.items(section):
                if (head=='core' and key.lower() in ('worktree','fsmonitor')) or (head=='extensions' and key.lower() in ('partialclone','worktreeconfig')) or (head=='remote' and key.lower()=='promisor'):
                    raise AuthorityRefused('GIT_CONFIG_UNSUPPORTED')
        executable=Path(self.contract['host_executable']);self.resources._links(executable)
        if not executable.is_absolute() or not executable.is_file():raise AuthorityRefused('GIT_EXECUTABLE_REQUIRED')
        return [str(executable.resolve()),'--no-pager','--no-optional-locks','--literal-pathspecs','--git-dir='+str(git),'--work-tree='+str(root),'-c','core.fsmonitor=false','-c','core.hooksPath='+os.devnull,'-c','core.untrackedCache=false','-c','submodule.recurse=false','-c','core.attributesFile='+os.devnull]

    def plan(self,run,holder,epoch,data):
        prefix=self._config()
        operation=self.contract['tool_operations'].get(data['action'])
        if operation not in ('status','diff'):raise AuthorityRefused('GIT_OPERATION_REQUIRED')
        args=data['actual_args']
        if set(args)-{'paths'}:raise AuthorityRefused('GIT_ARGUMENTS_UNSUPPORTED')
        paths=args.get('paths',list(self.resources.spec.allowed_paths)+sorted(self.resources.proof))
        if not isinstance(paths,list) or not paths or len(paths)>self.contract['max_paths']:raise AuthorityRefused('GIT_SCOPE_REFUSED')
        scopes=[];facts=[]
        for path in paths:
            target,relative=self.resources.path(path)
            scopes.append(relative);facts.append(self.resources._file_fact(target,relative,'read'))
        # Only required ancestors/subtrees of the already-admitted pathspecs.
        # Record absence too, so creating metadata after planning is a change.
        facts.extend(self._implicit_facts(scopes))
        with self.store._tx() as db:
            _,task=self.store._run(db,run,holder,epoch)
            budget=self.store._bound_reservation(db,data['reservation_id'],run)
            if json.loads(budget['content'])['action_class']!='tool_call':raise AuthorityRefused('GIT_TOOL_RESERVATION_REQUIRED')
            if budget['started'] or budget['settlement']:raise AuthorityRefused('GIT_PLAN_AFTER_STARTED')
            bounds=json.loads(budget['content'])['bounds']
            if bounds['output_bytes']<self.contract['max_output_bytes'] or bounds['wall_seconds']<self.contract['max_timeout_s']:raise AuthorityRefused('GIT_BUDGET_REQUIRED')
            prior=db.execute('SELECT * FROM native_git_plans WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
            payload=dict(data,resources=facts,owner_epoch=epoch,holder=holder,task_id=task['task_id'],authority_revision=task['revision'],engine_generation=task['generation'],source_qualification=self.resources.source_qualification)
            if prior:
                if prior['run_id']!=run or prior['payload']!=_json(payload):raise AuthorityRefused('GIT_PLAN_CONFLICT')
                return json.loads(prior['result'])
            result=dict(plan_id='git-'+uuid.uuid4().hex,run_id=run,invocation_id=data['invocation_id'],reservation_id=data['reservation_id'],operation=operation,program_version='git-read-v1',config_sha=self.contract['repo_local_config_sha256'],admitted_scopes=scopes,metadata=dict(execution_argv=prefix+['ls-files','-z','--cached','--others','--exclude-standard','--',*scopes],execution_cwd=str(self.resources.root),timeout_s=self.contract['max_timeout_s'],deadline_utc=None),limits=self.contract)
            db.execute('INSERT INTO native_git_plans VALUES(?,?,?,?,?)',(result['plan_id'],run,data['invocation_id'],_json(payload),_json(result)))
            return result

    def admission(self,run,action,db=None):
        if db is None:
            with self.store._tx() as current:return self.admission(run,action,current)
        if db is not None:
            row=db.execute('SELECT * FROM native_git_plans WHERE invocation_id=? AND run_id=?',(action['invocation_id'],run)).fetchone()
            if not row:raise AuthorityRefused('GIT_PLAN_REQUIRED')
            payload=json.loads(row['payload']);result=json.loads(row['result'])
            for key in ('action','reservation_id','args_digest','binding_digest','actual_args'):
                if payload[key]!=action[key]:raise AuthorityRefused('GIT_PLAN_BINDING_MISMATCH')
            self._config()
            for fact in payload['resources']:
                target,relative=(self._implicit_path(fact['path']) if fact['mode']=='git_metadata' else self.resources.path(fact['physical_path']))
                if self.resources._file_fact(target,relative,fact['mode'])!=fact:raise AuthorityRefused('GIT_SCOPE_CHANGED')
            return dict(resources=payload['resources'],requires_exact_approval=False,process_plan=dict(result['metadata'],kind='git_read'),git_plan_id=result['plan_id'])

    def _bound(self,db,run,holder,epoch,plan_id):
        _,task=self.store._run(db,run,holder,epoch,settlement=True)
        row=db.execute('SELECT * FROM native_git_plans WHERE id=? AND run_id=?',(plan_id,run)).fetchone()
        if not row:raise AuthorityRefused('GIT_PLAN_REQUIRED')
        plan=json.loads(row['result']);payload=json.loads(row['payload'])
        budget=self.store._bound_reservation(db,plan['reservation_id'],run)
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(plan['invocation_id'],)).fetchone()
        if not budget['started'] or budget['owner_epoch']!=epoch or not effect or effect['reservation_id']!=plan['reservation_id']:raise AuthorityRefused('GIT_NOT_STARTED')
        if (payload['task_id'],payload['authority_revision'],payload['engine_generation'],payload['holder'],payload['owner_epoch'])!=(task['task_id'],task['revision'],task['generation'],holder,epoch):raise AuthorityRefused('GIT_OWNER_BINDING_MISMATCH')
        intent=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(plan['invocation_id'],run)).fetchone()
        if not intent:raise AuthorityRefused('GIT_INTENT_REQUIRED')
        intent=json.loads(intent[0])
        if intent['source_qualification']!=payload['source_qualification'] or any(intent['action'][key]!=payload[key] for key in ('reservation_id','action','actual_args','args_digest','binding_digest')):raise AuthorityRefused('GIT_INTENT_BINDING_MISMATCH')
        return plan,payload

    def _remaining(self,db,run,plan):
        budget=self.store._bound_reservation(db,plan['reservation_id'],run)
        if not budget['started_at']:raise AuthorityRefused('GIT_DISPATCH_TIME_UNKNOWN')
        elapsed=max(0,(self.store.clock()-datetime.fromisoformat(budget['started_at'])).total_seconds())
        return max(0,math.floor(plan['limits']['max_timeout_s']-elapsed))

    def _deadline(self,db,run,plan):
        budget=self.store._bound_reservation(db,plan['reservation_id'],run)
        if not budget['started_at']:raise AuthorityRefused('GIT_DISPATCH_TIME_UNKNOWN')
        return (datetime.fromisoformat(budget['started_at'])+timedelta(seconds=plan['limits']['max_timeout_s'])).astimezone(timezone.utc).isoformat()

    def select(self,run,holder,epoch,data):
        with self.store._tx() as db:
            plan,payload=self._bound(db,run,holder,epoch,data['plan_id'])
            prior=db.execute("SELECT * FROM native_git_phases WHERE plan_id=? AND phase='metadata'",(plan['plan_id'],)).fetchone()
            if prior:
                old=json.loads(prior['payload']);pair,_,_=phase_pair(self.acceptance,plan['metadata'],data['metadata'],'metadata')
                if old!=dict(data,raw_pair=pair):raise AuthorityRefused('GIT_PHASE_CONFLICT')
                return json.loads(prior['result'])
            if self.store._bound_reservation(db,plan['reservation_id'],run)['settlement']:raise AuthorityRefused('GIT_PHASE_AFTER_USAGE_SETTLEMENT')
            self.admission(run,dict(payload, effect_class='PURE_READ',invocation_id=plan['invocation_id']),db)
            pairs,bodies,known=phase_pair(self.acceptance,plan['metadata'],data['metadata'],'metadata')
            remaining=self._remaining(db,run,plan)
            known=known and data['metadata']['exit_code']==0 and remaining>=1
            paths=[]
            if known:
                if len(bodies[0])>self.contract['max_metadata_bytes']:raise AuthorityRefused('GIT_METADATA_LIMIT')
                try:
                    if bodies[0] and not bodies[0].endswith(b'\0'):raise ValueError()
                    names=bodies[0][:-1].decode('utf-8').split('\0') if bodies[0] else []
                    for name in names:
                        _,relative=self.resources.path(name,require_file=True)
                        if not any(self.resources._matches(relative,p) for p in plan['admitted_scopes']):raise AuthorityRefused('GIT_SCOPE_REFUSED')
                        if relative not in paths:paths.append(relative)
                    if len(paths)>self.contract['max_paths']:raise AuthorityRefused('GIT_PATH_LIMIT')
                except (UnicodeError,ValueError) as exc:raise AuthorityRefused('GIT_METADATA_INVALID') from exc
            prefix=self._config();flags=['status','--porcelain=v1','-z','--no-renames','--untracked-files=all','--ignore-submodules=all'] if plan['operation']=='status' else ['diff','--no-ext-diff','--no-textconv','--no-color','--no-renames','--ignore-submodules=all']
            remaining=self._remaining(db,run,plan);known=known and remaining>=1
            # Empty selections retain the original scopes; never an unscoped '--'.
            final=dict(execution_argv=prefix+flags+['--',*(paths or plan['admitted_scopes'])],execution_cwd=str(self.resources.root),timeout_s=remaining,deadline_utc=self._deadline(db,run,plan)) if known else None
            result=dict(selection_id=plan['plan_id'],plan_id=plan['plan_id'],run_id=run,invocation_id=plan['invocation_id'],reservation_id=plan['reservation_id'],state='READY' if known else 'UNKNOWN',validated_paths=paths,final=final,total_observed_output_bytes=sum(p['size_bytes'] for p in pairs))
            if not known:record(db,run,plan['invocation_id'],plan['reservation_id'],'UNKNOWN',dict(git_metadata=data['metadata'],artifacts=pairs))
            db.execute('INSERT INTO native_git_phases VALUES(?,?,?,?)',(plan['plan_id'],'metadata',_json(dict(data,raw_pair=pairs)),_json(result)))
            return result

    def submit(self,run,holder,epoch,data):
        with self.store._tx() as db:
            plan,payload=self._bound(db,run,holder,epoch,data['selection_id'])
            prior=db.execute("SELECT * FROM native_git_phases WHERE plan_id=? AND phase='final'",(plan['plan_id'],)).fetchone()
            if prior:
                old=json.loads(prior['payload']);original_data={k:v for k,v in old.items() if k!='raw_pair'}
                if original_data!=data:raise AuthorityRefused('GIT_RESULT_CONFLICT')
                return json.loads(prior['result'])
            if self.store._bound_reservation(db,plan['reservation_id'],run)['settlement']:raise AuthorityRefused('GIT_PHASE_AFTER_USAGE_SETTLEMENT')
            selected=db.execute("SELECT * FROM native_git_phases WHERE plan_id=? AND phase='metadata'",(plan['plan_id'],)).fetchone()
            selection=json.loads(selected['result']) if selected else None
            if not selection or selection['state']!='READY':raise AuthorityRefused('GIT_SELECTION_UNKNOWN')
            original=json.loads(selected['payload'])
            current_pair,_,_=phase_pair(self.acceptance,plan['metadata'],original['metadata'],'metadata')
            if current_pair!=original['raw_pair']:raise AuthorityRefused('GIT_PHASE_ARTIFACT_CHANGED')
            self.admission(run,dict(payload,effect_class='PURE_READ',invocation_id=plan['invocation_id']),db)
            pairs,_,known=phase_pair(self.acceptance,selection['final'],data['final'],'final');known=known and data['final']['exit_code']==0
            record(db,run,plan['invocation_id'],plan['reservation_id'],'KNOWN' if known else 'UNKNOWN',dict(git_final=data['final'],artifacts=pairs,selection=selection,metadata_fact=original['metadata'],metadata_artifacts=original['raw_pair'],original_binding=payload))
            result=dict(result_id='git-result-'+uuid.uuid4().hex,run_id=run,invocation_id=plan['invocation_id'],reservation_id=plan['reservation_id'],state='KNOWN' if known else 'UNKNOWN',effect_closed=known,scope_state='UNPROVEN',verification_source='HOST_ATTESTED',output_bytes_floor=selection['total_observed_output_bytes']+sum(p['size_bytes'] for p in pairs))
            if known:db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(plan['invocation_id'],))
            db.execute('INSERT INTO native_git_phases VALUES(?,?,?,?)',(plan['plan_id'],'final',_json(dict(data,raw_pair=pairs)),_json(result)))
            return result

    def output_floor(self,run,reservation):
        with self.store._tx() as db:
            row=db.execute("SELECT phases.result FROM native_git_phases phases JOIN native_git_plans plans ON plans.id=phases.plan_id WHERE plans.run_id=? AND phase='final' AND json_extract(plans.result,'$.reservation_id')=?",(run,reservation)).fetchone()
            result=json.loads(row[0]) if row else None
            return result['output_bytes_floor'] if result and result['state']=='KNOWN' else 0
