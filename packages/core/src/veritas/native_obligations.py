"""Core-only bounded sealed-byte obligation evaluator and durable fact loader."""
from dataclasses import dataclass
import ast
import fnmatch
import hashlib
import json
import os
import stat
import time
import threading
import uuid
from pathlib import Path

from .verifier import RuleVerifier, SEMANTIC_ANCHOR_ASSERTION_KINDS, _check_surface
from . import verifier as frozen


class Refused(ValueError):pass


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

def surface_bytes(body):
    try:tree=ast.parse(body.decode('utf-8'))
    except (UnicodeError,SyntaxError,ValueError):return None
    return dict(methods=sum(isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name.startswith('test') for n in ast.walk(tree)),assertions=sum(isinstance(n,ast.Assert) or isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr.startswith('assert') for n in ast.walk(tree)))

def intent_bytes(assertion,bodies,changes):
    """Frozen dispatch meaning, using only captured inert bytes and pure helpers."""
    p=assertion.params;k=assertion.kind
    if k=='required_changed':return all(name in changes for name in p.get('paths',[]))
    if k=='unchanged':return not any(name in changes for name in p.get('paths',[]))
    body=bodies.get(str(p.get('path','')))
    try:text=body.decode('utf-8');tree=ast.parse(text)
    except (AttributeError,UnicodeError,SyntaxError,ValueError):return False
    if k=='required_import':return frozen._intent_has_import(tree,str(p.get('module','')),str(p.get('name','')))
    if k=='required_module_constant':return frozen._intent_module_constant(tree,str(p.get('name','')))==p.get('value')
    if k=='forbidden_module_constant':return frozen._intent_any_constant(tree,str(p.get('name','')))!=p.get('value')
    if k=='required_call_result':return frozen._intent_returns_called_with_delta(tree,str(p.get('function','')),str(p.get('called_function','')),int(p.get('delta',0)),list(p.get('args',[])))
    if k=='required_return_name':return frozen._intent_returns_name(tree,str(p.get('function','')),str(p.get('name','')))
    if k=='required_symbol':return frozen._intent_has_symbol(tree,str(p.get('symbol','')),str(p.get('symbol_kind','any')))
    if k=='forbidden_text':return str(p.get('pattern','')) not in text
    return False


@dataclass(frozen=True)
class KnownMutation:
    invocation_id:str
    path:str
    before_sha256:str|None
    after_sha256:str|None
    sequence:int
    binding:dict


@dataclass(frozen=True)
class CoreCheck:
    check_id:str
    sequence:int
    satisfied:bool
    core_ref:str
    binding:dict
    current:bool=True
    checker_identity:str|None=None
    snapshot:dict|None=None

@dataclass(frozen=True)
class CoreReview:
    criterion_id:str
    core_ref:str
    workspace_digest:str
    binding:dict


class TrustedProfiles:
    """Explicit host recipes; private environment values never leave this object."""
    def __init__(self,recipes):
        self._recipes={}
        for name,recipe in recipes.items():
            if not isinstance(name,str) or not name or len(name)>80:raise Refused('PROFILE_NAME')
            allowed={'version','environment_kind','executables','private_environment'}
            if set(recipe)!=allowed or type(recipe['version']) is not int or recipe['version']!=1 or recipe['environment_kind']!='native_sanitized_v1':raise Refused('PROFILE_RECIPE')
            executables=recipe['executables'];environment=recipe['private_environment']
            if type(executables) is not dict or not executables or any(type(k) is not str or not k or type(v) is not str or not Path(v).is_absolute() for k,v in executables.items()):raise Refused('PROFILE_EXECUTABLES')
            if type(environment) is not dict or len(environment)>32 or any(type(k) is not str or type(v) is not str or not k or '=' in k or '\0' in k+v or len(k)>80 or len(v)>4096 for k,v in environment.items()):raise Refused('PROFILE_ENVIRONMENT')
            self._recipes[name]=dict(version=1,name=name,environment_kind=recipe['environment_kind'],executables=dict(executables),environment_digest=digest(environment),redacted_environment_names=['env-'+hashlib.sha256(k.encode()).hexdigest()[:12] for k in sorted(environment)],digest=digest(dict(name=name,recipe=recipe)))

    def resolve(self,name):
        if name not in self._recipes:raise Refused('UNREGISTERED_CHECK_PROFILE')
        return json.loads(json.dumps(self._recipes[name]))


class SealedEvaluator:
    MAX_FILES=64
    MAX_BYTES=8*1024*1024
    def __init__(self,spec,binding,ledger,*,private_roots=(),autonomy=None):
        self.spec,self.binding,self.ledger=spec,dict(binding),ledger
        required={'task_id','run_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch','authority_digest'}
        if set(binding)!=required or any(type(binding[k]) is not int or binding[k]<=0 for k in ('authority_revision','engine_generation','owner_epoch')) or any(type(binding[k]) is not str or not binding[k] for k in ('task_id','run_id','workspace_id','holder','authority_digest')):raise Refused('CORE_BINDING_REQUIRED')
        if ledger.binding!=binding:raise Refused('CORE_BINDING_MISMATCH')
        raw_root=Path(spec.repo_root);self._links(raw_root)
        self.root=raw_root.resolve(strict=True)
        self.root_identity=(self.root.stat().st_dev,self.root.stat().st_ino)
        self.private=[Path(p).resolve() for p in private_roots]
        if any(not Path(p).is_absolute() for p in private_roots):raise Refused('PRIVATE_ROOT_ABSOLUTE_REQUIRED')
        self._baseline_bundle=None
        self._baseline_lock=threading.Lock()
        self._active_paths=set()
        self.autonomy=autonomy
        self._declared=self._paths()

    @property
    def baseline(self):return json.loads(json.dumps(self._baseline_bundle[0])) if self._baseline_bundle is not None else None

    @property
    def _baseline_bytes(self):return dict(self._baseline_bundle[1]) if self._baseline_bundle is not None else None

    @property
    def baseline_selectors(self):return json.loads(json.dumps(self._baseline_bundle[2])) if self._baseline_bundle is not None else None

    @staticmethod
    def _secret(name):
        return any(p.lower().startswith(('.env','credentials','secrets','.ssh','.aws','.azure','.codex','.git')) or p.lower() in ('id_rsa','id_ed25519') or p.lower().endswith(('.pem','.key')) for p in Path(name).parts)

    @staticmethod
    def _links(path):
        for parent in (path,*path.parents):
            if parent.is_symlink() or (hasattr(parent,'is_junction') and parent.is_junction()):raise Refused('PROOF_LINK_REFUSED')

    def _paths(self):
        self._selectors=set(self.spec.must_not_modify)
        self._selectors.update(p for criterion in self.spec.success_conditions for p in criterion.evidence_paths)
        if self.autonomy is not None and self.autonomy['acceptance_contract']!='strict_v1':
            self._selectors.update(self.autonomy['allowed_write_paths'])
        paths=set()
        paths.update(check.path for check in self.spec.protected_checks)
        for assertion in self.spec.intent_assertions:
            params=assertion.params
            required={'required_changed':{'paths'},'unchanged':{'paths'},'required_import':{'path','module','name'},'required_module_constant':{'path','name','value'},'forbidden_module_constant':{'path','name','value'},'required_call_result':{'path','function','called_function'},'required_return_name':{'path','function','name'},'required_symbol':{'path','symbol'},'forbidden_text':{'path','pattern'}}[assertion.kind]
            optional={'required_call_result':{'delta','args'},'required_symbol':{'symbol_kind'}}.get(assertion.kind,set())
            if not required<=set(params) or set(params)-required-optional:raise Refused('INTENT_PARAMETERS')
            for key in required-{'paths','value'}:
                if type(params[key]) is not str or not params[key]:raise Refused('INTENT_PARAMETERS')
            if 'delta' in params and type(params['delta']) is not int or 'args' in params and type(params['args']) is not list or 'symbol_kind' in params and params['symbol_kind'] not in ('any','function','class'):raise Refused('INTENT_PARAMETERS')
            if assertion.kind in ('required_changed','unchanged'):
                if set(params)!={'paths'} or type(params['paths']) is not list or not params['paths'] or any(type(p) is not str for p in params['paths']):raise Refused('INTENT_PARAMETERS')
                paths.update(params['paths'])
            else:
                if type(params.get('path')) is not str:raise Refused('INTENT_PATH_REQUIRED')
                paths.add(params['path'])
        # Explicit edit paths allow baseline/current reconciliation without a
        # whole-repository scan. A directory scope is not guessed into files.
        paths.update(p for p in self.spec.allowed_paths if p!='.' and not any(ch in p for ch in '*?[') and not (self.root/p).is_dir())
        if len(paths)>self.MAX_FILES or len(self._selectors)>64:raise Refused('PROOF_FILE_LIMIT')
        return paths

    @staticmethod
    def _matches(name,pattern):
        name=os.path.normcase(name).replace('\\','/');pattern=os.path.normcase(pattern).replace('\\','/').rstrip('/')
        return pattern=='.' or name==pattern or name.startswith(pattern+'/') or fnmatch.fnmatchcase(name,pattern)

    def _enumerate(self):
        records={};members=set();deadline=time.monotonic()+2
        for selector in sorted(self._selectors):
            if len(selector)>4096 or time.monotonic()>deadline:raise Refused('PROOF_ENUMERATION_LIMIT')
            rel=Path(selector)
            if not selector or rel.is_absolute() or '..' in rel.parts or ':' in selector or self._secret(selector):raise Refused('PROOF_SELECTOR_REFUSED')
            glob=any(ch in selector for ch in '*?[')
            if glob:
                literal=[]
                for part in rel.parts:
                    if any(ch in part for ch in '*?['):break
                    literal.append(part)
                base=self.root.joinpath(*literal)
            else:base=self.root/rel
            self._links(base)
            if not base.resolve().is_relative_to(self.root):raise Refused('PROOF_SELECTOR_OUTSIDE')
            matches=[];directories=[];count=0
            if base.is_dir():
                stack=[(base,0)]
                while stack:
                    directory,depth=stack.pop();self._links(directory)
                    if depth>16 or len(directories)>=128 or time.monotonic()>deadline:raise Refused('PROOF_ENUMERATION_LIMIT')
                    rdir=directory.relative_to(self.root).as_posix()
                    if self._secret(rdir) or any(directory==p or directory.is_relative_to(p) for p in self.private):raise Refused('PROOF_SELECTOR_INCOMPLETE')
                    s=directory.stat();directories.append(dict(path=rdir,file_id=[str(s.st_dev),str(s.st_ino)]))
                    with os.scandir(directory) as children:
                        for child in children:
                            count+=1
                            if count>1024 or len(child.name)>255 or len(child.path)>4096 or time.monotonic()>deadline:raise Refused('PROOF_ENUMERATION_LIMIT')
                            path=Path(child.path);self._links(path);name=path.relative_to(self.root).as_posix()
                            if child.is_dir(follow_symlinks=False):stack.append((path,depth+1))
                            elif not glob or self._matches(name,selector):
                                self._path(name);matches.append(name)
            elif base.exists():
                name=base.relative_to(self.root).as_posix();self._path(name);matches=[name]
            elif not glob:matches=[selector]
            records[selector]=dict(selector=selector,rule='core-matches-v1',complete=True,exists=base.exists(),directories=sorted(directories,key=lambda x:x['path']),members=sorted(matches))
            members.update(matches)
            if len(members|self._declared)>self.MAX_FILES:raise Refused('PROOF_FILE_LIMIT')
        return records,members

    def _path(self,name):
        self._links(self.root)
        if (self.root.stat().st_dev,self.root.stat().st_ino)!=self.root_identity:raise Refused('ROOT_IDENTITY_CHANGED')
        if type(name) is not str or not name or '\0' in name or len(name)>4096:raise Refused('PROOF_PATH_REQUIRED')
        relative=Path(name)
        if relative.is_absolute() or '..' in relative.parts or ':' in name or any(ch in name for ch in '*?[') or self._secret(name):raise Refused('PROOF_PATH_REFUSED')
        target=self.root/relative;self._links(target);target=target.resolve()
        if not target.is_relative_to(self.root):raise Refused('PROOF_OUTSIDE')
        if any(target==p or target.is_relative_to(p) for p in self.private):raise Refused('PROOF_PRIVATE')
        if target.exists() and (not target.is_file() or target.stat().st_nlink!=1):raise Refused('PROOF_FILE_IDENTITY')
        return target

    def _capture(self,name,remaining):
        if name not in self._declared|self._active_paths:raise Refused('UNDECLARED_PROOF_PATH')
        target=self._path(name)
        if not target.exists():return dict(path=name,exists=False,sha256=None,size_bytes=0,file_id=None,mtime_ns=0),None
        with target.open('rb') as reader:
            before=os.fstat(reader.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>remaining:raise Refused('PROOF_SIZE_OR_IDENTITY')
            if os.name=='nt':
                import ctypes,msvcrt
                kernel=ctypes.WinDLL('kernel32',use_last_error=True);function=kernel.GetFinalPathNameByHandleW
                function.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_uint32,ctypes.c_uint32];function.restype=ctypes.c_uint32
                buffer=ctypes.create_unicode_buffer(32768);count=function(msvcrt.get_osfhandle(reader.fileno()),buffer,len(buffer),0)
                if not 0<count<len(buffer):raise Refused('PROOF_HANDLE_PATH_UNKNOWN')
                final=buffer.value
                if final.startswith('\\\\?\\UNC\\'):final='\\\\'+final[8:]
                elif final.startswith('\\\\?\\'):final=final[4:]
                if os.path.normcase(str(Path(final)))!=os.path.normcase(str(target)):raise Refused('PROOF_HANDLE_PATH_CHANGED')
            body=reader.read(remaining+1);after=os.fstat(reader.fileno())
        self._path(name);path_after=target.stat()
        identity=lambda s:(s.st_dev,s.st_ino,s.st_mtime_ns,s.st_size,s.st_nlink)
        if len(body)>remaining or identity(before)!=identity(after) or identity(after)!=identity(path_after):raise Refused('PROOF_UNSTABLE')
        return dict(path=name,exists=True,sha256=hashlib.sha256(body).hexdigest(),size_bytes=len(body),file_id=[str(after.st_dev),str(after.st_ino)],mtime_ns=after.st_mtime_ns),body

    def snapshot(self,name):return self._capture(name,self.MAX_BYTES)[0]

    def _snapshot_all(self):
        return self._capture_all()[0]

    def _capture_all(self):
        selectors,members=self._enumerate();self._active_paths=members
        for effect in self.ledger.effects:
            if not isinstance(effect,KnownMutation) or effect.binding!=self.binding:raise Refused('CORE_MUTATION_BINDING')
            if not any(self._matches(effect.path,p) for p in self.spec.allowed_paths):raise Refused('CORE_MUTATION_SCOPE')
            self._active_paths.add(effect.path)
        paths=self._declared|self._active_paths
        if len(paths)>self.MAX_FILES:raise Refused('PROOF_FILE_LIMIT')
        values={};bodies={};remaining=self.MAX_BYTES
        for name in sorted(paths):
            value,body=self._capture(name,remaining);values[name]=value;bodies[name]=body;remaining-=value['size_bytes']
        if self._enumerate()[0]!=selectors:raise Refused('PROOF_ENUMERATION_CHANGED')
        self._last_selectors=selectors
        return values,bodies

    def capture_baseline(self):
        with self._baseline_lock:return self._capture_baseline_locked()

    def _capture_baseline_locked(self):
        if self.baseline is not None:raise Refused('BASELINE_IMMUTABLE')
        candidate,bodies=self._capture_all()
        for check in self.spec.protected_checks:
            surface=surface_bytes(bodies[check.path]) if candidate[check.path]['exists'] else None
            if surface is None or surface['methods']<check.min_methods or surface['assertions']<check.min_assertions:raise Refused('PROTECTED_BASELINE_MISMATCH')
        self._baseline_bundle=(candidate,bodies,self._last_selectors)
        return json.loads(json.dumps(self.baseline))

    def export_baseline(self):
        if self.baseline is None:raise Refused('BASELINE_REQUIRED')
        value=dict(state='READY',binding=self.binding,spec_digest=digest(self.spec.model_dump(mode='json')),manifest=self.baseline,selectors=self.baseline_selectors,bodies={name:body.hex() if body is not None else None for name,body in self._baseline_bytes.items()})
        return dict(value,manifest_digest=digest(value))

    def restore_baseline(self,value):
        with self._baseline_lock:return self._restore_baseline_locked(value)

    def _restore_baseline_locked(self,value):
        if self.baseline is not None:raise Refused('BASELINE_IMMUTABLE')
        candidate={k:v for k,v in value.items() if k!='manifest_digest'}
        if set(candidate)!={'state','binding','spec_digest','manifest','selectors','bodies'} or candidate['state']!='READY' or value.get('manifest_digest')!=digest(candidate) or candidate['binding']!=self.binding or candidate['spec_digest']!=digest(self.spec.model_dump(mode='json')):raise Refused('BASELINE_BINDING')
        manifest=candidate['manifest'];bodies={};total=0
        if set(manifest)!=set(candidate['bodies']) or len(manifest)>self.MAX_FILES:raise Refused('BASELINE_INCOMPLETE')
        for name,record in manifest.items():
            self._path(name)
            encoded=candidate['bodies'][name]
            if encoded is not None and (type(encoded) is not str or len(encoded)>2*self.MAX_BYTES):raise Refused('BASELINE_SIZE')
            try:body=bytes.fromhex(encoded) if encoded is not None else None
            except ValueError as exc:raise Refused('BASELINE_ENCODING') from exc
            total+=len(body) if body is not None else 0
            if total>self.MAX_BYTES or record['sha256']!=(hashlib.sha256(body).hexdigest() if body is not None else None) or record['size_bytes']!=(len(body) if body is not None else 0) or record['exists']!=(body is not None):raise Refused('BASELINE_BODY_CONFLICT')
            bodies[name]=body
        if not self._declared<=set(manifest) or set(candidate['selectors'])!=self._selectors:raise Refused('BASELINE_INCOMPLETE')
        for check in self.spec.protected_checks:
            surface=surface_bytes(bodies[check.path]) if bodies.get(check.path) is not None else None
            if surface is None or surface['methods']<check.min_methods or surface['assertions']<check.min_assertions:raise Refused('PROTECTED_BASELINE_MISMATCH')
        self._baseline_bundle=(json.loads(json.dumps(manifest)),bodies,json.loads(json.dumps(candidate['selectors'])))

    def review_snapshot(self,criterion_id):
        criterion=next((c for c in self.spec.success_conditions if c.criterion_id==criterion_id and c.evidence_method=='human_review'),None)
        if criterion is None:raise Refused('HUMAN_CRITERION_REQUIRED')
        files,_=self._capture_all();selected={name:self._last_selectors[name] for name in criterion.evidence_paths}
        names={p for record in selected.values() for p in record['members']}
        return digest(dict(binding=self.binding,files={name:files[name] for name in sorted(names)},selectors=selected))

    def check_plans(self,profiles):
        plans=[]
        for check in self.spec.verification_plan:
            if not check.applicable:continue
            cwd=Path(check.cwd)
            if cwd.is_absolute() or '..' in cwd.parts or self._secret(check.cwd):raise Refused('CHECK_CWD_REFUSED')
            target=self.root/cwd;self._links(target);target=target.resolve()
            if not target.is_relative_to(self.root) or not target.is_dir() or any(target==p or target.is_relative_to(p) for p in self.private):raise Refused('CHECK_CWD_REFUSED')
            recipe=profiles.resolve(check.environment_profile)
            if not check.argv or check.argv[0] not in recipe['executables']:raise Refused('CHECK_EXECUTABLE_REFUSED')
            plans.append(dict(check_id=check.check_id,argv=list(check.argv),cwd=str(target),timeout_s=check.timeout_s,expected_exit=check.expected_exit,result_match=check.result_match,profile=check.environment_profile,profile_digest=recipe['digest']))
        return plans

    def _known_changes(self,current):
        changed=set();ordered=sorted(self.ledger.effects,key=lambda e:e.sequence);heads={p:v['sha256'] for p,v in self.baseline.items()}
        events={};seen=set()
        for effect in ordered:
            if not isinstance(effect,KnownMutation) or effect.binding!=self.binding or type(effect.sequence) is not int or effect.sequence<=0 or not effect.invocation_id:raise Refused('CORE_MUTATION_BINDING')
            key=(effect.invocation_id,os.path.normcase(effect.path.replace('\\','/')))
            if key in seen or effect.sequence in events and events[effect.sequence]!=effect.invocation_id:raise Refused('CORE_MUTATION_EVENT_CONFLICT')
            if effect.invocation_id in events.values() and events.get(effect.sequence)!=effect.invocation_id:raise Refused('CORE_MUTATION_EVENT_CONFLICT')
            seen.add(key);events[effect.sequence]=effect.invocation_id
            if effect.path not in current:raise Refused('CORE_MUTATION_CHAIN')
            if effect.path not in heads:heads[effect.path]=effect.before_sha256 # Core dispatch-before fact; not a Host list.
            if effect.before_sha256!=heads[effect.path]:raise Refused('CORE_MUTATION_CHAIN')
            if not any(p=='.' or effect.path==p or effect.path.startswith(p.rstrip('/')+'/') or fnmatch.fnmatchcase(effect.path,p) for p in self.spec.allowed_paths):raise Refused('CORE_MUTATION_SCOPE')
            heads[effect.path]=effect.after_sha256
            if effect.before_sha256!=effect.after_sha256:changed.add(effect.path)
        for path in changed:
            if heads[path]!=current[path]['sha256']:raise Refused('CORE_MUTATION_CURRENT_CHANGED')
        return changed,ordered

    @staticmethod
    def _scope_bridge(failure,success,ordered):
        if failure.snapshot is None or success.snapshot is None:
            return failure.snapshot is None and success.snapshot is None # component-only facts
        changed={p for p in set(failure.snapshot)|set(success.snapshot) if failure.snapshot.get(p)!=success.snapshot.get(p)}
        for path in changed:
            head=failure.snapshot.get(path)
            transitions=[e for e in ordered if e.path==path and failure.sequence<e.sequence<success.sequence]
            if not transitions:return False
            for event in transitions:
                if event.before_sha256!=head:return False
                head=event.after_sha256
            if head!=success.snapshot.get(path):return False
        return True

    def _transition_anchors(self,ordered):
        from .contracts import Observation,ObservationStatus
        grouped={}
        for e in ordered:
            if e.before_sha256!=e.after_sha256:grouped.setdefault((e.sequence,e.invocation_id),[]).append(e.path)
        patches=[(seq,Observation(invocation_id=inv,tool='apply_patch',status=ObservationStatus.SUCCEEDED,affected_files=paths,data={})) for (seq,inv),paths in grouped.items()]
        anchors=set()
        for check in self.spec.verification_plan:
            if not check.applicable:continue
            if any(not isinstance(f,CoreCheck) or f.binding!=self.binding or type(f.sequence) is not int or f.sequence<=0 or type(f.satisfied) is not bool or not f.core_ref for f in self.ledger.checks):raise Refused('CORE_CHECK_BINDING')
            facts=[f for f in self.ledger.checks if f.check_id==check.check_id]
            latest=max(facts,key=lambda f:f.sequence,default=None)
            if latest is None or not latest.current or not latest.satisfied:continue
            failures=[f.sequence for f in facts if not f.satisfied and f.checker_identity==latest.checker_identity and self._scope_bridge(f,latest,ordered)]
            successes=[latest.sequence]
            for criterion in self.spec.success_conditions:
                if criterion.criterion_id in check.criterion_ids and RuleVerifier._check_distinguishes(criterion,failures,successes,patches):anchors.add(criterion.criterion_id)
        return anchors

    def evaluate(self):
        if self.baseline is None:raise Refused('BASELINE_REQUIRED')
        current,bodies=self._capture_all();known,ordered=self._known_changes(current)
        externally_changed={p for p in set(current)|set(self.baseline) if current.get(p)!=self.baseline.get(p)}
        selector_changes={s for s in self._selectors if self._last_selectors[s]!=self.baseline_selectors[s]}
        obligations=[];deficits=[];anchors=set()
        def row(identifier,kind,cids,ok,*,applicable=True):
            state='NOT_APPLICABLE' if not applicable else ('PASS' if ok else 'FAIL')
            reference='core-obligation-'+digest(dict(binding=self.binding,id=identifier,kind=kind,baseline=self.baseline,current=current,state=state))[:32]
            obligations.append(dict(id=identifier,kind=kind,criterion_ids=list(cids),applicable=applicable,state=state,core_refs=[reference]))
            if applicable and not ok:deficits.append(identifier)
        autonomy=self.autonomy
        contract=autonomy['acceptance_contract'] if autonomy is not None else None
        if contract in ('declared_checks_v1','artifact_only_v1'):
            baseline=self.baseline
            net={name for name in set(baseline)|set(current)
                 if baseline.get(name,{}).get('sha256')!=current.get(name,{}).get('sha256')}
            scoped=all(any(self._matches(name,path) for path in autonomy['allowed_write_paths'])
                       for name in net)
            row('mutation:scope','mutation_scope',[],scoped and net<=known)
            known=net & known
        if contract=='artifact_only_v1':
            row('verification:artifact-only','verification_unavailable',[],False)
        if contract=='brief_v1':
            row('verification:brief-only','verification_unavailable',[],False)
        for assertion in self.spec.intent_assertions:
            changes=externally_changed if assertion.kind=='unchanged' else known
            ok=intent_bytes(assertion,bodies,changes)
            row('intent:'+assertion.assertion_id,assertion.kind,assertion.criterion_ids,ok)
            if ok and assertion.kind in SEMANTIC_ANCHOR_ASSERTION_KINDS:anchors.update(assertion.criterion_ids)
        for name in self.spec.must_not_modify:row('must_not_modify:'+name,'must_not_modify',[],name not in selector_changes and not any(self._matches(p,name) for p in externally_changed))
        for check in self.spec.protected_checks:
            surface=surface_bytes(bodies[check.path]) if current[check.path]['exists'] else None
            changed=check.path in externally_changed
            ok=not changed or (surface is not None and surface['methods']>=check.min_methods and surface['assertions']>=check.min_assertions)
            row('protected:'+check.path,'protected_checks',[],ok)
        if self.spec.expects_artifact_change or (contract in ('artifact_only_v1','declared_checks_v1')
                and autonomy['allowed_write_paths']):
            row('no-op','expects_artifact_change',[],bool(known))
        anchors.update(self._transition_anchors(ordered))
        latest={}
        for fact in self.ledger.checks:
            if fact.binding==self.binding and fact.sequence>latest.get(fact.check_id,0):latest[fact.check_id]=fact.sequence
        current_checks=[f for f in self.ledger.checks if f.current and f.sequence==latest.get(f.check_id)]
        if (known or self.spec.expects_artifact_change) and contract not in ('declared_checks_v1','artifact_only_v1','brief_v1'):
            for criterion in self.spec.success_conditions:
                if criterion.evidence_method!='human_review':row('semantic-proof:'+criterion.criterion_id,'semantic_anchor',[criterion.criterion_id],criterion.criterion_id in anchors)
        for check in self.spec.verification_plan:
            facts=[f for f in current_checks if isinstance(f,CoreCheck) and f.binding==self.binding and f.check_id==check.check_id and f.satisfied]
            row('check:'+check.check_id,'verification_check',check.criterion_ids,bool(facts),applicable=check.applicable)
        if contract=='declared_checks_v1':
            checks={check.check_id:check for check in self.spec.verification_plan if check.applicable}
            for name in sorted(known):
                expected=current.get(name,{}).get('sha256')
                covered=False
                for fact in current_checks:
                    check=checks.get(fact.check_id)
                    if not check or not fact.satisfied or fact.snapshot is None:
                        continue
                    inputs=autonomy['check_input_paths'][check.check_id]['input_paths']
                    if (any(self._matches(name,path) for path in inputs)
                            and any(criterion.criterion_id in check.criterion_ids
                                    and any(self._matches(name,path) for path in criterion.evidence_paths)
                                    for criterion in self.spec.success_conditions)
                            and fact.snapshot.get(name)==expected):
                        covered=True
                        break
                row('verification-scope:'+name,'verification_scope',[],covered)
        if self.ledger.unknown:deficits.append('UNKNOWN_CORE_FACTS')
        criteria=[];human=False;mechanical=any(row['applicable'] for row in obligations)
        for criterion in self.spec.success_conditions:
            refs=[];state='PENDING'
            if criterion.evidence_method=='human_review':
                review_digest=self.review_snapshot(criterion.criterion_id)
                records=self.ledger.confirmed_reviews.get(criterion.criterion_id,())
                if any(not isinstance(r,CoreReview) or r.binding!=self.binding or r.criterion_id!=criterion.criterion_id for r in records):raise Refused('CORE_REVIEW_BINDING')
                refs=[r.core_ref for r in records if r.workspace_digest==review_digest]
                if refs:state='USER_CONFIRMED';human=True
            elif criterion.evidence_method=='run_tests':
                checks=[c for c in self.spec.verification_plan if c.applicable and criterion.criterion_id in c.criterion_ids]
                if checks and all(any(f.check_id==c.check_id and f.current and f.satisfied and f.binding==self.binding for f in current_checks) for c in checks):
                    state='MECHANICAL_CHECKED';refs=[f.core_ref for f in current_checks if f.current and f.satisfied and f.binding==self.binding and any(f.check_id==c.check_id for c in checks)]
            else:raise Refused('UNSUPPORTED_CRITERION_METHOD')
            if state=='PENDING':deficits.append('criterion:'+criterion.criterion_id)
            criteria.append(dict(criterion_id=criterion.criterion_id,method=criterion.evidence_method,state=state,core_refs=refs))
        # Verify freshness after inert sealed-byte evaluation; no live-path
        # reader contributes to the verdict.
        if self._snapshot_all()!=current:raise Refused('PROOF_CHANGED_DURING_EVALUATION')
        return dict(satisfied=not deficits,acceptance_kind='MIXED' if human and mechanical else ('USER_CONFIRMED' if human else 'MECHANICAL_CHECKED'),criteria=criteria,obligations=obligations,deficits=sorted(set(deficits)),telemetry_execution_profile=self.spec.execution_profile)


class CoreFacts:
    """Private projection loaded exclusively from original Core SQLite rows."""
    def __init__(self,binding):
        self.binding=binding
        self.effects=[]
        self.checks=[]
        self.confirmed_reviews={}
        self.unknown=False


class NativeObligations:
    def __init__(self, acceptance):
        self.acceptance=acceptance
        self.store=acceptance.store
        with self.store._tx() as db:
            db.executescript('CREATE TABLE IF NOT EXISTS native_obligation_baselines(run_id TEXT PRIMARY KEY,binding TEXT NOT NULL,state TEXT NOT NULL,payload TEXT);'
                'CREATE TABLE IF NOT EXISTS native_obligation_results(id TEXT PRIMARY KEY,run_id TEXT NOT NULL,binding TEXT NOT NULL,payload TEXT NOT NULL);'
                'CREATE TABLE IF NOT EXISTS native_obligation_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT NOT NULL,kind TEXT NOT NULL,reference TEXT NOT NULL,payload TEXT NOT NULL,UNIQUE(run_id,kind,reference));')

    def _engine(self,binding,facts=None):
        return SealedEvaluator(self.acceptance.spec,binding,facts or CoreFacts(binding),
                               private_roots=getattr(self.acceptance,'private_roots',()),
                               autonomy=getattr(self.acceptance,'autonomy',None))

    def initialize(self,run,holder,epoch,*,fresh_run=True):
        from .durable_authority import AuthorityRefused,_json
        nonce=uuid.uuid4().hex
        with self.store._tx() as db:
            binding=self.acceptance._binding(db,run,holder,epoch)
            prior=db.execute('SELECT * FROM native_obligation_baselines WHERE run_id=?',(run,)).fetchone()
            if prior:
                if prior['binding']!=_json(binding):raise AuthorityRefused('BASELINE_BINDING')
                if prior['state']!='READY':raise AuthorityRefused('BASELINE_INITIALIZATION_FAILED')
                return
            if not fresh_run:raise AuthorityRefused('BASELINE_REQUIRED_READMIT')
            # Persist intent before any file reads. A crash cannot recapture a new world.
            db.execute('INSERT INTO native_obligation_baselines VALUES(?,?,?,?)',(run,_json(binding),'CAPTURING',_json(dict(nonce=nonce))))
        with self.store._tx() as db:
            current=self.acceptance._binding(db,run,holder,epoch)
            row=db.execute('SELECT * FROM native_obligation_baselines WHERE run_id=?',(run,)).fetchone()
            if current!=binding or row['state']!='CAPTURING' or json.loads(row['payload'])!=dict(nonce=nonce):raise AuthorityRefused('BASELINE_CAPTURE_CONFLICT')
            try:
                engine=self._engine(binding)
                engine.capture_baseline();payload=engine.export_baseline()
            except (Refused,OSError,ValueError) as exc:
                db.execute("UPDATE native_obligation_baselines SET state='FAILED',payload=NULL WHERE run_id=?",(run,))
                failure=str(exc)
            else:
                db.execute("UPDATE native_obligation_baselines SET state='READY',payload=? WHERE run_id=?",(_json(payload),run))
                failure=None
        if failure is not None:raise AuthorityRefused('BASELINE_INITIALIZATION_FAILED',failure)

    def require_ready(self,run,holder,epoch):
        from .durable_authority import AuthorityRefused,_json
        with self.store._tx() as db:
            binding=self.acceptance._binding(db,run,holder,epoch)
            row=db.execute('SELECT * FROM native_obligation_baselines WHERE run_id=?',(run,)).fetchone()
            if not row or row['state']!='READY' or row['binding']!=_json(binding):raise AuthorityRefused('BASELINE_NOT_READY')
            value=json.loads(row['payload'])
            content={k:v for k,v in value.items() if k!='manifest_digest'}
            if value.get('state')!='READY' or value.get('binding')!=binding or value.get('spec_digest')!=digest(self.acceptance.spec.model_dump(mode='json')) or value.get('manifest_digest')!=digest(content):raise AuthorityRefused('BASELINE_NOT_READY')

    def engine(self,db,run,binding,facts=None):
        from .durable_authority import AuthorityRefused
        row=db.execute('SELECT * FROM native_obligation_baselines WHERE run_id=?',(run,)).fetchone()
        if not row or row['state']!='READY':raise AuthorityRefused('BASELINE_REQUIRED')
        engine=self._engine(binding,facts)
        try:engine.restore_baseline(json.loads(row['payload']))
        except Refused as exc:raise AuthorityRefused(str(exc)) from exc
        return engine

    def record_mutation(self,db,run,invocation):
        from .durable_authority import AuthorityRefused,_json
        receipt=db.execute('SELECT * FROM native_generic_completion WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        if not receipt:return
        result=json.loads(receipt['result']);data=json.loads(receipt['payload'])
        if data['effect_class']!='RECONCILABLE_WRITE' or result['settlement_state']!='SETTLED' or result['outcome']!='applied':return
        intent=db.execute('SELECT * FROM resource_intents WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
        if not intent or not effect or not effect['settled'] or effect['reservation_id']!=intent['reservation_id']:raise AuthorityRefused('CORE_MUTATION_SOURCE_REQUIRED')
        original=json.loads(intent['payload']);action=json.loads(effect['content'])
        if any(action.get(k)!=original['action'].get(k) for k in ('invocation_id','action','args_digest','binding_digest','actual_args','effect_class')):raise AuthorityRefused('CORE_MUTATION_BINDING')
        paths={f['path']:f for f in original['admission']['resources'] if f['mode']=='write'}
        if set(data['affected_paths'])!=set(paths):raise AuthorityRefused('CORE_MUTATION_PATHS_CONFLICT')
        after={}
        absent=original['admission'].get('expected_absent',())
        for name,fact in paths.items():
            if name in absent:
                if self.acceptance.resource_admission.autonomy_postimage(name,True)!=(True,None):
                    raise AuthorityRefused('CORE_MUTATION_CURRENT_CHANGED')
                after[name]=None
                continue
            target,_=self.acceptance.resource_admission.path(name,write=True,require_file=True)
            body=target.read_bytes();value=hashlib.sha256(body).hexdigest()
            # Core settlement locators bind the already-committed result, not a host list.
            from .settlement import file_locator
            if file_locator(name,value) not in result['locators']:raise AuthorityRefused('CORE_MUTATION_CURRENT_CHANGED')
            after[name]=value
        payload=dict(original=original,completion=result,before={p:f.get('sha256') for p,f in paths.items()},after=after)
        prior=db.execute("SELECT payload FROM native_obligation_events WHERE run_id=? AND kind='mutation' AND reference=?",(run,invocation)).fetchone()
        if prior and prior[0]!=_json(payload):raise AuthorityRefused('CORE_MUTATION_EVENT_CONFLICT')
        if not prior:db.execute('INSERT INTO native_obligation_events(run_id,kind,reference,payload) VALUES(?,?,?,?)',(run,'mutation',invocation,_json(payload)))

    def record_check(self,db,run,result):
        from .durable_authority import _json
        db.execute('INSERT INTO native_obligation_events(run_id,kind,reference,payload) VALUES(?,?,?,?)',(run,'check',result['evidence_id'],_json(result)))

    def evaluate(self,db,run,binding,claims):
        from .durable_authority import AuthorityRefused
        facts=CoreFacts(binding)
        autonomy=getattr(self.acceptance,'autonomy',None)
        supply_current=None
        for row in db.execute('SELECT * FROM reservations WHERE run_id=?',(run,)):
            settlement=json.loads(row['settlement']) if row['settlement'] else None
            if not settlement or settlement['outcome_certainty']!='known':facts.unknown=True
        if db.execute("SELECT 1 FROM effect_bindings WHERE run_id=? AND settled=0",(run,)).fetchone():facts.unknown=True
        for event in db.execute('SELECT * FROM native_obligation_events WHERE run_id=? ORDER BY sequence',(run,)):
            payload=json.loads(event['payload'])
            if event['kind']=='mutation':
                original=payload['original']
                if any(original[k]!=binding[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('CORE_MUTATION_BINDING')
                if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resource_intents'").fetchone():raise AuthorityRefused('CORE_MUTATION_SOURCE_CHANGED')
                intent=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(event['reference'],run)).fetchone()
                if not intent or json.loads(intent[0])!=original:raise AuthorityRefused('CORE_MUTATION_SOURCE_CHANGED')
                receipt=db.execute('SELECT payload,result FROM native_generic_completion WHERE invocation_id=? AND run_id=?',(event['reference'],run)).fetchone()
                if not receipt or json.loads(receipt['result'])!=payload['completion']:raise AuthorityRefused('CORE_MUTATION_RECEIPT_CHANGED')
                effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=? AND run_id=?',(event['reference'],run)).fetchone()
                fence=db.execute('SELECT * FROM native_completion_finality WHERE invocation_id=? AND run_id=?',(event['reference'],run)).fetchone()
                if not effect or not effect['settled'] or not fence or fence['state']!='KNOWN' or fence['reservation_id']!=effect['reservation_id']:raise AuthorityRefused('CORE_MUTATION_SOURCE_REQUIRED')
                expected={k:v for k,v in original['action'].items() if k!='reservation_id'}
                if json.loads(effect['content'])!=expected or effect['run_id']!=run or effect['reservation_id']!=original['action']['reservation_id'] or intent['payload'] is None:raise AuthorityRefused('CORE_MUTATION_BINDING')
                reported=json.loads(receipt['payload'])
                if json.loads(fence['fact'])!=dict(generic_effect=reported) or reported.get('tool')!=expected['action'] or any(reported.get(k)!=expected[k] for k in ('invocation_id','args_digest','binding_digest','effect_class')):raise AuthorityRefused('CORE_MUTATION_RECEIPT_CHANGED')
                reservation=self.store._bound_reservation(db,effect['reservation_id'],run)
                if not reservation['started'] or reservation['owner_epoch']!=original['owner_epoch']:raise AuthorityRefused('CORE_MUTATION_BINDING')
                from .settlement import file_locator
                original_paths={f['path']:f.get('sha256') for f in original['admission']['resources'] if f['mode']=='write'}
                if payload['before']!=original_paths or set(payload['after'])!=set(original_paths):raise AuthorityRefused('CORE_MUTATION_PATHS_CONFLICT')
                for name,value in payload['after'].items():
                    if (value is None and name not in original['admission'].get('expected_absent',())
                            or value is not None and file_locator(name,value) not in payload['completion']['locators']):
                        raise AuthorityRefused('CORE_MUTATION_RECEIPT_CHANGED')
                    facts.effects.append(KnownMutation(event['reference'],name,payload['before'][name],value,event['sequence'],binding))
            elif event['kind']=='check':
                checkrow=db.execute('SELECT * FROM native_checks WHERE id=? AND run_id=?',(event['reference'],run)).fetchone()
                if not checkrow or json.loads(checkrow['payload'])!=payload or json.loads(checkrow['binding'])!=binding:raise AuthorityRefused('CORE_CHECK_BINDING')
                demandrow=db.execute('SELECT payload FROM native_demands WHERE id=?',(checkrow['demand_id'],)).fetchone()
                if not demandrow:raise AuthorityRefused('CORE_CHECK_BINDING')
                demand=json.loads(demandrow[0]);current=True
                source=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(payload['invocation_id'],run)).fetchone()
                if not source or json.loads(source[0])!=payload.get('execution_binding'):raise AuthorityRefused('CORE_CHECK_SOURCE_CHANGED')
                try:
                    if autonomy is not None:
                        isolation=self.acceptance.isolation_service
                        if supply_current is None:
                            try:
                                isolation.validate_current_supply()
                                supply_current=True
                            except AuthorityRefused:
                                supply_current=False
                        if not supply_current:raise AuthorityRefused('AUTONOMY_G03_SUPPLY_CHANGED')
                        specification=next(c for c in self.acceptance.spec.verification_plan
                                           if c.check_id==demand['check']['check_id'])
                        isolation.validate_registered_executable(specification)
                        process=db.execute('SELECT result,payload FROM native_process_results WHERE run_id=? AND invocation_id=?',
                                           (run,payload['invocation_id'])).fetchone()
                        if not process or json.loads(process['result'])['state']!='KNOWN':
                            raise AuthorityRefused('AUTONOMY_CHECK_COMPLETION_REQUIRED')
                        process_fact=json.loads(process['payload'])
                        admit=isolation.validate_source(db,run,payload['isolation_admission_id'],
                            payload['invocation_id'],payload['reservation_id'],allow_consumed=True)
                        verified,completed_at=isolation.completion_receipt(db,run,admit,process_fact)
                        if verified!=process_fact['isolation_receipt_digest']:
                            raise AuthorityRefused('ISOLATION_COMPLETION_RECEIPT_MISMATCH')
                    if self.acceptance.phase_version==1:self.acceptance.phase_current_proof(db,run,checkrow['demand_id'],binding)
                    else:self.acceptance._fresh_demand(db,run,checkrow['demand_id'],binding,
                        require_live_ticket=autonomy is None or autonomy['acceptance_contract']=='strict_v1')
                    for artifact in payload['artifacts']:self.acceptance._artifact(db,run,artifact['artifact_id'],binding)
                except AuthorityRefused:current=False
                identity=payload.get('checker_identity')
                if type(identity) is not str or len(identity)!=64 or any(c not in '0123456789abcdef' for c in identity):raise AuthorityRefused('CORE_CHECK_ORACLE_UNPROVEN')
                facts.checks.append(CoreCheck(demand['check']['check_id'],event['sequence'],payload['satisfied'],payload['evidence_id'],binding,current,identity,{r['path']:r['sha256'] for r in payload['snapshot']}))
            else:raise AuthorityRefused('CORE_OBLIGATION_EVENT_KIND')
        engine=self.engine(db,run,binding,facts)
        for criterion in self.acceptance.spec.success_conditions:
            if criterion.evidence_method!='human_review':continue
            facts.confirmed_reviews[criterion.criterion_id]=[]
            for ref in claims.get(criterion.criterion_id,[]):
                try:row,payload=self.acceptance._review(db,run,ref,binding)
                except AuthorityRefused:continue
                if row['decision']=='accept' and payload['criterion_id']==criterion.criterion_id:
                    facts.confirmed_reviews[criterion.criterion_id].append(CoreReview(criterion.criterion_id,ref,payload['workspace_snapshot_digest'],binding))
        try:projection=engine.evaluate()
        except Refused as exc:raise AuthorityRefused(str(exc)) from exc
        from .durable_authority import _json
        for obligation in projection['obligations']:
            event_refs=[row[0] for row in db.execute('SELECT reference FROM native_obligation_events WHERE run_id=? ORDER BY sequence',(run,))]
            reference='core-obligation-'+digest(dict(original_ref=obligation['core_refs'][0],events=event_refs))[:32]
            obligation['core_refs']=[reference]
            proof=dict(obligation=obligation,baseline_digest=digest(engine.export_baseline()),binding=binding,
                       event_refs=[row[0] for row in db.execute('SELECT reference FROM native_obligation_events WHERE run_id=? ORDER BY sequence',(run,))])
            prior=db.execute('SELECT payload FROM native_obligation_results WHERE id=?',(reference,)).fetchone()
            if prior and prior[0]!=_json(proof):raise AuthorityRefused('OBLIGATION_PROOF_CONFLICT')
            if not prior:db.execute('INSERT INTO native_obligation_results VALUES(?,?,?,?)',(reference,run,_json(binding),_json(proof)))
        return projection
