"""Host-private raw-byte edit preimages. Never Core evidence or permission."""
from contextlib import ExitStack, contextmanager
from pathlib import Path, PureWindowsPath
import base64,hashlib,json,os,stat,tempfile,threading
import re
import uuid
from .native_paths import MAX_NATIVE_FILE_BYTES,NativePathPolicy,NativePathRefused,reject_reparse_segments,sensitive_path,verified_read
from .process_isolation import SERVICE_MANAGED_PUBLISH, CodingPublishRefused, coding_publish_guard

class NativeEditJournalRefused(ValueError):
    """A typed journal refusal. The first positional argument is the refusal CODE, exposed
    machine-readably as `.code` (R110 fix 1: the diagnosed mask was desktop/backend.py's
    `getattr(exc, "code", "BACKEND_UNAVAILABLE")` owner-thread fallback mapping a typed
    refusal to the generic bucket). Every existing raise site passes exactly one argument,
    so the message still IS the code for them; an optional second argument appends detail
    after `CODE: ` without changing any caller."""
    def __init__(self, code, detail=''):
        self.code = code
        super().__init__(code if not detail else f"{code}: {detail}")

def _sha(data):return None if data is None else hashlib.sha256(data).hexdigest()
def _encode(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def _invocation(value):
    if type(value) is not str or not value or value!=value.strip() or len(value)>4096 or any(ord(c)<32 for c in value):
        raise NativeEditJournalRefused('JOURNAL_INVOCATION_INVALID')
    return value
def _identity(state):
    return dict(device=str(state.st_dev),fileId=str(state.st_ino),size=state.st_size,mtimeNs=state.st_mtime_ns)
def _valid_identity(value,*,workspace=False):
    keys={'device','fileId'} if workspace else {'device','fileId','size','mtimeNs'}
    return (type(value) is dict and set(value)==keys
        and all(type(value[k]) is str and value[k].isdigit() for k in ('device','fileId'))
        and value['fileId']!='0' and (workspace or all(type(value[k]) is int and value[k]>=0 for k in ('size','mtimeNs'))))
def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise NativeEditJournalRefused('JOURNAL_DUPLICATE_KEY')
        result[key]=value
    return result

class NativeEditJournal:
    MAX_BACKUP_BYTES=8<<20
    MAX_RECORDS=128
    MAX_DOCUMENT_BYTES=12<<20
    MAX_DISK_BYTES=32<<20
    def __init__(self,path,*,policy,task_id,run_id):
        if not callable(policy) or any(type(v) is not str or not v or v!=v.strip() for v in (task_id,run_id)):
            raise NativeEditJournalRefused('JOURNAL_IDENTITY_REQUIRED')
        self.path=Path(path)
        if not self.path.is_absolute():raise NativeEditJournalRefused('ABSOLUTE_PRIVATE_JOURNAL_PATH_REQUIRED')
        self.policy=policy;self.task_id=task_id;self.run_id=run_id
        self._records={};self._workspace=None;self._workspace_identity=None;self._lock=threading.RLock();self._storage_sha=None;self._durability_failed=False
        reject_reparse_segments(self.path);self.path.parent.mkdir(parents=True,exist_ok=True)
        reject_reparse_segments(self.path)
        if self.path.exists():
            try:
                with verified_read(self.path,reject_reparse_segments) as source:raw=source.read(self.MAX_DOCUMENT_BYTES+1)
                if len(raw)>self.MAX_DOCUMENT_BYTES:raise ValueError()
                envelope=json.loads(raw,object_pairs_hook=_unique);body=envelope['body']
                body_keys={'version','task_id','run_id','workspace','records'}
                if set(envelope)!={'body','sha256'} or _sha(_encode(body))!=envelope['sha256'] or set(body) not in (body_keys,body_keys|{'workspaceIdentity'}):
                    raise ValueError()
                if body['version']!=1 or body['task_id']!=task_id or body['run_id']!=run_id or type(body['records']) is not list or len(body['records'])>self.MAX_RECORDS:raise ValueError()
                if type(body['workspace']) is not str or not Path(body['workspace']).is_absolute():raise ValueError()
                self._workspace=Path(body['workspace']);total=0
                if 'workspaceIdentity' in body:
                    if not _valid_identity(body['workspaceIdentity'],workspace=True):raise ValueError()
                    self._workspace_identity=dict(body['workspaceIdentity'])
                for row in body['records']:
                    row_keys={'path','tool','before_base64','before_sha','after_sha','expected_sha','state','confirmed'}
                    if type(row) is not dict or set(row) not in (row_keys,row_keys|{'invocationIds','pendingInvocationId','settledFileIdentity'}):raise ValueError()
                    path=row['path']
                    if type(path) is not str or not path or path!=path.strip() or Path(path).is_absolute() or '..' in Path(path).parts or path in self._records:raise ValueError()
                    before=None if row['before_base64'] is None else base64.b64decode(row['before_base64'],validate=True)
                    if _sha(before)!=row['before_sha'] or row['state'] not in ('UNKNOWN','APPLIED','UNCHANGED','CONFLICT') or type(row['confirmed']) is not bool or type(row['tool']) is not str:raise ValueError()
                    if 'invocationIds' in row:
                        identifiers=row['invocationIds'];pending=row['pendingInvocationId'];settled=row['settledFileIdentity']
                        if self._workspace_identity is None or type(identifiers) is not list or len(identifiers)>self.MAX_RECORDS or len(set(identifiers))!=len(identifiers):raise ValueError()
                        for identifier in identifiers:_invocation(identifier)
                        if pending is not None and (_invocation(pending) not in identifiers or identifiers[-1]!=pending or row['confirmed']):raise ValueError()
                        if row['confirmed'] and pending is not None:raise ValueError()
                        if settled is not None and not _valid_identity(settled):raise ValueError()
                        if row['confirmed'] and row['after_sha'] is not None and identifiers and settled is None:raise ValueError()
                    for key in ('before_sha','after_sha','expected_sha'):
                        value=row[key]
                        if value is not None and (type(value) is not str or len(value)!=64 or any(c not in '0123456789abcdef' for c in value)):raise ValueError()
                    if len(before or b'')>MAX_NATIVE_FILE_BYTES:raise ValueError()
                    total+=len(before or b'')
                    self._records[path]=dict(row)
                if total>self.MAX_BACKUP_BYTES:raise ValueError()
                self._storage_sha=_sha(raw)
            except (ValueError,KeyError,TypeError,OSError,NativePathRefused) as exc:
                raise NativeEditJournalRefused('JOURNAL_CORRUPT_OR_IDENTITY_MISMATCH') from None
    def _policy(self,workspace=None):
        if self._durability_failed:raise NativeEditJournalRefused("JOURNAL_DURABILITY_UNAVAILABLE")
        policy=self.policy()
        if not isinstance(policy,NativePathPolicy):raise NativeEditJournalRefused('CORE_WRITE_SCOPE_REQUIRED')
        root=policy.workspace_root
        if workspace is not None and Path(os.path.abspath(workspace))!=root:raise NativeEditJournalRefused('WORKSPACE_BINDING_MISMATCH')
        if self._workspace is not None and self._workspace!=root:raise NativeEditJournalRefused('WORKSPACE_BINDING_MISMATCH')
        return policy
    def _read(self,policy,relative):
        return self._observe(policy,relative)[0]
    def _observe(self,policy,relative):
        selected=policy.check(relative,write=True)
        try:state=selected.lstat()
        except FileNotFoundError:return None,None
        if not stat.S_ISREG(state.st_mode):raise NativeEditJournalRefused('REGULAR_EDIT_FILE_REQUIRED')
        with verified_read(selected,lambda p:policy.check(str(p),write=True)) as source:
            before=os.fstat(source.fileno())
            data=source.read(policy.max_file_bytes+1)
            after=os.fstat(source.fileno())
            if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise NativeEditJournalRefused('CURRENT_FILE_CHANGED_DURING_READ')
            current=policy.check(relative,write=True).lstat()
            if (after.st_dev,after.st_ino)!=(current.st_dev,current.st_ino):raise NativeEditJournalRefused('CURRENT_FILE_IDENTITY_CHANGED')
            identity=_identity(after)
            if not _valid_identity(identity):raise NativeEditJournalRefused('FILE_IDENTITY_UNAVAILABLE')
        if len(data)>policy.max_file_bytes:raise NativeEditJournalRefused('EDIT_PREIMAGE_BYTE_LIMIT')
        return data,identity
    def _root_identity(self,policy):
        state=reject_reparse_segments(policy.workspace_root).stat(follow_symlinks=False)
        value=dict(device=str(state.st_dev),fileId=str(state.st_ino))
        if not stat.S_ISDIR(state.st_mode) or not _valid_identity(value,workspace=True):raise NativeEditJournalRefused('WORKSPACE_IDENTITY_UNAVAILABLE')
        return value
    def _paths(self,policy,paths):
        if type(paths) is not list or not paths or len(paths)>self.MAX_RECORDS or any(type(p) is not str or not p or p!=p.strip() for p in paths):raise NativeEditJournalRefused('EXPLICIT_EDIT_PATHS_REQUIRED')
        return list(dict.fromkeys(policy.check(p,write=True).relative_to(policy.workspace_root).as_posix() for p in paths))
    def _check_storage(self):
        reject_reparse_segments(self.path)
        try:
            with verified_read(self.path,reject_reparse_segments) as source:raw=source.read(self.MAX_DOCUMENT_BYTES+1)
            current=_sha(raw)
        except FileNotFoundError:current=None
        if current!=self._storage_sha:raise NativeEditJournalRefused('JOURNAL_STORAGE_CHANGED')
    def _persist(self,records):
        lock_path=self.path.with_name(self.path.name+'.lock');reject_reparse_segments(lock_path)
        with lock_path.open('a+b') as lease:
            if lock_path.stat().st_size==0:lease.write(b'0');lease.flush()
            lease.seek(0)
            try:
                if os.name=='nt':
                    import msvcrt
                    msvcrt.locking(lease.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(lease.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise NativeEditJournalRefused('JOURNAL_WRITER_BUSY') from None
            self._check_storage();self._persist_locked(records)
    def _persist_locked(self,records):
        body=dict(version=1,task_id=self.task_id,run_id=self.run_id,workspace=str(self._workspace),records=list(records.values()))
        if self._workspace_identity is not None:body['workspaceIdentity']=dict(self._workspace_identity)
        payload=_encode(dict(body=body,sha256=_sha(_encode(body))))
        if len(payload)>self.MAX_DOCUMENT_BYTES:raise NativeEditJournalRefused('JOURNAL_DOCUMENT_LIMIT')
        reject_reparse_segments(self.path);count=0;occupied=0
        with os.scandir(self.path.parent) as entries:
            for entry in entries:
                if entry.name==self.path.name or entry.name.startswith(self.path.name+'.tmp-'):
                    count+=1
                    if count>256:raise NativeEditJournalRefused('JOURNAL_DISK_ENTRY_LIMIT')
                    selected=reject_reparse_segments(entry.path)
                    if not selected.is_file():raise NativeEditJournalRefused('JOURNAL_STORAGE_INVALID')
                    occupied+=selected.stat().st_size
        if occupied+len(payload)>self.MAX_DISK_BYTES:raise NativeEditJournalRefused('JOURNAL_DISK_LIMIT')
        handle,name=tempfile.mkstemp(prefix=self.path.name+'.tmp-',dir=self.path.parent)
        temporary=Path(name)
        try:
            with os.fdopen(handle,'wb') as output:output.write(payload);output.flush();os.fsync(output.fileno())
            self._check_storage();os.replace(temporary,self.path)
            self._storage_sha=_sha(payload)
            if os.name!='nt':
                descriptor=os.open(self.path.parent,os.O_RDONLY)
                try:os.fsync(descriptor)
                finally:os.close(descriptor)
        finally:
            if temporary.exists():temporary.unlink()
    def _commit(self,records):
        try:self._persist(records)
        except (OSError,NativePathRefused) as exc:
            self._durability_failed=True
            raise NativeEditJournalRefused('JOURNAL_DURABILITY_UNAVAILABLE') from None
        self._records=records
    def capture_before(self,workspace,paths,tool,*,invocation_id=None):
        with self._lock:
            try:
                if invocation_id is not None:_invocation(invocation_id)
                policy=self._policy(workspace);selected=self._paths(policy,paths)
                root_identity=self._root_identity(policy) if invocation_id is not None else None
                if self._workspace_identity is not None and self._root_identity(policy)!=self._workspace_identity:raise NativeEditJournalRefused('WORKSPACE_IDENTITY_CHANGED')
                if type(tool) is not str or not tool or len(tool)>128:raise NativeEditJournalRefused('TOOL_ID_REQUIRED')
                records={key:dict(row) for key,row in self._records.items()}
                for path in selected:
                    before,current_identity=self._observe(policy,path);current=_sha(before);previous=records.get(path)
                    if previous:
                        bound='invocationIds' in previous
                        if bound!=(invocation_id is not None) or (bound and (not previous['invocationIds'] or invocation_id in previous['invocationIds'] or previous['pendingInvocationId'] is not None)):
                            raise NativeEditJournalRefused('JOURNAL_INVOCATION_LINEAGE_CONFLICT')
                        expected=previous['after_sha'] if previous['confirmed'] else previous['expected_sha']
                        if previous['state']=='CONFLICT' or current!=expected:raise NativeEditJournalRefused('EXTERNAL_EDIT_CONFLICT')
                        if bound and previous['confirmed'] and current_identity!=previous['settledFileIdentity']:raise NativeEditJournalRefused('EXTERNAL_EDIT_CONFLICT')
                        previous['expected_sha']=current;previous['state']='UNKNOWN';previous['confirmed']=False
                        if bound:
                            if len(previous['invocationIds'])>=self.MAX_RECORDS:raise NativeEditJournalRefused('JOURNAL_INVOCATION_LIMIT')
                            previous['invocationIds']=[*previous['invocationIds'],invocation_id];previous['pendingInvocationId']=invocation_id
                    else:
                        records[path]=dict(path=path,tool=tool,before_base64=None if before is None else base64.b64encode(before).decode(),before_sha=current,after_sha=None,expected_sha=current,state='UNKNOWN',confirmed=False)
                        if invocation_id is not None:records[path].update(invocationIds=[invocation_id],pendingInvocationId=invocation_id,settledFileIdentity=None)
                if len(records)>self.MAX_RECORDS or sum(len(base64.b64decode(row['before_base64'])) if row['before_base64'] is not None else 0 for row in records.values())>self.MAX_BACKUP_BYTES:raise NativeEditJournalRefused('JOURNAL_BACKUP_LIMIT')
                self._workspace=policy.workspace_root
                if root_identity is not None:self._workspace_identity=root_identity
                self._commit(records)
            except (NativePathRefused,OSError) as exc:raise NativeEditJournalRefused(exc.code if isinstance(exc,NativePathRefused) else 'CURRENT_BYTES_UNAVAILABLE') from None
    def preimages_unchanged(self,workspace,paths):
        with self._lock:
            try:
                policy=self._policy(workspace)
                return all(path in self._records and self._records[path]['state']=='UNKNOWN' and _sha(self._read(policy,path))==self._records[path]['expected_sha'] for path in self._paths(policy,paths))
            except (NativePathRefused,NativeEditJournalRefused,OSError):return False
    def mark_applied(self,workspace,paths,*,invocation_id=None,expected_after=None):
        with self._lock:
            try:
                policy=self._policy(workspace);records={key:dict(row) for key,row in self._records.items()}
                selected=self._paths(policy,paths)
                if expected_after is not None:
                    if type(expected_after) is not dict or set(expected_after)!=set(selected):raise NativeEditJournalRefused('AFTER_OBSERVATION_INVALID')
                    for expected in expected_after.values():
                        if (type(expected) is not dict or set(expected)!={'sha','exists'} or type(expected['exists']) is not bool
                            or (expected['sha'] is not None and (type(expected['sha']) is not str or len(expected['sha'])!=64 or any(c not in '0123456789abcdef' for c in expected['sha'])))
                            or expected['exists']!=(expected['sha'] is not None)):
                            raise NativeEditJournalRefused('AFTER_OBSERVATION_INVALID')
                for path in selected:
                    if path not in records or records[path]['state']!='UNKNOWN':raise NativeEditJournalRefused('CAPTURE_BEFORE_REQUIRED')
                    row=records[path];bound='invocationIds' in row
                    if bound!=(invocation_id is not None) or (bound and (_invocation(invocation_id)!=row['pendingInvocationId'])):
                        raise NativeEditJournalRefused('JOURNAL_INVOCATION_CONFIRMATION_MISMATCH')
                    if bound and self._root_identity(policy)!=self._workspace_identity:raise NativeEditJournalRefused('WORKSPACE_IDENTITY_CHANGED')
                    data,identity=self._observe(policy,path);after=_sha(data)
                    if expected_after is not None and (after!=expected_after[path]['sha'] or (data is not None)!=expected_after[path]['exists']):
                        raise NativeEditJournalRefused('AFTER_OBSERVATION_MISMATCH')
                    row.update(after_sha=after,expected_sha=after,confirmed=True,state='UNCHANGED' if after==row['before_sha'] else 'APPLIED')
                    if bound:row.update(pendingInvocationId=None,settledFileIdentity=identity)
                self._commit(records)
            except (NativePathRefused,OSError) as exc:raise NativeEditJournalRefused(exc.code if isinstance(exc,NativePathRefused) else 'CURRENT_BYTES_UNAVAILABLE') from None
    def change_view(self):
        with self._lock:
            items=[]
            try:self._check_storage();policy=self._policy()
            except (NativePathRefused,NativeEditJournalRefused,OSError):return dict(available=False,reason='WRITE_SCOPE_UNAVAILABLE',items=[])
            for path,row in self._records.items():
                state=row['state'];reason='';current=None
                try:
                    current=_sha(self._read(policy,path))
                    if row['confirmed'] and current!=row['after_sha']:state='CONFLICT';reason='EXTERNAL_EDIT_CONFLICT'
                    elif not row['confirmed']:state='UNKNOWN';reason='EFFECT_NOT_CONFIRMED'
                    elif row['before_base64'] is not None and len(base64.b64decode(row['before_base64'],validate=True))>policy.max_file_bytes:state='UNKNOWN';reason='RESTORE_PREIMAGE_BYTE_LIMIT'
                except (NativePathRefused,NativeEditJournalRefused,OSError):state='UNKNOWN';reason='CURRENT_BYTES_UNAVAILABLE'
                items.append(dict(path=path,state=state,beforeSha=row['before_sha'],afterSha=row['after_sha'],currentSha=current,reason=reason))
            return dict(available=True,reason='',items=items)
    def review_state(self,paths=None):
        """D4b -- settled per-path versions and conflict/missing facts (native journal)."""
        view=self.change_view()
        if not view['available']:raise NativeEditJournalRefused('WRITE_SCOPE_UNAVAILABLE')
        selected=None if paths is None else set(paths)
        versions={};conflicts=[];missing=[]
        for item in view['items']:
            if selected is not None and item['path'] not in selected:continue
            versions[item['path']]=item['currentSha']
            if item['state']=='CONFLICT':
                (missing if item['currentSha'] is None else conflicts).append(item['path'])
        return dict(versions=versions,conflictPaths=sorted(conflicts),missingPaths=sorted(missing))

    def review_change_projection(self,paths=None,*,max_entries=64,max_diff_chars=48*1024):
        """D4b -- bounded before/after/current line-level projection (native journal).

        Same wire shape as the mirror-journal projection; bodies are read through the write
        scope policy and never leave this method except as a bounded unified diff.
        """
        import difflib
        with self._lock:
            try:self._check_storage();policy=self._policy()
            except (NativePathRefused,NativeEditJournalRefused,OSError):
                raise NativeEditJournalRefused('WRITE_SCOPE_UNAVAILABLE') from None
            selected=None if paths is None else set(paths)
            selected_count=sum(1 for key in self._records if selected is None or key in selected)
            files=[];conflicts=[];missing=[];used=0;truncated=False
            for path,row in self._records.items():
                if selected is not None and path not in selected:continue
                if len(files)>=max_entries:truncated=True;break
                data=None;current=None;read_failed=False
                try:data=self._read(policy,path);current=_sha(data)
                except (NativePathRefused,NativeEditJournalRefused,OSError):read_failed=True
                before=base64.b64decode(row['before_base64'],validate=True) if row['before_base64'] is not None else None
                if read_failed:disposition='unknown'
                elif not row['confirmed']:disposition='conflict'
                elif current is None and row['after_sha'] is not None:disposition='missing'
                elif current!=row['after_sha']:disposition='conflict'
                else:disposition='applied'
                diff=''
                if disposition in ('applied','conflict') and before is not None and data is not None:
                    try:
                        before_text=before.decode('utf-8');current_text=data.decode('utf-8')
                    except UnicodeDecodeError:
                        before_text=current_text=None
                    if before_text is not None and current_text is not None:
                        diff=''.join(difflib.unified_diff(before_text.splitlines(keepends=True),
                            current_text.splitlines(keepends=True),fromfile=f'a/{path}',tofile=f'b/{path}',n=3))
                cut=bool(diff) and len(diff)>max_diff_chars-used
                if cut:diff=diff[:max(0,max_diff_chars-used)];truncated=True
                used+=len(diff)
                files.append(dict(path=path,tool=row['tool'],status=row['state'],outcome=None,
                    beforeSha=row['before_sha'],afterSha=row['after_sha'],currentSha=current,
                    disposition=disposition,
                    changed=bool(row['confirmed'] and row['after_sha'] is not None and current==row['after_sha']),
                    unifiedDiff=diff,diffTruncated=cut))
                if disposition=='conflict':conflicts.append(path)
                if disposition=='missing':missing.append(path)
            return dict(files=files,truncated=truncated,entryCount=selected_count,
                        conflictPaths=sorted(conflicts),missingPaths=sorted(missing))

    def delivery_view(self):
        """Host metadata only; invocation receipts must still join the committed Runtime log."""
        with self._lock:
            result=dict(available=False,reason='',taskId=self.task_id,runId=self.run_id,
                workspace=str(self._workspace) if self._workspace is not None else None,
                workspaceIdentity=dict(self._workspace_identity) if self._workspace_identity is not None else None,
                workspaceIdentityMatches=None,journalSource=self._storage_sha,items=[])
            try:self._check_storage();policy=self._policy()
            except (NativePathRefused,NativeEditJournalRefused,OSError):
                result['reason']='WRITE_SCOPE_UNAVAILABLE';return result
            try:root_matches=self._workspace_identity is not None and self._root_identity(policy)==self._workspace_identity
            except (NativePathRefused,NativeEditJournalRefused,OSError):root_matches=False
            result.update(available=True,workspaceIdentityMatches=root_matches)
            for path,row in self._records.items():
                identifiers=list(row.get('invocationIds',[]));pending=row.get('pendingInvocationId')
                lineage=bool(identifiers) and self._workspace_identity is not None
                item=dict(path=path,confirmed=row['confirmed'],beforeExists=row['before_base64'] is not None,
                    afterExists=(row['after_sha'] is not None) if row['confirmed'] else None,
                    beforeSha=row['before_sha'],afterSha=row['after_sha'],currentSha=None,currentExists=None,
                    currentObservation='UNAVAILABLE',reason='',invocationIds=identifiers,pendingInvocationId=pending,
                    lineageComplete=lineage,settledFileIdentity=row.get('settledFileIdentity'),fileIdentity=None)
                if self._workspace_identity is not None and not root_matches:item['reason']='WORKSPACE_IDENTITY_CHANGED'
                else:
                    try:
                        data,identity=self._observe(policy,path);current=_sha(data)
                        item.update(currentSha=current,currentExists=data is not None,fileIdentity=identity)
                        if not lineage:item['reason']='LINEAGE_INCOMPLETE'
                        elif not row['confirmed'] or pending is not None:item['reason']='EFFECT_NOT_CONFIRMED'
                        elif current!=row['after_sha']:
                            item.update(currentObservation='MISSING' if data is None and row['after_sha'] is not None else 'CHANGED',reason='CURRENT_FILE_MISSING' if data is None else 'EXTERNAL_EDIT_CONFLICT')
                        elif identity!=row.get('settledFileIdentity'):
                            item.update(currentObservation='CHANGED',reason='FILE_IDENTITY_CHANGED')
                        else:item['currentObservation']='MATCHES_SETTLED'
                    except (NativePathRefused,NativeEditJournalRefused,OSError) as exc:
                        item['reason']=getattr(exc,'code',str(exc) if isinstance(exc,NativeEditJournalRefused) else 'CURRENT_BYTES_UNAVAILABLE')
                result['items'].append(item)
            return result
    def rollback_preview(self):
        with self._lock:
            view=self.change_view();paths=[];conflicts=[]
            if not view['available']:return dict(available=False,reason=view['reason'],paths=[],conflicts=[],state='UNAVAILABLE')
            for item in view['items']:
                if item['state'] in ('CONFLICT','UNKNOWN'):conflicts.append(dict(path=item['path'],reason=item['reason']))
                elif item['state']=='APPLIED':paths.append(item['path'])
            state='CONFLICT' if any(item['state']=='CONFLICT' for item in view['items']) else 'UNKNOWN' if conflicts else 'READY' if paths else 'EMPTY'
            result=dict(available=True,reason='' if not conflicts else 'RESTORE_NOT_SAFE',paths=paths,conflicts=conflicts,state=state)
            if state=='READY':
                body=dict(task_id=self.task_id,run_id=self.run_id,workspace=str(self._workspace),items=view['items'])
                digest=_sha(_encode(body));result.update(planId='restore-'+digest[:32],digest=digest)
            return result
    def rollback_operations(self,plan_id,digest):
        with self._lock:
            plan=self.rollback_preview()
            if plan['state']!='READY' or plan.get('planId')!=plan_id or plan.get('digest')!=digest:raise NativeEditJournalRefused('ROLLBACK_PLAN_STALE_OR_UNAVAILABLE')
            operations=[]
            for path in plan['paths']:
                row=self._records[path]
                before=None if row['before_base64'] is None else base64.b64decode(row['before_base64'],validate=True)
                operations.append((path,before,row['after_sha']))
            return tuple(operations)
    def mark_restored(self,path):
        with self._lock:
            try:
                policy=self._policy();relative=self._paths(policy,[path])[0];records={key:dict(row) for key,row in self._records.items()}
                row=records.get(relative)
                if row is None or not row['confirmed'] or _sha(self._read(policy,relative))!=row['before_sha']:raise NativeEditJournalRefused('RESTORE_BYTES_NOT_CONFIRMED')
                if 'invocationIds' in row:row.update(invocationIds=[],pendingInvocationId=None,settledFileIdentity=None)
                row.update(after_sha=row['before_sha'],expected_sha=row['before_sha'],state='UNCHANGED',confirmed=True);self._commit(records)
            except (NativePathRefused,OSError) as exc:raise NativeEditJournalRefused(exc.code if isinstance(exc,NativePathRefused) else 'CURRENT_BYTES_UNAVAILABLE') from None


# The G18 WAL lease spans workspace IO. The edit journal above retains its
# existing single-tool semantics.
_CODING_RECOVERY = "MERGE_RECOVERY_REQUIRED"
_CODING_UNAVAILABLE = "MERGE_ATOMICITY_UNAVAILABLE"
_CODING_SCOPE_CHANGED = "CHILD_MERGE_SCOPE_CHANGED"
_CODING_BASE_CHANGED = "CHILD_MERGE_BASE_CHANGED"
_CODING_MAX_RECORDS = 128
_CODING_MAX_BYTES = 8 << 20
_CODING_WAL_LIMIT = 12 << 20
_CODING_STORAGE_LIMIT = 64 << 20
_CODING_ID = re.compile(r"[a-zA-Z0-9_.-]{1,128}\Z")
_CODING_SHA = re.compile(r"[a-f0-9]{64}\Z")
_CODING_DEVICES = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])\Z", re.I)


def _coding_relative(path):
    if type(path) is not str or len(path) > 1024 or "\\" in path:
        raise ValueError("expected canonical relative path")
    parts = path.split("/")
    if any(not part or part.endswith((".", " ")) or _CODING_DEVICES.fullmatch(part.split(".")[0].rstrip(" "))
           or any(ord(ch) < 32 or ch in '<>:"|?*' for ch in part) for part in parts):
        raise ValueError("unsupported Windows path component")
    if PureWindowsPath(path).anchor or sensitive_path(path):
        raise ValueError("protected or absolute path")
    return path


def _coding_sha(value):
    return value is None or (type(value) is str and _CODING_SHA.fullmatch(value))


def _coding_changes(transaction_id, changes):
    if type(transaction_id) is not str or not _CODING_ID.fullmatch(transaction_id):
        raise ValueError("invalid publication transaction identity")
    if type(changes) is not list or not 0 < len(changes) <= _CODING_MAX_RECORDS:
        raise ValueError("invalid publication batch size")
    ordered, seen, total = [], set(), 0
    for row in changes:
        if type(row) is not dict or set(row) != {"path", "before_sha256", "after_sha256", "content"}:
            raise ValueError("invalid publication change descriptor")
        path = _coding_relative(row["path"])
        before, after, content = row["before_sha256"], row["after_sha256"], row["content"]
        key = path.upper().casefold()
        if (not _coding_sha(before) or not _coding_sha(after) or before == after
                or (content is not None and (type(content) is not bytes or len(content) > MAX_NATIVE_FILE_BYTES))
                or _sha(content) != after or key in seen):
            raise ValueError("invalid content, digest, or duplicate publication path")
        if content is not None:
            content.decode("utf-8", errors="strict")
        seen.add(key)
        total += len(content or b"")
        ordered.append(row)
    if total > _CODING_MAX_BYTES:
        raise ValueError("publication byte limit")
    return sorted(ordered, key=lambda row: row["path"])


def _coding_identity(value):
    return (type(value) is list and len(value) == 2
            and all(type(part) is int and part >= 0 for part in value) and value[1] != 0)


@contextmanager
def _coding_lease(workspace, state_dir, publisher_sid, *, managed_anchor, publish_mode):
    with coding_publish_guard(workspace, publisher_sid, managed_anchor=managed_anchor,
                              publish_mode=publish_mode) as guard:
        state = guard.state_path(state_dir)
        state_identity = guard.pin_directory(state, state_root=state)
        if state_identity[0] != guard.identity[0]:
            raise CodingPublishRefused(_CODING_UNAVAILABLE, "publisher state root is not on the workspace volume")
        # Use the approved path to find an old journal even if the root file ID
        # changed. The journal then rejects the changed entity.
        prefix = "coding-" + _sha(_encode(str(guard.workspace).casefold()))[:24]
        with guard.private_file(state / (prefix + ".lock"), open_always=True):
            yield _CodingWal(guard, state, prefix)


class _CodingWal:
    def __init__(self, guard, state, prefix):
        self.guard = guard
        self.state = state
        self.prefix = prefix
        self.path = state / (prefix + ".json")

    def scratch(self, nonce, index, kind):
        return self.state / f"{self.prefix}-{nonce}-{index}.{kind}"

    def read(self):
        with self.guard.open_file(self.path, missing=True, private=True) as opened:
            if opened is None:
                return None
            raw = self.guard.read_file(opened[0], _CODING_WAL_LIMIT)
        if len(raw) > _CODING_WAL_LIMIT:
            raise ValueError("journal byte limit")
        payload = json.loads(raw, object_pairs_hook=_unique)
        if (type(payload) is not dict or set(payload) != {"body", "sha256"}
                or _sha(_encode(payload["body"])) != payload["sha256"]):
            raise ValueError("journal checksum mismatch")
        body = payload["body"]
        fields = {"version", "workspace", "state_root", "publisher", "transaction_id", "nonce", "status", "rows"}
        if type(body) is not dict or type(body.get("version")) is not int:
            raise ValueError("invalid publication journal envelope")
        if body["version"] == 1 and set(body) == fields:
            # Version 1 records predate the local mode and always belong to
            # the service-managed boundary. Recovery can upgrade their format.
            body.update(version=2, publish_isolation_mode=SERVICE_MANAGED_PUBLISH)
        if (set(body) != fields | {"publish_isolation_mode"} or body["version"] != 2
                or body["publish_isolation_mode"] != self.guard.publish_isolation_mode
                or body["workspace"] != list(self.guard.identity)
                or body["state_root"] != list(self.guard.directories[self.state])
                or body["publisher"] != self.guard.publisher_sid
                or type(body["nonce"]) is not str or not re.fullmatch(r"[a-f0-9]{32}", body["nonce"])
                or body["status"] not in {"PREPARED", "COMMITTED", "ROLLED_BACK"}
                or type(body["rows"]) is not list or not 0 < len(body["rows"]) <= _CODING_MAX_RECORDS):
            raise ValueError("invalid publication journal envelope")
        changes, total = [], 0
        for row in body["rows"]:
            if type(row) is not dict or set(row) != {
                    "path", "parent_id", "before_sha256", "after_sha256", "before", "after",
                    "before_id", "after_id"}:
                raise ValueError("invalid publication journal row")
            if not _coding_identity(row["parent_id"]) or row["parent_id"][0] != self.guard.identity[0]:
                raise ValueError("invalid publication journal parent")
            for which in ("before", "after"):
                value = row[which]
                digest = row[which + "_sha256"]
                identity = row[which + "_id"]
                data = None if value is None else base64.b64decode(value, validate=True)
                if (not _coding_sha(digest) or _sha(data) != digest
                        or (data is None and identity is not None)
                        or (data is not None and (len(data) > MAX_NATIVE_FILE_BYTES
                                                  or not _coding_identity(identity)
                                                  or identity[0] != self.guard.identity[0]))):
                    raise ValueError("invalid publication journal image")
                total += len(data or b"")
            changes.append({"path": row["path"], "before_sha256": row["before_sha256"],
                            "after_sha256": row["after_sha256"], "content": data})
        normalized = _coding_changes(body["transaction_id"], changes)
        if total > _CODING_MAX_BYTES or normalized != changes:
            raise ValueError("journal order or image limits")
        return body

    def save(self, body):
        payload = _encode({"body": body, "sha256": _sha(_encode(body))})
        if len(payload) > _CODING_WAL_LIMIT:
            raise ValueError("publication journal byte limit")
        temporary = self.scratch(uuid.uuid4().hex, 0, "wal")
        with self.guard.private_file(temporary) as handle:
            self.guard.write_file(handle, payload)
        os.replace(temporary, self.path)

    def check_capacity(self, anticipated):
        total, count = anticipated + 2 * _CODING_WAL_LIMIT, 0
        with os.scandir(self.state) as entries:
            for entry in entries:
                if not entry.name.casefold().startswith(self.prefix):
                    continue
                count += 1
                file = os.stat(entry.path, follow_symlinks=False)
                if (not stat.S_ISREG(file.st_mode) or file.st_nlink != 1
                        or file.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise ValueError("publication state storage contains an unsupported entry")
                total += file.st_size
                if count > 1024 or total > _CODING_STORAGE_LIMIT:
                    raise ValueError("publication state storage limit")

    def retire(self, body):
        # With a new terminal record flushed, the prior batch is settled. Keep
        # unrecognized or held state artifacts for operator inspection.
        if body is None:
            return
        for index, row in enumerate(body["rows"]):
            for kind in ("before", "after"):
                artifact = self.scratch(body["nonce"], index, kind)
                try:
                    with ExitStack() as stack:
                        opened, _ = self.observe(stack, artifact, private=kind == "after")
                    if opened is not None and opened[1] == (row[kind + "_id"], row[kind + "_sha256"]):
                        artifact.unlink()
                except (CodingPublishRefused, ValueError, OSError):
                    continue

    def observe(self, stack, path, *, private=False):
        opened = stack.enter_context(self.guard.open_file(path, missing=True, private=private))
        if opened is None:
            return None, None
        data = self.guard.read_file(opened[0], MAX_NATIVE_FILE_BYTES)
        if len(data) > MAX_NATIVE_FILE_BYTES:
            raise ValueError("publication file byte limit")
        return (opened[0], (list(opened[1]), _sha(data))), data

    def paths(self, nonce, index, relative):
        target = self.guard.workspace / relative
        self.guard.pin_directory(target.parent)
        return (target, self.scratch(nonce, index, "after"), self.scratch(nonce, index, "before"))

    def observe_body(self, stack, body, *, status):
        pending = []
        for index, row in enumerate(body["rows"]):
            target, stage, backup = self.paths(body["nonce"], index, row["path"])
            if row["parent_id"] != list(self.guard.directories[target.parent]):
                raise ValueError("journal target parent changed")
            observed = [self.observe(stack, target)[0], self.observe(stack, stage, private=True)[0],
                        self.observe(stack, backup)[0]]
            actual = tuple(item[1] if item is not None else None for item in observed)
            before = (row["before_id"], row["before_sha256"]) if row["before_id"] else None
            after = (row["after_id"], row["after_sha256"]) if row["after_id"] else None
            initial = (before, after, None)
            committed = (after, None, before)
            if status == "COMMITTED":
                allowed = (committed,)
            elif status == "ROLLED_BACK":
                allowed = (initial,)
            else:
                allowed = (initial, (None, after, before), committed)
            if actual not in allowed:
                raise ValueError("journal placement or identity is unknown")
            if actual != initial:
                moves = []
                if actual == committed and after is not None:
                    moves.append((observed[0][0], stage))
                if before is not None:
                    moves.append((observed[2][0], target))
                pending.append(moves)
        return pending

    def recover(self):
        try:
            body = self.read()
            if body is None:
                return None
            status = body["status"]
            # The verified terminal marker settles this transaction. A later
            # authorized service edit may legitimately change the same path.
            if status != "PREPARED":
                return body
            with ExitStack() as stack:
                pending = self.observe_body(stack, body, status=status)
                for moves in reversed(pending):
                    for handle, destination in moves:
                        self.guard.move_file(handle, destination)
            self.verify(body, "ROLLED_BACK")
            body["status"] = "ROLLED_BACK"
            self.save(body)
            return body
        except (CodingPublishRefused, OSError, NativeEditJournalRefused, TypeError, ValueError, RecursionError) as exc:
            raise CodingPublishRefused(_CODING_RECOVERY, "publication journal needs recovery") from exc

    def verify(self, body, status):
        with ExitStack() as stack:
            self.observe_body(stack, body, status=status)

    def receipt(self, body):
        return {"transaction_id": body["transaction_id"], "state": body["status"],
                "paths": [row["path"] for row in body["rows"]],
                "publish_isolation_mode": body["publish_isolation_mode"]}


@contextmanager
def coding_publish_observer(workspace: Path, state_dir: Path, publisher_sid: str | None = None, *,
                            managed_anchor=None, publish_mode=SERVICE_MANAGED_PUBLISH):
    """Gate managed readers across the complete read/check and recover on admission."""
    with _coding_lease(workspace, state_dir, publisher_sid, managed_anchor=managed_anchor,
                       publish_mode=publish_mode) as wal:
        body = wal.recover()
        yield wal.receipt(body) if body is not None else None


def recover_coding_transaction(workspace: Path, state_dir: Path, publisher_sid: str | None = None, *,
                               managed_anchor=None, publish_mode=SERVICE_MANAGED_PUBLISH):
    with coding_publish_observer(workspace, state_dir, publisher_sid, managed_anchor=managed_anchor,
                                 publish_mode=publish_mode) as receipt:
        return receipt


def coding_publication_recorded(workspace: Path, state_dir: Path) -> bool:
    """Detect the ledger name. Its contents are verified under the OS lease."""
    prefix = "coding-" + _sha(_encode(str(workspace.resolve()).casefold()))[:24]
    return any(os.path.lexists(state_dir / (prefix + suffix)) for suffix in (".lock", ".json"))


def publish_coding_transaction(workspace: Path, state_dir: Path, transaction_id: str, changes: list[dict],
                               publisher_sid: str | None = None, *, managed_anchor=None,
                               publish_mode=SERVICE_MANAGED_PUBLISH):
    """Publish Core-approved regular-file changes within the selected Windows boundary."""
    with _coding_lease(workspace, state_dir, publisher_sid, managed_anchor=managed_anchor,
                       publish_mode=publish_mode) as wal:
        try:
            selected = _coding_changes(transaction_id, changes)
        except ValueError as exc:
            raise CodingPublishRefused(_CODING_SCOPE_CHANGED, "invalid approved publication batch") from exc
        previous = wal.recover()
        if previous is not None and previous["transaction_id"] == transaction_id:
            fields = ("path", "before_sha256", "after_sha256")
            if ([tuple(row[key] for key in fields) for row in selected]
                    != [tuple(row[key] for key in fields) for row in previous["rows"]]):
                raise CodingPublishRefused(_CODING_SCOPE_CHANGED, "publication transaction identity was reused")
            if previous["status"] == "COMMITTED":
                return wal.receipt(previous)
            raise CodingPublishRefused("CHILD_MERGE_WRITE_FAILED", "publication already rolled back")

        nonce = uuid.uuid4().hex
        rows, planned = [], []
        body = {"version": 2, "publish_isolation_mode": wal.guard.publish_isolation_mode,
                "workspace": list(wal.guard.identity),
                "state_root": list(wal.guard.directories[wal.state]), "publisher": wal.guard.publisher_sid,
                "transaction_id": transaction_id, "nonce": nonce, "status": "PREPARED", "rows": rows}
        prepared = False
        try:
            with ExitStack() as stack:
                total = 0
                for index, change in enumerate(selected):
                    target, stage, backup = wal.paths(nonce, index, change["path"])
                    original, before = wal.observe(stack, target)
                    if _sha(before) != change["before_sha256"]:
                        raise CodingPublishRefused(_CODING_BASE_CHANGED, "approved preimage or absence changed")
                    total += len(before or b"") + len(change["content"] or b"")
                    if total > _CODING_MAX_BYTES:
                        raise CodingPublishRefused(_CODING_SCOPE_CHANGED, "publication image limit")
                    planned.append((target, stage, backup, original, before, change))
                wal.check_capacity(total)
                moves = []
                for target, stage, backup, original, before, change in planned:
                    content = change["content"]
                    staged = None
                    if content is not None:
                        with wal.guard.private_file(stage) as handle:
                            wal.guard.write_file(handle, content)
                        staged, staged_bytes = wal.observe(stack, stage, private=True)
                        if staged_bytes != content:
                            raise ValueError("staged publication bytes mismatch")
                    rows.append({key: change[key] for key in ("path", "before_sha256", "after_sha256")})
                    rows[-1].update(before=None if before is None else base64.b64encode(before).decode("ascii"),
                                    after=None if content is None else base64.b64encode(content).decode("ascii"),
                                    parent_id=list(wal.guard.directories[target.parent]),
                                    before_id=None if original is None else original[1][0],
                                    after_id=None if staged is None else staged[1][0])
                    if original is not None:
                        moves.append((original[0], backup))
                    if staged is not None:
                        moves.append((staged[0], target))
                wal.save(body)
                prepared = True
                for handle, destination in moves:
                    wal.guard.move_file(handle, destination)
            wal.verify(body, "COMMITTED")
            body["status"] = "COMMITTED"
            wal.save(body)
            wal.retire(previous)
            return wal.receipt(body)
        except (CodingPublishRefused, ValueError, OSError) as exc:
            if prepared:
                settled = wal.recover()
                if settled is not None and settled["status"] == "COMMITTED":
                    return wal.receipt(settled)
                if settled is None or settled["transaction_id"] != transaction_id:
                    raise CodingPublishRefused(_CODING_RECOVERY, "publication prepared record unavailable") from exc
                raise CodingPublishRefused("CHILD_MERGE_WRITE_FAILED", "publication fully rolled back") from exc
            if isinstance(exc, CodingPublishRefused):
                raise
            raise CodingPublishRefused(_CODING_UNAVAILABLE, "could not prepare publication") from exc
