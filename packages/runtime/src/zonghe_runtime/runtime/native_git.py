"""Fixed Native Git read programs, bound to host-reviewed config and Core read scope."""
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,re,os,time,math,threading
from .native_commands import NativeCommandAdapter,NativeCommandConfig,_command_environment
from .native_paths import reject_reparse_segments,NativePathRefused,verified_read,sensitive_path
from .tools import ToolInvocation,ToolOutcome

class NativeGitRefused(ValueError):pass

@dataclass(frozen=True)
class NativeGitConfig:
    git_executable:str
    repo_local_config_sha256:str
    max_output_bytes:int=65536
    max_timeout_s:int=30
    max_paths:int=256
    max_metadata_bytes:int=32768
    def __post_init__(self):
        NativeCommandConfig((("git",self.git_executable),),self.max_output_bytes,self.max_timeout_s)
        if type(self.repo_local_config_sha256) is not str or re.fullmatch(r"[0-9a-f]{64}",self.repo_local_config_sha256) is None:raise NativeGitRefused("REVIEWED_GIT_CONFIG_DIGEST_REQUIRED")
        if type(self.max_paths) is not int or not 1<=self.max_paths<=1024 or type(self.max_metadata_bytes) is not int or not 1024<=self.max_metadata_bytes<=65536:raise NativeGitRefused("FINITE_GIT_METADATA_LIMIT_REQUIRED")


def validate_git_config(path,expected):
    """Hash exact original bytes; never expose values, referenced profiles, or parser text."""
    path=Path(path);reject_reparse_segments(path)
    with verified_read(path,reject_reparse_segments) as source:data=source.read(65537)
    if len(data)>65536:raise NativeGitRefused("GIT_CONFIG_BYTE_LIMIT")
    digest=hashlib.sha256(data).hexdigest()
    if digest!=expected:raise NativeGitRefused("GIT_CONFIG_DIGEST_CHANGED")
    try:text=data.decode("utf-8",errors="strict")
    except UnicodeError:raise NativeGitRefused("GIT_CONFIG_INVALID") from None
    section="";categories=set()
    for line in text.splitlines():
        stripped=line.strip()
        if not stripped or stripped.startswith(("#",";")):continue
        if stripped.startswith("["):
            match=re.fullmatch(r'\[([A-Za-z0-9.-]+)(?:\s+"[^"\r\n]*")?\]',stripped)
            if match is None:raise NativeGitRefused("GIT_CONFIG_INVALID")
            section=match.group(1).lower();categories.add(section)
            if section.split(".",1)[0] in ("include","includeif"):raise NativeGitRefused("GIT_CONFIG_INCLUDE_REFUSED")
            if section=="filter" or section.startswith("filter."):raise NativeGitRefused("GIT_EXTERNAL_FILTER_REFUSED")
            continue
        match=re.match(r"^([A-Za-z][A-Za-z0-9-]*)(?:\s*=|\s*$)",stripped)
        if not section or match is None:raise NativeGitRefused("GIT_CONFIG_INVALID")
        key=match.group(1).lower()
        if section=="core" and key=="worktree":raise NativeGitRefused("EXTERNAL_GIT_WORKTREE_REFUSED")
        if section=="extensions" and key in ("worktreeconfig","partialclone") or section=="remote" and key=="promisor":raise NativeGitRefused("GIT_OPTIONAL_STORAGE_REFUSED")
    return dict(sha256=digest,key_categories=sorted(categories))


def repository_git_metadata(workspace,digest,*,max_entries=4096):
    root=reject_reparse_segments(workspace);git_dir=root/".git"
    reject_reparse_segments(git_dir)
    if not git_dir.is_dir():raise NativeGitRefused("EXTERNAL_GITDIR_NOT_SUPPORTED")
    for name in ("config.worktree","commondir","objects/info/alternates"):
        path=git_dir/name
        if path.exists() or path.is_symlink():raise NativeGitRefused("GIT_OPTIONAL_STORAGE_REFUSED")
    for name in ("index","HEAD","objects","refs","info","info/attributes","info/exclude"):
        reject_reparse_segments(git_dir/name)
    if type(max_entries) is not int or not 1<=max_entries<=4096:raise NativeGitRefused("FINITE_GIT_METADATA_LIMIT_REQUIRED")
    stack=[git_dir];count=0
    while stack:
        directory=stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                count+=1
                if count>max_entries:raise NativeGitRefused("GIT_METADATA_ENTRY_LIMIT")
                selected=reject_reparse_segments(entry.path)
                if entry.is_dir(follow_symlinks=False):stack.append(selected)
    result=validate_git_config(git_dir/"config",digest)
    return dict(git_dir=git_dir,**result)


def guard_worktree_metadata(workspace,paths,*,max_entries=4096,max_bytes=65536):
    """Deny implicit ignore/attributes input aliases before Git can read them."""
    root=Path(workspace);directories=set();stack=[];count=0;total=0
    for relative in paths:
        selected=root/relative
        if selected.is_dir():stack.append(selected)
        current=selected if selected.is_dir() else selected.parent
        while current==root or root in current.parents:
            directories.add(current)
            if current==root:break
            current=current.parent
    while stack:
        directory=reject_reparse_segments(stack.pop())
        if sensitive_path(directory.relative_to(root)):raise NativeGitRefused("GIT_PRIVATE_DIRECTORY_INPUT")
        directories.add(directory)
        with os.scandir(directory) as entries:
            for entry in entries:
                count+=1
                if count>max_entries:raise NativeGitRefused("GIT_WORKTREE_ENTRY_LIMIT")
                if entry.name==".git" and directory==root:continue
                if entry.is_dir(follow_symlinks=False):stack.append(Path(entry.path))
                elif entry.is_symlink() or getattr(entry.stat(follow_symlinks=False),"st_file_attributes",0)&1024:
                    reject_reparse_segments(entry.path)
    for directory in directories:
        for name in (".gitignore",".gitattributes"):
            selected=reject_reparse_segments(directory/name)
            if selected.exists():
                total+=selected.stat().st_size
                if total>max_bytes:raise NativeGitRefused("GIT_WORKTREE_METADATA_BYTE_LIMIT")


def git_environment(config):
    value=_command_environment(config.executables)
    value.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_SYSTEM=os.devnull,
        GIT_ATTR_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0",GIT_NO_LAZY_FETCH="1",GIT_NO_REPLACE_OBJECTS="1")
    return value

class NativeGitAdapter:
    program_version="git-read-v1"
    def __init__(self,*,workspace_root,config,path_policy,lifecycle=None):
        if not isinstance(config,NativeGitConfig):raise NativeGitRefused("TRUSTED_GIT_CONFIG_REQUIRED")
        self.workspace_root=Path(workspace_root);self.config=config;self.path_policy=path_policy
        self.last_capture=None;self.last_program_complete=False;self.last_program_reason="";self.metadata_capture_hash=""
        self.phase_captures=[];self.last_total_observed_bytes=0
        self.active_runner=None
        self._cancel=threading.Event()
        self._program_deadline=None
        self.lifecycle=lifecycle;self.dispatch_bindings={};self.plans={};self.lifecycle_invocations=set()
    def prepare_dispatch(self,*,attempt,invocation_id,authority_epoch,core,log=None):
        if self.lifecycle is None:return
        binding=core.tool_budget_binding(invocation_id)
        plan=core.host_git_plan(idempotency_key='git-plan:'+hashlib.sha256(invocation_id.encode()).hexdigest(),
            action=attempt.proposal.tool_id,invocation_id=invocation_id,
            reservation_id=binding['reservation_id'],args_digest=attempt.proposal.args_digest,
            binding_digest=attempt.identity.body_digest(),actual_args=binding['actual_args'])
        if plan.invocation_id!=invocation_id or plan.reservation_id!=binding['reservation_id'] or plan.program_version!=self.program_version:
            raise NativeGitRefused('GIT_PLAN_BINDING_MISMATCH')
        self.dispatch_bindings[attempt.attempt_id]=invocation_id;self.plans[invocation_id]=plan
    def lifecycle_settlement(self,invocation_id):
        if invocation_id not in self.lifecycle_invocations:return None
        from .native_lifecycle import LifecycleSettlement
        return self.lifecycle.settlements.get(invocation_id,LifecycleSettlement(False,None,'GIT_PHASE_UNKNOWN'))
    def _run_plan(self,invocation,plan,maximum):
        if self._cancel.is_set():raise NativeGitRefused('GIT_PROGRAM_CANCELLED')
        if plan.timeout_s>self.config.max_timeout_s or maximum<1:raise NativeGitRefused('GIT_PLAN_LIMIT_MISMATCH')
        seconds=plan.timeout_s
        if self._program_deadline is not None:
            seconds=min(seconds,math.floor(self._program_deadline-time.monotonic()))
            if seconds<1:raise NativeGitRefused('GIT_PROGRAM_DEADLINE')
        if plan.deadline_utc is not None:
            try:deadline=datetime.fromisoformat(plan.deadline_utc.replace('Z','+00:00'))
            except (ValueError,TypeError):raise NativeGitRefused('GIT_PLAN_DEADLINE_INVALID') from None
            if deadline.tzinfo is None or deadline.utcoffset().total_seconds()!=0:raise NativeGitRefused('GIT_PLAN_DEADLINE_INVALID')
            seconds=min(seconds,math.floor((deadline-datetime.now(timezone.utc)).total_seconds()))
            if seconds<1:raise NativeGitRefused('GIT_PROGRAM_DEADLINE')
        if os.path.normcase(plan.execution_argv[0])!=os.path.normcase(str(Path(self.config.git_executable).resolve())):
            raise NativeGitRefused('GIT_PLAN_EXECUTABLE_MISMATCH')
        runner=NativeCommandAdapter(workspace_root=self.workspace_root,
            config=NativeCommandConfig((('git',self.config.git_executable),),maximum,seconds),trusted_environment_for=git_environment)
        self.active_runner=runner
        try:runner.invoke(ToolInvocation(invocation.attempt_id,'run_command',invocation.args_digest,
            {'argv':list(plan.execution_argv),'cwd':plan.execution_cwd,'timeout_s':seconds}))
        finally:self.active_runner=None
        capture=runner.last_capture
        if capture is None:raise NativeGitRefused('GIT_PROCESS_CAPTURE_UNKNOWN')
        self.last_capture=capture;self.phase_captures.append(capture);self.last_total_observed_bytes+=capture.observed_bytes
        if capture.attempt_id!=invocation.attempt_id or capture.execution_argv!=tuple(plan.execution_argv) or os.path.normcase(capture.execution_cwd)!=os.path.normcase(plan.execution_cwd):
            raise NativeGitRefused('GIT_CAPTURE_BINDING_MISMATCH')
        return capture
    def _invoke_core(self,invocation):
        from .native_lifecycle import phase_fact
        started=time.monotonic();self._program_deadline=started+self.config.max_timeout_s
        invocation_id=self.dispatch_bindings.get(invocation.attempt_id)
        if invocation_id is None:raise NativeGitRefused('GIT_PLAN_REQUIRED')
        self.lifecycle_invocations.add(invocation_id)
        plan=self.plans[invocation_id];key=hashlib.sha256(invocation_id.encode()).hexdigest()
        repository_git_metadata(self.workspace_root,self.config.repo_local_config_sha256)
        capture=self._run_plan(invocation,plan.metadata,min(plan.limits.max_metadata_bytes,self.config.max_output_bytes))
        self.metadata_capture_hash=hashlib.sha256(capture.stdout).hexdigest()
        metadata=phase_fact(raw=self.lifecycle.raw,invocation_id=invocation_id,phase='metadata',capture=capture)
        selection=self.lifecycle.core.host_git_select_paths(idempotency_key='git-selection:'+key,plan_id=plan.plan_id,metadata=metadata)
        if (selection.invocation_id!=invocation_id or selection.plan_id!=plan.plan_id or selection.reservation_id!=plan.reservation_id
                or selection.state!='READY' or selection.final is None):raise NativeGitRefused('GIT_SELECTION_UNKNOWN')
        if selection.final.deadline_utc is None:raise NativeGitRefused('GIT_PLAN_DEADLINE_REQUIRED')
        repository_git_metadata(self.workspace_root,self.config.repo_local_config_sha256)
        remaining=self.config.max_output_bytes-self.last_total_observed_bytes
        if remaining<1:raise NativeGitRefused('GIT_PROGRAM_OUTPUT_LIMIT')
        capture=self._run_plan(invocation,selection.final,remaining)
        final=phase_fact(raw=self.lifecycle.raw,invocation_id=invocation_id,phase='final',capture=capture)
        receipt=self.lifecycle.core.host_submit_git_result(idempotency_key='git-result:'+key,selection_id=selection.selection_id,final=final)
        if receipt.invocation_id!=invocation_id or receipt.reservation_id!=plan.reservation_id:raise NativeGitRefused('GIT_RESULT_BINDING_MISMATCH')
        closure=self.lifecycle.complete(invocation_id,receipt,observed_bytes=self.last_total_observed_bytes,
            wall_seconds=math.ceil(max(0,time.monotonic()-started)))
        self.last_program_complete=closure.known
        result=json.dumps(dict(operation=invocation.tool_id,output=capture.stdout.decode('utf-8',errors='replace').replace('\x00','\n'),
            partial=not closure.known,program_version=self.program_version,lifecycle_state=receipt.state,
            scope_state='UNPROVEN',metadata_capture_hash=self.metadata_capture_hash),ensure_ascii=False)
        if len(result.encode())>self.config.max_output_bytes:raise NativeGitRefused('GIT_PRESENTATION_OUTPUT_LIMIT')
        outcome=self._outcome(invocation,result,failed=capture.exit_code!=0,complete=closure.known)
        from dataclasses import replace
        return replace(outcome,outcome_unknown=not closure.known)
    def cancel(self):
        self._cancel.set()
        if self.active_runner is not None:self.active_runner.cancel()
    def reset_cancel(self):self._cancel.clear()
    def _outcome(self,invocation,text,*,failed=False,complete=False):
        raw=text.encode()
        return ToolOutcome(invocation.attempt_id,text,hashlib.sha256(raw).hexdigest(),failed=failed,
            effect_receipt="native_git:"+invocation.tool_id,capture_complete=complete,
            output_bytes=self.last_total_observed_bytes if self.phase_captures else len(raw),
            output_digest=hashlib.sha256(b"".join(c.stdout+c.stderr for c in self.phase_captures)).hexdigest() if self.phase_captures else hashlib.sha256(raw).hexdigest())
    def _prefix(self,git_dir):
        return ["git","--no-pager","--no-optional-locks","--literal-pathspecs","--git-dir="+str(git_dir),"--work-tree="+str(self.workspace_root),
            "-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","core.untrackedCache=false","-c","submodule.recurse=false",
            "-c","core.attributesFile=/dev/null","-c","core.excludesFile=/dev/null"]
    def _run(self,invocation,argv,deadline,maximum):
        if self._cancel.is_set():raise NativeGitRefused("GIT_PROGRAM_CANCELLED")
        seconds=max(1,math.ceil(deadline-time.monotonic()))
        if time.monotonic()>=deadline:raise NativeGitRefused("GIT_PROGRAM_DEADLINE")
        runner=NativeCommandAdapter(workspace_root=self.workspace_root,config=NativeCommandConfig((("git",self.config.git_executable),),maximum,seconds),
            trusted_environment_for=git_environment)
        self.active_runner=runner
        if self._cancel.is_set():runner.cancel()
        try:runner.invoke(ToolInvocation(invocation.attempt_id,"run_command",invocation.args_digest,{"argv":argv,"cwd":".","timeout_s":seconds}))
        finally:self.active_runner=None
        capture=runner.last_capture
        if capture is None:raise NativeGitRefused("GIT_PROCESS_CAPTURE_UNKNOWN")
        self.last_capture=capture
        self.phase_captures.append(capture);self.last_total_observed_bytes+=capture.observed_bytes
        expected=(str(Path(self.config.git_executable).resolve()),*argv[1:])
        if capture.attempt_id!=invocation.attempt_id or capture.execution_argv!=expected or os.path.normcase(capture.execution_cwd)!=os.path.normcase(str(self.workspace_root)):
            raise NativeGitRefused("GIT_CAPTURE_BINDING_MISMATCH")
        if self._cancel.is_set():raise NativeGitRefused("GIT_PROGRAM_CANCELLED")
        if not capture.capture_complete or capture.exit_code!=0 or not capture.reclaimed:raise NativeGitRefused("GIT_PROCESS_INCOMPLETE")
        return capture
    def invoke(self,invocation):
        self.last_capture=None;self.last_program_complete=False;self.last_program_reason="";self.metadata_capture_hash=""
        self.phase_captures=[];self.last_total_observed_bytes=0
        try:
            if self.lifecycle is not None:return self._invoke_core(invocation)
            if invocation.tool_id not in ("git_status","git_diff") or type(invocation.args) is not dict or set(invocation.args)-{"paths"}:raise NativeGitRefused("GIT_ARGUMENTS_INVALID")
            # Host-selected installed binaries may have package-manager hardlinks.
            # They are not workspace read targets; reparse aliases remain refused.
            executable=Path(self.config.git_executable)
            current=Path(executable.anchor)
            for segment in executable.parts[1:]:
                current=current/segment
                state=current.lstat()
                if current.is_symlink() or getattr(state,"st_file_attributes",0)&1024:raise NativeGitRefused("GIT_EXECUTABLE_REPARSE")
            policy=self.path_policy();metadata=repository_git_metadata(self.workspace_root,self.config.repo_local_config_sha256)
            paths=invocation.args.get("paths",list(policy.read_scopes))
            if type(paths) is not list or not paths or len(paths)>self.config.max_paths or any(type(path) is not str or not path or Path(path).is_absolute() for path in paths):raise NativeGitRefused("GIT_RELATIVE_PATHS_REQUIRED")
            for path in paths:policy.check(path,navigate=True)
            guard_worktree_metadata(self.workspace_root,paths,max_bytes=self.config.max_metadata_bytes)
            prefix=self._prefix(metadata["git_dir"]);deadline=time.monotonic()+self.config.max_timeout_s
            capture=self._run(invocation,[*prefix,"ls-files","-z","--cached","--others","--exclude-standard","--",*paths],deadline,
                min(self.config.max_metadata_bytes,self.config.max_output_bytes))
            self.metadata_capture_hash=hashlib.sha256(capture.stdout).hexdigest()
            try:values=capture.stdout.decode("utf-8",errors="strict").split("\x00")
            except UnicodeError:raise NativeGitRefused("GIT_FILENAME_ENCODING_UNKNOWN") from None
            visible=[];omitted=0
            for value in values:
                if not value:continue
                if len(visible)>=self.config.max_paths:raise NativeGitRefused("GIT_PATH_COUNT_LIMIT")
                try:
                    selected=policy.check(value)
                    if selected.is_dir():omitted+=1;continue
                    for directory in (self.workspace_root,*selected.parents):
                        if directory!=self.workspace_root and self.workspace_root not in directory.parents:continue
                        for metadata_name in (".gitattributes",".gitignore"):reject_reparse_segments(directory/metadata_name)
                except NativePathRefused:omitted+=1;continue
                if value not in visible:visible.append(value)
            if not visible:raise NativeGitRefused("GIT_NO_VISIBLE_PATHS")
            guard_worktree_metadata(self.workspace_root,visible,max_bytes=self.config.max_metadata_bytes)
            current=self.path_policy()
            for value in visible:current.check(value)
            repository_git_metadata(self.workspace_root,self.config.repo_local_config_sha256)
            final=[*prefix,"status","--porcelain=v1","-z","--no-renames","--untracked-files=all","--ignore-submodules=all","--",*visible] if invocation.tool_id=="git_status" else [*prefix,"diff","--no-ext-diff","--no-textconv","--no-color","--no-renames","--ignore-submodules=all","--",*visible]
            capture=self._run(invocation,final,deadline,max(1,self.config.max_output_bytes-capture.observed_bytes))
            self.last_program_complete=not omitted
            self.last_program_reason="SCOPED_METADATA_OMISSIONS" if omitted else ""
            try:body=capture.stdout.decode("utf-8",errors="strict")
            except UnicodeError:raise NativeGitRefused("GIT_OUTPUT_ENCODING_UNKNOWN") from None
            result=json.dumps(dict(operation=invocation.tool_id,output=body.replace("\x00","\n"),partial=bool(omitted),omitted_paths=omitted,
                program_version=self.program_version,metadata_capture_hash=self.metadata_capture_hash),ensure_ascii=False)
            if len(result.encode())>self.config.max_output_bytes:raise NativeGitRefused("GIT_PRESENTATION_OUTPUT_LIMIT")
            return self._outcome(invocation,result,complete=self.last_program_complete)
        except Exception as exc:
            if self.lifecycle is None and not isinstance(exc,(NativeGitRefused,NativePathRefused,OSError)):raise
            self.last_program_complete=False
            self.last_program_reason=str(exc) if isinstance(exc,(NativeGitRefused,NativePathRefused)) else "GIT_SOURCE_UNREADABLE"
            if self.lifecycle is not None:
                invocation_id=self.dispatch_bindings.get(invocation.attempt_id)
                if invocation_id in self.lifecycle_invocations and invocation_id not in self.lifecycle.settlements:
                    try:self.lifecycle.core.settle_tool_usage(invocation_id,actual=None,source='git_phase_unknown')
                    except Exception:pass # Missing evidence retains the already-started reservation.
            from dataclasses import replace
            outcome=self._outcome(invocation,"NATIVE_GIT_REFUSED:"+self.last_program_reason,failed=True)
            return replace(outcome,outcome_unknown=True) if self.lifecycle is not None else outcome
