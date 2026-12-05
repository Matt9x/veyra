"""Core-derived resources: admission is independent of executable reachability."""
import fnmatch
from copy import copy
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat

from .durable_authority import AuthorityRefused, _json


class ScopeRefused(AuthorityRefused):
    pass


def autonomy_paths(paths):
    """Canonical portable workspace-relative paths. Empty lists carry no grant."""
    folded = set()
    for value in paths:
        if not value or len(value) > 4096 or any(ch in value for ch in '\\:*?[]<>"|~\x00'):
            raise ValueError('AUTONOMY_PATH_INVALID')
        parts = value.split('/')
        if any(not part or part in ('.','..') or part.endswith((' ','.'))
               or any(ord(ch) < 32 for ch in part)
               or re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])',part.split('.')[0])
               for part in parts):
            raise ValueError('AUTONOMY_PATH_INVALID')
        if value.casefold() in folded:
            raise ValueError('AUTONOMY_PATH_AMBIGUOUS')
        folded.add(value.casefold())


def coding_contains(parent, path):
    parent, path = parent.casefold(), path.casefold()
    return parent == path or path.startswith(parent + '/')


def coding_overlap(left, right):
    return coding_contains(left, right) or coding_contains(right, left)


def _native_source_id_v1(relative,state,sha256_hex):
    """Mirror page_v1's public source precondition; this grants no capability."""
    identity=tuple(str(getattr(state,key)) for key in ("st_dev","st_ino","st_size","st_mtime_ns"))
    return "native-source-v1:"+hashlib.sha256(json.dumps((relative,identity,sha256_hex),separators=(",",":")).encode()).hexdigest()


class CoreResourceAdmission:
    def __init__(self,spec,*,private_roots=(),executables=None,source_qualification=None,job_contract=None,check_profiles=None,package_skills=None):
        self.spec=spec;self.root=Path(spec.repo_root).resolve(strict=True)
        if any(not Path(p).is_absolute() for p in private_roots):raise AuthorityRefused('PRIVATE_ROOT_ABSOLUTE_REQUIRED')
        self.private=[Path(p).resolve() for p in private_roots]
        self.executables=dict(executables or {})
        self.source_qualification=source_qualification
        self.mcp_service=None
        self.job_contract=job_contract
        self.check_profiles=dict(check_profiles or {})
        #: D4a — the approved package-skill map: name -> {extension_id, package_root (absolute),
        #: path (relative to package_root), digest (sha256[:64] or "sha256:<64>")}. Host-declared
        #: trusted config (like `check_profiles` / `executables`); default empty keeps every
        #: pre-D4a admission byte-identical.
        self.package_skills=dict(package_skills or {})
        self.proof={p.replace('\\','/') for c in spec.success_conditions for p in c.evidence_paths}
        self.autonomy=None

    def configure_autonomy(self,policy):
        self.autonomy=policy
        for name in policy['allowed_write_paths']:
            self.path(name,write=True)
        for check in policy['check_input_paths'].values():
            for name in (*check['input_paths'],*check['oracle_paths']):
                self.path(name)

    def autonomy_write_allowed(self,name):
        mode=self.autonomy['mode']
        return mode!='plan' and any(self._matches(name,p) for p in self.autonomy['allowed_write_paths'])

    def _coding_target(self, name):
        try:
            autonomy_paths((name,))
        except ValueError as exc:
            raise ScopeRefused('CHILD_SCOPE_INVALID') from exc
        # The parent check's editable inputs are evidence dependencies. Its
        # registered oracle paths, and evidence for other criteria, stay protected.
        protected = [*self.spec.must_not_modify,
                     *(path for criterion in self.spec.success_conditions
                       if getattr(criterion, 'evidence_method', None) != 'run_tests'
                       for path in criterion.evidence_paths)]
        for check in self.autonomy['check_input_paths'].values():
            protected.extend(check['oracle_paths'])
        target = self.root.joinpath(*name.split('/'))
        if (self._secret(name)
                or any(self._matches(name, entry) or entry == '.'
                       or coding_overlap(name, entry.replace('\\', '/').rstrip('/'))
                       for entry in protected)
                or any(coding_overlap(target.as_posix(), root.as_posix()) for root in self.private)):
            raise ScopeRefused('CHILD_SCOPE_PROTECTED')
        if (not any(coding_contains(path, name) for path in self.autonomy['allowed_write_paths'])
                or not any(self._matches(name, path) for path in self.spec.allowed_paths)):
            raise ScopeRefused('CHILD_SCOPE_OUTSIDE_PARENT')
        for ancestor in (target, *target.parents):
            state = self._coding_stat(ancestor)
            if ancestor != target and state is not None and not stat.S_ISDIR(state.st_mode):
                raise ScopeRefused('CHILD_SCOPE_INVALID')
        if target.resolve().relative_to(self.root).as_posix().casefold() != name.casefold():
            raise ScopeRefused('CHILD_SCOPE_PATH_CHANGED')
        return target

    @staticmethod
    def _coding_stat(path):
        try:
            state = path.lstat()
        except FileNotFoundError:
            return None
        if (stat.S_ISLNK(state.st_mode) or getattr(state, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or stat.S_ISREG(state.st_mode) and state.st_nlink != 1):
            raise ScopeRefused('CHILD_SCOPE_LINK_REFUSED')
        if not (stat.S_ISDIR(state.st_mode) or stat.S_ISREG(state.st_mode)):
            raise ScopeRefused('CHILD_SCOPE_FILE_TYPE_REFUSED')
        return state

    @staticmethod
    def _coding_identity(state):
        return (state.st_dev, state.st_ino, state.st_mode, state.st_nlink, state.st_size, state.st_mtime_ns)

    def coding_batch(self, requests):
        if self.autonomy is None or self.autonomy['mode'] not in ('auto_edit', 'full_auto'):
            raise ScopeRefused('CHILD_MODE_REFUSED')
        if type(requests) is not list or not 2 <= len(requests) <= 3:
            raise ScopeRefused('CHILD_BATCH_INVALID')
        paths = []
        for request in requests:
            if (type(request) is not dict or set(request) != {'objective', 'writePaths'}
                    or type(request['objective']) is not str or not request['objective'].strip()
                    or len(request['objective']) > 4096 or type(request['writePaths']) is not list
                    or not 1 <= len(request['writePaths']) <= 16
                    or any(type(name) is not str for name in request['writePaths'])):
                raise ScopeRefused('CHILD_BATCH_INVALID')
            paths.extend(request['writePaths'])
        try:
            for index, name in enumerate(paths):
                self._coding_target(name)
                if any(coding_overlap(name, other) for other in paths[:index]):
                    raise ScopeRefused('CHILD_SCOPE_OVERLAP')
            return [self.coding_slice(request['writePaths']) for request in requests]
        except (OSError, RuntimeError, ValueError) as exc:
            if isinstance(exc, ScopeRefused):
                raise
            raise ScopeRefused('CHILD_SCOPE_UNAVAILABLE') from exc

    def coding_slice(self, paths):
        """Snapshot files and absences by path, excluding actual machine paths."""
        tree = {}
        size = 0
        stack = sorted(paths, reverse=True)
        folded = set()
        while stack:
            name = stack.pop()
            target = self._coding_target(name)
            if len(tree) >= 1024 or name.casefold() in folded:
                raise ScopeRefused('CHILD_SCOPE_TREE_LIMIT_OR_ALIAS')
            folded.add(name.casefold())
            state = self._coding_stat(target)
            if state is None:
                tree[name] = 'ABSENT'
            elif stat.S_ISDIR(state.st_mode):
                tree[name] = 'DIRECTORY'
                stack.extend(sorted((f'{name}/{child.name}' for child in target.iterdir()), reverse=True))
            else:
                size += state.st_size
                if state.st_size > 8 * 1024 * 1024 or size > 32 * 1024 * 1024:
                    raise ScopeRefused('CHILD_SCOPE_TREE_LIMIT_OR_ALIAS')
                identity = self._coding_identity(state)
                with target.open('rb') as stream:
                    if self._coding_identity(os.fstat(stream.fileno())) != identity:
                        raise ScopeRefused('CHILD_SCOPE_PATH_CHANGED')
                    body = stream.read(state.st_size + 1)
                    if len(body) != state.st_size or self._coding_identity(os.fstat(stream.fileno())) != identity:
                        raise ScopeRefused('CHILD_SCOPE_PATH_CHANGED')
                current = self._coding_stat(target)
                if current is None or self._coding_identity(current) != identity:
                    raise ScopeRefused('CHILD_SCOPE_PATH_CHANGED')
                tree[name] = hashlib.sha256(body).hexdigest()
        return dict(paths=sorted(paths), tree=tree,
                    base_tree_sha256=hashlib.sha256(_json(tree).encode('utf-8')).hexdigest())

    def coding_stage(self, member, artifact_root):
        """Build a resource derivation view of the one Host-owned physical child root."""
        if not artifact_root or not re.fullmatch(r'coding-[a-f0-9]{64}-[0-2]', member['child_id']):
            raise ScopeRefused('CHILD_STAGE_BINDING_REQUIRED')
        artifact_root = Path(artifact_root)
        stage = artifact_root / 'coding-staging' / member['child_id']
        try:
            if not artifact_root.is_absolute() or coding_overlap(stage.as_posix(), self.root.as_posix()):
                raise ScopeRefused('CHILD_STAGE_BINDING_REQUIRED')
            for part in (stage, *stage.parents):
                state = self._coding_stat(part)
                if state is None or not stat.S_ISDIR(state.st_mode):
                    raise ScopeRefused('CHILD_STAGE_BINDING_REQUIRED')
        except OSError as exc:
            raise ScopeRefused('CHILD_STAGE_BINDING_REQUIRED') from exc
        narrowed = copy(self)
        narrowed.root = stage
        narrowed.autonomy = dict(self.autonomy, allowed_write_paths=member['paths'])
        narrowed.private = [self.root]
        narrowed.proof = set()
        narrowed.mcp_service = None
        return narrowed

    def derive_coding_child(self, action, args, descriptor, member, artifact_root):
        if (action not in ('read_file', 'list_files', 'list_tree', 'search', 'apply_patch')
                or type(args) is not dict or 'path' not in args or type(args['path']) is not str):
            raise ScopeRefused('CHILD_TOOL_REFUSED')
        name = args['path']
        if not any(coding_contains(path, name) for path in member['paths']):
            raise ScopeRefused('CHILD_SCOPE_OUTSIDE_SLICE')
        stage = self.coding_stage(member, artifact_root)
        try:
            stage._coding_target(name)
            # Bounded parent-independent verification of linked children in directory reads.
            if action in ('list_files', 'list_tree', 'search'):
                stage.coding_slice([name])
        except OSError as exc:
            raise ScopeRefused('CHILD_SCOPE_UNAVAILABLE') from exc
        return dict(stage.derive(action, args, descriptor), coding_child=member)

    def coding_check_recipe(self, recipe):
        """Admit one exact Host-owned advisory script outside the task workspace."""
        if (type(recipe) is not dict or set(recipe) != {'source', 'sha256', 'timeout_s'}
                or type(recipe['source']) is not str or type(recipe['sha256']) is not str
                or not re.fullmatch(r'[a-f0-9]{64}', recipe['sha256'])
                or type(recipe['timeout_s']) is not int or not 1 <= recipe['timeout_s'] <= 300):
            raise ScopeRefused('CHILD_CHECK_RECIPE_REFUSED')
        source = Path(recipe['source'])
        if not source.is_absolute() or source.suffix.casefold() != '.py':
            raise ScopeRefused('CHILD_CHECK_RECIPE_REFUSED')
        try:
            for part in (source, *source.parents):
                self._coding_stat(part)
            if source.resolve().is_relative_to(self.root):
                raise ScopeRefused('CHILD_CHECK_RECIPE_REFUSED')
            state = self._coding_stat(source)
            if state is None or not stat.S_ISREG(state.st_mode) or not 0 < state.st_size <= 65536:
                raise ScopeRefused('CHILD_CHECK_RECIPE_REFUSED')
            with source.open('rb') as stream:
                if self._coding_identity(os.fstat(stream.fileno())) != self._coding_identity(state):
                    raise ScopeRefused('CHILD_CHECK_RECIPE_CHANGED')
                body = stream.read(65537)
                if (self._coding_identity(os.fstat(stream.fileno())) != self._coding_identity(state)
                        or hashlib.sha256(body).hexdigest() != recipe['sha256']):
                    raise ScopeRefused('CHILD_CHECK_RECIPE_CHANGED')
        except OSError as exc:
            raise ScopeRefused('CHILD_CHECK_RECIPE_REFUSED') from exc
        return dict(recipe)

    def derive_coding_merge(self, args, descriptor, member, artifact_root):
        if set(args) != {'changes', 'coding_merge'} or type(args['changes']) is not list or not args['changes']:
            raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
        try:
            if self.coding_slice(member['paths'])['base_tree_sha256'] != member['base_tree_sha256']:
                raise ScopeRefused('CHILD_MERGE_BASE_CHANGED')
            stage = self.coding_stage(member, artifact_root)
            before = member['tree']
            after = stage.coding_slice(member['paths'])['tree']
            changed = {name for name in before.keys() | after.keys()
                       if before.get(name, 'ABSENT') != after.get(name, 'ABSENT')}
            provided = set()
            for change in args['changes']:
                if type(change) is not dict or not isinstance(change.get('path'), str):
                    raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
                path = change['path']
                if path not in changed or path in provided:
                    raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
                pre, post = before.get(path, 'ABSENT'), after.get(path, 'ABSENT')
                if 'DIRECTORY' in (pre, post):
                    raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
                op = 'delete' if post == 'ABSENT' else 'create' if pre == 'ABSENT' else 'update'
                keys = {'op','path'} if op == 'delete' else {'op','path','content'}
                if set(change) != keys or change['op'] != op:
                    raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
                if op != 'delete' and (type(change['content']) is not str
                        or hashlib.sha256(change['content'].encode('utf-8')).hexdigest() != post):
                    raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
                provided.add(path)
            if provided != changed:
                raise ScopeRefused('CHILD_MERGE_SCOPE_CHANGED')
        except OSError as exc:
            raise ScopeRefused('CHILD_MERGE_BASE_CHANGED') from exc
        admission = self.derive('apply_patch', {'changes': args['changes']}, descriptor)
        admission['coding_merge_postimages'] = {
            name: None if after.get(name, 'ABSENT') == 'ABSENT' else after[name] for name in sorted(changed)
        }
        return admission

    def _autonomy_write(self,name,relative,target):
        try:
            autonomy_paths((name,))
        except ValueError as exc:
            raise ScopeRefused(str(exc)) from exc
        if not self.autonomy_write_allowed(relative) or relative!=name:
            raise ScopeRefused('AUTONOMY_SCOPE_REFUSED')
        if target.exists() and target.is_file() and target.stat().st_nlink != 1:
            raise ScopeRefused('RESOURCE_LINK_REFUSED')
        for check in self.autonomy['check_input_paths'].values():
            if any(self._matches(relative,p) for p in check['oracle_paths']):
                raise ScopeRefused('AUTONOMY_ORACLE_PROTECTED')

    def autonomy_postimage(self, name, expected_absent):
        target, _ = self.path(name,write=True)
        if expected_absent:
            # stat raises on unreadable paths. Permission failure is no proof of deletion.
            try:
                target.stat(follow_symlinks=False)
            except FileNotFoundError:
                self._links(target)
                return True,None
            return False,None
        try:
            from .native_isolation import _hash_file
            return True,_hash_file(target)[0]
        except (OSError,AuthorityRefused):
            return False,None

    @staticmethod
    def _links(path):
        for item in (path,*path.parents):
            if item.is_symlink() or (hasattr(item,'is_junction') and item.is_junction()):raise ScopeRefused('RESOURCE_LINK_REFUSED')

    @staticmethod
    def _secret(name):
        return any(p.lower().startswith(('.env','credentials','secrets','.ssh','.aws','.azure','.codex','.git')) or p.lower() in ('id_rsa','id_ed25519') or p.lower().endswith(('.pem','.key')) for p in Path(name).parts)

    @staticmethod
    def _matches(name,pattern):
        name=os.path.normcase(name).replace('\\','/');pattern=os.path.normcase(pattern).replace('\\','/').rstrip('/')
        return pattern=='.' or name==pattern or name.startswith(pattern+'/') or fnmatch.fnmatchcase(name,pattern)

    def _package_skill(self,name,binding):
        """D4a — verify one approved package-skill binding; return (target,label,fact).

        Mirrors `plugin_hook`'s absolute package-root containment: the declared root must be an
        absolute directory, the resource path must stay inside it (no traversal, wildcard, drive
        or secret path), and the body digest must equal the declared digest. A workspace skill of
        the same name that this task's scope admits is a same-name conflict and refuses.
        """
        if type(binding) is not dict:raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        root_raw=binding.get('package_root');path_raw=binding.get('path')
        digest_raw=binding.get('digest');extension_id=binding.get('extension_id')
        if (type(root_raw) is not str or type(path_raw) is not str or type(digest_raw) is not str
                or type(extension_id) is not str or not extension_id
                or len(extension_id)>128 or re.fullmatch(r'[A-Za-z0-9._-]+',extension_id) is None):
            raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        # The Host map's `path` is the absolute body path the Runtime's extension loader resolved
        # (`enabled_skill_paths()`); `package_root` must contain it. Both are Host-declared, so
        # every component is checked before any byte is read: absolute, no traversal/wildcard/
        # drive/secret part, no link in the chain, and containment after resolution.
        root=Path(root_raw);target_raw=Path(path_raw)
        if not root.is_absolute() or not root.is_dir():raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        if (not target_raw.is_absolute() or '..' in target_raw.parts
                or any(ch in path_raw for ch in '*?[')
                or any(':' in part for part in target_raw.parts[1:]) or self._secret(path_raw)):
            raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        self._links(root);self._links(target_raw)
        resolved_root=root.resolve();target=target_raw.resolve()
        if not target.is_relative_to(resolved_root) or not target.is_file():raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        clean_digest=digest_raw.removeprefix('sha256:').lower()
        if len(clean_digest)!=64 or any(c not in '0123456789abcdef' for c in clean_digest):
            raise ScopeRefused('SKILL_PACKAGE_REFUSED')
        shadow=self._workspace_skill_hit(name)
        if shadow is True:raise ScopeRefused('SKILL_PACKAGE_WORKSPACE_SHADOWED')
        if shadow is None:raise ScopeRefused('SKILL_WORKSPACE_STATE_UNAVAILABLE')
        label=f'package:{extension_id}:{target.relative_to(resolved_root).as_posix()}'
        fact=self._file_fact(target,label,'read')
        if fact.get('sha256')!=clean_digest:raise ScopeRefused('SKILL_PACKAGE_DIGEST_MISMATCH')
        return target,label,fact

    def _workspace_skill_hit(self,name):
        """True / False / None: whether a WORKSPACE copy of the skill exists.

        Existence only, never a read, and deliberately SCOPE-BLIND: the Runtime adapter's
        `_workspace_hit` probes the same roots without knowing this task's allowed paths, so a
        scope-filtered probe here could admit a package body the adapter then refuses. Same
        roots, same SKILL.md-then-<name>.md order, same containment. None means the state was
        undeterminable and refuses fail-closed.
        """
        for skill_root in ('.agents/skills','.claude/skills','skills'):
            for skill_leaf in ('SKILL.md',name+'.md'):
                try:
                    target=(self.root/skill_root/name/skill_leaf).resolve()
                except OSError:
                    return None
                if not target.is_relative_to(self.root):continue
                try:
                    if target.is_file():return True
                except OSError:
                    return None
        return False

    def path(self,name,*,write=False,require_file=False):
        if type(name) is not str or not name or '\x00' in name:raise ScopeRefused('RESOURCE_PATH_REQUIRED')
        raw=Path(name)
        if '..' in raw.parts or any(ch in name for ch in '*?[') or any(':' in part for part in raw.parts[1:]):raise ScopeRefused('RESOURCE_PATH_REFUSED')
        target=raw if raw.is_absolute() else self.root/raw
        self._links(target);target=target.resolve()
        if not target.is_relative_to(self.root):raise ScopeRefused('RESOURCE_OUTSIDE_WORKSPACE')
        relative=target.relative_to(self.root).as_posix()
        if self._secret(relative):raise ScopeRefused('RESOURCE_SECRET_REFUSED')
        for private in self.private:
            if target==private or target.is_relative_to(private) or (write and target.is_dir() and private.is_relative_to(target)):
                raise ScopeRefused('RESOURCE_PRIVATE_REFUSED')
        admitted=any(self._matches(relative,p) for p in self.spec.allowed_paths)
        if not write:admitted=admitted or any(self._matches(relative,p) for p in self.proof)
        if not admitted or (write and any(self._matches(relative,p) for p in self.spec.must_not_modify)):
            raise ScopeRefused('RESOURCE_SCOPE_REFUSED')
        if write and self.autonomy is not None:self._autonomy_write(name,relative,target)
        if require_file and not target.is_file():raise ScopeRefused('RESOURCE_FILE_REQUIRED')
        return target,relative

    def _file_fact(self,target,relative,mode):
        result=dict(path=relative,mode=mode,physical_path=str(target),exists=target.exists())
        if target.exists():
            stat=target.stat();result.update(device=str(stat.st_dev),file_id=str(stat.st_ino),size_bytes=stat.st_size,mtime_ns=stat.st_mtime_ns)
            if target.is_file():
                if stat.st_size>8*1024*1024:raise ScopeRefused('RESOURCE_SNAPSHOT_LIMIT')
                body=target.read_bytes();after=target.stat()
                if (stat.st_mtime_ns,stat.st_size)!=(after.st_mtime_ns,after.st_size):raise ScopeRefused('RESOURCE_UNSTABLE')
                result['sha256']=hashlib.sha256(body).hexdigest()
            elif mode=='write':raise ScopeRefused('RESOURCE_DIRECTORY_WRITE_UNSUPPORTED')
        return result

    def _executable(self,value):
        mapped=self.executables.get(value)
        if mapped is None:
            mapped=next((p for p in self.executables.values() if os.path.normcase(p)==os.path.normcase(value)),None)
        if mapped is None or not Path(mapped).is_absolute():raise ScopeRefused('EXECUTABLE_NOT_REGISTERED')
        executable=Path(mapped);self._links(executable)
        if not executable.is_file():raise ScopeRefused('EXECUTABLE_UNAVAILABLE')
        return str(executable.resolve())

    def _splice_fact(self,args):
        if set(args)!={'op','path','expected_sha256','expected_source_id','start_byte','delete_bytes','content'}:
            raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
        name=args['path']
        if (type(name) is not str or not name or Path(name).is_absolute()
                or PureWindowsPath(name).anchor or ':' in name or '..' in Path(name).parts):
            raise ScopeRefused('PATCH_RELATIVE_PATH_REQUIRED')
        for key,pattern in (('expected_sha256',r'[0-9a-f]{64}'),
                            ('expected_source_id',r'native-source-v1:[0-9a-f]{64}')):
            if type(args[key]) is not str or re.fullmatch(pattern,args[key]) is None:
                raise ScopeRefused('SOURCE_EXPECTATION_INVALID')
        start,deleted=args['start_byte'],args['delete_bytes']
        if type(start) is not int or type(deleted) is not int or start<0 or deleted<0:
            raise ScopeRefused('PATCH_RANGE_INVALID')
        if type(args['content']) is not str:raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
        try:replacement=args['content'].encode('utf-8',errors='strict')
        except UnicodeEncodeError:raise ScopeRefused('PATCH_UTF8_INVALID') from None
        if not deleted and not replacement:raise ScopeRefused('PATCH_EMPTY_EDIT')
        if len(replacement)>8*1024*1024:raise ScopeRefused('RESOURCE_SNAPSHOT_LIMIT')
        target,relative=self.path(name,write=True,require_file=True)
        # Source identity uses the reader's lexical spelling, not resolve's case changes.
        identity_relative=Path(os.path.abspath(self.root/Path(name))).relative_to(self.root).as_posix()
        identity=lambda value:tuple(str(getattr(value,key)) for key in ('st_dev','st_ino','st_size','st_mtime_ns'))
        try:
            initial=target.stat(follow_symlinks=False)
            if not stat.S_ISREG(initial.st_mode):raise ScopeRefused('RESOURCE_FILE_REQUIRED')
            if initial.st_nlink>1:raise ScopeRefused('RESOURCE_LINK_REFUSED')
            if initial.st_size>8*1024*1024:raise ScopeRefused('RESOURCE_SNAPSHOT_LIMIT')
            with target.open('rb',buffering=0) as source:
                self._links(target)
                opened=os.fstat(source.fileno());current=target.stat(follow_symlinks=False)
                if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink>1
                        or identity(opened)!=identity(initial) or identity(opened)!=identity(current)):
                    raise ScopeRefused('RESOURCE_UNSTABLE')
                body=source.read(initial.st_size+1)
                after=os.fstat(source.fileno());current=target.stat(follow_symlinks=False)
                self._links(target)
                if (len(body)!=initial.st_size or identity(opened)!=identity(after)
                        or identity(after)!=identity(current) or after.st_nlink>1):
                    raise ScopeRefused('RESOURCE_UNSTABLE')
        except OSError:raise ScopeRefused('RESOURCE_UNAVAILABLE') from None
        actual_sha=hashlib.sha256(body).hexdigest()
        if actual_sha!=args['expected_sha256']:raise ScopeRefused('SOURCE_SHA256_MISMATCH')
        if _native_source_id_v1(identity_relative,opened,actual_sha)!=args['expected_source_id']:
            raise ScopeRefused('SOURCE_ID_MISMATCH')
        try:body.decode('utf-8',errors='strict')
        except UnicodeDecodeError:raise ScopeRefused('PATCH_UTF8_INVALID') from None
        end=start+deleted
        if end>len(body):raise ScopeRefused('PATCH_RANGE_INVALID')
        if any(point<len(body) and body[point]&0xc0==0x80 for point in (start,end)):
            raise ScopeRefused('PATCH_UTF8_BOUNDARY')
        if len(body)-deleted+len(replacement)>8*1024*1024:raise ScopeRefused('RESOURCE_SNAPSHOT_LIMIT')
        return target,relative,dict(path=relative,mode='write',physical_path=str(target),exists=True,
            device=str(opened.st_dev),file_id=str(opened.st_ino),size_bytes=opened.st_size,
            mtime_ns=opened.st_mtime_ns,sha256=actual_sha)

    def _command(self,args,action,verification_check=None):
        keys={'commands','cwd','timeout_s'} if action=='run_tests' else {'argv','cwd','timeout_s'}
        if set(args)!=keys or type(args['timeout_s']) is not int or not 0<args['timeout_s']<=3600:raise ScopeRefused('COMMAND_ARGUMENTS_UNSUPPORTED')
        cwd_name=args['cwd']
        if type(cwd_name) is not str:raise ScopeRefused('COMMAND_CWD_REQUIRED')
        cwd=self.root/Path(cwd_name);self._links(cwd);cwd=cwd.resolve()
        if not cwd.is_relative_to(self.root) or not cwd.is_dir() or self._secret(cwd.relative_to(self.root).as_posix()):raise ScopeRefused('COMMAND_CWD_REFUSED')
        if any(cwd==p or cwd.is_relative_to(p) for p in self.private):raise ScopeRefused('RESOURCE_PRIVATE_REFUSED')
        commands=args['commands'] if action=='run_tests' else [args['argv']]
        if type(commands) is not list or len(commands)!=1:raise ScopeRefused('SINGLE_PROCESS_COMMAND_REQUIRED')
        argv=commands[0]
        if type(argv) is not list or not argv or len(argv)>256 or any(type(v) is not str or not v or '\x00' in v for v in argv):raise ScopeRefused('COMMAND_ARGV_REQUIRED')
        if sum(len(value.encode('utf-8')) for value in argv)>65536:raise ScopeRefused('COMMAND_ARGUMENT_BYTES_LIMIT')
        profile=None
        check=verification_check or next((c for c in self.spec.verification_plan if c.applicable and action=='run_tests' and c.argv==argv and c.cwd==cwd_name and c.timeout_s==args['timeout_s']),None)
        if check is not None and (check.environment_profile!='default' or getattr(self,'phase_version',None)==1):
            from .native_obligations import TrustedProfiles,Refused
            try:profile=TrustedProfiles(self.check_profiles).resolve(check.environment_profile)
            except Refused as exc:raise ScopeRefused(str(exc)) from exc
            value=profile['executables'].get(argv[0])
            if value is None:raise ScopeRefused('CHECK_EXECUTABLE_REFUSED')
            executable=Path(value);self._links(executable)
            if not executable.is_file():raise ScopeRefused('EXECUTABLE_UNAVAILABLE')
            actual=[str(executable.resolve()),*argv[1:]]
        else:actual=[self._executable(argv[0]),*argv[1:]]
        paths=[]
        for value in argv[1:]:
            if value.startswith('-'):continue
            # Explicit file operands are resources, never implied permissions.
            candidate=Path(value)
            if candidate.is_absolute() or '/' in value or '\\' in value or candidate.suffix in ('.py','.sh','.ps1','.bat','.cmd','.txt','.json') or (cwd/candidate).exists():
                target,relative=self.path(str((cwd/candidate) if not candidate.is_absolute() else candidate))
                paths.append((target,relative,'read'))
        # A declared check binds evidence; it does not grant execution permission.
        plan=dict(execution_argv=actual,execution_cwd=str(cwd),kind='owned_command')
        if profile is not None:plan['environment_recipe']=profile
        return paths,True,plan

    def derive(self,action,args,descriptor,*,verification_check=None):
        if type(args) is not dict:raise ScopeRefused('RESOURCE_ACTUAL_ARGS_REQUIRED')
        if self.mcp_service is not None and self.mcp_service.handles(action,descriptor):raise ScopeRefused('MCP_NAMED_ADMISSION_REQUIRED')
        paths=[];risk=False;plan=None;validated_facts=None;absent=[]
        aliases={'list_directory':'list_files','search_files':'search'};name=aliases.get(action,action)
        if name in ('read_file','list_files','list_tree','search'):
            target,relative=self.path(args.get('path','.') if name!='read_file' else args.get('path'))
            paths.append((target,relative,'read'))
        elif name=='apply_patch':
            if args.get('op')=='splice':
                target,relative,fact=self._splice_fact(args)
                paths.append((target,relative,'write'));validated_facts=[fact]
                changes=[]
            elif 'changes' in args:
                if set(args)!={'changes'}:raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
                changes=args['changes']
            else:
                op=args.get('op')
                fields={'op','path'} if op=='delete' else {'op','path','content'}
                if op not in ('replace','create','delete') or set(args)!=fields:raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
                if op!='delete' and type(args.get('content')) is not str:raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
                changes=[dict(args,op='update' if op=='replace' else op)]
            if type(changes) is not list or (not changes and validated_facts is None) or len(changes)>64:raise ScopeRefused('PATCH_RESOURCES_REQUIRED')
            for change in changes:
                if type(change) is not dict or change.get('op') not in ('create','update','delete'):raise ScopeRefused('PATCH_RESOURCE_UNSUPPORTED')
                target,relative=self.path(change.get('path'),write=True);paths.append((target,relative,'write'));risk=risk or change['op']=='delete'
                if change['op']=='delete':absent.append(relative)
        elif name in ('delete_path','move_path'):
            fields=('path',) if name=='delete_path' else ('path','new_path')
            for field in fields:
                target,relative=self.path(args.get(field),write=True);paths.append((target,relative,'write'))
                if field=='path':absent.append(relative)
            risk=True
        elif name=='job_start':
            if self.job_contract is None:raise ScopeRefused('JOB_CONTRACT_REQUIRED')
            if set(args)-{'argv','cwd','timeout_s'} or 'argv' not in args:raise ScopeRefused('JOB_ARGUMENTS_UNSUPPORTED')
            normalized=dict(argv=args['argv'],cwd=args.get('cwd','.'),timeout_s=args.get('timeout_s',self.job_contract['max_lifetime_s']))
            if type(normalized['timeout_s']) is not int or not 0<normalized['timeout_s']<=self.job_contract['max_lifetime_s']:raise ScopeRefused('JOB_LIFETIME_REFUSED')
            argv=normalized['argv']
            if type(argv) is not list or not argv or argv[0] not in self.job_contract['executables']:raise ScopeRefused('JOB_EXECUTABLE_REFUSED')
            if sum(len(v.encode('utf-8')) for v in argv if type(v) is str)>self.job_contract['max_argument_bytes']:raise ScopeRefused('JOB_ARGUMENT_BYTES_LIMIT')
            paths,risk,plan=self._command(normalized,'run_command');risk=True
            plan['kind']='owned_job'
        elif name in ('run_command','run_tests'):
            paths,risk,plan=self._command(args,'run_tests' if name=='run_tests' else 'run_command',verification_check=verification_check);risk=risk or name=='job_start'
        elif name in ('run_code','sdk.run_code'):
            # Exact approval may authorize SDK execution, but never process completion.
            if type(args.get('code')) is not str:raise ScopeRefused('SDK_CODE_ARGUMENTS_REQUIRED')
            risk=True
        elif name=='delegate_subagent':
            # ADR-0048 / WP-22: the delegation action mints a child agent and consumes a
            # budget slice, but it touches NO file and starts NO process of its own. An empty
            # resource list here is the truth about this action, not a permission: the tool
            # still passes authorize_action, task identity, owner, budget and the permission
            # profile like any other, and every tool the CHILD then calls is authorized on its
            # own merits against its own resources. The brief is checked upstream (a brief may
            # never name a profile, capability or budget), so nothing is re-checked here.
            # Deliberately no risk flag: this branch grants nothing to the child.
            if type(args.get('brief')) is not dict or type(args['brief'].get('objective')) is not str or not args['brief']['objective'].strip():
                raise ScopeRefused('DELEGATION_BRIEF_REQUIRED')
            if descriptor['effect_class']!='PURE_READ':raise ScopeRefused('DELEGATION_REQUIRES_READ_CLASS')
        elif name=='skill':
            # G13/D4a: the model names ONE entry from the catalogue index. Resolution mirrors
            # the Runtime SkillAdapter exactly:
            #   1. the Host's approved package map (HostConfig.package_skills) is consulted
            #      FIRST; a binding admits the digest-pinned package body under the declared
            #      absolute root, refuses when the body no longer hashes to the declared digest
            #      (SKILL_PACKAGE_DIGEST_MISMATCH), refuses a malformed/escaping source
            #      (SKILL_PACKAGE_REFUSED), and refuses a same-name workspace copy
            #      (SKILL_PACKAGE_WORKSPACE_SHADOWED). That shadow probe is existence-only and
            #      scope-blind because the adapter's is; an undeterminable probe refuses
            #      SKILL_WORKSPACE_STATE_UNAVAILABLE;
            #   2. otherwise the workspace roots resolve in the shared deterministic order
            #      (SKILL.md first, then <name>.md, first EXISTING candidate wins). A workspace
            #      candidate the task scope does not admit refuses the whole action: Core never
            #      admits bytes outside its scope, and a Core refusal means the adapter never
            #      runs, so no unadmitted bytes can be consumed.
            # The read settlement does not cross-check consumed bytes against the admitted fact,
            # so admission MUST name exactly the bytes the adapter will read -- the package
            # branch mirrors the adapter's package-first rule and digest join for that reason.
            # The name is a NAME, not a path: charset validation runs before any join, so
            # traversal, separators, absolute paths and control bytes refuse on the name rule.
            # A hit is one read fact: no risk, no process plan, no new authority.
            if descriptor['effect_class']!='PURE_READ':raise ScopeRefused('SKILL_DESCRIPTOR_REQUIRED')
            if set(args)!={'name'}:raise ScopeRefused('SKILL_ARGUMENTS_UNSUPPORTED')
            raw=args['name']
            if type(raw) is not str or not raw.strip():raise ScopeRefused('SKILL_NAME_REQUIRED')
            cleaned=raw.strip()
            if len(cleaned.encode('utf-8'))>128 or re.fullmatch(r'[A-Za-z0-9._-]+',cleaned) is None or '..' in cleaned:raise ScopeRefused('SKILL_NAME_REFUSED')
            # D4a — an approved PACKAGE skill: Core binds the package identity, the declared
            # resource path and the body digest to this read (mirroring `plugin_hook`'s absolute
            # package-root containment). A workspace skill of the same name that the task scope
            # also admits is a same-name CONFLICT and refuses fail-closed, so the adapter can never
            # consume one body while Core admitted another.
            package_binding=self.package_skills.get(cleaned)
            if package_binding is not None:
                target,label,fact=self._package_skill(cleaned,package_binding)
                paths.append((target,label,'read'));validated_facts=[fact]
            else:
                for skill_root in ('.agents/skills','.claude/skills','skills'):
                    for skill_leaf in ('SKILL.md',cleaned+'.md'):
                        target,relative=self.path(f'{skill_root}/{cleaned}/{skill_leaf}')
                        if target.is_file():
                            paths.append((target,relative,'read'));break
                    else:continue
                    break
                else:raise ScopeRefused('SKILL_NAME_UNAVAILABLE')
        elif name=='propose_scope':
            # G02.1: the model's scope PROPOSAL on a discovery run. It touches NO file and
            # starts NO process: the declared files are intent for a LATER confirmed write
            # run, not reads this call performs, so admission records zero path facts, no
            # risk and no plan. Core validates only the universal shapes (absolute, '..',
            # bare-dot/glob, counts, types); workspace-dependent rules (existence, the
            # protected set) stay with the Runtime adapter, which reports them as typed
            # FAILED results -- the direction of the asymmetry is deliberate: Core can never
            # block a proposal the adapter would have sealed, and nothing here grants any
            # write, because the confirmed draft still goes through a NEW Core admission.
            if descriptor['effect_class']!='PURE_READ':raise ScopeRefused('PROPOSAL_DESCRIPTOR_REQUIRED')
            if set(args)-{'files','checks','summary'}:raise ScopeRefused('PROPOSAL_ARGUMENTS_UNSUPPORTED')
            files=args.get('files',[])
            if type(files) is not list or len(files)>12:raise ScopeRefused('PROPOSAL_FILE_LIST_REFUSED')
            for raw in files:
                if type(raw) is not str or not raw.strip() or raw!=raw.strip():raise ScopeRefused('PROPOSAL_FILE_REFUSED')
                normalized=raw.replace('\\','/').lower()
                if normalized.startswith('/') or os.path.splitdrive(raw)[0]:raise ScopeRefused('PROPOSAL_FILE_REFUSED')
                if '..' in normalized.split('/') or normalized in {'.','*','**','./'}:raise ScopeRefused('PROPOSAL_FILE_REFUSED')
            checks=args.get('checks',[])
            if type(checks) is not list or len(checks)>4:raise ScopeRefused('PROPOSAL_CHECKS_REFUSED')
            summary=args.get('summary','')
            if type(summary) is not str or len(summary.encode('utf-8'))>2048:raise ScopeRefused('PROPOSAL_SUMMARY_REFUSED')
        else:
            host=descriptor.get('host_descriptor') or {};contract=host.get('process_contract')
            if type(contract) is not dict or contract.get('version')!=1 or contract.get('kind')!='plugin_hook':raise ScopeRefused('TOOL_RESOURCE_CONTRACT_REQUIRED')
            if descriptor['effect_class']!='NON_IDEMPOTENT_COMMAND':raise ScopeRefused('EXTERNAL_PROCESS_REQUIRES_COMMAND_CLASS')
            if set(args)!={'extension_id','resource_id','point'} or args['extension_id']!=contract.get('extension_id') or args['resource_id']!=contract.get('resource_id') or args['point'] not in contract.get('points',[]):raise ScopeRefused('HOOK_RESOURCE_BINDING_MISMATCH')
            package=Path(contract.get('package_root',''));script=Path(contract.get('script_path',''))
            if not package.is_absolute() or script.is_absolute() or '..' in script.parts or self._secret(str(script)):raise ScopeRefused('HOOK_PACKAGE_REFUSED')
            self._links(package);target=package/script;self._links(target);target=target.resolve()
            if not target.is_relative_to(package.resolve()) or not target.is_file():raise ScopeRefused('HOOK_SCRIPT_REFUSED')
            executable=Path(contract.get('python_executable',''));self._links(executable)
            if not executable.is_absolute() or not executable.is_file():raise ScopeRefused('HOOK_EXECUTABLE_REQUIRED')
            paths=[(target,str(target),'execute')];risk=True
            plan=dict(kind='plugin_hook',execution_argv=[str(executable.resolve()),str(target),'--hook',args['extension_id'],'--point',args['point'],'--resource',args['resource_id']],execution_cwd=str(package.resolve()))
            if contract.get('profile') == 'advisory_v1':
                if (self.autonomy is None or self.autonomy['mode'] == 'plan'
                        or not set(contract['points']) <= {'session', 'post_tool'}
                        or package.resolve().is_relative_to(self.root) or self.root.is_relative_to(package.resolve())):
                    raise ScopeRefused('ADVISORY_HOOK_SCOPE_REFUSED')
                fact = self._file_fact(*paths[0])
                if fact.get('sha256') != contract.get('script_sha256'):
                    raise ScopeRefused('ADVISORY_HOOK_SCRIPT_CHANGED')
                validated_facts = [fact]
                plan['execution_argv'][1:1] = ['-I', '-B']
                plan['execution_argv'].append('--advisory')
                plan['profile'] = 'advisory_v1'
                risk = False
            if getattr(self,'phase_version',None)==1:
                from .native_obligations import TrustedProfiles,Refused
                profile_name=getattr(self,'hook_environment_profiles',{}).get(action)
                if profile_name is None:raise ScopeRefused('PHASE_POLICY_INVALID')
                try:recipe=TrustedProfiles(self.check_profiles).resolve(profile_name)
                except Refused as exc:raise ScopeRefused('PHASE_POLICY_INVALID') from exc
                if os.path.normcase(recipe['executables'].get('python',''))!=os.path.normcase(str(executable.resolve())):raise ScopeRefused('PHASE_POLICY_INVALID')
                plan['environment_recipe']=recipe
        if len(paths)>64:raise ScopeRefused('RESOURCE_RECORD_LIMIT')
        facts=validated_facts if validated_facts is not None else [self._file_fact(*path) for path in paths]
        if sum(f.get('size_bytes',0) for f in facts)>8*1024*1024:raise ScopeRefused('RESOURCE_SNAPSHOT_LIMIT')
        result=dict(resources=facts,requires_exact_approval=risk,process_plan=plan)
        if self.autonomy is not None and any(f['mode']=='write' for f in facts):
            names=[f['path'] for f in facts]
            if len(names)!=len(set(names)):raise ScopeRefused('AUTONOMY_WRITE_TARGET_AMBIGUOUS')
            result['expected_absent']=sorted(absent)
        return result

    def record(self,store,run,holder,epoch,action,descriptor,admission):
        with store._tx() as db:
            _,task=store._run(db,run,holder,epoch)
            db.execute('CREATE TABLE IF NOT EXISTS resource_intents(invocation_id TEXT PRIMARY KEY,run_id TEXT,reservation_id TEXT,payload TEXT)')
            payload=dict(action=action,descriptor=descriptor,admission=admission,source_qualification=self.source_qualification,task_id=task['task_id'],workspace_id=task['workspace_id'],authority_revision=task['revision'],engine_generation=task['generation'],holder=holder,owner_epoch=epoch)
            prior=db.execute('SELECT * FROM resource_intents WHERE invocation_id=?',(action['invocation_id'],)).fetchone()
            if prior and prior['payload']!=_json(payload):raise ScopeRefused('RESOURCE_BINDING_CHANGED')
            if not prior:db.execute('INSERT INTO resource_intents VALUES(?,?,?,?)',(action['invocation_id'],run,action['reservation_id'],_json(payload)))
        return dict(descriptor,resource_admission=admission)
