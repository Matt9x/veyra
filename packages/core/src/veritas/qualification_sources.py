"""Finite owned Python closure for Core and Native Runtime/bootstrap.

External libraries, installed wrappers and GUI/program assets require separate proof.
"""
import ast
import hashlib
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from .durable_authority import AuthorityRefused

SOURCE_MANIFEST_VERSION=2
MAX_PACKAGE_FILES=192
MAX_SOURCE_BYTES=1<<20
MAX_PACKAGE_BYTES=16<<20
MAX_AST_NODES=100000
MAX_IMPORTS=8192
CORE_REQUIRED_SOURCES=tuple("""
__init__.py admission.py advisory.py agents_md.py application.py authority.py brand.py
campaign_flags.py cli.py command_identity.py command_parser.py compaction.py completion_finality.py context.py context_compiler.py
contracts.py crash_inject.py credentials.py daily_cli.py dailydriver.py declared_execution.py declared_verification.py
denial_breaker.py desktop/__init__.py desktop/projections_v2.py desktop/timeline.py doom_loop.py
durable_authority.py environment.py events.py evidence_resolution.py evidence_validity.py exact_approval.py
experience.py experience_pipeline.py extensions.py failover.py gateway.py glossary.py host_restrictions.py incidents.py inbox.py
jobs.py lease.py longtask.py mcp_client.py mcp_registry.py memory.py memory_graph_adapter.py native_acceptance.py
native_entrypoints.py native_git.py native_isolation.py native_jobs.py native_mcp.py native_mcp_protocol.py
native_obligations.py native_process.py native_repair_diagnostics.py native_repair_feedback.py native_repair_policy.py
net.py obligations.py oracle.py otel_adapter.py owner_migration.py packaged_resources.py
parallel_dispatch.py parallel_gate.py permission_profile.py persistence.py plugins.py prerequisites.py process_tree.py publication_hygiene.py
protocol.py provider.py provider_registry.py provider_v2.py qualification_sources.py questions.py
recovery.py reminders.py replay_capsule.py repomap.py resource_admission.py restricted_eval.py result_match.py result_match_binding.py retrieval_policy_adapter.py
retry_policy.py run_code_sdk.py runner.py runsegment.py sandbox_probe.py scope_feedback.py
session_intel.py session_tree.py settlement.py settlement_seam.py skills_fs.py skills_index.py spec_lint.py stale_preparations.py
state.py store.py subagent.py subprocess_cancellable.py subprocess_util.py termination.py timing.py token_meter.py tool_catalog.py
tool_details.py tools.py transcript_rebuild.py verification_debt.py verifier.py workspace.py yolo_freeze.py zr_abi.py zr_abi_v05.py
""".split())

RUNTIME_REQUIRED_SOURCES=tuple("""
__init__.py abi/__init__.py abi/authority.py abi/envelope.py abi/hypercalls.py abi/schema_pin.py
desktop/__init__.py desktop/activity.py desktop/api.py desktop/backend.py desktop/contracts.py desktop/credential_store.py
desktop/facade.py desktop/local_channel.py desktop/native_config.py desktop/native_settings.py desktop/provider_service.py
desktop/service.py desktop/skill_catalogue.py desktop/status.py desktop/task_drafts.py
desktop/user_provider_store.py desktop/workspace_identity.py
runtime/__init__.py runtime/action.py runtime/adapter.py runtime/apoptosis.py
runtime/approval_store.py runtime/approving_authorizer.py runtime/artifact_readback.py runtime/artifacts.py runtime/authorizer.py
runtime/broker.py runtime/budgeted_hooks.py runtime/budgeted_model.py runtime/cache_marker.py runtime/cancellable_transport.py
runtime/cli.py runtime/cli_recovery.py runtime/compaction.py runtime/context.py runtime/conversation_checkpoint.py runtime/core_client.py runtime/delegation.py runtime/diagnostics.py
runtime/diff_overlay.py runtime/draft_proposals.py runtime/durability.py runtime/edit_journal.py runtime/effect_class.py runtime/entrypoints.py runtime/escrow.py
runtime/extension_adapter.py runtime/extension_hook.py runtime/extension_http.py runtime/extension_packages.py
runtime/extension_processes.py runtime/extension_server.py runtime/extension_tool_bridge.py runtime/extension_wiring.py runtime/extensions.py
runtime/frontier.py runtime/inbox.py runtime/inbox_sink.py runtime/instructions.py runtime/jobs.py runtime/log.py runtime/loop.py runtime/mechanism_registry.py runtime/model_turns.py
runtime/model_window.py runtime/native_child.py runtime/native_cli.py runtime/native_commands.py runtime/native_edit_journal.py runtime/native_git.py runtime/native_jobs.py
runtime/native_lifecycle.py runtime/native_mcp.py runtime/native_model.py runtime/native_paths.py runtime/native_process.py runtime/native_repair.py runtime/native_settings_cli.py runtime/native_terminal.py
runtime/native_verification.py runtime/native_workbench.py runtime/openai_compatible.py runtime/optimization_profile.py runtime/parallel_scope.py runtime/peer_frame_capture.py runtime/process_isolation.py
runtime/protocols.py runtime/provenance.py runtime/provider_transport.py runtime/providers.py runtime/qualification.py runtime/raw_artifacts.py
runtime/real_core_client.py runtime/real_core_client_v05.py runtime/recovery.py runtime/ref_projection.py runtime/repair_diagnostics.py runtime/repair_feedback_consumer.py
runtime/rollback_service.py runtime/scheduler.py runtime/scope_feedback.py runtime/sdk.py runtime/sdk_runner.py runtime/semantic_summary.py
runtime/service.py runtime/session.py runtime/settlement.py runtime/skill_discovery.py runtime/skill_routing.py runtime/task_plan.py runtime/tool_adapters.py
runtime/tool_args.py runtime/tool_catalog.py runtime/tool_contracts.py runtime/tool_net.py runtime/tool_wiring.py runtime/tools.py
runtime/workspace_tool_family.py runtime/write_targets.py
""".split())

CORE_ENTRYPOINT_TARGETS={"veritas":"veritas.cli:main","veritas-daily":"veritas.daily_cli:main"}
RUNTIME_ENTRYPOINT_TARGETS={}

# Only the one reviewed Core literal call is allowed. This is not an external
# import escape hatch, and Runtime has no reviewed dynamic imports.
_EXTERNAL_DYNAMIC_IMPORTS={'veritas':frozenset({'threading'}),'zonghe_runtime':frozenset()}
_IMPORT_CACHE={}

def _literal_all(value):
    if isinstance(value,(ast.List,ast.Tuple)) and len(value.elts)<=MAX_IMPORTS:
        if all(isinstance(item,ast.Constant) and type(item.value) is str and item.value.isidentifier() for item in value.elts):
            return tuple(item.value for item in value.elts)
    return False


def _binding_effects(node):
    """Possible module-scope writes; function/class bodies execute separately."""
    yield node
    if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):return
    for child in ast.iter_child_nodes(node):yield from _binding_effects(child)


def _static_exports(tree):
    exports=set();all_names=None
    for node in tree.body:
        bound=[];value=None
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):bound=[node.name]
        elif isinstance(node,(ast.Import,ast.ImportFrom)):
            bound=[alias.asname or (alias.name.split('.')[0] if isinstance(node,ast.Import) else alias.name)
                   for alias in node.names if alias.name!='*']
            if any(alias.name=='*' for alias in node.names):all_names=False
        elif isinstance(node,ast.Assign):
            bound=[target.id for target in node.targets if isinstance(target,ast.Name)];value=node.value
        elif isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.value is not None:
            bound=[node.target.id];value=node.value
        exports.update(bound)
        if '__all__' in bound:all_names=_literal_all(value)
        if isinstance(node,ast.Delete):
            removed={target.id for target in ast.walk(node) if isinstance(target,ast.Name) and isinstance(target.ctx,ast.Del)}
            exports.difference_update(removed)
            if '__all__' in removed:all_names=None
        elif not isinstance(node,(ast.Assign,ast.AnnAssign,ast.Import,ast.ImportFrom,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            # Conditional writes/deletes cannot establish a definite package
            # attribute. In particular an annotation alone never binds one.
            changed={item.id for item in _binding_effects(node) if isinstance(item,ast.Name) and isinstance(item.ctx,(ast.Store,ast.Del))}
            removed={item.id for item in _binding_effects(node) if isinstance(item,ast.Name) and isinstance(item.ctx,ast.Del)}
            exports.difference_update(removed)
            if '__all__' in changed:all_names=False
        # A module-scope __all__ value escape can mutate the sequence through
        # an alias; direct append/extend/subscript mutation is also unproven.
        if any(isinstance(item,ast.Name) and item.id=='__all__' and isinstance(item.ctx,ast.Load)
               or isinstance(item,ast.Attribute) and isinstance(item.value,ast.Name) and item.value.id=='__all__'
               or isinstance(item,ast.Subscript) and isinstance(item.value,ast.Name) and item.value.id=='__all__'
               for item in _binding_effects(node)):
            all_names=False
    # A package initializer may immediately call a helper whose body aliases
    # __all__. Do not certify a literal star contract by skipping that body.
    # This only removes star proof; normal bindings and benign helpers remain.
    if any(isinstance(item,ast.Name) and item.id=='__all__' and isinstance(item.ctx,ast.Load)
           for item in ast.walk(tree)):
        all_names=False
    if all_names is None and '__getattr__' in exports:all_names=False
    return frozenset(exports),all_names


def _imports(namespace,relative,data):
    key=(namespace,relative,hashlib.sha256(data).digest())
    if key in _IMPORT_CACHE:return _IMPORT_CACHE[key]
    try:tree=ast.parse(data.decode('utf-8-sig'))
    except (SyntaxError,UnicodeError,RecursionError) as exc:raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc
    package=[namespace,*Path(relative).parts[:-1]];names=[]
    nodes=list(ast.walk(tree))
    if len(nodes)>MAX_AST_NODES:raise AuthorityRefused('ENTRY_DEPENDENCY_LIMIT')
    loaders={'__import__','import_module','spec_from_file_location','exec_module','load_module'}
    loader_names=set(loaders);loader_modules=set()
    for node in nodes:
        if isinstance(node,ast.Import):
            loader_modules.update(alias.asname or alias.name.split('.')[0] for alias in node.names
                                  if alias.name in ('builtins','importlib','importlib.util','importlib.machinery'))
        if isinstance(node,ast.ImportFrom) and node.module in ('builtins','importlib','importlib.util','importlib.machinery'):
            loader_names.update(alias.asname or alias.name for alias in node.names if alias.name in loaders)
            if node.module=='importlib':loader_modules.update(alias.asname or alias.name for alias in node.names if alias.name in ('util','machinery'))
    parents={child:node for node in nodes for child in ast.iter_child_nodes(node)}
    for node in nodes:
        loader=(isinstance(node,ast.Name) and isinstance(node.ctx,ast.Load) and node.id in loader_names
                or isinstance(node,ast.Attribute) and isinstance(node.ctx,ast.Load) and node.attr in loaders)
        parent=parents.get(node)
        if loader and not (isinstance(parent,ast.Call) and parent.func is node):
            # A loader assigned, returned or stored in a container has escaped
            # the finite call check. Do not guess what a later alias invokes.
            raise AuthorityRefused('ENTRY_DYNAMIC_DEPENDENCY_UNQUALIFIED')
        module=(isinstance(node,ast.Name) and isinstance(node.ctx,ast.Load) and node.id in loader_modules
                or isinstance(node,ast.Attribute) and node.attr in ('util','machinery')
                and isinstance(node.value,ast.Name) and node.value.id in loader_modules)
        if module and not (isinstance(parent,ast.Attribute) and parent.value is node):
            # getattr/vars/container/assignment escape of a loader module is
            # likewise unproven. Direct reviewed non-loader attributes remain.
            raise AuthorityRefused('ENTRY_DYNAMIC_DEPENDENCY_UNQUALIFIED')
    for node in nodes:
        if isinstance(node,ast.Import):names.extend(('module',alias.name,()) for alias in node.names)
        elif isinstance(node,ast.ImportFrom):
            if node.level>len(package):raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED')
            prefix=package[:len(package)-node.level+1] if node.level else []
            base='.'.join(prefix+([node.module] if node.module else []))
            names.append(('from',base,tuple(alias.name for alias in node.names)))
        elif isinstance(node,ast.Call) and (isinstance(node.func,ast.Name) and node.func.id in loader_names or isinstance(node.func,ast.Attribute) and node.func.attr in loaders):
            allowed=(isinstance(node.func,ast.Name) and node.func.id=='__import__'
                     and len(node.args)==1 and not node.keywords
                     and isinstance(node.args[0],ast.Constant)
                     and node.args[0].value in _EXTERNAL_DYNAMIC_IMPORTS[namespace])
            if not allowed:raise AuthorityRefused('ENTRY_DYNAMIC_DEPENDENCY_UNQUALIFIED')
    exports,all_names=_static_exports(tree)
    if len(names)>MAX_IMPORTS:raise AuthorityRefused('ENTRY_DEPENDENCY_LIMIT')
    if len(_IMPORT_CACHE)>=2*MAX_PACKAGE_FILES:_IMPORT_CACHE.clear()
    _IMPORT_CACHE[key]=(tuple(names),exports,all_names)
    return _IMPORT_CACHE[key]


def source_module_manifest(namespace,required):
    """A finite map, including every real package parent; no filesystem symbols."""
    if len(set(required))!=len(required) or len(required)>MAX_PACKAGE_FILES:
        raise AuthorityRefused('ENTRY_DEPENDENCY_LIMIT')
    modules={}
    for relative in required:
        path=Path(relative);parts=list(path.parts)
        if path.is_absolute() or not parts or any(part in ('.','..') for part in parts) or path.suffix!='.py':
            raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED')
        is_package=parts[-1]=='__init__.py'
        if is_package:parts=parts[:-1]
        else:parts[-1]=parts[-1][:-3]
        if any(not part.isidentifier() for part in parts):raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED')
        name='.'.join([namespace,*parts])
        if name in modules:raise AuthorityRefused('ENTRY_SOURCE_SHADOWED')
        modules[name]=(relative,is_package)
    for name in modules:
        parts=name.split('.')
        for size in range(1,len(parts)):
            parent=modules.get('.'.join(parts[:size]))
            if parent is None or not parent[1]:raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED')
    if namespace not in modules or not modules[namespace][1]:raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED')
    return modules


@lru_cache(maxsize=8)
def _static_module_manifest(namespace, required):
    return source_module_manifest(namespace, required)


_SOURCE_READERS = ThreadPoolExecutor(max_workers=6, thread_name_prefix="veritas-source")

if os.name == "nt":
    import ctypes
    import msvcrt

    _final_source_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    _final_source_path.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32)
    _final_source_path.restype = ctypes.c_uint32


def _safe_source_path(path,root):
    for ancestor in (path,*path.parents):
        state = ancestor.lstat()
        if stat.S_ISLNK(state.st_mode) or getattr(state, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE')
        if ancestor==root:break


def _source_open_path(source, path, root):
    if os.name == "nt":
        # Measure the canonical path of the same handle used for the bytes. Windows
        # Path.resolve otherwise opens the same module again separately.
        handle = msvcrt.get_osfhandle(source.fileno())
        buffer = ctypes.create_unicode_buffer(512)
        size = _final_source_path(handle, buffer, len(buffer), 0)
        if len(buffer) <= size <= 32768:
            buffer = ctypes.create_unicode_buffer(size + 1)
            size = _final_source_path(handle, buffer, len(buffer), 0)
        if not 0 < size < len(buffer):
            raise AuthorityRefused("ENTRY_SOURCE_UNREADABLE")
        final = buffer.value
        slash = chr(92)
        extended = slash * 2 + "?" + slash
        if not str(path).startswith(extended):
            if final.startswith(extended + "UNC" + slash):
                final = slash * 2 + final[len(extended) + 4:]
            elif final.startswith(extended):
                final = final[len(extended):]
        resolved = Path(final)
    else:
        resolved = path.resolve(strict=True)
    if resolved != path or not resolved.is_relative_to(root):
        raise AuthorityRefused("ENTRY_SOURCE_UNREADABLE")
    return resolved


def _source_file_stamp(state):
    if not stat.S_ISREG(state.st_mode):
        raise AuthorityRefused("ENTRY_SOURCE_UNREADABLE")
    return state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns


def _owned_source_bytes(package_root,namespace,required,*,resolved_paths=None):
    """Read declared bodies once; unlisted package shadows are never read."""
    raw_root=Path(package_root)
    if raw_root.is_symlink() or (hasattr(raw_root,'is_junction') and raw_root.is_junction()):
        raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE')
    try:root=raw_root.resolve(strict=True)
    except OSError as exc:raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc
    modules=_static_module_manifest(namespace,tuple(required));bodies={};total=0

    def read_one(relative):
        path=root/relative
        try:_safe_source_path(path,root)
        except OSError as exc:raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc
        if path.name!='__init__.py':
            # Exactly one live existence probe per declared ordinary module.
            # Never cached: adding a package can change Python's module choice
            # even when every declared .py byte and cached AST stays identical.
            if (path.with_suffix('')/'__init__.py').is_file():
                raise AuthorityRefused('ENTRY_SOURCE_SHADOWED')
        try:
            before = _source_file_stamp(path.stat(follow_symlinks=False))
            with path.open("rb") as source:
                if _source_file_stamp(os.fstat(source.fileno())) != before:
                    raise AuthorityRefused("ENTRY_SOURCE_UNREADABLE")
                resolved = _source_open_path(source, path, root)
                data = source.read(MAX_SOURCE_BYTES + 1)
                if (_source_file_stamp(os.fstat(source.fileno())) != before
                        or _source_file_stamp(path.stat(follow_symlinks=False)) != before):
                    raise AuthorityRefused("ENTRY_SOURCE_UNREADABLE")
        except OSError as exc:raise AuthorityRefused('ENTRY_SOURCE_UNREADABLE') from exc
        return relative, resolved, data

    # Keep measured reads live. A small batch can overlap independent Windows file
    # opens, while aggregation and dependency validation remain on the Core owner.
    for offset in range(0, len(required), 12):
        batch = required[offset:offset + 12]
        reads = _SOURCE_READERS.map(read_one, batch) if os.name == 'nt' else map(read_one, batch)
        for relative, resolved, data in reads:
            total += len(data)
            if len(data) > MAX_SOURCE_BYTES or total > MAX_PACKAGE_BYTES:
                raise AuthorityRefused('ENTRY_DEPENDENCY_LIMIT')
            bodies[relative] = data
            if resolved_paths is not None:
                resolved_paths[relative] = resolved
    analysis={relative:_imports(namespace,relative,data) for relative,data in bodies.items()}
    other='zonghe_runtime' if namespace=='veritas' else 'veritas'
    other_required=RUNTIME_REQUIRED_SOURCES if other=='zonghe_runtime' else CORE_REQUIRED_SOURCES
    other_modules=_static_module_manifest(other,tuple(other_required))
    for _relative,(references,_,_) in analysis.items():
        for kind,name,members in references:
            if name==namespace or name.startswith(namespace+'.'):target_modules=modules
            elif name==other or name.startswith(other+'.'):target_modules=other_modules
            else:continue
            if name not in target_modules:raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED','Owned module is outside the audited source list')
            base,is_package=target_modules[name]
            if kind=='from' and '*' in members:
                if target_modules is not modules:raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED','Cross-owned star has no measured static export proof here')
                all_names=analysis[base][2]
                if all_names is False:raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED','Owned star requires finite static exports')
                members=all_names if all_names is not None else tuple(member for member in analysis[base][1] if not member.startswith('_'))
                if not is_package and any(member not in analysis[base][1] for member in members):
                    raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED','Owned module star has an unbound export')
            if kind=='from' and is_package:
                for member in members:
                    exported=(target_modules is modules and member in analysis[base][1])
                    if name+'.'+member not in target_modules and not exported:
                        raise AuthorityRefused('ENTRY_DEPENDENCY_UNQUALIFIED','Owned package member has no audited static binding')
    return bodies


def core_source_bytes(package_root,*,resolved_paths=None):
    return _owned_source_bytes(package_root,'veritas',CORE_REQUIRED_SOURCES,resolved_paths=resolved_paths)


def runtime_source_bytes(package_root,*,resolved_paths=None):
    return _owned_source_bytes(package_root,'zonghe_runtime',RUNTIME_REQUIRED_SOURCES,resolved_paths=resolved_paths)
