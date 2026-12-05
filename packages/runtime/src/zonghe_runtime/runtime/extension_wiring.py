"""UPG5 -- the production wiring: extension tools join the session's tool family.

Plan section 9 UPG5 and the exit condition:

    "用户显式启用后，能力必须出现在真实模型/Dispatcher/Hook 路径；禁用立即阻止新派发并处理在途动作。"

**The gap this closes.** The adapter and the bridge are both complete and tested, and both are
absent from the production construction: `workspace_adapters()` builds the Broker's adapter table
and has never heard of extensions, and `RuntimeSession.close()` has never owned an extension
process. A chain that is reachable in tests and dead in the product is the specific failure this
plan spends section 10.2 refusing to accept, so this module is the join.

**The manifest stays the only author.** `registry_for_adapters` refuses an adapter whose id the
manifest does not declare, which is the door that kept an unclassified tool out. This module
does not widen it: an extension adapter is added only for a tool the BRIDGE already registered,
so the descriptor, the security fields and the effect class all still come from one place. The
adapter contributes behaviour, never classification.

**The session owns the processes, the way it owns jobs.** UPG3 established that a job outlives
the run that started it and therefore the session must end it; an MCP server is the same shape
and the same reasoning, so the ownership discipline is mirrored rather than reinvented. A
disposal path that raises is a bug: disposal must never raise, because the alternative is an
orphaned child process held alive by an exception in a destructor.

**A disabled extension leaves nothing running.** `release_extension_adapters` closes every
server this wiring started, so the exit condition's "disable immediately blocks new dispatch and
deals with in-flight actions" is true of the process layer too, not just the registry layer.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .extension_adapter import ExtensionToolAdapter, extension_adapters
from .extension_processes import SERVER


@dataclass
class ExtensionToolFamily:
    """The extension half of a session's tool family: adapters, and their ownership.

    Built by `attach()`, which is the production entry. It holds the adapters this wiring
    contributed and nothing else, so `release()` closes exactly the servers it started --
    never a builtin adapter, and never one another composition started.
    """

    workspace_root: Path
    registry: Any = None
    bridge: Any = None
    adapters: dict = field(default_factory=dict)
    attached: bool = False
    refusal: str = ""
    #: How an HTTP-declared extension gets its transport. Injected, exactly as Core injects it:
    #: it keeps every branch testable without a network. `None` means no HTTP session can be
    #: opened, and an HTTP-declared extension then refuses -- which is the config-gated outcome
    #: section 6.3 requires.
    http_transport_for: Any = None
    #: Test-profile-only escape hatch, supplied by trusted host construction. Defaults off.
    allow_loopback_http: bool = False
    #: Bounded in-memory hook receipts for diagnostics. Payloads and user/tool arguments never
    #: enter this list; it records only the lifecycle point and normalized decisions.
    hook_diagnostics: list = field(default_factory=list)
    packages: tuple = ()
    refused_packages: list = field(default_factory=list)
    resource_paths: dict = field(default_factory=dict)
    trusted_host_config: bool = False
    internal_hook_adapters: dict = field(default_factory=dict)
    internal_hook_bindings: dict = field(default_factory=dict)
    native_mcp_contracts: tuple = ()
    internal_mcp_adapters: dict = field(default_factory=dict)
    native_mcp_producers: dict = field(default_factory=dict)
    native_required: bool = False
    hooks_only: bool = False
    mcp_environment_recipes: dict = field(default_factory=dict,repr=False)
    mcp_credential_recipes: dict = field(default_factory=dict,repr=False)
    native_mcp_status: dict = field(default_factory=dict)
    progressive_catalog: object | None = None
    native_mcp_restarts: dict = field(default_factory=dict)
    extension_isolation: tuple | None = field(default=None, repr=False)
    advisory_hooks: bool = False
    last_advisory_status: str = "UNKNOWN"

    def attach(self, *, registry, bridge) -> tuple[bool, str]:
        """Bind the enabled extensions into the manifest and the adapter table.

        The ORDER is the security property. The bridge registers first, so a tool that is not
        in the manifest never reaches the adapter table; then the adapters are derived only
        from what the bridge actually contributed. Building the adapters first would let an
        adapter exist for a tool the manifest never classified.
        """
        self.registry = registry
        self.bridge = bridge
        ok, refusal = bridge.bind()
        if not ok:
            # A refused bind is reported rather than silently producing zero adapters: 'the
            # extension was rejected' and 'the extension contributed nothing' are different
            # repairs, and the exit condition requires the first to be visible.
            self.refusal = refusal
            return False, refusal
        self.adapters = extension_adapters(
            bridge.contributed,
            workspace_root=self.workspace_root,
            # The manifest's own declaration, carried to the adapter rather than assumed. An
            # absent transport is stdio, which is the extension's own default, so the adapter
            # stops having to guess it for every extension.
            transports=self._declared_transports(),
            endpoints=self._declared_endpoints(),
            http_transport_for=self.http_transport_for,
            allow_loopback_http=self.allow_loopback_http,
            commands=self._declared_commands(),
            working_directories=self._declared_working_directories(),
        )
        if self.native_mcp_contracts:
            from .native_mcp import NativeMcpAdapter
            for contract in self.native_mcp_contracts:
                enabled=lambda c=contract:bool(self.registry.get(c.extension_id) and self.registry.get(c.extension_id).enabled)
                if bridge.allowed_actions is not None and not enabled():
                    continue
                for reviewed in contract.reviewed_tools:
                    if reviewed.action not in bridge.contributed.get(contract.extension_id,()):
                        self.refusal='MCP_TOOL_NOT_CONTRIBUTED';return False,self.refusal
                    self.adapters[reviewed.action]=NativeMcpAdapter(contract,tool_id=reviewed.action,enabled=enabled)
                self.internal_mcp_adapters[contract.startup_action]=NativeMcpAdapter(contract,tool_id=contract.startup_action,enabled=enabled)
        self.attached = True
        self.refusal = ""
        return True, ""

    @classmethod
    def from_host_config(
        cls, workspace_root: Path, *, extension_packages, enabled_extensions,
        tool_descriptors: Mapping[str, Any], tool_effects: Mapping[str, str],
        test_profile: bool = False, http_transport_for: Any = None,
        native_mcp_contracts=(), native_required: bool = False, mcp_environment_recipes=None, hooks_only: bool = False,
        allowed_actions=None, mcp_credential_recipes=None, advisory_isolation=None,
    ):
        """Build an explicitly configured family from operator-trusted host declarations.

        Package source is read as data and hashed; it is never imported in the authority process.
        Every model/dispatcher descriptor comes from the host's separately approved maps.
        """
        from .extension_packages import (
            ExtensionPackageRefused, PackageRefusal, load_extension_packages,
            parse_host_tool_descriptors, extension_hook_tool_id,
        )
        from .extensions import ExtensionKind, ExtensionRegistry, Transport
        from .budgeted_hooks import ADVISORY_POINTS, AdvisoryHookProcessAdapter, BudgetedHookProcessAdapter, HookResourceBinding
        from .extension_tool_bridge import ExtensionToolBridge
        from .tool_catalog import build_catalog

        if type(hooks_only) is not bool:raise ValueError('hooks_only requires trusted construction')
        if type(test_profile) is not bool:
            raise ValueError("test_profile must be a trusted boolean")
        if type(enabled_extensions) not in (list, tuple) or any(type(item) is not str for item in enabled_extensions):
            raise ValueError("enabled_extensions must be an explicit text list")
        if len(set(enabled_extensions)) != len(enabled_extensions):
            raise ValueError("enabled_extensions contains duplicates")
        if not extension_packages:
            return None
        loaded, refused = load_extension_packages(extension_packages)
        refused_rows = list(refused)
        by_id = {}
        for package in loaded:
            extension_id = package.manifest.extension_id
            workspace = Path(workspace_root).resolve()
            if (advisory_isolation is not None
                    and (workspace.is_relative_to(package.package_root) or package.package_root.is_relative_to(workspace))):
                refused_rows.append(PackageRefusal("", "EXTENSION_WORKSPACE_OVERLAP", "reviewed package overlaps workspace"))
                continue
            if extension_id in by_id:
                refused_rows.append(PackageRefusal(str(package.package_root), "DUPLICATE_EXTENSION_ID", "extension id is already loaded"))
                continue
            kinds = [resource.kind for resource in package.manifest.resources]
            if package.manifest.kind is ExtensionKind.HOOK and kinds.count("hook_script") != 1:
                refused_rows.append(PackageRefusal(str(package.package_root), "HOOK_RESOURCE_MISSING", "hook package requires exactly one hook_script resource"))
                continue
            if package.manifest.kind is ExtensionKind.SKILL and kinds.count("skill_markdown") != 1:
                refused_rows.append(PackageRefusal(str(package.package_root), "SKILL_RESOURCE_MISSING", "skill package requires exactly one skill_markdown resource"))
                continue
            if (package.manifest.kind in (ExtensionKind.MCP_SERVER, ExtensionKind.PLUGIN)
                    and package.manifest.tool_ids
                    and package.manifest.transport in (None, Transport.STDIO)
                    and kinds.count("mcp_stdio_server") != 1):
                refused_rows.append(PackageRefusal(str(package.package_root), "MCP_RESOURCE_MISSING", "stdio MCP package requires exactly one mcp_stdio_server resource"))
                continue
            if package.manifest.transport is Transport.STREAMABLE_HTTP and (
                not package.manifest.endpoint or http_transport_for is None and not native_mcp_contracts
            ):
                refused_rows.append(PackageRefusal(str(package.package_root), "TRANSPORT_NOT_CONFIGURED", "Streamable HTTP requires an endpoint and trusted transport constructor"))
                continue
            by_id[extension_id] = package
        try:
            trusted_descriptors = parse_host_tool_descriptors(tool_descriptors, tool_effects)
            from .real_core_client_v05 import HostMcpContract
            if type(native_required) is not bool:raise ValueError('native_required must come from trusted construction')
            native_mcp_contracts=tuple(HostMcpContract.model_validate(item) for item in native_mcp_contracts)
            if len({c.startup_action for c in native_mcp_contracts})!=len(native_mcp_contracts):raise ValueError('MCP_STARTUP_ACTION_COLLISION')
            for contract in native_mcp_contracts:
                package=by_id.get(contract.extension_id)
                if (package is None or Path(contract.package_root).resolve()!=package.package_root.resolve()
                    or contract.package_digest!=package.approved_source_digest
                    or (package.package_root/contract.manifest_path).resolve()!=package.manifest_path.resolve()):raise ValueError('MCP_PACKAGE_BINDING_REQUIRED')
                descriptor=trusted_descriptors.get(contract.startup_action)
                if (descriptor is None or descriptor.visibility.value!='HIDDEN' or descriptor.effect_class.value!='NON_IDEMPOTENT_COMMAND'
                    or tool_descriptors[contract.startup_action]!=contract.startup_descriptor):raise ValueError('MCP_STARTUP_HOST_DESCRIPTOR_REQUIRED')
                for tool in contract.reviewed_tools:
                    if tool.action not in package.manifest.tool_ids or tool_descriptors.get(tool.action)!=tool.descriptor or tool_effects.get(tool.action)!=tool.effect_class:
                        raise ValueError('MCP_TOOL_HOST_DESCRIPTOR_REQUIRED')
        except ExtensionPackageRefused as exc:
            refused_rows.append(PackageRefusal("", exc.code, exc.detail))
            trusted_descriptors = {}
            enabled_extensions = ()
        approved = {extension_id: package.approved_source_digest for extension_id, package in by_id.items()}
        registry = ExtensionRegistry(approved_source_digests=approved, require_approved_source_digest=True)
        for package in by_id.values():
            registry.discover(package.manifest)
        for extension_id in enabled_extensions:
            if extension_id not in by_id:
                refused_rows.append(PackageRefusal("", "PACKAGE_NOT_DISCOVERED", "enabled extension id has no validated package"))
                continue
            ok, why = registry.enable(extension_id)
            if not ok:
                refused_rows.append(PackageRefusal(str(by_id[extension_id].package_root), str(why), registry.get(extension_id).refusal_detail))
        resource_paths = {extension_id: dict(package.resources) for extension_id, package in by_id.items()}
        hook_bindings = {}
        hook_adapters = {}
        for extension_id, package in by_id.items():
            for resource in package.manifest.resources:
                advisory = advisory_isolation is not None
                if resource.kind == "hook_script" and (allowed_actions is None or advisory):
                    if advisory and (package.manifest.kind is not ExtensionKind.HOOK
                            or len(package.manifest.resources) != 1
                            or not resource.hook_points or any(point not in ADVISORY_POINTS for point in resource.hook_points)):
                        continue
                    tool_id = extension_hook_tool_id(extension_id, resource.resource_id)
                    descriptor = trusted_descriptors.get(tool_id)
                    effect = tool_effects.get(tool_id)
                    required_arguments = ("extension_id", "resource_id", "point")
                    if (descriptor is None or effect != "NON_IDEMPOTENT_COMMAND"
                            or descriptor.effect_class.value != "NON_IDEMPOTENT_COMMAND"
                            or descriptor.visibility.value != "HIDDEN"
                            or not descriptor.configured or "command" not in descriptor.capabilities
                            or tuple(argument.name for argument in descriptor.arguments) != required_arguments
                            or any(argument.type != "string" or not argument.required for argument in descriptor.arguments)):
                        refused_rows.append(PackageRefusal(str(package.package_root),
                            "HOOK_HOST_DESCRIPTOR_REQUIRED", "hook requires an explicit hidden NON_IDEMPOTENT_COMMAND host descriptor"))
                        continue
                    binding = HookResourceBinding(
                        extension_id=extension_id, resource_id=resource.resource_id, tool_id=tool_id,
                        hook_points=resource.hook_points,
                        script_path=resource_paths[extension_id][resource.resource_id],
                        package_root=package.package_root, descriptor=descriptor,
                    )
                    hook_bindings[(extension_id, resource.resource_id)] = binding
                    if advisory:
                        digest = resource.content_digest.removeprefix("sha256:")
                        hook_adapters[tool_id] = AdvisoryHookProcessAdapter(binding, package, digest, advisory_isolation)
                    else:
                        hook_adapters[tool_id] = BudgetedHookProcessAdapter(binding)
        family = cls(
            workspace_root=Path(workspace_root), registry=registry,
            http_transport_for=http_transport_for, allow_loopback_http=test_profile,
            packages=tuple(by_id.values()), refused_packages=refused_rows,
            resource_paths=resource_paths,
            trusted_host_config=True,
            native_mcp_contracts=() if hooks_only else native_mcp_contracts,native_required=native_required,hooks_only=hooks_only,
            mcp_environment_recipes=dict(mcp_environment_recipes or {}),
            mcp_credential_recipes=dict(mcp_credential_recipes or {}),
            advisory_hooks=advisory_isolation is not None,
        )
        bridge = ExtensionToolBridge(
            registry=registry, manifest=build_catalog(),
            trusted_descriptors=trusted_descriptors, trusted_tool_effects=dict(tool_effects),
            allowed_actions=allowed_actions,
        )
        for binding in hook_bindings.values():
            bridge.register_internal(binding.extension_id, binding.tool_id, binding.descriptor)
        for contract in (() if hooks_only else native_mcp_contracts):
            bridge.register_internal(contract.extension_id,contract.startup_action,trusted_descriptors[contract.startup_action])
        if hooks_only:
            family.registry=registry;family.bridge=bridge;family.attached=True
            ok,refusal=True,''
        else:
            ok, refusal = family.attach(registry=registry, bridge=bridge)
        if not ok:
            family.refusal = refusal
            family.refused_packages.append(PackageRefusal("", "HOST_DESCRIPTOR_INVALID", refusal))
            family.release()
        family.internal_hook_bindings = hook_bindings
        family.internal_hook_adapters = hook_adapters
        for adapter in family.adapters.values():
            if hasattr(adapter,'native_required'):adapter.native_required=native_required
        return family

    def internal_mcp_ids(self):
        return tuple(sorted(action for action,adapter in self.internal_mcp_adapters.items() if adapter.enabled()))

    def bind_native_mcp(self,*,core,artifact_root,control_pump=None):
        """Bind one producer per reviewed contract, optionally with an owner control pump.

        `control_pump` is the trusted Host's own callback. It is installed here, on the
        producer, and only ever called by the producer from the Runtime owner thread while a
        network transfer is blocked -- it never runs on a worker and never makes a decision.
        """
        from .native_mcp import NativeMcpProducer
        for contract in self.native_mcp_contracts:
            key=(contract.extension_id,contract.resource_id)
            if key not in self.native_mcp_producers:
                self.native_mcp_producers[key]=NativeMcpProducer(core=core,contract=contract,artifact_root=artifact_root,
                    environment_recipes=self.mcp_environment_recipes,
                    credential_recipes=self.mcp_credential_recipes,
                    formal_stdio_fixture=self.allow_loopback_http,
                    stdio_isolation=self.extension_isolation,
                    enabled_check=lambda c=contract:bool(self.registry.get(c.extension_id) and self.registry.get(c.extension_id).enabled))
            producer=self.native_mcp_producers[key]
            if control_pump is not None:producer.control_pump=control_pump
            for adapter in tuple(self.adapters.values())+tuple(self.internal_mcp_adapters.values()):
                if getattr(adapter,'contract',None)==contract:adapter.bind(producer)

    def poll_native_mcp(self):
        results=[]
        for key,producer in tuple(self.native_mcp_producers.items()):
            extension=self.registry.get(key[0])
            result=producer.poll() if extension is not None and extension.enabled else producer.disable()
            if result is not None:
                status=(result.state,result.output_bytes_floor,result.halted)
                if self.native_mcp_status.get(key)!=status:
                    self.native_mcp_status[key]=status;results.append(result)
        for adapter in self.internal_mcp_adapters.values():adapter.finalize_lifetime()
        return tuple(results)

    def catalog_tool_available(self, key, action):
        producer = self.native_mcp_producers.get(key)
        adapter = self.adapters.get(action)
        return (producer is not None and adapter is not None and adapter.enabled()
                and producer.review_available())

    def restart_reclaimed_mcp(self, adapter, *, core, artifact_root, stop_event):
        from .native_mcp import NativeMcpProducer

        previous = adapter.producer
        contract = adapter.contract
        key = (contract.extension_id, contract.resource_id)
        count = self.native_mcp_restarts.get(key, 0)
        terminal = previous.completions.get(getattr(previous.start_action, "invocation_id", ""))
        if (previous.review is None or not previous.closed or previous.disabled
                or not adapter.enabled() or contract.transport != "stdio" or count >= 2
                or terminal is None or terminal.state != "KNOWN" or not terminal.effect_closed
                or not previous.transport.tree.reclaimed_known
                or any(result.state != "KNOWN" for result in previous.completions.values())):
            return False
        if stop_event.wait(0.025 * (count + 1)) or not adapter.enabled():
            return False
        adapter.finalize_lifetime()
        replacement = NativeMcpProducer(core=core, contract=contract, artifact_root=artifact_root,
            environment_recipes=self.mcp_environment_recipes, credential_recipes=self.mcp_credential_recipes,
            formal_stdio_fixture=self.allow_loopback_http,
            stdio_isolation=self.extension_isolation,
            enabled_check=previous.enabled_check)
        replacement.control_pump = previous.control_pump
        for owned in (*self.adapters.values(),*self.internal_mcp_adapters.values()):
            if getattr(owned,"producer",None) is previous:
                owned.rebind_reclaimed(previous,replacement)
        self.native_mcp_producers[key] = replacement
        self.native_mcp_restarts[key] = count + 1
        if self.progressive_catalog is not None:
            self.progressive_catalog.invalidate()
        return True

    def disable(self,extension_id):
        """Deny new sends immediately; original handle signals need no Core/input-thread RPC."""
        result=self.registry.disable(extension_id)
        for key,producer in tuple(self.native_mcp_producers.items()):
            if key[0]==extension_id:producer.signal_cancel()
        # Core revoke/terminal and descriptor synchronization occur on the session owner.
        return result

    def adapter_ids(self) -> tuple[str, ...]:
        """The tool ids this family contributed an adapter for."""
        return tuple(sorted(self.adapters))

    def internal_hook_ids(self) -> tuple[str, ...]:
        active = set()
        for binding in self.internal_hook_bindings.values():
            extension = self.registry.get(binding.extension_id) if self.registry is not None else None
            if extension is not None and extension.enabled:
                active.add(binding.tool_id)
        return tuple(sorted(active))

    def release(self) -> int:
        """Close every server this wiring started. Idempotent, and never raises."""
        closed = 0
        seen: list = []
        for producer in self.native_mcp_producers.values():
            producer.close()
        for adapter in self.internal_mcp_adapters.values():adapter.finalize_lifetime()
        for adapter in self.internal_mcp_adapters.values():adapter.close()
        for adapter in self.adapters.values():
            if id(adapter) in seen:
                # Two tool ids share one adapter; closing it twice would double-count and
                # could kill a replacement process another composition started.
                continue
            seen.append(id(adapter))
            try:
                adapter.close()
                closed += 1
            except Exception:  # noqa: BLE001 - disposal must not raise
                pass
        for adapter in self.internal_hook_adapters.values():
            try:
                adapter.close()
                closed += 1
            except Exception:  # noqa: BLE001 - disposal must not raise
                pass
        self.adapters = {}
        self.attached = False
        return closed

    def _declared_transports(self) -> dict:
        """Every contributing extension's declared transport, by extension id."""
        transports: dict = {}
        for extension in self._contributing_extensions():
            transport = getattr(extension.manifest, "transport", None)
            if transport is not None:
                transports[str(extension.manifest.extension_id)] = str(
                    getattr(transport, "value", transport)
                )
        return transports

    def _declared_endpoints(self) -> dict:
        """Every contributing extension's declared HTTP endpoint, by extension id."""
        endpoints: dict = {}
        for extension in self._contributing_extensions():
            endpoint = str(getattr(extension.manifest, "endpoint", "") or "")
            if endpoint:
                endpoints[str(extension.manifest.extension_id)] = endpoint
        return endpoints

    def _declared_commands(self) -> dict:
        """Fixed Python entrypoints from package-verified stdio MCP resources."""
        import sys
        commands = {}
        for package in self.packages:
            extension_id = package.manifest.extension_id
            for resource in package.manifest.resources:
                if resource.kind == "mcp_stdio_server":
                    path = self.resource_paths.get(extension_id, {}).get(resource.resource_id)
                    if path is not None:
                        commands[extension_id] = (sys.executable, str(path))
        return commands

    def _declared_working_directories(self) -> dict:
        """Run packaged MCP servers from their reviewed package root."""
        return {
            package.manifest.extension_id: package.package_root
            for package in self.packages
            if any(resource.kind == "mcp_stdio_server" for resource in package.manifest.resources)
        }

    def enabled_skill_paths(self) -> dict:
        if self.hooks_only:return {}
        """Package skills available to the on-demand SkillAdapter after explicit enablement."""
        candidates = {}
        for package in self.packages:
            extension_id = package.manifest.extension_id
            extension = self.registry.get(extension_id) if self.registry is not None else None
            if extension is None or not extension.enabled:
                continue
            for resource in package.manifest.resources:
                if resource.kind == "skill_markdown":
                    candidates.setdefault(resource.resource_id, []).append({
                        "path": str(self.resource_paths[extension_id][resource.resource_id]),
                        "package_root": str(package.package_root),
                        "digest": resource.content_digest,
                        "extension_id": extension_id,
                    })
        # A duplicate name is ambiguous. Fail closed by omitting every conflicting package copy.
        return {name: values[0] for name, values in candidates.items() if len(values) == 1}

    def _contributing_extensions(self) -> list:
        """The extensions the bridge actually drew from, so only those are described."""
        if self.bridge is None:
            return []
        return [
            extension
            for tool_id in self.bridge.contributed_ids()
            if (extension := self.bridge.registry.get(
                self.bridge.registry.resolve_tool(tool_id).extension_id
                if self.bridge.registry.resolve_tool(tool_id) else ""
            )) is not None
        ]
    def facts(self) -> dict:
        """What a UI or CLI can show."""
        bridge_facts = self.bridge.as_facts() if self.bridge is not None else {}
        return {
            "attached": self.attached,
            "adapter_ids": list(self.adapter_ids()),
            "contributed": bridge_facts.get("contributed", {}),
            "refused": [self.refusal] if self.refusal else [],
            "hook_diagnostics": [dict(item) for item in self.hook_diagnostics],
            "packages": [
                {"extension_id": package.manifest.extension_id,
                 "version": package.manifest.version,
                 "source_digest": package.approved_source_digest,
                 "state": (self.registry.get(package.manifest.extension_id).state.value
                           if self.registry is not None and self.registry.get(package.manifest.extension_id) is not None
                           else "UNAVAILABLE"),
                 "resources": [{"resource_id": r.resource_id, "kind": r.kind, "path": r.path}
                               for r in package.manifest.resources]}
                for package in self.packages
            ],
            "refused_packages": [item.facts() for item in self.refused_packages],
            "internal_hooks": [
                {"extension_id": binding.extension_id, "resource_id": binding.resource_id,
                 "tool_id": binding.tool_id, "hook_points": list(binding.hook_points),
                 "enabled": binding.tool_id in self.internal_hook_ids()}
                for binding in self.internal_hook_bindings.values()
            ],
        }

    def evaluate_hook(self, point, current, *, runner=None):
        """Evaluate an enabled hook and keep a bounded, payload-free diagnostic receipt."""
        if self.registry is None:
            return current, []
        outcome, decisions = self.registry.evaluate_hook(point, current, runner=runner)
        label = str(getattr(point, "value", point))
        self.hook_diagnostics.append({
            "point": label,
            "outcome": str(getattr(outcome, "value", outcome)),
            "decisions": [
                {
                    "outcome": str(getattr(item.outcome, "value", item.outcome)),
                    "reason": str(item.reason)[:200],
                }
                for item in decisions
            ],
        })
        del self.hook_diagnostics[:-128]
        return outcome, decisions


def extension_servers_for(bridge, *, workspace_root: Path) -> dict:
    """The adapter table for the contributed tools, keyed the way a Broker routes.

    Deliberately separate from `attach()` so a caller that only wants the adapter table (a
    diagnostic surface, a test) does not also have to take ownership of the processes --
    ownership should be explicit, because a table nobody closes is an orphan generator.
    """
    return extension_adapters(bridge.contributed, workspace_root=workspace_root)


def shutdown_extension_servers(adapters: Mapping[str, Any]) -> int:
    """Close the servers behind an adapter table. Idempotent, and never raises.

    Named to mirror `shutdown_jobs_for`, which is the same discipline one module over. A
    session owns its background work whether that work is a job or an extension server, and
    "nothing outlives the session" should be one phrase with one implementation, not a
    convention repeated in two places that drift.
    """
    closed = 0
    seen: list = []
    for adapter in adapters.values():
        # Two tool ids share one adapter, so identity is the key: closing the same server twice
        # would double-count and, worse, could kill a replacement another composition started
        # between the two calls.
        if id(adapter) in seen:
            continue
        seen.append(id(adapter))
        # Already-closed adapters are not counted. A disposal that reports 1 every time it is
        # called cannot distinguish "it stopped something" from "it had already been run".
        if getattr(adapter, "closed", False):
            continue
        try:
            adapter.close()
            closed += 1
        except Exception:  # noqa: BLE001 - disposal must not raise
            pass
    return closed
