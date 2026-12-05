"""UPG3 wiring — the manifest drives the dispatch registry, not a second declaration.

Plan §9 UPG3 bullet 2:

    "一份 manifest 生成模型 schema、Dispatcher 校验、Core 安全分类和 SDK；
     未知工具或参数返回可修复的结构化错误。"

The UPG3 execution report recorded the gap honestly: `tool_contracts.ToolManifest` and
`tool_catalog.CATALOG` existed and were tested, but **the Broker's `ToolRegistry` was still built
from a separate declaration** (`workspace_tool_registrations()`). Two tables meant the declared
effect class could disagree with the class dispatch actually bound -- which is precisely the
"drift" §5.1 names as the defect, one layer up from where UPG0 found it.

**This module is the single derivation.** It reads the manifest and produces the registrations the
Broker consumes, so:

    ToolDescriptor.effect_class  ->  ToolRegistration.effect_class  ->  ActionAttempt.effect_class

is one chain with no second author. A tool the manifest does not declare cannot be registered, and
a tool the manifest marks `callable_now=False` is refused **at registration time** rather than
dispatched and denied later -- §9 UPG3's "禁用/未配置真实不可调用".

**What this module deliberately does NOT do.** It does not invent an adapter, does not decide
permission, and does not touch the Broker's ordering. It maps declarations. The Broker stays the
one place an action becomes real (§31).
"""

from __future__ import annotations

from .effect_class import EffectClass, PermissionClass
from .tool_contracts import (
    ToolDescriptor,
    ToolEffectClass,
    ToolManifest,
)
from .tools import ToolRegistration, ToolRegistry


#: `ToolEffectClass` is a mirror of Core's vocabulary, and `EffectClass` is the Runtime's local
#: enum. They are the same five names by construction (a structural control pins both against
#: `PINNED_EFFECT_CLASSES`), so the mapping is total and by **name** rather than by value
#: coercion -- if one side gains a member the other lacks, this raises instead of guessing.
_RUNTIME_EFFECT_CLASS: dict[ToolEffectClass, EffectClass] = {
    ToolEffectClass.PURE_READ: EffectClass.PURE_READ,
    ToolEffectClass.RECONCILABLE_WRITE: EffectClass.RECONCILABLE_WRITE,
    ToolEffectClass.IDEMPOTENT_COMMAND: EffectClass.IDEMPOTENT_COMMAND,
    ToolEffectClass.NON_IDEMPOTENT_COMMAND: EffectClass.NON_IDEMPOTENT_COMMAND,
    ToolEffectClass.UNKNOWN: EffectClass.UNKNOWN,
}


#: The **authorization** granularity, derived from the effect class rather than declared a second
#: time. §5.2's default is that ordinary workspace reads and edits run automatically while
#: everything with a command risk needs an explicit ask -- so the split is by *what the effect is*,
#: and a descriptor that could claim READ while classifying NON_IDEMPOTENT_COMMAND would be the
#: same drift in a second field.
_PERMISSION_CLASS: dict[ToolEffectClass, PermissionClass] = {
    ToolEffectClass.PURE_READ: PermissionClass.READ,
    ToolEffectClass.RECONCILABLE_WRITE: PermissionClass.WRITE,
    ToolEffectClass.IDEMPOTENT_COMMAND: PermissionClass.COMMAND,
    ToolEffectClass.NON_IDEMPOTENT_COMMAND: PermissionClass.COMMAND,
    ToolEffectClass.UNKNOWN: PermissionClass.COMMAND,
}


#: **The Runtime's model-facing vocabulary → Core's authorization vocabulary.**
#:
#: The Runtime's production tool ids (the frozen DD1 family, declared by
#: `workspace_tool_family.workspace_tool_registrations()` and mirrored in
#: `tool_catalog.CATALOG`) name two local-read tools `grep` and `list_dir`. Core's own
#: trusted declaration table (`tools.ToolRuntime._definitions`) and its resource admission
#: (`resource_admission.CoreResourceAdmission.derive`) name the same two tools
#: `search` and `list_files`. Neither side's alias table covers the other's spelling, so a
#: request carrying `grep` or `list_dir` reaches Core with no declaration and no resource
#: branch and is refused `TOOL_EFFECT_UNREGISTERED` / `TOOL_RESOURCE_CONTRACT_REQUIRED`.
#:
#: **This is a vocabulary translation, not a permission change.** The mapped targets are
#: READ-class tools whose resource admission already binds the `path` argument the Runtime
#: actually sends, so Core still performs the effect-class check, the resource plan, the path
#: binding, the owner check, the budget and the permission profile exactly as it does for any
#: other read. What the Runtime keeps for itself is only the *name it shows the model*: the
#: model contract is unchanged, and the tool the model asked for is the tool that runs.
#:
#: Three properties are load-bearing and asserted by
#: `tests/contract/test_foundation_baseline_retrieval.py`:
#:
#:   1. **Closed set.** Only these two ids are mapped. Every other tool id maps to itself, so
#:      there is no second translation hiding behind this one.
#:   2. **Read-only targets.** Each target must be a READ-capability, READ-effect-class tool
#:      in Core. A mapping that pointed a local read at a write or a command tool would be a
#:      permission grant wearing a vocabulary costume, so it is refused here and by the test.
#:   3. **Not model-editable.** This table is module data in the trusted wiring layer. Nothing
#:      a model, a host document or a caller supplies can add, remove or redirect an entry, so
#:      an unknown or misspelled id fails closed (it maps to itself and Core refuses it).
#:
#: The same name must be used at **authorize** and at **settle**: Core's
#: `expected_binding_digest` hashes `f"{tool}|{args_digest}"`, so a request authorized under
#: one name and settled under another is refused `SETTLEMENT_CONFLICT`. `core_action_for`
#: is therefore the single producer both paths consult.
CORE_ACTION_NAME: dict[str, str] = {
    # `grep` searches workspace files for a regular expression; Core's `search` does the
    # same and admits it against the `path` argument. The Runtime adapter additionally
    # accepts an optional `glob` filename filter, which is enforced and bounded locally
    # (`native_paths.NativeGrepAdapter`) and grants nothing: it can only narrow which
    # files are read, and a file it selects is still checked against the admitted scope.
    "grep": "search",
    # `list_dir` lists a workspace directory's entries; Core's `list_files` does the same
    # and admits it against the `path` argument. The Runtime adapter forces a depth of 0
    # (a single directory, no recursion), which is strictly narrower than Core's tree walk.
    "list_dir": "list_files",
}


def core_action_for(tool_id: str) -> str:
    """The Core action name this Runtime tool id is authorized and settled under.

    An unmapped id returns itself, so the function is total and cannot raise. That is the
    fail-closed shape: an unknown tool keeps its own name, Core has no declaration for it,
    and the request is refused at the authority rather than being silently redirected to a
    name that happens to exist. Redirecting an *unknown* id would be the one move that could
    turn a typo into an authorized action, so it is deliberately not what this does.
    """
    return CORE_ACTION_NAME.get(str(tool_id), str(tool_id))


class ManifestDrift(Exception):
    """The manifest and the runtime vocabulary disagree.

    Raised rather than resolved: a missing mapping means one side was extended and the other was
    not, and picking the nearer member would silently change a security classification.
    """


def _runtime_effect_class(descriptor: ToolDescriptor) -> EffectClass:
    try:
        return _RUNTIME_EFFECT_CLASS[descriptor.effect_class]
    except KeyError:
        raise ManifestDrift(
            f"{descriptor.tool_id!r} declares effect class {descriptor.effect_class!r}, which has "
            f"no Runtime equivalent. The two vocabularies have diverged; classify the tool "
            f"explicitly rather than letting it default."
        ) from None


def registration_for(descriptor: ToolDescriptor) -> ToolRegistration:
    """One descriptor -> one registration. The only place the conversion happens."""
    return ToolRegistration(
        tool_id=descriptor.tool_id,
        effect_class=_runtime_effect_class(descriptor),
        permission_class=_PERMISSION_CLASS[descriptor.effect_class],
    )


def registry_from_manifest(
    manifest: ToolManifest,
    *,
    include_unavailable: bool = False,
) -> ToolRegistry:
    """Build the Broker's registry from the manifest.

    `include_unavailable=False` (the default) registers **only** descriptors whose
    `callable_now` is true. That is the §9 UPG3 exit condition made structural: a disabled or
    unconfigured tool is not in the registry, so `ToolRegistry.get` raises `UnknownTool` and the
    Broker refuses before `STARTED`. Availability therefore cannot be a comment that outlives the
    wiring -- the absence is the enforcement.

    `include_unavailable=True` exists for the diagnostics surface, which needs to *report* a
    declared-but-unavailable tool. It is opt-in and named, so a caller that takes it is stating
    that it wants the inventory rather than the dispatch surface.
    """
    selected = [manifest.get(tool_id) for tool_id in manifest.tool_ids()]
    if not include_unavailable:
        selected = [d for d in selected if d.callable_now]

    registrations = tuple(registration_for(d) for d in selected)
    # `ToolRegistry.register` raises on a duplicate, so a manifest that declares one tool twice is
    # a construction failure rather than a last-writer-wins. `ToolManifest.register` already
    # refuses duplicates, so this is a second, cheap lock on the same door.
    return ToolRegistry(registrations)


def dispatch_surface(manifest: ToolManifest) -> tuple[str, ...]:
    """The tool ids that are genuinely reachable through the Broker.

    Derived from the same selection rule as `registry_from_manifest` rather than recomputed, so a
    report of what is dispatchable cannot disagree with what was registered.
    """
    return tuple(
        tool_id for tool_id in manifest.tool_ids() if manifest.get(tool_id).callable_now
    )


def refuse_unknown_tool(manifest: ToolManifest, tool_id: str) -> str:
    """A repairable, structured reason a tool is not dispatchable. Empty string when it is.

    §9 UPG3 bullet 2 requires an unknown tool or bad argument to return "可修复的结构化错误".
    "not registered" is not repairable on its own -- the caller cannot tell a typo from a switch
    that is deliberately off. This distinguishes the three cases:

      * not declared at all          -> the name is wrong
      * declared but not configured  -> the name is right, configuration is missing
      * declared, configured, ready  -> "" (it is dispatchable)
    """
    descriptor = manifest.get(tool_id)
    if descriptor is None:
        known = ", ".join(manifest.tool_ids())
        return f"unknown tool {tool_id!r}; declared tools are: {known}"
    if not descriptor.callable_now:
        return (
            f"tool {tool_id!r} is declared but not available"
            + (f": {descriptor.unavailable_reason}" if descriptor.unavailable_reason else "")
        )
    return ""
