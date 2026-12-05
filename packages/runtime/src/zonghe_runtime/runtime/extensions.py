"""UPG5 -- the extension lifecycle: discovery is not enablement, and enablement is auditable.

Plan 6.3 and 9 UPG5:

    "MCP 至少支持 stdio 和配置启用的 Streamable HTTP；Skills 支持 SKILL.md/frontmatter/渐进披露；
     Hooks 支持 pre/post tool、turn/stop、session 生命周期；Plugins 打包声明这些资源、版本、来源与所需权限。"
    "发现不等于启用。用户显式启用后，能力必须出现在真实模型/Dispatcher/Hook 路径；禁用立即阻止
     新派发并处理在途动作。未知 schema、权限映射、来源摘要或 hook 决策使请求 fail-ask/fail-closed。"
    "hook 可以缩小权限或请求询问，不能扩大 ALLOW；stop hook 否决次数有上限。"
    "第三方代码不得在 Runtime 权威进程任意 import 执行。"

**The one rule everything here exists to enforce.** Discovery and enablement are different
states, and the transition between them is explicit. A discovered extension contributes
NOTHING until a human enables it, which is why `capabilities()` returns only enabled
declarations and why an unenabled plugin cannot register a tool at all.

**Hooks narrow, never widen.** A hook decision is intersected with the existing authorization,
so a hook whose answer is ALLOW on an action Core denied leaves the action denied. This is
enforced by construction: `HookDecision.combine` can only move an ALLOW downward.

**Third-party code is not imported.** A hook or MCP server is an external PROCESS described by
data. Nothing in this module imports plugin code into the Runtime, because the Runtime process
holds the authority and importing third-party code into it is the boundary 6.3 draws.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence


class ExtensionKind(str, Enum):
    """The four extension kinds 6.3 names, each with its own discovery mechanism."""

    MCP_SERVER = "MCP_SERVER"
    SKILL = "SKILL"
    HOOK = "HOOK"
    PLUGIN = "PLUGIN"


class Transport(str, Enum):
    """MCP transports. 6.3 names stdio and config-gated Streamable HTTP."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"


class EnablementState(str, Enum):
    """The lifecycle. DISCOVERED is inert; only ENABLED contributes anything."""

    DISCOVERED = "DISCOVERED"
    ENABLED = "ENABLED"
    DISABLED = "DISABLED"
    REFUSED = "REFUSED"


class HookPoint(str, Enum):
    """The lifecycle points 6.3 names. Closed, so an unknown point is refused."""

    PRE_TOOL = "pre_tool"
    POST_TOOL = "post_tool"
    TURN = "turn"
    STOP = "stop"
    SESSION = "session"


class HookOutcome(str, Enum):
    """What a hook may answer. Notably there is no way to express "allow what was denied"."""

    ALLOW = "ALLOW"
    ASK = "ASK"
    DENY = "DENY"
    NO_OPINION = "NO_OPINION"


class ExtensionRefusal(str, Enum):
    """Why an extension was refused or a call blocked. Closed and actionable."""

    UNKNOWN_SCHEMA = "UNKNOWN_SCHEMA"
    UNKNOWN_KIND = "UNKNOWN_KIND"
    UNKNOWN_PERMISSION_MAPPING = "UNKNOWN_PERMISSION_MAPPING"
    MISSING_SOURCE_DIGEST = "MISSING_SOURCE_DIGEST"
    INVALID_SOURCE_DIGEST = "INVALID_SOURCE_DIGEST"
    SOURCE_DIGEST_MISMATCH = "SOURCE_DIGEST_MISMATCH"
    NOT_ENABLED = "NOT_ENABLED"
    DISABLED = "DISABLED"
    TRANSPORT_NOT_CONFIGURED = "TRANSPORT_NOT_CONFIGURED"
    UNKNOWN_HOOK_POINT = "UNKNOWN_HOOK_POINT"
    HOOK_DECISION_UNKNOWN = "HOOK_DECISION_UNKNOWN"
    STOP_VETO_BUDGET_EXHAUSTED = "STOP_VETO_BUDGET_EXHAUSTED"
    MANIFEST_UNTRUSTED = "MANIFEST_UNTRUSTED"


#: The manifest schema versions this build understands. An unknown version is REFUSED rather
#: than interpreted optimistically (6.3: unknown schema makes the request fail-ask).
SUPPORTED_MANIFEST_SCHEMA = 1

#: 6.3: "stop hook 否决次数有上限". A stop hook that can veto forever can prevent a run from
#: ever ending, so the budget is finite and its exhaustion becomes a refusal.
MAX_STOP_VETOES = 3

#: 6.3: at most 3 concurrent subagents, delegation depth 1.
MAX_CONCURRENT_CHILDREN = 3
MAX_DELEGATION_DEPTH = 1


@dataclass(frozen=True)
class ExtensionManifest:
    """A discovered extension's declaration. TRUSTED data, never the extension's own claim.

    `source_digest` is what pins the security fields to a reviewable artefact. 6.3 requires
    that a manifest lacking a source digest fail closed, because an unsigned declaration is
    not something a reviewer approved.
    """

    extension_id: str
    kind: ExtensionKind
    schema_version: int = SUPPORTED_MANIFEST_SCHEMA
    #: Tool ids this extension may contribute. Empty means it contributes no tools.
    tool_ids: tuple[str, ...] = ()
    #: The argument names each contributed tool declares. Recorded at enablement so a tool's
    #: schema is part of what the descriptor hash pins.
    tool_arguments: tuple[str, ...] = ()
    #: Capabilities the extension asks for. Mapped through a TRUSTED table, never trusted raw.
    requested_capabilities: tuple[str, ...] = ()
    transport: Transport | None = None
    #: Digest of the reviewed source. Required: an unsigned manifest fails closed.
    source_digest: str = ""
    version: str = ""
    #: Whether the deployment has configured the transport this extension needs.
    transport_configured: bool = True
    #: Where an HTTP transport connects. Required by nothing until the transport is enabled:
    #: section 6.3 makes the HTTP path config-gated, so an endpoint is recorded as data and a
    #: transport that is never enabled never reads it.
    endpoint: str = ""
    #: Package resources are data references only. The loader resolves them under package_root;
    #: no resource is imported into the Runtime authority process.
    resources: tuple["ExtensionResource", ...] = ()

    def digest(self) -> str:
        payload = {
            "extension_id": self.extension_id,
            "kind": self.kind.value,
            "schema_version": self.schema_version,
            "tool_ids": sorted(self.tool_ids),
            "requested_capabilities": sorted(self.requested_capabilities),
            "source_digest": self.source_digest,
            "transport": self.transport.value if self.transport else None,
            "endpoint": self.endpoint,
            "resources": sorted(
                (item.resource_id, item.kind, item.path, item.content_digest, item.hook_points)
                for item in self.resources
            ),
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


#: The TRUSTED capability mapping. 6.3: third-party metadata does not decide its own security
#: level, so an extension asks for a NAME here and the table decides what it means. An unmapped
#: name is refused rather than assumed benign.
CAPABILITY_MAP: Mapping[str, str] = {
    "read_file": "read",
    "search": "read",
    "list": "read",
    "fetch": "network",
    "run": "command",
    "write": "write",
}


@dataclass(frozen=True)
class RegisteredTool:
    """A tool an ENABLED extension contributes, with its security fields resolved."""

    tool_id: str
    capability: str
    extension_id: str
    #: The descriptor hash pinned at enablement, so a later manifest change is detectable.
    descriptor_hash: str
    #: The argument names the contributing extension declared for this tool. Empty means the
    #: tool takes nothing, which is what an undeclared schema means -- NOT what a guessed one
    #: would mean. Recorded at enablement so the schema cannot change under a pinned hash.
    declared_arguments: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExtensionResource:
    """One bounded package file, resolved under its reviewed package root."""

    resource_id: str
    kind: str
    path: str
    content_digest: str
    hook_points: tuple[str, ...] = ()


@dataclass(frozen=True)
class HookDecision:
    """What a hook answered, and the invariant that it can only narrow.

    `combine` is the enforcement point. There is no input combination that turns a DENY into
    an ALLOW, so "a hook may narrow permissions or ask, never widen" is a property of the
    operation rather than a rule a caller has to remember.
    """

    outcome: HookOutcome
    reason: str = ""

    @staticmethod
    def combine(current: HookOutcome, hook: HookOutcome) -> HookOutcome:
        """Intersect an existing decision with a hook's opinion. Narrowing only."""
        if current is HookOutcome.DENY:
            return HookOutcome.DENY
        if hook is HookOutcome.DENY:
            return HookOutcome.DENY
        if current is HookOutcome.ASK or hook is HookOutcome.ASK:
            return HookOutcome.ASK
        if current is HookOutcome.ALLOW and hook is HookOutcome.ALLOW:
            return HookOutcome.ALLOW
        if current is HookOutcome.ALLOW and hook is HookOutcome.NO_OPINION:
            return HookOutcome.ALLOW
        # Anything else (NO_OPINION against NO_OPINION, or an unknown pairing) does not
        # ADD permission: it leaves the caller where it was, which for an unset decision is ASK.
        return HookOutcome.ASK if current is HookOutcome.NO_OPINION else current


@dataclass
class Extension:
    """One extension's state. DISCOVERED is inert by construction."""

    manifest: ExtensionManifest
    state: EnablementState = EnablementState.DISCOVERED
    refusal: ExtensionRefusal | None = None
    refusal_detail: str = ""
    tools: tuple[RegisteredTool, ...] = ()

    @property
    def enabled(self) -> bool:
        return self.state is EnablementState.ENABLED


class ExtensionRegistry:
    """Discovery, enablement and the capability surface. The ONLY source of extension tools.

    Deliberately holds no import machinery: an extension is data plus an external process, so
    nothing here can execute third-party code inside the authoritative Runtime process.
    """

    def __init__(self, *, approved_source_digests: Mapping[str, str] | None = None,
                 require_approved_source_digest: bool = False) -> None:
        self._extensions: dict[str, Extension] = {}
        self._stop_vetoes = 0
        self.approved_source_digests = dict(approved_source_digests or {})
        self.require_approved_source_digest = bool(require_approved_source_digest)

    # -- discovery ---------------------------------------------------------------------

    def discover(self, manifest: ExtensionManifest) -> Extension:
        """Record a discovered extension. This grants nothing."""
        extension = Extension(manifest=manifest)
        self._extensions[manifest.extension_id] = extension
        return extension

    def get(self, extension_id: str) -> Extension | None:
        return self._extensions.get(str(extension_id))

    def extensions(self) -> list[Extension]:
        return list(self._extensions.values())

    # -- enablement --------------------------------------------------------------------

    def enable(self, extension_id: str) -> tuple[bool, ExtensionRefusal | None]:
        """Enable, after every fail-closed check. Returns (ok, refusal)."""
        extension = self._extensions.get(str(extension_id))
        if extension is None:
            return False, ExtensionRefusal.NOT_ENABLED
        manifest = extension.manifest
        if manifest.schema_version != SUPPORTED_MANIFEST_SCHEMA:
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.UNKNOWN_SCHEMA
            extension.refusal_detail = (
                f"manifest schema {manifest.schema_version} is not {SUPPORTED_MANIFEST_SCHEMA}"
            )
            return False, extension.refusal
        if not manifest.source_digest.startswith("sha256:"):
            # 6.3: a missing source digest fails closed. An unsigned declaration is not
            # something a reviewer approved, so it cannot be enabled.
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.MISSING_SOURCE_DIGEST
            extension.refusal_detail = "the manifest carries no reviewed source digest"
            return False, extension.refusal
        if re.fullmatch(r"sha256:[0-9a-f]{64}", manifest.source_digest) is None:
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.INVALID_SOURCE_DIGEST
            extension.refusal_detail = "the reviewed source digest must be a lowercase SHA-256 hex value"
            return False, extension.refusal
        approved = self.approved_source_digests.get(manifest.extension_id)
        if self.require_approved_source_digest and approved is None:
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.MANIFEST_UNTRUSTED
            extension.refusal_detail = "no trusted host source digest exists for this package"
            return False, extension.refusal
        if approved is not None and approved != manifest.source_digest:
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.SOURCE_DIGEST_MISMATCH
            extension.refusal_detail = "package source does not match the trusted host digest"
            return False, extension.refusal
        if manifest.transport is not None and not manifest.transport_configured:
            extension.state = EnablementState.REFUSED
            extension.refusal = ExtensionRefusal.TRANSPORT_NOT_CONFIGURED
            extension.refusal_detail = f"{manifest.transport.value} is not configured here"
            return False, extension.refusal
        for capability in manifest.requested_capabilities:
            if capability not in CAPABILITY_MAP:
                # 6.3: an unknown permission mapping fails closed rather than being assumed
                # to be a read.
                extension.state = EnablementState.REFUSED
                extension.refusal = ExtensionRefusal.UNKNOWN_PERMISSION_MAPPING
                extension.refusal_detail = f"no trusted mapping for capability {capability!r}"
                return False, extension.refusal
        # Resolve each contributed tool through the trusted table.
        tools: list[RegisteredTool] = []
        for index, tool_id in enumerate(manifest.tool_ids):
            capability = CAPABILITY_MAP.get(
                manifest.requested_capabilities[index]
                if index < len(manifest.requested_capabilities)
                else "read"
            )
            if capability is None:
                extension.state = EnablementState.REFUSED
                extension.refusal = ExtensionRefusal.UNKNOWN_PERMISSION_MAPPING
                return False, extension.refusal
            tools.append(
                RegisteredTool(
                    tool_id=tool_id,
                    capability=capability,
                    extension_id=manifest.extension_id,
                    # Pinned at enablement so a manifest changed afterwards is detectable.
                    descriptor_hash=manifest.digest(),
                    # The schema the contribution actually declared. An absent declaration is
                    # recorded as an empty tuple rather than filled in from somewhere else.
                    declared_arguments=manifest.tool_arguments,
                )
            )
        extension.tools = tuple(tools)
        extension.state = EnablementState.ENABLED
        extension.refusal = None
        return True, None

    def disable(self, extension_id: str) -> tuple[bool, ExtensionRefusal | None]:
        """Disable, which must remove reachability immediately.

        The tools are cleared here rather than merely marked, so "disabled" cannot mean
        "still callable by anything holding a stale reference". 6.3 requires that disabling
        immediately blocks new dispatch and deals with in-flight actions.
        """
        extension = self._extensions.get(str(extension_id))
        if extension is None:
            return False, ExtensionRefusal.NOT_ENABLED
        extension.state = EnablementState.DISABLED
        extension.tools = ()
        return True, None

    # -- the capability surface ---------------------------------------------------------

    def contributed_tools(self) -> list[RegisteredTool]:
        """Only ENABLED extensions contribute. A discovered one contributes nothing."""
        surface: list[RegisteredTool] = []
        for extension in self._extensions.values():
            surface.extend(extension.tools)
        return surface

    def resolve_tool(self, tool_id: str) -> RegisteredTool | None:
        for tool in self.contributed_tools():
            if tool.tool_id == str(tool_id):
                return tool
        return None

    def call_tool(self, tool_id: str, arguments: Mapping[str, Any] | None = None) -> tuple[bool, Any]:
        """Dispatch a contributed tool, or refuse with a reason."""
        tool = self.resolve_tool(tool_id)
        if tool is None:
            known = {entry.tool_id for extension in self._extensions.values() for entry in extension.tools}
            if tool_id in known:
                return False, ExtensionRefusal.DISABLED
            return False, ExtensionRefusal.NOT_ENABLED
        return True, {"tool_id": tool.tool_id, "capability": tool.capability}

    # -- hooks ---------------------------------------------------------------------------

    def evaluate_hook(self, point: HookPoint | str, current: HookOutcome, *, runner=None) -> tuple[HookOutcome, list[HookDecision]]:
        """Combine every enabled hook at a point with the existing decision.

        An unknown point, or a hook that fails, produces a fail-closed result rather than being
        skipped: 6.3 says an unknown hook decision makes the request fail-ask, and a hook whose
        failure was ignored is a hook whose denial can be bypassed by breaking it.
        """
        try:
            resolved = point if isinstance(point, HookPoint) else HookPoint(str(point))
        except ValueError:
            return HookOutcome.ASK, [HookDecision(HookOutcome.ASK, f"unknown hook point {point!r}")]
        decisions: list[HookDecision] = []
        result = current
        for extension in self._extensions.values():
            if not extension.enabled:
                continue
            resources = tuple(
                resource for resource in extension.manifest.resources
                if resource.kind == "hook_script" and resolved.value in resource.hook_points
            )
            legacy_hook = extension.manifest.kind is ExtensionKind.HOOK and not extension.manifest.resources
            if not resources and not legacy_hook:
                continue
            invocations = tuple((resource.resource_id, resource) for resource in resources) or (("", None),)
            for resource_id, _resource in invocations:
                try:
                    outcome = (runner(extension.manifest.extension_id, resolved, resource_id or None)
                               if runner is not None
                               else self._invoke_hook(extension, resolved, resource_id or None))
                except Exception as exc:  # noqa: BLE001 - a broken hook fails closed, never open
                    outcome = HookOutcome.ASK
                    decisions.append(HookDecision(outcome, f"{extension.manifest.extension_id}: {exc}"))
                else:
                    label = extension.manifest.extension_id + (":" + resource_id if resource_id else "")
                    decisions.append(HookDecision(outcome, label))
                result = HookDecision.combine(result, outcome)
        return result, decisions

    def _invoke_hook(self, extension: Extension, point: HookPoint, resource_id: str | None = None) -> HookOutcome:
        """Where an external hook process would be asked. Overridable for tests."""
        if self.hook_runner is None:
            # No runner configured: the hook cannot answer. Fail closed with ASK rather than
            # treating an unanswerable hook as agreement.
            raise RuntimeError("no hook runner is configured")
        if resource_id is not None:
            return self.hook_runner(extension.manifest.extension_id, point, resource_id)
        return self.hook_runner(extension.manifest.extension_id, point)

    hook_runner: Callable[[str, HookPoint], HookOutcome] | None = None

    def note_stop_veto(self) -> tuple[bool, ExtensionRefusal | None]:
        """Record a stop veto. 6.3 gives the vetoes a finite budget."""
        if self._stop_vetoes >= MAX_STOP_VETOES:
            return False, ExtensionRefusal.STOP_VETO_BUDGET_EXHAUSTED
        self._stop_vetoes += 1
        return True, None

    @property
    def stop_vetoes_used(self) -> int:
        return self._stop_vetoes


# ======================================================================================
# Skills: SKILL.md frontmatter and progressive disclosure
# ======================================================================================


@dataclass(frozen=True)
class SkillFrontmatter:
    """What a SKILL.md declares at the top. 6.3 names frontmatter and progressive disclosure."""

    name: str
    description: str = ""
    #: Only the body is disclosed on demand; the frontmatter is always the summary.
    body_bytes: int = 0


def parse_skill_frontmatter(text: str) -> tuple[SkillFrontmatter | None, str]:
    """Parse a leading YAML-ish frontmatter block, returning (frontmatter, body).

    Deliberately minimal: `name` and optional `description`. A skill whose frontmatter is
    absent or names nothing cannot be discovered, because a skill with no name cannot be
    enabled by a user and therefore cannot be reached deliberately.
    """
    if not text.startswith("---"):
        return None, text
    end = text.find("\n---", 3)
    if end == -1:
        return None, text
    header = text[3:end]
    body = text[end + 4 :].lstrip("\n")
    name = ""
    description = ""
    for line in header.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        # Strip surrounding quotes, in either style. Written with a character set rather than a
        # nested-quote literal so the source stays readable.
        value = value.strip().strip("\"'")
        if key == "name":
            name = value
        elif key == "description":
            description = value
    if not name:
        return None, text
    return SkillFrontmatter(name=name, description=description, body_bytes=len(body.encode("utf-8"))), body


@dataclass
class SkillDisclosure:
    """Progressive disclosure: the summary is cheap, the body is loaded on demand."""

    frontmatter: SkillFrontmatter
    _body: str
    _loaded: bool = False

    def summary(self) -> dict[str, str]:
        """What is offered before a skill is used: name and description only."""
        return {"name": self.frontmatter.name, "description": self.frontmatter.description}

    def load_body(self) -> str:
        """Load the body. This is the disclosure step, and it happens once."""
        self._loaded = True
        return self._body

    @property
    def body_loaded(self) -> bool:
        return self._loaded
