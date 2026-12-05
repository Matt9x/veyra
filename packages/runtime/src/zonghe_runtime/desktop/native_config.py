"""Strict host-only native composition; no profile discovery or secret persistence."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, ValidationError, model_serializer, model_validator

from .backend import NativeBackendConfig, NativeDesktopBackend, TrustedRepairFixture
from .contracts import AutonomyMode
from .credential_store import WindowsCredentialStore
from ..runtime.model_window import declared_reservation_covers
from ..runtime.native_paths import MAX_NATIVE_FILE_BYTES
from ..runtime.protocols import LIVE_SUPPORTED_PROTOCOLS, PROTOCOL_UNSUPPORTED_IN_V01
from ..runtime.provider_transport import CancellableTransport
from ..runtime.providers import ProviderSpec, RateLimitProfile, ProviderFailure, ProviderFailureKind
from ..runtime.real_core_client_v05 import ResourceBounds,HostMcpContract


class NativeConfigError(ValueError):
    def __init__(self, code="NATIVE_CONFIG_INVALID"):
        self.code = code
        super().__init__(code)


def _extract_protocol_unsupported_error(exc: BaseException) -> NativeConfigError | None:
    if isinstance(exc, NativeConfigError) and exc.code == PROTOCOL_UNSUPPORTED_IN_V01:
        return exc
    if isinstance(exc, ValidationError):
        for item in exc.errors():
            err = (item.get("ctx") or {}).get("error")
            if isinstance(err, NativeConfigError) and err.code == PROTOCOL_UNSUPPORTED_IN_V01:
                return err
            if PROTOCOL_UNSUPPORTED_IN_V01 in str(item.get("msg", "")):
                return NativeConfigError(PROTOCOL_UNSUPPORTED_IN_V01)
    if PROTOCOL_UNSUPPORTED_IN_V01 in str(exc):
        return NativeConfigError(PROTOCOL_UNSUPPORTED_IN_V01)
    return None


class StrictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class NativeSnapshotRegistration(StrictConfig):
    registration_root: StrictStr
    path: StrictStr
    snapshot_digest: StrictStr = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    versions: dict[StrictStr, StrictStr] = Field(min_length=4, max_length=4)
    revision: StrictInt = Field(ge=1)
    expires_at: StrictStr | None = Field(default=None, max_length=48)

    @model_validator(mode="after")
    def validate_pin(self):
        root, path = Path(self.registration_root), Path(self.path)
        if not root.is_absolute() or not path.is_absolute() or not path.is_relative_to(root):
            raise ValueError("snapshot path must be within the private registration root")
        if self.expires_at is not None and datetime.fromisoformat(self.expires_at).utcoffset() is None:
            raise ValueError("snapshot expiry must have a timezone")
        return self


class NativeCatalogRegistration(StrictConfig):
    alias: StrictStr = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")
    snapshot_tool_id: StrictStr = Field(min_length=1, max_length=512)
    action: StrictStr = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")


class NativeExtensionResourceSetting(StrictConfig):
    extension_id: StrictStr = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")
    resource_id: StrictStr = Field(pattern=r"^[A-Za-z0-9_.-]{1,128}$")
    version_id: StrictStr = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    enabled: StrictBool


class NativeMcpCredentialBinding(StrictConfig):
    env_name: StrictStr = Field(pattern=r"^MCP_[A-Z0-9_]{1,120}$")
    credential_handle: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh"]


def endpoint_origin(base_url):
    url = urlsplit(base_url)
    port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
    return url.scheme, url.hostname, port


def numeric_loopback(hostname):
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


class NativeProviderConfig(StrictConfig):
    provider_id: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    name: StrictStr = Field(min_length=1, max_length=128)
    model: StrictStr = Field(min_length=1, max_length=256)
    protocol: Literal["chat_completions", "anthropic_messages", "openai_responses"]
    base_url: StrictStr = Field(min_length=1, max_length=2048)
    credential_mode: Literal["windows", "env", "none"]
    credential_env: StrictStr | None = None
    request_timeout_seconds: StrictInt = Field(default=30, ge=1, le=600)
    max_output_tokens: StrictInt = Field(default=512, ge=1, le=65536)
    # WP04 (OPT07): the deployment-declared context window in tokens, with its
    # source recorded ("declared_config"). None means explicitly UNKNOWN: the
    # window check then reports an unknown verdict instead of guessing a quota
    # from the model name. Declaring it enables the pre-HTTP wire admission.
    context_window_tokens: StrictInt | None = Field(default=None, ge=256, le=10_000_000)
    max_actions: StrictInt = Field(default=16, ge=1, le=32)
    streaming: StrictBool | None = None
    # G01 slice A: the Host's explicit continuation contract. Absent (the default)
    # only means the deployment carries no new recovery eligibility; the protocol
    # combination rule is enforced with the slice-A declaration factory.
    continuation_contract: Literal["chat_public_history_v1", "native_private_continuation_v1"] | None = None

    @model_validator(mode="after")
    def continuation_contract_matches_protocol(self):
        # chat_public_history_v1 applies to Chat only; the private contract only to
        # the other two wire protocols (MODEL-RECOVERY-DESIGN §4).
        if self.continuation_contract == "chat_public_history_v1" and self.protocol != "chat_completions":
            raise ValueError("chat public-history contract applies to chat_completions only")
        if self.continuation_contract == "native_private_continuation_v1" and self.protocol == "chat_completions":
            raise ValueError("private continuation contract does not apply to chat_completions")
        return self
    # Host-only allowlist: no model-name inference, effort or budget mutation.
    reasoning_capability: dict[StrictStr, StrictStr] | None = None
    reasoning_effort: ReasoningEffort | None = None
    openai_prompt_cache: StrictBool | None = None
    prompt_cache_capability: Literal["openai_prompt_cache_key_v1"] | None = None
    vision: StrictBool = False
    vision_image_tokens: StrictInt | None = Field(default=None, ge=1, le=100_000)

    def vision_deployment(self):
        from ..runtime.providers import VisionDeployment

        if self.vision and self.protocol in LIVE_SUPPORTED_PROTOCOLS and self.vision_image_tokens is not None:
            return VisionDeployment(self.provider_id, self.model, self.protocol, self.base_url, self.vision_image_tokens)
        return None

    @model_serializer(mode="wrap")
    def serialize_optional_provider_fields(self, handler):
        value = handler(self)
        if not self.vision:
            value.pop("vision", None)
        if self.vision_image_tokens is None:
            value.pop("vision_image_tokens", None)
        for key in ("reasoning_effort", "openai_prompt_cache", "prompt_cache_capability"):
            if getattr(self, key) is None:
                value.pop(key, None)
        return value

    @model_validator(mode="after")
    def handles_and_endpoint(self):
        # Config metadata must remain readable when the optional v2 factory
        # is unavailable; never import that execution dependency here.
        allowed = {"openai_responses":{"responses_summary":("auto","concise","detailed")},
            "chat_completions":{"chat_summary_field":("reasoning_content","reasoning")},
            "anthropic_messages":{}}[self.protocol]
        if self.reasoning_capability is not None and any(
            key not in allowed or value not in allowed[key] for key,value in self.reasoning_capability.items()):
            raise ValueError("unsupported reasoning capability")
        url = urlsplit(self.base_url)
        if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("invalid endpoint")
        _ = url.port
        if url.path.rstrip("/").endswith(("/responses", "/chat/completions", "/messages")):
            raise ValueError("base URL must not include the operation path")
        if self.reasoning_effort is not None and self.protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise ValueError("reasoning effort requires an OpenAI wire protocol")
        if self.openai_prompt_cache and self.protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise ValueError("prompt cache optimization requires an OpenAI wire protocol")
        if self.credential_mode == "env":
            if self.credential_env is None or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", self.credential_env):
                raise ValueError("environment handle required")
        elif self.credential_env is not None:
            raise ValueError("unexpected environment handle")
        return self


class NativeExtensionPackage(StrictConfig):
    package_root: StrictStr
    manifest_path: StrictStr
    approved_source_digest: StrictStr = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    @model_validator(mode="after")
    def absolute_package_paths(self):
        if not Path(self.package_root).is_absolute() or not Path(self.manifest_path).is_absolute():
            raise ValueError("absolute package paths required")
        return self


class NativeSdkCapabilityConfig(StrictConfig):
    enabled: StrictBool = False
    bounds: ResourceBounds | None = None
    allowed_tool_ids: list[Literal["read_file"]] = Field(default_factory=lambda:["read_file"], min_length=1, max_length=1)
    max_callbacks: StrictInt = Field(default=8, ge=1, le=32)
    max_argument_bytes: StrictInt = Field(default=4096, ge=1, le=65536)
    max_output_bytes: StrictInt = Field(default=8192, ge=1, le=65536)

    @model_validator(mode="after")
    def finite_read_only_callbacks(self):
        if self.enabled:
            if self.bounds is None or self.bounds.requests != 0 or self.bounds.tool_calls != 1:
                raise ValueError("one bounded SDK callback reservation required")
            if self.bounds.output_bytes < self.max_output_bytes:
                raise ValueError("SDK output exceeds callback reservation")
            if self.bounds.wall_seconds < 1:
                raise ValueError("finite SDK callback deadline required")
        elif self.bounds is not None:
            raise ValueError("disabled SDK capability cannot carry a budget")
        return self


def _valid_child_path_scope(value: str) -> bool:
    if not value or value != value.strip() or "\\" in value or ":" in value:
        return False
    if value.startswith("/") or value in {".", "..", "*", "**"} or "**" in value:
        return False
    parts=value.split("/")
    if any(part in {"", ".", ".."} or part.startswith(".") for part in parts):
        return False
    return True


class NativeChildCapabilityConfig(StrictConfig):
    enabled: StrictBool = False
    provider_id: StrictStr | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    depth: Literal[1] = 1
    aggregate_bounds: ResourceBounds | None = None
    model_request_bounds: ResourceBounds | None = None
    tool_call_bounds: ResourceBounds | None = None
    max_model_requests: StrictInt = Field(default=2, ge=1, le=4)
    max_actions: StrictInt = Field(default=2, ge=1, le=4)
    context_chars: StrictInt = Field(default=12000, ge=4096, le=16000)
    #: The trusted Host's grant of child tools. **Local PURE_READ retrieval only**: the three
    #: read tools the Runtime's Native Child contract admits (`native_child.CHILD_TOOL_UNIVERSE`).
    #: It is a HOST configuration value -- nothing a model or a delegation brief supplies can reach
    #: this field -- and it is a ceiling, not a seed: `load_native_backend` hands it to
    #: `NativeChildConfig` unchanged, which validates it again and intersects it with the parent
    #: session's own registry. Defaults to `read_file` so an unedited host document grants exactly
    #: what the frozen pre-extension contract granted.
    allowed_tools: list[Literal["read_file","grep","list_dir"]] = Field(default_factory=lambda:["read_file"], min_length=1, max_length=3)
    allowed_paths: list[StrictStr] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def explicit_bounded_read_scope(self):
        if self.enabled:
            if not self.provider_id or any(value is None for value in (self.aggregate_bounds,self.model_request_bounds,self.tool_call_bounds)):
                raise ValueError("explicit child provider and bounds required")
            if not self.allowed_paths or not all(_valid_child_path_scope(value) for value in self.allowed_paths):
                raise ValueError("explicit relative child paths required")
            if len(self.allowed_paths)!=len(set(self.allowed_paths)):
                raise ValueError("duplicate child path scope")
            if len(self.allowed_tools)!=len(set(self.allowed_tools)):
                raise ValueError("duplicate child tool grant")
            aggregate=self.aggregate_bounds
            model=self.model_request_bounds
            tool=self.tool_call_bounds
            if aggregate.requests<1 or aggregate.requests>self.max_model_requests or aggregate.tool_calls<1 or aggregate.tool_calls>self.max_actions:
                raise ValueError("child aggregate exceeds finite request/action limits")
            if model.requests!=1 or model.tool_calls!=0 or tool.requests!=0 or tool.tool_calls!=1:
                raise ValueError("child model/tool reservations must be one action each")
            if any(model.model_dump()[key]>aggregate.model_dump()[key] or tool.model_dump()[key]>aggregate.model_dump()[key]
                   for key in ("tokens","output_bytes","wall_seconds")):
                raise ValueError("per-action child bounds exceed aggregate slice")
        elif any(value is not None for value in (self.provider_id,self.aggregate_bounds,self.model_request_bounds,self.tool_call_bounds)) or self.allowed_paths:
            raise ValueError("disabled child capability cannot carry provider, budget, or paths")
        return self


class NativeCapabilitiesConfig(StrictConfig):
    sdk: NativeSdkCapabilityConfig = Field(default_factory=NativeSdkCapabilityConfig)
    child: NativeChildCapabilityConfig = Field(default_factory=NativeChildCapabilityConfig)


class NativeIsolatedCheckConfig(StrictConfig):
    """G03.4 S3-a: the Host's Core-visible isolated-check policy, version 1 only.

    Declaring it is what lets a declared `run_tests` check run in the isolated copy. It is also
    what the backend writes into the per-task sidecar; a config without it leaves the mechanism
    disabled and PROCESS-SCOPE-01 refusing exactly as before.
    """

    version: StrictInt = Field(ge=1, le=1)
    interpreter_path: StrictStr
    interpreter_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    staging_root: StrictStr
    writable_subdir: StrictStr = "results"
    max_timeout_s: StrictInt = Field(default=300, ge=1, le=3600)

    @model_validator(mode="after")
    def absolute_and_plain(self):
        for value in (self.interpreter_path, self.staging_root):
            if not Path(value).is_absolute():
                raise ValueError("absolute isolation paths required")
        if (self.writable_subdir != self.writable_subdir.strip()
                or "/" in self.writable_subdir or chr(92) in self.writable_subdir
                or self.writable_subdir in (".", "..")):
            raise ValueError("invalid writable subdirectory")
        return self


class NativeRepairFixtureConfig(StrictConfig):
    workspace: StrictStr
    request_id: StrictStr = Field(min_length=1, max_length=128)
    prompt_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    # Core owns native_repair_policy validation and checks authorization for every resource.
    policy: dict[StrictStr, object]


def _autonomy_relative_path(value: str) -> bool:
    """Canonical relative names for a Windows isolation input or supply manifest."""
    if len(value) > 512 or re.search(r'[\x00-\x1f\\:<>|?*"]', value):
        return False
    for component in value.split("/"):
        if not component or component != component.strip() or component.endswith("."):
            return False
        if re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])", component.split(".", 1)[0]):
            return False
    return True


def _check_autonomy_supply_manifest(value):
    if (type(value) is not dict or len(value) > 8192
            or len({name.casefold() for name in value}) != len(value)
            or any(not _autonomy_relative_path(name) or type(digest) is not str
                   or not re.fullmatch(r"[0-9a-f]{64}", digest) for name, digest in value.items())):
        raise ValueError("invalid autonomous supply manifest")
    return value


class NativeAutonomySupplyRef(StrictConfig):
    path: StrictStr = Field(min_length=1, max_length=4096)
    sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def local_absolute_file(self):
        path = Path(self.path)
        if (not path.is_absolute() or self.path.startswith(("\\\\", "//"))
                or any(part in {".", ".."} for part in self.path.replace("\\", "/").split("/"))
                or "\x00" in self.path or any(":" in part for part in path.parts[1:])):
            raise ValueError("absolute local supply manifest path required")
        return self


class NativeAutonomousCheckConfig(StrictConfig):
    """Private workspace registration. A renderer can select a mode, not a recipe."""

    recipe_id: Literal["pytest_g03_v1"]
    workspace: StrictStr
    argv: list[StrictStr] = Field(min_length=2, max_length=32)
    cwd: StrictStr = "."
    timeout_s: StrictInt = Field(ge=1, le=3600)
    input_paths: list[StrictStr] = Field(min_length=1, max_length=64)
    oracle_paths: list[StrictStr] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def finite_pytest_recipe(self):
        flags = {"-q", "-v", "-vv", "-x", "-ra", "--disable-warnings"}
        selectors = [arg for arg in self.argv[1:] if arg not in flags]
        if (self.argv[0] != "pytest" or not selectors
                or any(arg.startswith("-") or not _autonomy_relative_path(arg) for arg in selectors)
                or len({arg.casefold() for arg in self.argv[1:]}) != len(self.argv) - 1):
            raise ValueError("unregistered pytest arguments")
        if not Path(self.workspace).is_absolute() or self.cwd != "." and not _autonomy_relative_path(self.cwd):
            raise ValueError("invalid autonomous check root")
        for paths in (self.input_paths, self.oracle_paths):
            if (any(not _autonomy_relative_path(name) for name in paths)
                    or len({name.casefold() for name in paths}) != len(paths)):
                raise ValueError("invalid autonomous check paths")
        if any(not any(oracle == source or oracle.startswith(source + "/") for source in self.input_paths)
               for oracle in self.oracle_paths):
            raise ValueError("oracle paths must be included in check input paths")
        return self


class NativeCodingCheckConfig(StrictConfig):
    source: StrictStr
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    timeout_s: StrictInt = Field(ge=1, le=300)


class NativeCodingChildrenConfig(StrictConfig):
    enabled: StrictBool = False
    publish_mode: Literal["service_managed", "local_owner_handle_lock"] = "service_managed"
    publisher_sid: StrictStr | None = Field(default=None, pattern=r"^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$")
    publisher_anchor: StrictStr | None = None
    child_bounds: ResourceBounds
    parent_floor: ResourceBounds
    tool_call_bounds: ResourceBounds | None = None
    child_check: NativeCodingCheckConfig | None = None
    max_workers: StrictInt = Field(default=2, ge=1, le=3)


class AdvisorySnapshot(StrictConfig):
    kind: Literal["memory_graph", "skillforge", "reviewed_input"]
    workspace: StrictStr
    root: StrictStr = Field(repr=False)
    path: StrictStr = Field(repr=False)
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$", repr=False)
    project: StrictStr = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    disclosure: Literal["PUBLIC", "RESTRICTED", "REDACTED"] = "RESTRICTED"
    disclose_ref_safe: StrictBool = False

    @model_validator(mode="after")
    def absolute_paths(self):
        if not all(Path(value).is_absolute() for value in (self.workspace, self.root, self.path)):
            raise ValueError("advisory registration requires absolute paths")
        return self


class AdvisoryConfig(StrictConfig):
    memory_graph: StrictBool = False
    retrieval_policy: StrictBool = False
    skillforge: StrictBool = False
    snapshots: list[AdvisorySnapshot] = Field(default_factory=list, max_length=64, repr=False)

    @model_validator(mode="after")
    def unique_registrations(self):
        bindings = {(str(Path(row.workspace).resolve()), row.kind) for row in self.snapshots}
        if len(bindings) != len(self.snapshots):
            raise ValueError("duplicate advisory registration")
        return self


class NativeHostConfig(StrictConfig):
    advisory: AdvisoryConfig = Field(default_factory=AdvisoryConfig)
    schema_name: Literal["zonghe-native-desktop"] = Field(alias="schema")
    version: StrictInt = Field(ge=1, le=1)
    model_contract_version: StrictInt = Field(ge=2, le=2)
    profile: Literal["production", "test"]
    live_enabled: StrictBool = False
    core_root: StrictStr
    runtime_root: StrictStr
    workspace_allowlist: list[StrictStr] = Field(min_length=1, max_length=64)
    task_budget: ResourceBounds
    model_request_bounds: ResourceBounds
    tool_call_bounds: ResourceBounds
    task_max_turns: StrictInt = Field(default=10, ge=1, le=256)
    native_file_max_bytes: StrictInt | None = Field(default=None, ge=1, le=MAX_NATIVE_FILE_BYTES)
    capabilities: list[Literal["read", "write", "command", "network", "spawn_process"]] = Field(default_factory=lambda: ["read"])
    tool_effects: dict[StrictStr, Literal["PURE_READ", "RECONCILABLE_WRITE", "IDEMPOTENT_COMMAND", "NON_IDEMPOTENT_COMMAND"]] = Field(default_factory=dict)
    tool_descriptors: dict[StrictStr, dict] = Field(default_factory=dict)
    extension_packages: list[NativeExtensionPackage] = Field(default_factory=list, max_length=64)
    enabled_extensions: list[StrictStr] = Field(default_factory=list, max_length=64)
    mcp_contracts: list["HostMcpContract"] = Field(default_factory=list,max_length=64)
    advisory_hooks: StrictBool = False
    mcp_environment_recipes: dict[StrictStr,dict[StrictStr,StrictStr]] = Field(default_factory=dict,repr=False)
    mcp_credential_recipes: dict[StrictStr,list[NativeMcpCredentialBinding]] = Field(default_factory=dict,max_length=64,repr=False)
    tool_search: StrictBool = False
    extension_registration_revision: StrictInt = Field(default=1, ge=1)
    toolbridge_snapshot: NativeSnapshotRegistration | None = None
    catalog_registrations: list[NativeCatalogRegistration] = Field(default_factory=list, max_length=1024)
    mcp_resource_settings: list[NativeExtensionResourceSetting] = Field(default_factory=list, max_length=64)
    permission_profile: StrictStr | None = None
    commands: "NativeCommandsConfig" = Field(default_factory=lambda: NativeCommandsConfig())
    git: "NativeGitHostConfig" = Field(default_factory=lambda: NativeGitHostConfig())
    jobs: "NativeJobsHostConfig" = Field(default_factory=lambda: NativeJobsHostConfig())
    native_capabilities: NativeCapabilitiesConfig = Field(default_factory=NativeCapabilitiesConfig)
    coding_children: NativeCodingChildrenConfig | None = None
    #: Absent means OFF. Present means the Host asks Core to admit isolated checks for this task.
    isolated_check: NativeIsolatedCheckConfig | None = None
    repair_fixture: NativeRepairFixtureConfig | None = None
    autonomy_mode: AutonomyMode | None = None
    autonomous_checks: list[NativeAutonomousCheckConfig] = Field(default_factory=list, max_length=32)
    autonomy_supply_manifest: dict[StrictStr, StrictStr] = Field(default_factory=dict, max_length=8192)
    autonomy_supply_manifest_ref: NativeAutonomySupplyRef | None = Field(default=None, repr=False)
    provider: NativeProviderConfig

    @model_serializer(mode="wrap")
    def omit_unconfigured_optional_policies(self, handler):
        value = handler(self)
        if self.advisory == AdvisoryConfig():
            value.pop("advisory", None)
        if self.repair_fixture is None:
            value.pop("repair_fixture", None)
        if self.native_file_max_bytes is None:
            value.pop("native_file_max_bytes", None)
        if self.coding_children is None:
            value.pop("coding_children", None)
        for name in ("autonomy_mode", "autonomous_checks", "autonomy_supply_manifest", "autonomy_supply_manifest_ref"):
            if not getattr(self, name):
                value.pop(name, None)
        return value

    @model_validator(mode="after")
    def host_limits(self):
        if self.coding_children is not None and self.coding_children.enabled:
            coding = self.coding_children
            if (coding.publish_mode == "service_managed") != bool(coding.publisher_sid):
                raise ValueError("only the service publisher requires a configured service SID")
            if not {"read", "write"} <= set(self.capabilities):
                raise ValueError("coding delegation requires an admitted read/write profile")
            if self.provider.credential_mode != "none" or not numeric_loopback(urlsplit(self.provider.base_url).hostname):
                raise ValueError("coding delegation requires a credential-free local model endpoint")
            if coding.publisher_anchor is not None and not Path(coding.publisher_anchor).is_absolute():
                raise ValueError("coding publisher anchor must be absolute")
            if (coding.child_bounds.requests < 2 or coding.child_bounds.tool_calls < 1
                    or coding.child_bounds.wall_seconds < 1 or coding.parent_floor.tool_calls < 1):
                raise ValueError("coding delegation requires finite child and parent bounds")
            child_tool = coding.tool_call_bounds or self.tool_call_bounds
            if coding.child_check is not None:
                recipe = coding.child_check
                if ("command" not in self.capabilities or self.isolated_check is None
                        or self.tool_effects.get("run_tests") != "NON_IDEMPOTENT_COMMAND"
                        or coding.child_bounds.tool_calls < 2 or recipe.timeout_s > child_tool.wall_seconds
                        or not Path(recipe.source).is_absolute()
                        or any(Path(recipe.source).resolve().is_relative_to(Path(path).resolve())
                               for path in self.workspace_allowlist)):
                    raise ValueError("coding child check requires a private trusted G03 recipe and bounds")
            for bounds in (self.model_request_bounds, child_tool):
                if any(value > getattr(coding.child_bounds, key) for key, value in bounds.model_dump().items()):
                    raise ValueError("coding delegation per-action bounds exceed its child slice")
        if "autonomy_mode" in self.model_fields_set and self.autonomy_mode is None:
            raise ValueError("explicit null autonomy mode")
        if self.autonomous_checks:
            if (not self.commands.enabled or "command" not in self.capabilities
                    or self.tool_effects.get("run_tests") != "NON_IDEMPOTENT_COMMAND"
                    or not any(item.alias == "pytest" and item.sha256 is not None
                               for item in self.commands.executables)):
                raise ValueError("autonomous checks require a content-bound pytest grant")
            workspaces = {Path(path).resolve() for path in self.workspace_allowlist}
            seen = set()
            timeout = self.tool_call_bounds.wall_seconds
            if self.isolated_check is not None:
                timeout = min(timeout, self.isolated_check.max_timeout_s)
            if self.commands.enabled:
                timeout = min(timeout, self.commands.max_timeout_s)
            for check in self.autonomous_checks:
                workspace = Path(check.workspace).resolve()
                key = (workspace, tuple(check.argv), check.cwd.casefold())
                if workspace not in workspaces or key in seen or check.timeout_s > timeout:
                    raise ValueError("autonomous check does not match a unique bounded workspace grant")
                seen.add(key)
        _check_autonomy_supply_manifest(self.autonomy_supply_manifest)
        if "autonomy_supply_manifest_ref" in self.model_fields_set:
            reference = self.autonomy_supply_manifest_ref
            if reference is None or "autonomy_supply_manifest" in self.model_fields_set:
                raise ValueError("one explicit autonomy supply manifest source required")
            path = Path(reference.path).resolve()
            if any(path.is_relative_to(Path(root).resolve()) for root in self.workspace_allowlist):
                raise ValueError("supply manifest must stay outside workspace")
        if self.repair_fixture is not None:
            workspace = Path(self.repair_fixture.workspace)
            if (self.profile != "test" or self.live_enabled or not workspace.is_absolute()
                    or workspace.resolve() not in {Path(path).resolve() for path in self.workspace_allowlist}):
                raise ValueError("repair fixture requires an authorized offline test workspace")
        if self.git.enabled:
            if "read" not in self.capabilities or any(self.tool_effects.get(name) != "PURE_READ" for name in ("git_status", "git_diff")):
                raise ValueError("Git read capability and explicit effects required")
            if self.git.max_output_bytes > self.tool_call_bounds.output_bytes or self.git.max_timeout_s > self.tool_call_bounds.wall_seconds:
                raise ValueError("Git limits exceed reservation")
        if self.jobs.enabled:
            if "command" not in self.capabilities or self.tool_effects.get("job_start") != "NON_IDEMPOTENT_COMMAND" or self.tool_effects.get("job_kill") != "NON_IDEMPOTENT_COMMAND":
                raise ValueError("job command capability and explicit effects required")
            if any(self.tool_effects.get(name) != "PURE_READ" for name in ("job_list", "job_output")):
                raise ValueError("job read effects required")
            if self.jobs.max_output_bytes > self.tool_call_bounds.output_bytes or self.jobs.max_lifetime_s > self.tool_call_bounds.wall_seconds:
                raise ValueError("job lifetime/output exceed reservation")
        if len(self.enabled_extensions) != len(set(self.enabled_extensions)):
            raise ValueError("duplicate extension enablement")
        for name, recipe in self.mcp_credential_recipes.items():
            if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",name) or not 1<=len(recipe)<=16
                    or len({row.env_name for row in recipe})!=len(recipe)):
                raise ValueError("invalid MCP credential recipe")
        for contract in self.mcp_contracts:
            ref = contract.environment_recipe_ref
            if "mcp_review" in contract.startup_descriptor and ref is not None:
                if contract.transport!="stdio" or ref in self.mcp_environment_recipes or ref not in self.mcp_credential_recipes:
                    raise ValueError("reviewed MCP recipe requires credential handles")
        aliases = {row.alias for row in self.catalog_registrations}
        if len(aliases) != len(self.catalog_registrations) or aliases & {"tool_search", "call_catalog_tool"}:
            raise ValueError("duplicate or reserved catalog alias")
        if self.catalog_registrations and (self.toolbridge_snapshot is None
                or {row.action for row in self.catalog_registrations}
                - {tool.action for contract in self.mcp_contracts for tool in contract.reviewed_tools}):
            raise ValueError("catalog registration requires a snapshot and reviewed MCP actions")
        reviewed_resources = {(c.extension_id, c.resource_id): c for c in self.mcp_contracts
                              if "mcp_review" in c.startup_descriptor}
        selected = {(row.extension_id, row.resource_id): row for row in self.mcp_resource_settings}
        if len(selected) != len(self.mcp_resource_settings) or any(
            key not in reviewed_resources or reviewed_resources[key].package_digest != row.version_id
            for key, row in selected.items()
        ):
            raise ValueError("unknown MCP resource or reviewed package version")
        if len(self.tool_descriptors) > 128 or len(json.dumps(self.tool_descriptors).encode("utf-8")) > 262144:
            raise ValueError("bounded trusted descriptors required")
        if self.enabled_extensions and not self.extension_packages:
            raise ValueError("extension packages required")
        if self.model_request_bounds.requests != 1 or self.model_request_bounds.tool_calls != 0:
            raise ValueError("invalid model reservation")
        if self.tool_call_bounds.requests != 0 or self.tool_call_bounds.tool_calls != 1:
            raise ValueError("invalid tool reservation")
        if self.task_budget.requests < 1 or self.task_budget.tokens < 1 or self.task_budget.output_bytes < 1 or self.task_budget.wall_seconds < 1:
            raise ValueError("positive task limits required")
        if self.model_request_bounds.tokens < 1 or self.model_request_bounds.output_bytes < 1 or self.model_request_bounds.wall_seconds < 1:
            raise ValueError("positive model limits required")
        if self.tool_call_bounds.output_bytes < 1 or self.tool_call_bounds.wall_seconds < 1:
            raise ValueError("positive tool limits required")
        for bounds in (self.model_request_bounds, self.tool_call_bounds):
            if any(value > self.task_budget.model_dump()[key] for key, value in bounds.model_dump().items()):
                raise ValueError("dispatch limits exceed task limits")
        if self.provider.request_timeout_seconds > self.model_request_bounds.wall_seconds:
            raise ValueError("request timeout exceeds reservation")
        if self.provider.max_output_tokens > self.model_request_bounds.tokens:
            raise ValueError("output token limit exceeds reservation")
        if self.native_capabilities.sdk.enabled:
            if "command" not in self.capabilities or self.tool_effects.get("run_code")!="NON_IDEMPOTENT_COMMAND":
                raise ValueError("SDK run_code requires explicit Core command authorization")
            sdk_bounds=self.native_capabilities.sdk.bounds
            if sdk_bounds is None or sdk_bounds.output_bytes>self.task_budget.output_bytes or sdk_bounds.wall_seconds>self.task_budget.wall_seconds:
                raise ValueError("SDK callback limits exceed task budget")
        if self.native_capabilities.child.enabled:
            child=self.native_capabilities.child
            if "read" not in self.capabilities or self.tool_effects.get("delegate_subagent")!="PURE_READ":
                raise ValueError("child delegation requires explicit Core read authorization")
            if child.provider_id!=self.provider.provider_id:
                raise ValueError("child provider must be explicitly selected from configured provider ids")
            for child_bounds in (child.aggregate_bounds,child.model_request_bounds,child.tool_call_bounds):
                if child_bounds is None or any(value>self.task_budget.model_dump()[key] for key,value in child_bounds.model_dump().items()):
                    raise ValueError("child budget exceeds task budget")
        if self.model_request_bounds.output_bytes > 8 << 20:
            raise ValueError("model capture limit too large")
        if any(not Path(p).is_absolute() for p in [self.core_root, self.runtime_root, *self.workspace_allowlist]):
            raise ValueError("absolute host paths required")
        if self.permission_profile is not None and not Path(self.permission_profile).is_absolute():
            raise ValueError("absolute permission profile required")
        if (self.profile == "production" or self.live_enabled) and self.provider.protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise NativeConfigError(PROTOCOL_UNSUPPORTED_IN_V01)
        if self.profile == "production":
            url = urlsplit(self.provider.base_url)
            loopback = numeric_loopback(url.hostname)
            if self.provider.credential_mode != "none" and not loopback and url.scheme != "https":
                raise ValueError("credentialed remote endpoint requires HTTPS")
            if (self.provider.credential_env == "OPENAI_API_KEY"
                    and endpoint_origin(self.provider.base_url) != ("https", "api.openai.com", 443)):
                raise ValueError("OpenAI preset credential requires the OpenAI origin")
            if self.provider.protocol == "openai_responses":
                if not declared_reservation_covers(window_tokens=self.provider.context_window_tokens,
                    output_tokens=self.provider.max_output_tokens, dispatch_tokens=self.model_request_bounds.tokens,
                    task_tokens=self.task_budget.tokens):
                    raise ValueError("Responses requires total context capacity reserved per request")
                child = self.native_capabilities.child
                if child.enabled and (not declared_reservation_covers(
                        window_tokens=self.provider.context_window_tokens, output_tokens=self.provider.max_output_tokens,
                        dispatch_tokens=child.model_request_bounds.tokens, task_tokens=child.aggregate_bounds.tokens)
                        or self.provider.request_timeout_seconds > child.model_request_bounds.wall_seconds):
                    raise ValueError("Responses child reservation must cover context capacity and timeout")
                if self.provider.credential_mode != "env" and not loopback:
                    raise ValueError("Responses requires an environment credential handle")
            if not self.live_enabled:
                raise ValueError("production requires explicit live authorization and credential handle")
            if self.provider.credential_mode == "none":
                # An unauthenticated model service is admissible only as an explicitly
                # live-enabled numeric-loopback endpoint. A remote host keeps the original
                # obligation to present a real credential handle; nothing may mint a fake one.
                if not loopback:
                    raise ValueError("credential-free production requires numeric loopback endpoint")
        else:
            if self.live_enabled or self.provider.credential_mode != "none":
                raise ValueError("test profile cannot use live credentials")
            if not numeric_loopback(urlsplit(self.provider.base_url).hostname):
                raise ValueError("test endpoint must be numeric loopback")
        return self


class NativeExecutable(StrictConfig):
    alias: StrictStr = Field(min_length=1, max_length=128)
    path: StrictStr
    #: A8: the content digest of a user-granted binding (settings intent
    #: ``commands_executables``). Absent (legacy / hand-authored entries) keeps the
    #: historical absolute-path + existence contract; present means load_native_backend
    #: re-verifies the file's digest at every Host composition and fails closed on drift.
    sha256: StrictStr | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class NativeCommandsConfig(StrictConfig):
    enabled: StrictBool = False
    executables: list[NativeExecutable] = Field(default_factory=list, max_length=32)
    max_output_bytes: StrictInt = Field(default=65536, ge=1, le=8 << 20)
    max_timeout_s: StrictInt = Field(default=30, ge=1, le=300)

    @model_validator(mode="after")
    def explicit_host_executables(self):
        if self.enabled and not self.executables:
            raise ValueError("explicit executable paths required")
        if any(not Path(item.path).is_absolute() for item in self.executables):
            raise ValueError("absolute executable paths required")
        return self


class NativeGitHostConfig(StrictConfig):
    enabled: StrictBool = False
    git_executable: StrictStr | None = None
    repo_local_config_sha256: StrictStr | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    max_output_bytes: StrictInt = Field(default=65536, ge=1, le=8 << 20)
    max_timeout_s: StrictInt = Field(default=30, ge=1, le=300)
    max_paths: StrictInt = Field(default=256, ge=1, le=1024)
    max_metadata_bytes: StrictInt = Field(default=32768, ge=1024, le=65536)

    @model_validator(mode="after")
    def explicit_reviewed_program(self):
        if self.enabled and (not self.git_executable or not Path(self.git_executable).is_absolute() or not self.repo_local_config_sha256):
            raise ValueError("reviewed Git executable/config digest required")
        if not self.enabled and (self.git_executable is not None or self.repo_local_config_sha256 is not None):
            raise ValueError("disabled Git capability cannot carry program bindings")
        return self


class NativeJobsHostConfig(StrictConfig):
    enabled: StrictBool = False
    executables: list[NativeExecutable] = Field(default_factory=list, max_length=32)
    max_lifetime_s: StrictInt = Field(default=30, ge=1, le=300)
    max_output_bytes: StrictInt = Field(default=65536, ge=1, le=8 << 20)
    max_argument_bytes: StrictInt = Field(default=65536, ge=1, le=65536)
    max_live_jobs: StrictInt = Field(default=3, ge=1, le=3)
    max_total_jobs: StrictInt = Field(default=128, ge=1, le=128)
    # G11 B5 -- the Host decision that makes the terminal surface reachable in production.
    # Default OFF: ordinary jobs keep closing stdin and every existing baseline is unchanged.
    # A terminal is a USER surface; enabling it here is what lets the Host construct
    # `NativeTerminalRegistry` over the session's job registry. It is NOT part of the Core
    # JobContract -- Core neither sees nor bounds stdin mode; the jobs config already bounds
    # lifetime/bytes and the executables allowlist bounds what a terminal can start.
    interactive_stdin: StrictBool = False

    @model_validator(mode="after")
    def explicit_owned_programs(self):
        if self.enabled and not self.executables:
            raise ValueError("job executable aliases required")
        if any(not Path(item.path).is_absolute() for item in self.executables) or len({item.alias for item in self.executables}) != len(self.executables):
            raise ValueError("unique absolute job executable aliases required")
        if not self.enabled and self.executables:
            raise ValueError("disabled jobs cannot carry executable bindings")
        if self.interactive_stdin and not self.enabled:
            raise ValueError("interactive stdin requires enabled jobs")
        return self


NativeHostConfig.model_rebuild()


@dataclass(frozen=True)
class NativeProviderOption:
    provider_id: str
    name: str
    model: str
    protocol: str
    configured: bool | None
    selected: bool = True
    execution_ready: bool = True


class _LocalTestTransport(CancellableTransport):
    """Only the explicit test profile strips authentication and ignores proxies."""
    @staticmethod
    def _without_credentials(request):
        if not ipaddress.ip_address(urlsplit(request.url).hostname).is_loopback:
            raise NativeConfigError("TEST_ENDPOINT_INVALID")
        return replace(request, headers={k:v for k,v in request.headers.items()
            if k.lower() not in {"authorization", "x-api-key", "proxy-authorization"}})

    def send(self, request, *, timeout_s):
        return super().send(self._without_credentials(request), timeout_s=timeout_s)

    def send_split(self, request, *, connect_timeout_s, request_timeout_s):
        return super().send_split(self._without_credentials(request), connect_timeout_s=connect_timeout_s, request_timeout_s=request_timeout_s)

    def stream(self, request, *, timeout_s):
        return super().stream(self._without_credentials(request), timeout_s=timeout_s)


_USE_PARENT_PRESENTATION = object()


class NativeProviderService:
    def __init__(self, config: NativeProviderConfig, *, test_profile: bool, max_output_bytes: int):
        self.config = config
        self.test_profile = test_profile
        self.selected_provider_id = config.provider_id
        self.max_output_bytes = max_output_bytes
        # A credential-free service has no handle to probe: the host document itself
        # (loopback-only in production) is the whole configuration statement.
        self._configured_state = True if test_profile or config.credential_mode == "none" else None
        self._presentation = None
        self._activity = None

    def set_presentation(self, callback):
        self._presentation = callback

    def set_activity(self, callback):
        self._activity = callback

    def catalogue(self):
        # Metadata only: never call WindowsCredentialStore.configured or os.getenv here.
        return (NativeProviderOption(self.config.provider_id, self.config.name, self.config.model,
            self.config.protocol, self._configured_state),)

    def _credential(self, spec):
        if self.test_profile or self.config.credential_mode == "none":
            # No handle exists and none may be invented; no environment or store access.
            return ""
        if self.config.credential_mode == "windows":
            try:
                value = WindowsCredentialStore().resolve(spec)
            except ProviderFailure as exc:
                if exc.kind is ProviderFailureKind.MISSING_CREDENTIAL:
                    self._configured_state = False
                raise
            self._configured_state = True
            return value
        value = os.environ.get(self.config.credential_env, "")
        if not value:
            self._configured_state = False
            raise ProviderFailure("credential handle unavailable", kind=ProviderFailureKind.MISSING_CREDENTIAL, provider_id=spec.provider_id)
        self._configured_state = True
        return value

    def preflight_credential_state(self):
        if self.config.credential_mode == "none":
            return "NOT_REQUIRED"
        if self.config.credential_mode == "windows":
            return "UNVERIFIED"
        return "PRESENT" if os.environ.get(self.config.credential_env, "").strip() else "MISSING"

    def preflight_probe(self):
        """One standalone probe, using the saved deployment and no task data."""
        from time import monotonic
        from ..runtime.budgeted_model import WindowRequestGateError, reserve_active_window_gate
        from ..runtime.native_model import strict_json
        from ..runtime.provider_transport import HttpRequest

        started = monotonic()
        attempt_count = 0
        http_status = None
        credential = self.preflight_credential_state()

        def result(status, code, usage=None):
            return dict(status=status, code=code, attemptCount=attempt_count, httpStatus=http_status,
                        elapsedMs=max(0, round((monotonic() - started) * 1000)), usage=usage,
                        credentialState=credential)

        protocol = self.config.protocol
        if protocol not in LIVE_SUPPORTED_PROTOCOLS:
            return result("REFUSED", "PROBE_PROTOCOL_UNSUPPORTED")
        adapter = self.adapter(self.config.provider_id)
        try:
            secret = self._credential(adapter.spec)
        except ProviderFailure:
            credential = "MISSING"
            return result("REFUSED", "MISSING_CREDENTIAL")
        if secret:
            credential = "PRESENT"
        if len(secret) > 4096 or any(ord(char) < 32 or ord(char) > 126 for char in secret):
            return result("REFUSED", "PROBE_CREDENTIAL_INVALID")

        base = self.config.base_url.rstrip("/")
        if not urlsplit(base).path:
            base += "/v1"
        limit = min(64, self.config.max_output_tokens)
        body = dict(model=self.config.model, stream=False)
        if protocol == "openai_responses":
            route = "/responses"
            body.update(input="Reply OK.", max_output_tokens=limit, store=False)
        else:
            route = "/chat/completions"
            body.update(messages=[dict(role="user", content="Reply OK.")], max_completion_tokens=limit)
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if secret:
            headers["Authorization"] = "Bearer " + secret
        transport = CancellableTransport(provider_id=self.config.provider_id, max_response_bytes=65536,
                                         use_proxy=not numeric_loopback(urlsplit(base).hostname))
        request = HttpRequest(base + route, headers, json.dumps(body).encode("utf-8"))
        try:
            reserve_active_window_gate(provider_id=self.config.provider_id, action_class="model_request")
        except WindowRequestGateError as exc:
            code = "WINDOW_REQUEST_CAP_EXCEEDED" if exc.error_code == "WINDOW_REQUEST_CAP_EXCEEDED" else "PROBE_WINDOW_GATE_REFUSED"
            return result("REFUSED", code)
        attempt_count = 1
        try:
            response = transport.send(request, timeout_s=8)
        except ProviderFailure as exc:
            return result("UNKNOWN", "REQUEST_TIMEOUT" if exc.kind is ProviderFailureKind.TIMEOUT else "PROBE_TRANSPORT_UNKNOWN")
        http_status = response.status
        if http_status != 200:
            failure = adapter._http_failure(response)
            kinds = {ProviderFailureKind.AUTHENTICATION_FAILED, ProviderFailureKind.QUOTA_EXHAUSTED,
                     ProviderFailureKind.RATE_LIMITED, ProviderFailureKind.SERVER_ERROR,
                     ProviderFailureKind.MODEL_UNAVAILABLE, ProviderFailureKind.CONTEXT_LENGTH_EXCEEDED}
            return result("FAILED", failure.kind.value if failure.kind in kinds else "PROBE_HTTP_ERROR")
        try:
            document = strict_json(response.body.decode("utf-8"))
            if not isinstance(document, dict):
                raise ValueError
            raw_usage = document.get("usage")
            count = adapter._usage(raw_usage)
            usage = None
            if (isinstance(raw_usage, dict) and type(raw_usage.get("total_tokens")) is int
                    and count.total_tokens == raw_usage["total_tokens"]
                    and count.input_tokens is not None and count.output_tokens is not None):
                fields = dict(inputTokens=count.input_tokens, outputTokens=count.output_tokens,
                              totalTokens=count.total_tokens, cachedTokens=count.cached_input_tokens,
                              reasoningTokens=count.reasoning_tokens)
                if all(value is None or 0 <= value <= 1 << 30 for value in fields.values()):
                    usage = fields
            text = self._probe_text(protocol, document)
        except (ValueError, TypeError, AttributeError, RecursionError):
            return result("UNKNOWN", "PROBE_RESPONSE_UNKNOWN")
        if text is not None and text.strip().casefold() in ("ok", "ok."):
            return result("PASS", "OK", usage)
        return result("FAILED", "PROBE_INCOMPLETE", usage)

    @staticmethod
    def _probe_text(protocol, document):
        if protocol == "openai_responses":
            if document.get("status") != "completed" or document.get("error") is not None:
                return None
            output = document.get("output")
            if not isinstance(output, list):
                raise ValueError
            parts = [part for item in output if item.get("type") == "message" for part in item.get("content", [])]
            if any(part.get("type") == "refusal" for part in parts):
                return None
            return "".join(part["text"] for part in parts if part.get("type") == "output_text"
                           and isinstance(part.get("text"), str))
        choices = document.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise ValueError
        choice = choices[0]
        message = choice.get("message", {})
        content = message.get("content")
        return content if choice.get("finish_reason") == "stop" and not message.get("refusal") and isinstance(content, str) else None

    @staticmethod
    def ensure_ready():
        try:
            from ..runtime.native_model import NativeModelAdapter
        except ImportError:
            raise NativeConfigError("MODEL_CONTRACT_V2_UNAVAILABLE") from None
        return NativeModelAdapter

    def adapter(self, provider_id, *, on_presentation=_USE_PARENT_PRESENTATION, on_activity=_USE_PARENT_PRESENTATION, **kwargs):
        if provider_id != self.config.provider_id:
            raise NativeConfigError("PROVIDER_PROTOCOL_UNAVAILABLE")
        if not self.test_profile and self.config.protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise NativeConfigError(PROTOCOL_UNSUPPORTED_IN_V01)
        NativeModelAdapter = self.ensure_ready()
        streaming = self.config.streaming if self.config.streaming is not None else not self.test_profile
        spec = ProviderSpec(provider_id=provider_id, model=self.config.model, base_url=self.config.base_url,
            api_key_env=self.config.credential_env or "ZONGHE_HOST_CREDENTIAL_HANDLE",
            connect_timeout_s=min(10, self.config.request_timeout_seconds), request_timeout_s=self.config.request_timeout_seconds,
            streaming=streaming,
            rate_limit=RateLimitProfile(max_retries=0 if self.test_profile else 2, max_retry_after_s=15))
        reasoning = dict(self.config.reasoning_capability or {})
        if self.config.reasoning_effort is not None:
            reasoning["reasoning_effort"] = self.config.reasoning_effort
        # G01 slice A: the immutable non-secret deployment declaration. Built only
        # when the Host declared a continuation contract; it carries no credential
        # material and is handed to the adapter for the early gate to verify.
        declaration = None
        if self.config.continuation_contract is not None:
            from ..runtime.native_repair import HostModelDeclarationV1, endpoint_digest_of
            declaration = HostModelDeclarationV1(provider_id=self.config.provider_id, model=self.config.model,
                original_protocol=self.config.protocol,
                endpoint_digest=endpoint_digest_of(self.config.base_url, self.config.protocol),
                continuation_contract=self.config.continuation_contract,
                reasoning_capability=reasoning, streaming=streaming)
        transport = _LocalTestTransport(provider_id=provider_id, max_response_bytes=self.max_output_bytes, use_proxy=False) if self.test_profile else (
            # Credential-free production is loopback-only by validation. Task content
            # addressed to 127.0.0.1 must never transit a configured system proxy.
            CancellableTransport(provider_id=provider_id, max_response_bytes=self.max_output_bytes, use_proxy=False)
            if numeric_loopback(urlsplit(self.config.base_url).hostname) else None)
        presentation=self._presentation if on_presentation is _USE_PARENT_PRESENTATION else on_presentation
        # Existing child factories opt out of presentation. They also opt out
        # of activity unless an independent explicit observer was supplied.
        activity=(self._activity if on_presentation is _USE_PARENT_PRESENTATION else None) if on_activity is _USE_PARENT_PRESENTATION else on_activity
        # WP04: the declared window (or the explicit unknown) rides with the adapter.
        from ..runtime.model_window import SOURCE_DECLARED, SOURCE_UNKNOWN, ModelWindow
        window=ModelWindow(
            context_window_tokens=self.config.context_window_tokens,
            output_reserve_tokens=self.config.max_output_tokens,
            source=SOURCE_DECLARED if self.config.context_window_tokens is not None else SOURCE_UNKNOWN)
        from ..runtime.cache_marker import CacheMarkerConfig
        cache_config = CacheMarkerConfig(
            enabled=self.config.openai_prompt_cache is True,
            capability=(self.config.prompt_cache_capability or "") if not self.test_profile else "",
            model_id=self.config.model,
        )
        return NativeModelAdapter(spec, protocol=self.config.protocol, transport=transport, credential_resolver=self._credential,
            on_presentation=presentation,
            on_activity=activity,reasoning_capability=reasoning, production_wire=not self.test_profile,
            max_output_bytes=self.max_output_bytes, max_actions=self.config.max_actions, max_output_tokens=self.config.max_output_tokens,
             window=window, host_declaration=declaration, cache_marker_config=cache_config,
             vision_deployment=self.config.vision_deployment(),
             openai_prompt_cache=cache_config.enabled,
             cache_measurement_source="fixture" if self.test_profile else "provider_reported")


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def parse_native_config_bytes(raw: bytes) -> NativeHostConfig:
    """Pure metadata parsing shared with settings; never compose an adapter."""
    try:
        if len(raw) > 65536:
            raise ValueError("configuration too large")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid constant")))
        return NativeHostConfig.model_validate(value)
    except Exception as exc:
        unsupported = _extract_protocol_unsupported_error(exc)
        if unsupported is not None:
            raise unsupported from None
        raise NativeConfigError() from None


def _autonomy_supply_at_startup(host):
    reference = host.autonomy_supply_manifest_ref
    if reference is None:
        return dict(host.autonomy_supply_manifest)
    from ..runtime.native_paths import reject_reparse_segments, verified_read

    def approved_path(candidate):
        reject_reparse_segments(candidate)
        candidate = candidate.resolve(strict=True)
        if not candidate.is_file() or any(candidate.is_relative_to(Path(root).resolve())
                                          for root in host.workspace_allowlist):
            raise ValueError("invalid trusted supply manifest path")

    maximum = 1 << 20
    with verified_read(Path(reference.path), approved_path, buffering=0) as stream:
        # A bounded read and the approved digest together pin the content used
        # for this particular Host composition. The peer gets values, not a path.
        raw = stream.read(maximum + 1)
    if len(raw) > maximum or hashlib.sha256(raw).hexdigest() != reference.sha256:
        raise ValueError("trusted supply manifest content mismatch")
    manifest = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicate_keys)
    if not manifest:
        raise ValueError("empty supply manifest")
    return _check_autonomy_supply_manifest(manifest)


def load_native_backend(config_path: Path | None, state_root: Path, *, config_snapshot: NativeHostConfig | None = None) -> NativeDesktopBackend | None:
    if config_path is None and config_snapshot is None:
        return None
    try:
        if config_snapshot is None:
            path = Path(config_path)
            if not path.is_absolute() or path.stat().st_size > 65536:
                raise ValueError("invalid configuration file")
            host = parse_native_config_bytes(path.read_bytes())
        else:
            host = config_snapshot
        if (host.profile == "production" or host.live_enabled) and host.provider.protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise NativeConfigError(PROTOCOL_UNSUPPORTED_IN_V01)
        state = Path(state_root).resolve()
        if not Path(state_root).is_absolute() or any(state == Path(p).resolve() or state.is_relative_to(Path(p).resolve())
            for p in [host.core_root, host.runtime_root, *host.workspace_allowlist]):
            raise ValueError("independent absolute state root required")
        if host.toolbridge_snapshot is not None:
            registered = Path(host.toolbridge_snapshot.registration_root).resolve()
            if registered == state or not registered.is_relative_to(state):
                raise ValueError("private snapshot registration directory required")
        core_ok = (Path(host.core_root)/"src/veritas/zr_abi_v05.py").is_file() or (Path(host.core_root)/"veritas/zr_abi_v05.py").is_file()
        runtime_ok = (Path(host.runtime_root)/"src/zonghe_runtime").is_dir() or (Path(host.runtime_root)/"zonghe_runtime").is_dir()
        if not core_ok or not runtime_ok:
            raise ValueError("fixed runtime and Core unavailable")
        if host.permission_profile is not None and not Path(host.permission_profile).is_file():
            raise ValueError("explicit permission profile unavailable")
        provider = NativeProviderService(host.provider, test_profile=host.profile == "test", max_output_bytes=host.model_request_bounds.output_bytes)
        sdk_config=None
        if host.native_capabilities.sdk.enabled:
            from ..runtime.sdk import SDKCallbackConfig
            value=host.native_capabilities.sdk
            sdk_config=SDKCallbackConfig(bounds=value.bounds,allowed_tool_ids=tuple(value.allowed_tool_ids),
                max_callbacks=value.max_callbacks,max_argument_bytes=value.max_argument_bytes,max_output_bytes=value.max_output_bytes)
        native_child_config=None
        if host.native_capabilities.child.enabled:
            from ..runtime.native_child import NativeChildConfig
            child=host.native_capabilities.child
            def child_model_factory(**_trusted_context):
                # A fresh adapter and transport per child; no parent adapter, history, or UI
                # presentation callback is inherited. Credential resolution remains host-owned.
                return provider.adapter(child.provider_id,on_presentation=None,on_activity=None)
            native_child_config=NativeChildConfig(model_factory=child_model_factory,
                aggregate_bounds=child.aggregate_bounds,model_request_bounds=child.model_request_bounds,
                tool_call_bounds=child.tool_call_bounds,max_model_requests=child.max_model_requests,
                max_actions=child.max_actions,context_chars=child.context_chars,
                allowed_paths=tuple(child.allowed_paths),allowed_tool_ids=tuple(child.allowed_tools),
                provider_id=child.provider_id,depth=child.depth)
        native_coding_config = None
        coding = host.coding_children
        if coding is not None and coding.enabled:
            from ..runtime.native_child import NativeCodingBatchConfig

            def coding_model_factory(**_trusted_context):
                child_service = NativeProviderService(host.provider, test_profile=host.profile == "test",
                                                      max_output_bytes=host.model_request_bounds.output_bytes)
                return child_service.adapter(host.provider.provider_id, on_presentation=None, on_activity=None)

            native_coding_config = NativeCodingBatchConfig(
                model_factory=coding_model_factory, model_request_bounds=host.model_request_bounds,
                tool_call_bounds=coding.tool_call_bounds or host.tool_call_bounds, max_workers=coding.max_workers,
                publisher_sid=coding.publisher_sid, publish_mode=coding.publish_mode,
                child_check=None if coding.child_check is None else coding.child_check.model_dump(),
                publisher_anchor=None if coding.publisher_anchor is None else Path(coding.publisher_anchor),
            )
        native_commands = None
        if host.commands.enabled:
            from ..runtime.native_commands import NativeCommandConfig
            if "command" not in host.capabilities or host.commands.max_output_bytes > host.tool_call_bounds.output_bytes or host.commands.max_timeout_s > host.tool_call_bounds.wall_seconds:
                raise ValueError("command capability/finite reservation required")
            if any(host.tool_effects.get(name) != "NON_IDEMPOTENT_COMMAND" for name in ("run_command", "run_tests")):
                raise ValueError("explicit non-idempotent command effects required")
            native_commands = NativeCommandConfig(executables=tuple((item.alias, item.path) for item in host.commands.executables),
                max_output_bytes=host.commands.max_output_bytes, max_timeout_s=host.commands.max_timeout_s)
            # A8: existence was just enforced by NativeCommandConfig; a declared digest is
            # re-verified here at every composition. Drift fails closed (NATIVE_CONFIG_INVALID)
            # instead of silently running different content under the same alias.
            for item in host.commands.executables:
                if item.sha256 is not None and hashlib.sha256(Path(item.path).read_bytes()).hexdigest() != item.sha256:
                    raise ValueError("executable content digest mismatch")
        native_git = native_jobs = None
        if host.git.enabled:
            from ..runtime.native_git import NativeGitConfig
            native_git = NativeGitConfig(git_executable=host.git.git_executable, repo_local_config_sha256=host.git.repo_local_config_sha256,
                max_output_bytes=host.git.max_output_bytes, max_timeout_s=host.git.max_timeout_s,
                max_paths=host.git.max_paths, max_metadata_bytes=host.git.max_metadata_bytes)
        if host.jobs.enabled:
            from ..runtime.native_jobs import NativeJobConfig
            native_jobs = NativeJobConfig(executables=tuple((item.alias, item.path) for item in host.jobs.executables),
                max_lifetime_s=host.jobs.max_lifetime_s, max_output_bytes=host.jobs.max_output_bytes,
                max_argument_bytes=host.jobs.max_argument_bytes, max_live_jobs=host.jobs.max_live_jobs, max_total_jobs=host.jobs.max_total_jobs,
                interactive_stdin=host.jobs.interactive_stdin)
        isolated = None if host.isolated_check is None else host.isolated_check.model_dump(mode="json")
        repair = host.repair_fixture
        repair_fixture = None if repair is None else TrustedRepairFixture(
            Path(repair.workspace).resolve(), repair.request_id, repair.prompt_sha256, repair.policy)
        config = NativeBackendConfig(core_root=Path(host.core_root), runtime_root=Path(host.runtime_root), state_root=Path(state_root),
            workspace_allowlist=tuple(Path(p) for p in host.workspace_allowlist), task_budget=host.task_budget,
            model_request_bounds=host.model_request_bounds, tool_call_bounds=host.tool_call_bounds, task_max_turns=host.task_max_turns,
            native_file_max_bytes=host.native_file_max_bytes,
            capabilities=tuple(host.capabilities), tool_effects=tuple(host.tool_effects.items()),
            tool_descriptors=host.tool_descriptors, extension_packages=tuple(p.model_dump() for p in host.extension_packages),
            enabled_extensions=tuple(host.enabled_extensions), test_profile=host.profile == "test",
            advisory=host.advisory,
            mcp_contracts=tuple(host.mcp_contracts),
            advisory_hooks=host.advisory_hooks,
            mcp_environment_recipes=host.mcp_environment_recipes,
            mcp_credential_recipes={name: [row.model_dump() for row in recipe]
                                    for name,recipe in host.mcp_credential_recipes.items()},
            tool_search=host.tool_search,
            extension_registration_revision=host.extension_registration_revision,
            toolbridge_snapshot=None if host.toolbridge_snapshot is None else host.toolbridge_snapshot.model_dump(),
            catalog_registrations=tuple(row.model_dump() for row in host.catalog_registrations),
            mcp_resource_settings=tuple(row.model_dump() for row in host.mcp_resource_settings),
            permission_profile=Path(host.permission_profile) if host.permission_profile else None, provider_service=provider,
            native_command_config=native_commands,sdk_config=sdk_config,native_child_config=native_child_config,
            native_coding_config=native_coding_config,
            coding_budget_policy=None if native_coding_config is None else dict(
                version=1, child_bounds=coding.child_bounds.model_dump(), parent_floor=coding.parent_floor.model_dump(),
            ),
            native_git_config=native_git,native_job_config=native_jobs,isolated_check=isolated,repair_fixture=repair_fixture,
            autonomy_mode=host.autonomy_mode,
            autonomous_checks=tuple(check.model_dump(mode="json") for check in host.autonomous_checks),
            autonomy_supply_manifest=_autonomy_supply_at_startup(host))
    except Exception as exc:
        unsupported = _extract_protocol_unsupported_error(exc)
        if unsupported is not None:
            raise unsupported from None
        raise NativeConfigError() from None
    return NativeDesktopBackend(config)
