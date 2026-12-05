"""Host-owned configuration assignments. This store grants no task authority.

The three settings methods are Host/CLI only. They must stay outside Electron's
renderer allowlist until trusted main-process confirmation is implemented.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from stat import S_ISREG
import tempfile
import time
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, StrictBool, StrictInt, StrictStr

from .contracts import AutonomyMode
from .native_config import (
    NativeConfigError, NativeExtensionResourceSetting, NativeHostConfig, NativeProviderConfig, NativeProviderService,
    ReasoningEffort, StrictConfig,
    endpoint_origin, parse_native_config_bytes,
)
from ..runtime.protocols import LIVE_SUPPORTED_PROTOCOLS, PROTOCOL_UNSUPPORTED_IN_V01, WireProtocol


class SettingsError(ValueError):
    def __init__(self, code="SETTINGS_INVALID"):
        self.code = code
        super().__init__(code)


class SettingsBounds(StrictConfig):
    requests: StrictInt = Field(ge=0, le=1000000)
    tool_calls: StrictInt = Field(ge=0, le=1000000)
    tokens: StrictInt = Field(ge=0, le=1000000000)
    output_bytes: StrictInt = Field(ge=0, le=1 << 30)
    wall_seconds: StrictInt = Field(ge=0, le=604800)


class ProviderIntent(StrictConfig):
    provider_id: StrictStr | None = None
    name: StrictStr | None = None
    model: StrictStr | None = None
    protocol: Literal["chat_completions", "anthropic_messages", "openai_responses"] | None = None
    base_url: StrictStr | None = None
    credential_mode: Literal["windows", "env", "none"] | None = None
    credential_env: StrictStr | None = None
    request_timeout_seconds: StrictInt | None = None
    max_output_tokens: StrictInt | None = None
    context_window_tokens: StrictInt | None = None
    max_actions: StrictInt | None = None
    streaming: StrictBool | None = None
    reasoning_capability: dict[StrictStr, StrictStr] | None = None
    reasoning_effort: ReasoningEffort | None = None
    openai_prompt_cache: StrictBool | None = None


class ExecutableIntent(StrictConfig):
    """A8: one user-granted executable binding. The digest is the grant: alias and path
    name the registration, the sha256 binds the exact content that was reviewed."""

    alias: StrictStr = Field(min_length=1, max_length=128)
    path: StrictStr
    sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")


class AdvisoryControlsIntent(StrictConfig):
    memory_graph: StrictBool | None = None
    retrieval_policy: StrictBool | None = None
    skillforge: StrictBool | None = None


class SettingsIntent(StrictConfig):
    advisory_controls: AdvisoryControlsIntent | None = None
    provider: ProviderIntent | None = None
    workspace_allowlist: list[StrictStr] | None = Field(default=None, min_length=1, max_length=64)
    task_budget: SettingsBounds | None = None
    model_request_bounds: SettingsBounds | None = None
    tool_call_bounds: SettingsBounds | None = None
    task_max_turns: StrictInt | None = Field(default=None, ge=1, le=256)
    autonomy_mode: AutonomyMode | None = None
    capabilities: list[Literal["read", "write", "command", "network", "spawn_process"]] | None = Field(default=None, max_length=5)
    commands_enabled: StrictBool | None = None
    # A8: the explicit USER grant into the Core executable registry. Whole-set
    # replacement (like every list intent), never a merge: the saved list IS the grant.
    # The trusted-command skeleton (capabilities/tool_effects/bounds) stays outside this
    # field's reach; enabling still passes the existing composition constraints.
    commands_executables: list[ExecutableIntent] | None = Field(default=None, max_length=32)
    live_enabled: StrictBool | None = None
    recover_invalid: StrictBool = False
    extension_controls: "ExtensionControlsIntent | None" = None


class ExtensionControlsIntent(AdvisoryControlsIntent):
    tool_search: StrictBool | None = None
    advisory_hooks: StrictBool | None = None
    mcp_resources: list[NativeExtensionResourceSetting] | None = Field(default=None, min_length=1, max_length=64)


def parse_settings_intent(value):
    """Reject unknown/private fields before a service can persist request_json."""
    try:
        intent = SettingsIntent.model_validate(value)
        raw = intent.model_dump(exclude_unset=True)
        if not raw or set(raw) == {"recover_invalid"}:
            raise ValueError("empty intent")
        for key, item in raw.items():
            if item is None:
                raise ValueError("null setting")
        if intent.advisory_controls is not None:
            if not raw["advisory_controls"] or any(v is None for v in raw["advisory_controls"].values()):
                raise ValueError("empty or null advisory setting")
        if intent.extension_controls is not None:
            controls = raw["extension_controls"]
            if not controls or any(item is None for item in controls.values()):
                raise ValueError("empty or null extension setting")
            resources = controls.get("mcp_resources", [])
            if len(resources) != len({(item["extension_id"],item["resource_id"]) for item in resources}):
                raise ValueError("duplicate MCP resource setting")
        if intent.provider is not None:
            if "openai_prompt_cache" in intent.provider.model_fields_set and intent.provider.openai_prompt_cache is None:
                raise ValueError("null prompt cache setting")
            # Use the existing endpoint/reference validator even for partial edits.
            provider = dict(provider_id="synthetic-local", name="Draft", model="unknown",
                protocol="chat_completions", base_url="http://127.0.0.1:9/v1", credential_mode="none")
            provider.update(intent.provider.model_dump(exclude_unset=True))
            if "protocol" not in intent.provider.model_fields_set:
                # Partial declarations are checked against the actual current
                # protocol by _desired, not against the draft parser's default.
                provider.pop("reasoning_capability", None)
            if "credential_mode" not in intent.provider.model_fields_set and provider.get("credential_env") is not None:
                provider["credential_mode"] = "env"
            if provider["credential_mode"] == "env" and "credential_env" not in provider:
                # A mode-only patch is valid only when the old handle is present;
                # final merged validation below still checks that actual handle.
                provider["credential_env"] = "SYNTHETIC_VALIDATION_ONLY"
            NativeProviderConfig.model_validate(provider)
        return intent
    except Exception:
        raise SettingsError() from None


def _executable_view(host):
    """Read-only projection of the trusted executable grant list (no execution authority)."""
    return [dict(alias=item.alias, path=item.path, sha256=item.sha256) for item in host.commands.executables]


def _canonical(host):
    return json.dumps(host.model_dump(mode="json", by_alias=True), sort_keys=True,
        ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def _provider_view(host):
    value = host.provider.model_dump(mode="json")
    value.pop("prompt_cache_capability", None)
    value.pop("vision", None)
    value.pop("vision_image_tokens", None)
    return value


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class _Current:
    revision: str
    host: NativeHostConfig | None
    raw: bytes | None
    error: str | None = None


class NativeSettingsStore:
    def __init__(self, config_path, state_root, core_root, runtime_root):
        paths = [Path(p) for p in (config_path, state_root, core_root, runtime_root)]
        if any(not p.is_absolute() for p in paths):
            raise SettingsError("SETTINGS_HOST_PATH_INVALID")
        self.path, self.state_root, self.core_root, self.runtime_root = [p.resolve() for p in paths]
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.backup_root = self.path.with_name(self.path.name + ".backups")
        self.effective_revision = None
        self.effective_autonomy_mode = None
        self.startup_error = None
        self.profile_startup_failure = None

    @contextmanager
    def _lock(self):
        try:
            with self._locked_file():
                yield
        except OSError:
            raise SettingsError("SETTINGS_CONFIG_UNREADABLE") from None

    @contextmanager
    def _locked_file(self):
        # The lock belongs to the canonical CONFIG path, never to a state root.
        # Kernel locks release on process exit; there is no stale-PID deletion.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+b") as handle:
            if handle.seek(0, 2) == 0:
                handle.write(b"0")
                handle.flush()
            acquired = False
            try:
                deadline = time.monotonic() + 10
                while not acquired:
                    try:
                        handle.seek(0)
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise SettingsError("SETTINGS_BUSY") from None
                        time.sleep(0.02)
                yield
            finally:
                if acquired:
                    handle.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _current(self):
        try:
            # Bound the actual read, not only a racy pre-read stat. An oversized
            # prefix is not complete original content and cannot mint a raw
            # revision or enter invalid-content recovery/automatic backup.
            with self.path.open("rb") as handle:
                raw = handle.read(65537)
        except FileNotFoundError:
            return _Current("missing", None, None)
        except OSError:
            return _Current("unreadable", None, None, "SETTINGS_CONFIG_UNREADABLE")
        if len(raw) > 65536:
            return _Current("unsupported-size", None, None, "SETTINGS_CONFIG_TOO_LARGE")
        try:
            host = parse_native_config_bytes(raw)
            return _Current(_hash(_canonical(host)), host, raw)
        except NativeConfigError as exc:
            code = (PROTOCOL_UNSUPPORTED_IN_V01 if exc.code == PROTOCOL_UNSUPPORTED_IN_V01
                    else "SETTINGS_CONFIG_INVALID")
            return _Current("invalid:" + _hash(raw), None, raw, code)
        except ValueError:
            return _Current("invalid:" + _hash(raw), None, raw, "SETTINGS_CONFIG_INVALID")

    def _template(self):
        # This draft is never saved implicitly and is not an actual provider.
        # A first/recovery save must explicitly supply a complete provider and workspace.
        return dict(schema="zonghe-native-desktop", version=1, model_contract_version=2,
            profile="test", live_enabled=False, core_root=str(self.core_root), runtime_root=str(self.runtime_root),
            workspace_allowlist=[], task_max_turns=10, capabilities=["read"], tool_effects={"read_file": "PURE_READ"},
            task_budget=dict(requests=10, tool_calls=10, tokens=4096, output_bytes=1000000, wall_seconds=300),
            model_request_bounds=dict(requests=1, tool_calls=0, tokens=512, output_bytes=65536, wall_seconds=30),
            tool_call_bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30), provider={})

    def _desired(self, current, intent):
        intent = parse_settings_intent(intent)
        patch = intent.model_dump(exclude_unset=True)
        if current.revision == "unreadable":
            raise SettingsError("SETTINGS_CONFIG_UNREADABLE")
        if current.revision == "unsupported-size":
            raise SettingsError("SETTINGS_CONFIG_TOO_LARGE")
        if current.error and not intent.recover_invalid:
            raise SettingsError("SETTINGS_RECOVERY_CONFIRMATION_REQUIRED")
        raw = current.host.model_dump(mode="json", by_alias=True) if current.host else self._template()
        reset = []
        if intent.provider is not None:
            provider_patch = intent.provider.model_dump(exclude_unset=True)
            old = raw["provider"]
            identity_changed = any(key in provider_patch and provider_patch[key] != old.get(key)
                for key in ("provider_id", "model", "protocol", "base_url"))
            if identity_changed:
                old.pop("prompt_cache_capability", None)
                old.pop("vision", None)
                old.pop("vision_image_tokens", None)
                if provider_patch.get("protocol") == "anthropic_messages":
                    old.pop("openai_prompt_cache", None)
                for key in ("reasoning_capability", "context_window_tokens", "reasoning_effort"):
                    if key not in provider_patch and old.get(key) is not None:
                        reset.append("provider." + key)
                        old[key] = None
            if (old.get("base_url") and "base_url" in provider_patch and old.get("credential_env")
                    and endpoint_origin(old["base_url"]) != endpoint_origin(provider_patch["base_url"])):
                if provider_patch.get("credential_env") == old["credential_env"]:
                    raise SettingsError("SETTINGS_INVALID")
                reset.append("provider.credential_env")
                old["credential_env"] = None
            # Leaving env mode clears only its old reference, never resolves it.
            if "credential_mode" in provider_patch and provider_patch["credential_mode"] != "env" and "credential_env" not in provider_patch:
                old["credential_env"] = None
            old.update(provider_patch)
        for key, value in patch.items():
            if key not in {"provider", "commands_enabled", "commands_executables", "recover_invalid", "extension_controls", "advisory_controls"}:
                raw[key] = value
        if "advisory_controls" in patch:
            raw.setdefault("advisory", {}).update(patch["advisory_controls"])
        controls = patch.get("extension_controls")
        if controls is not None:
            from .contracts import ADVISORY_KEYS

            if "advisory_controls" in patch and any(key in controls for key in ADVISORY_KEYS):
                raise SettingsError()
            for key in ADVISORY_KEYS:
                if key in controls:
                    raw.setdefault("advisory", {})[key] = controls[key]
            if "tool_search" in controls:
                raw["tool_search"] = controls["tool_search"]
            if "advisory_hooks" in controls:
                raw["advisory_hooks"] = controls["advisory_hooks"]
            if "mcp_resources" in controls:
                selected = {(item["extension_id"],item["resource_id"]): item
                            for item in raw["mcp_resource_settings"]}
                selected.update({(item["extension_id"],item["resource_id"]): item
                                 for item in controls["mcp_resources"]})
                raw["mcp_resource_settings"] = [selected[key] for key in sorted(selected)]
        if "live_enabled" in patch:
            raw["profile"] = "production" if intent.live_enabled else "test"
        protocol = raw.get("provider", {}).get("protocol")
        if (raw.get("profile") == "production" or raw.get("live_enabled") is True) and protocol is not None and protocol not in LIVE_SUPPORTED_PROTOCOLS:
            raise SettingsError(PROTOCOL_UNSUPPORTED_IN_V01)
        if "commands_enabled" in patch:
            raw.setdefault("commands", {})["enabled"] = intent.commands_enabled
        if "commands_executables" in patch:
            raw.setdefault("commands", {})["executables"] = patch["commands_executables"]
        try:
            host = NativeHostConfig.model_validate(raw)
            if len(_canonical(host)) + 1 > 65536:
                raise ValueError("configuration exceeds existing Native parser limit")
            for name in ("task_budget", "model_request_bounds", "tool_call_bounds"):
                SettingsBounds.model_validate(host.model_dump()[name])
            if len(set(host.capabilities)) != len(host.capabilities):
                raise ValueError("duplicate capability")
            self._check_host_paths(host)
            # NativeHostConfig validates the schema; these composition constraints
            # are also checked by the existing backend before command execution.
            if host.commands.enabled and ("command" not in host.capabilities
                or host.commands.max_output_bytes > host.tool_call_bounds.output_bytes
                or host.commands.max_timeout_s > host.tool_call_bounds.wall_seconds
                or any(host.tool_effects.get(key) != "NON_IDEMPOTENT_COMMAND" for key in ("run_command", "run_tests"))):
                raise ValueError("trusted command authorization unavailable")
            # A8: the grant is bound at grant time. Absolute paths were already enforced
            # by the NativeCommandsConfig schema on the merged config; each patched item
            # must additionally exist and hash to its declared digest. Entries already in
            # the config but absent from this patch are not re-verified here — the
            # restart (load_native_backend) re-verifies every declared digest, fail closed.
            if "commands_executables" in patch:
                granted = patch["commands_executables"]
                if len({item["alias"] for item in granted}) != len(granted):
                    raise ValueError("duplicate executable alias")
                for item in granted:
                    executable = Path(item["path"])
                    if not executable.is_file():
                        raise ValueError("granted executable must exist")
                    if hashlib.sha256(executable.read_bytes()).hexdigest() != item["sha256"]:
                        raise ValueError("granted executable digest mismatch")
        except Exception:
            raise SettingsError() from None
        preview = dict(changedFields=sorted(k for k in patch if k != "recover_invalid"),
            workspaceAllowlist=list(host.workspace_allowlist), capabilities=list(host.capabilities),
            commandsEnabled=host.commands.enabled, liveEnabled=host.live_enabled,
            commandsExecutables=_executable_view(host),
            provider=_provider_view(host),
            budgets={key: host.model_dump(mode="json")[key] for key in ("task_budget", "model_request_bounds", "tool_call_bounds", "task_max_turns")},
            resetFields=reset, recoverInvalid=current.host is None and current.raw is not None)
        if host.autonomy_mode is not None:
            preview["autonomyMode"] = host.autonomy_mode
        if controls is not None:
            preview["extensionControls"] = controls
        if "advisory_controls" in patch:
            preview["advisoryControls"] = patch["advisory_controls"]
        desired = _hash(_canonical(host))
        digest = _hash(json.dumps(dict(currentRevision=current.revision, desiredRevision=desired, scopePreview=preview),
            sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode())
        dependencies_available = self._dependencies(host)
        result = dict(currentRevision=current.revision, desiredRevision=desired, effectiveRevision=self.effective_revision,
            scopeDigest=digest, scopePreview=preview, restartRequired=desired != self.effective_revision, schemaVersion=1,
            status="VALID" if dependencies_available else "DEPENDENCY_UNAVAILABLE",
            errorCode=None if dependencies_available else "SETTINGS_DEPENDENCY_UNAVAILABLE")
        if self.effective_autonomy_mode is not None:
            result["effectiveAutonomyMode"] = self.effective_autonomy_mode
        return host, result

    def _check_host_paths(self, host):
        state = self.state_root
        for item in (host.core_root, host.runtime_root, *host.workspace_allowlist):
            root = Path(item).resolve()
            if state == root or state.is_relative_to(root):
                raise ValueError("independent state root required")
        controls = (self.state_root, Path(host.core_root).resolve(), Path(host.runtime_root).resolve(), self.backup_root.resolve())
        for item in host.workspace_allowlist:
            workspace = Path(item).resolve()
            if any(workspace == root or workspace.is_relative_to(root) or root.is_relative_to(workspace) for root in controls):
                raise ValueError("workspace overlaps Host control roots")
            if self.path == workspace or self.path.is_relative_to(workspace):
                raise ValueError("configuration must stay outside workspace")

    @staticmethod
    def _dependencies(host):
        core_ok = (Path(host.core_root)/"src/veritas/zr_abi_v05.py").is_file() or (Path(host.core_root)/"veritas/zr_abi_v05.py").is_file()
        runtime_ok = (Path(host.runtime_root)/"src/zonghe_runtime").is_dir() or (Path(host.runtime_root)/"zonghe_runtime").is_dir()
        return (core_ok and runtime_ok
            and (host.permission_profile is None or Path(host.permission_profile).is_file()))

    def _projection(self, current):
        status = "UNCONFIGURED" if current.revision == "missing" else "INVALID" if current.host is None else "VALID"
        error = current.error
        if current.host:
            try:
                self._check_host_paths(current.host)
            except (OSError, ValueError):
                status, error = "INVALID", "SETTINGS_HOST_LAYOUT_INVALID"
        if status == "VALID" and (not self._dependencies(current.host) or self.startup_error):
            status, error = "DEPENDENCY_UNAVAILABLE", self.startup_error or "SETTINGS_DEPENDENCY_UNAVAILABLE"
        editable = None
        if current.host:
            host = current.host
            editable = dict(provider=_provider_view(host), workspace_allowlist=list(host.workspace_allowlist),
                task_budget=host.task_budget.model_dump(), model_request_bounds=host.model_request_bounds.model_dump(),
                tool_call_bounds=host.tool_call_bounds.model_dump(), task_max_turns=host.task_max_turns,
                capabilities=list(host.capabilities), commands_enabled=host.commands.enabled,
                commands_executables=_executable_view(host), live_enabled=host.live_enabled)
            if host.autonomy_mode is not None:
                editable["autonomy_mode"] = host.autonomy_mode
        result = dict(schemaVersion=1, status=status, errorCode=error, editable=editable,
            currentRevision=current.revision, desiredRevision=current.revision, effectiveRevision=self.effective_revision,
            scopeDigest=None, scopePreview=None, restartRequired=current.revision != "missing" and current.revision != self.effective_revision)
        if self.effective_autonomy_mode is not None:
            result["effectiveAutonomyMode"] = self.effective_autonomy_mode
        return result

    @staticmethod
    def provider_options():
        return dict(
            schemaVersion=1,
            protocols=[dict(id=protocol.value, production=protocol.value in LIVE_SUPPORTED_PROTOCOLS, test=True)
                       for protocol in WireProtocol],
            presets={"openai": dict(
                provider=dict(provider_id="openai", name="OpenAI", protocol="openai_responses",
                              base_url="https://api.openai.com/v1", credential_mode="env",
                              credential_env="OPENAI_API_KEY", request_timeout_seconds=180,
                              max_output_tokens=16384),
                task_max_turns=16,
                task_budget=dict(requests=24, tool_calls=80, tokens=1048576,
                                 output_bytes=16 << 20, wall_seconds=3600),
                model_request_bounds=dict(requests=1, tool_calls=0, tokens=0,
                                           output_bytes=1 << 20, wall_seconds=185),
            )},
        )

    def preflight(self, *, live, expected_revision=None, idle=None):
        if not live:
            # A successful save uses atomic replacement. An offline snapshot
            # needs neither the sidecar lock file nor any request ledger entry.
            return self._preflight(self._current(), live=False)
        with self._lock():
            current = self._current()
            if current.revision != expected_revision:
                raise SettingsError("SETTINGS_REVISION_CONFLICT")
            if idle is not None and not idle():
                raise SettingsError("SETTINGS_PREFLIGHT_TASK_ACTIVE")
            return self._preflight(current, live=True)

    def _preflight(self, current, *, live):
        host = current.host
        result = dict(schemaVersion=1, mode="live" if live else "offline", status="REFUSED",
                      code=current.error or "SETTINGS_UNCONFIGURED", testedRevision=current.revision,
                      effectiveRevision=self.effective_revision, protocol=None, origin=None, model=None,
                      restartRequired=current.revision != "missing" and current.revision != self.effective_revision,
                      credentialState="UNKNOWN", attemptCount=0, httpStatus=None, elapsedMs=0, usage=None)
        if host is None:
            return result
        try:
            self._check_host_paths(host)
        except (OSError, ValueError):
            return dict(result, code="SETTINGS_HOST_LAYOUT_INVALID")
        if not self._dependencies(host):
            return dict(result, code="SETTINGS_DEPENDENCY_UNAVAILABLE")
        url = urlsplit(host.provider.base_url)
        origin = f"{url.scheme}://{url.netloc}"
        service = NativeProviderService(host.provider, test_profile=host.profile == "test", max_output_bytes=65536)
        credential = service.preflight_credential_state()
        result.update(protocol=host.provider.protocol, origin=origin, model=host.provider.model,
                      credentialState=credential)
        if credential == "MISSING":
            return dict(result, code="MISSING_CREDENTIAL")
        if not live:
            return dict(result, status="PASS", code="OK")
        return dict(result, **service.preflight_probe())

    def context(self):
        """Host/CLI metadata only; never expose private config or capability bytes."""
        return dict(schemaVersion=1, configPath=str(self.path), stateRoot=str(self.state_root),
                    backupRoot=str(self.backup_root))

    def read(self):
        try:
            with self._lock():
                return self._projection(self._current())
        except OSError:
            raise SettingsError("SETTINGS_CONFIG_UNREADABLE") from None

    def validate(self, intent):
        with self._lock():
            _, preview = self._desired(self._current(), intent)
            return preview

    def prepare_save(self, intent, expected_revision, confirmed_scope_digest):
        """Host-computed receipt data; save rechecks under the same config lock."""
        with self._lock():
            current = self._current()
            if current.revision != expected_revision:
                raise SettingsError("SETTINGS_REVISION_CONFLICT")
            _, preview = self._desired(current, intent)
            if confirmed_scope_digest != preview["scopeDigest"]:
                raise SettingsError("SETTINGS_SCOPE_CONFIRMATION_REQUIRED")
            return dict(expectedRevision=current.revision, desiredRevision=preview["desiredRevision"])

    def _backup(self, raw):
        self.backup_root.mkdir(parents=True, exist_ok=True)
        backup = self.backup_root/(_hash(raw) + ".json")
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", prefix=".backup-", suffix=".tmp", dir=self.backup_root, delete=False) as handle:
                temporary = Path(handle.name)
                if handle.write(raw) != len(raw):
                    raise OSError("incomplete backup write")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                # A hard link publishes a complete fsynced file atomically and
                # refuses an existing name on both Windows and POSIX. Replacing
                # or renaming over an unknown pre-existing backup is forbidden.
                os.link(temporary, backup)
            except FileExistsError:
                with backup.open("rb") as handle:
                    if handle.read(len(raw) + 1) != raw:
                        raise OSError("backup content mismatch") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def save(self, intent, expected_revision, confirmed_scope_digest):
        with self._lock():
            current = self._current()
            if current.revision != expected_revision:
                raise SettingsError("SETTINGS_REVISION_CONFLICT")
            host, preview = self._desired(current, intent)
            if confirmed_scope_digest != preview["scopeDigest"]:
                raise SettingsError("SETTINGS_SCOPE_CONFIRMATION_REQUIRED")
            temporary = None
            try:
                if current.raw is not None:
                    self._backup(current.raw)
                with tempfile.NamedTemporaryFile(mode="wb", prefix=self.path.name + ".", suffix=".tmp", dir=self.path.parent, delete=False) as handle:
                    temporary = Path(handle.name)
                    handle.write(_canonical(host) + b"\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, self.path)
            except OSError:
                raise SettingsError("SETTINGS_WRITE_FAILED") from None
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            result = self._projection(_Current(preview["desiredRevision"], host, _canonical(host)))
            result.update(scopeDigest=preview["scopeDigest"], scopePreview=preview["scopePreview"])
            return result

    def startup_snapshot(self, *, validate_layout=None):
        """Capture one coherent validated snapshot; caller binds its exact revision."""
        if validate_layout is None:
            with self._lock():
                return self._startup_snapshot_result(self._current())
        # Settings saves replace the config atomically. Pin this one read before
        # any startup lock or service file, and use its exact bytes/revision.
        current = self._current()
        if current.host is not None:
            validate_layout(current.host)
        return self._startup_snapshot_result(current)

    def _startup_snapshot_result(self, current):
        self.profile_startup_failure = None
        if current.host is None:
            return None, None
        try:
            self._check_host_paths(current.host)
            if current.host.permission_profile is not None:
                try:
                    if not S_ISREG(Path(current.host.permission_profile).stat().st_mode):
                        self.profile_startup_failure = "PERMISSION_PROFILE_UNREADABLE"
                except FileNotFoundError:
                    self.profile_startup_failure = "PERMISSION_PROFILE_MISSING"
                except OSError:
                    self.profile_startup_failure = "PERMISSION_PROFILE_UNREADABLE"
                if self.profile_startup_failure is not None:
                    self.startup_error = "SETTINGS_DEPENDENCY_UNAVAILABLE"
                    return None, None
            if not self._dependencies(current.host):
                raise ValueError("dependency unavailable")
        except (OSError, ValueError):
            self.startup_error = "SETTINGS_DEPENDENCY_UNAVAILABLE"
            return None, None
        return current.host, current.revision

    def reconcile(self, expected_revision, desired_revision):
        # Desired equality proves current assignment only; expected equality is
        # not evidence the request never executed and must never trigger replay.
        with self._lock():
            current = self._current()
            if current.host is not None and current.revision == desired_revision:
                result = self._projection(current)
                result["recoveryState"] = "DESIRED_CURRENT"
                return result
            raise SettingsError("SETTINGS_OUTCOME_UNKNOWN" if current.revision == expected_revision else "SETTINGS_RECOVERY_CONFLICT")
