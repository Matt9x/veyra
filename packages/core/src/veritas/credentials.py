"""Credential sourcing policy.

Order of precedence, strictest first:

    1. explicit process environment          -- always wins, no approval needed
    2. approved Windows user-environment bridge
    3. unavailable                            -- reported, never guessed

Sources 1 and 2 are equivalent in *what* they yield; they differ in *consent*. The
bridge reads the Windows user scope, which non-interactive shells (Git Bash among
them) do not inherit, so a credential the user configured is otherwise invisible to
the harness. That is a real problem, but reading from a store the user did not
point at is a permission decision, so it is **off until explicitly approved**.

Approval is one-time and persists as non-**secret** configuration at
`~/.veritas/config.json`:

    {"credentials": {"windows_user_env_bridge": true}}

Grant it with `--approve-user-env-credentials`. Nothing in this module returns,
logs or renders a credential value; only names are ever reported.

Relationship to the generic shell sandbox
-----------------------------------------
The narrow read of the user environment performed here is a capability of the
credential subsystem, not a general registry facility and not a way around the
shell policy. `reg.exe` stays denied for generic command execution; this module
does not invoke it (it uses the Python registry binding directly) and exposes no
API for reading arbitrary registry keys. If Veritas ever needs general registry
access, that is a separate permission-scoped capability with its own approval, not
an extension of this one.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterable, Mapping, MutableMapping
from pathlib import Path
from typing import Any

from . import environment

DISABLE_FLAG = "VERITAS_NO_USER_ENV"
CONFIG_HOME_ENV = "VERITAS_CONFIG_HOME"

SOURCE_PROCESS_ENV = "process_env"
SOURCE_APPROVED_BRIDGE = "approved_bridge"
SOURCE_UNAVAILABLE = "unavailable"

CONFIG_KEY = "windows_user_env_bridge"

SECRET_LIKE_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET")

PROVIDER_VARIABLE_NAMES: tuple[str, ...] = (
    "DEEPSEEK_API_KEY",
    "DEEPSEEK_BASE_URL",
    "DEEPSEEK_MODEL",
    "AGNES_API_KEY",
    "AGNES_BASE_URL",
    "AGNES_MODEL",
    "SENSENOVA_API_KEY",
    "SENSENOVA_BASE_URL",
    "SENSENOVA_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
)


def is_secret_name(name: str) -> bool:
    return name.upper().endswith(SECRET_LIKE_SUFFIXES)


def config_path(home: Path | None = None) -> Path:
    """Where the credential-approval config lives.

    U7's ruling, in code: ``VERITAS_CONFIG_HOME`` is **not** an alias of ``VERITAS_HOME``.
    It overrides this one file's directory and nothing else, so setting it moves the
    approval record while the product home, its ``providers.json``/``tui.json``/
    ``workspaces.json`` and every meta root stay where ``VERITAS_HOME`` puts them. The two
    contracts may name the same default directory -- that is a coincidence of the default,
    not a shared setting -- so only the *default* is shared, by asking the environment
    authority for it (H1) instead of re-deriving ``Path.home() / ".veritas"`` here.
    """
    if home is not None:
        return home / "config.json"
    override = os.environ.get(CONFIG_HOME_ENV)
    base = Path(override) if override else environment.user_home_default()
    return base / "config.json"


def load_config(path: Path | None = None) -> dict[str, Any]:
    target = path or config_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def approval_granted(config: Mapping[str, Any] | None = None, *, path: Path | None = None) -> bool:
    data = load_config(path) if config is None else config
    credentials = data.get("credentials")
    if not isinstance(credentials, dict):
        return False
    return credentials.get(CONFIG_KEY) is True


def grant_approval(path: Path | None = None) -> Path:
    """Persist the approval. Writes non-secret configuration only."""
    target = path or config_path()
    data = load_config(target)
    credentials = data.get("credentials")
    if not isinstance(credentials, dict):
        credentials = {}
        data["credentials"] = credentials
    credentials[CONFIG_KEY] = True
    from .persistence import write_json_atomic

    write_json_atomic(target, data)
    return target


def revoke_approval(path: Path | None = None) -> Path:
    target = path or config_path()
    data = load_config(target)
    credentials = data.get("credentials")
    if isinstance(credentials, dict) and CONFIG_KEY in credentials:
        credentials.pop(CONFIG_KEY, None)
        from .persistence import write_json_atomic

        write_json_atomic(target, data)
    return target


def _read_user_scope(names: Iterable[str]) -> dict[str, str]:
    """Narrow read of the current user's environment store. Windows only."""
    try:
        import winreg  # noqa: PLC0415 - Windows-only, imported lazily on purpose
    except ImportError:
        return {}
    found: dict[str, str] = {}
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment")
    except OSError:
        return {}
    try:
        for name in names:
            try:
                value, _ = winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            if isinstance(value, str) and value:
                found[name] = value
    finally:
        winreg.CloseKey(key)
    return found


def resolve_source(
    names: Iterable[str] = PROVIDER_VARIABLE_NAMES,
    *,
    environ: MutableMapping[str, str] | None = None,
    config: Mapping[str, Any] | None = None,
    platform: str | None = None,
) -> tuple[str, list[str]]:
    """Report where credentials would come from, and which names are still missing.

    Returns `(source, missing_names)`. `source` is what the run should *use*: if some
    names come from the process environment and others would need the bridge, the
    reported source is `approved_bridge` only when approval exists, else
    `process_env` with the remainder listed as missing.
    """
    target = os.environ if environ is None else environ
    current_platform = sys.platform if platform is None else platform
    wanted = list(names)
    missing = [name for name in wanted if not target.get(name)]
    if not missing:
        return SOURCE_PROCESS_ENV, []
    if current_platform != "win32":
        return SOURCE_UNAVAILABLE, missing
    if str(target.get(DISABLE_FLAG, "")).strip() not in ("", "0", "false", "False"):
        return SOURCE_UNAVAILABLE, missing
    if not approval_granted(config):
        return SOURCE_UNAVAILABLE, missing
    return SOURCE_APPROVED_BRIDGE, missing


def bridge_user_scope(
    names: Iterable[str] = PROVIDER_VARIABLE_NAMES,
    *,
    approved: bool,
    environ: MutableMapping[str, str] | None = None,
    platform: str | None = None,
) -> list[str]:
    """Bring missing user-scope variables into `environ`. Returns the names bridged.

    Requires `approved=True`. Never overwrites a value the process already has: an
    explicitly exported variable always wins over the stored one.
    """
    if not approved:
        return []
    target = os.environ if environ is None else environ
    current_platform = sys.platform if platform is None else platform
    if current_platform != "win32":
        return []
    if str(target.get(DISABLE_FLAG, "")).strip() not in ("", "0", "false", "False"):
        return []

    wanted = [name for name in names if not target.get(name)]
    if not wanted:
        return []
    found = _read_user_scope(wanted)
    bridged: list[str] = []
    for name, value in found.items():
        target[name] = value
        bridged.append(name)
    return sorted(bridged)


def describe_bridged(names: Iterable[str]) -> str:
    """A log line that names variables without revealing any value."""
    listed = sorted(names)
    secrets = [name for name in listed if is_secret_name(name)]
    plain = [name for name in listed if not is_secret_name(name)]
    parts: list[str] = []
    if secrets:
        parts.append(f"{len(secrets)} credential(s): {', '.join(secrets)}")
    if plain:
        parts.append(f"{len(plain)} setting(s): {', '.join(plain)}")
    return "; ".join(parts)


def approval_hint(missing: Iterable[str]) -> str:
    """Actionable text for the unavailable case. Contains no values."""
    names = ", ".join(sorted(missing))
    return (
        f"credentials unavailable: {names} not in the process environment, and the Windows "
        f"user-environment bridge is not approved. Set them explicitly, or grant the bridge once "
        f"with `--approve-user-env-credentials` (writes {config_path()})."
    )
