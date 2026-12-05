"""User-managed provider & model registry.

A small, bounded registry -- not a plugin framework. It answers one question:
*which providers and models may the user choose from, and how is each one
reached?*

Lives outside the TUI because the facade also needs it: the TUI picks a
provider id, and ``VeritasApp`` resolves that id into a real provider. The TUI
never touches provider internals.

Secret policy, enforced on write: only an environment-variable NAME is ever
persisted (``api_key_env``). A literal key, token or secret can never reach the
file -- the schema is a whitelist, and values that look like credentials are
rejected outright.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import environment

TYPE_BUILTIN = "builtin"
TYPE_OPENAI_COMPATIBLE = "openai-compatible"

# env var names whose PRESENCE means a credential exists. Values are never read.
BUILTIN_CREDENTIAL_ENV: dict[str, str] = {
    "auto": "",
    "agnes": "AGNES_API_KEY",
    "sensenova": "SENSENOVA_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "openai-compatible": "OPENAI_API_KEY",
}

# the facade profiles a registry entry may resolve to
FACADE_PROFILES = ("auto", "agnes", "sensenova", "deepseek", "openai-compatible")

# the ONLY keys that may be persisted, per provider entry
ALLOWED_ENTRY_KEYS = ("id", "name", "type", "base_url", "api_key_env", "models", "default_model")

# values that must never be written, even if a caller passes them
FORBIDDEN_KEY_HINTS = ("api_key", "apikey", "token", "secret", "password", "bearer")


@dataclass
class ProviderEntry:
    id: str
    name: str
    type: str = TYPE_BUILTIN
    base_url: str = ""
    api_key_env: str = ""
    models: list[str] = field(default_factory=list)
    default_model: str = ""

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "models": list(self.models),
            "default_model": self.default_model,
        }

    def credential_status(self) -> str:
        env_name = self.api_key_env or BUILTIN_CREDENTIAL_ENV.get(self.id, "")
        if not env_name:
            return "available" if self.type == TYPE_BUILTIN else "unavailable"
        return "available" if os.environ.get(env_name) else "unavailable"


BUILTIN_PROVIDERS: tuple[ProviderEntry, ...] = (
    ProviderEntry("auto", "Auto", TYPE_BUILTIN, api_key_env="", models=[], default_model=""),
    ProviderEntry(
        "deepseek",
        "DeepSeek",
        TYPE_BUILTIN,
        api_key_env="DEEPSEEK_API_KEY",
        models=["deepseek-v4-flash", "deepseek-v4-pro"],
        default_model="deepseek-v4-flash",
    ),
    ProviderEntry("sensenova", "SenseNova", TYPE_BUILTIN, api_key_env="SENSENOVA_API_KEY", models=["glm-5.2"], default_model="glm-5.2"),
    ProviderEntry("agnes", "Agnes", TYPE_BUILTIN, api_key_env="AGNES_API_KEY", models=["agnes-2.5-flash"], default_model="agnes-2.5-flash"),
    ProviderEntry("openai-compatible", "OpenAI-compatible", TYPE_BUILTIN, api_key_env="OPENAI_API_KEY", models=[], default_model=""),
)


def veritas_home() -> Path:
    """The user-level state directory, created because this module writes into it.

    WP-56: this used to be a second copy of the same resolver, differing from
    ``desktop/prefs.veritas_home`` only in that it created the directory -- two
    functions with one name and two side effects. The semantics are now stated once,
    with the flag visible at the call site.
    """
    return environment.veritas_home(create=True)


def registry_path() -> Path:
    return veritas_home() / "providers.json"


def _looks_like_a_secret(value: str) -> bool:
    text = str(value or "")
    return bool(re.match(r"^(sk-|ghp_|xoxb-|Bearer\s)", text)) or (len(text) > 40 and " " not in text)


def sanitize_entry(raw: dict) -> dict | None:
    """Whitelist an entry. Anything that could be a credential is refused."""
    if not isinstance(raw, dict):
        return None
    entry_id = str(raw.get("id") or "").strip()
    if not entry_id:
        return None
    clean: dict = {"id": entry_id, "name": str(raw.get("name") or entry_id).strip()}
    entry_type = str(raw.get("type") or TYPE_BUILTIN)
    clean["type"] = entry_type if entry_type in (TYPE_BUILTIN, TYPE_OPENAI_COMPATIBLE) else TYPE_BUILTIN
    base_url = str(raw.get("base_url") or "").strip()
    clean["base_url"] = base_url
    api_key_env = str(raw.get("api_key_env") or "").strip()
    if _looks_like_a_secret(api_key_env):
        raise ValueError("api_key_env must be an environment variable NAME, not a key value")
    clean["api_key_env"] = api_key_env
    models = raw.get("models") or []
    clean["models"] = [str(item).strip() for item in models if str(item).strip()][:50]
    clean["default_model"] = str(raw.get("default_model") or "").strip()
    return {key: clean[key] for key in ALLOWED_ENTRY_KEYS if key in clean}


def load_stored() -> list[dict]:
    try:
        payload = json.loads(registry_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    entries = payload.get("providers") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        return []
    cleaned = []
    for raw in entries:
        try:
            entry = sanitize_entry(raw)
        except ValueError:
            continue
        if entry:
            cleaned.append(entry)
    return cleaned


def save_stored(entries: list[dict]) -> None:
    safe = [sanitize_entry(entry) for entry in entries]
    payload = {"providers": [entry for entry in safe if entry]}
    from .persistence import write_json_atomic

    write_json_atomic(registry_path(), payload)


def load_registry() -> list[ProviderEntry]:
    """Builtins merged with the user's stored additions and custom providers."""
    stored = {entry["id"]: entry for entry in load_stored()}
    merged: list[ProviderEntry] = []
    for builtin in BUILTIN_PROVIDERS:
        override = stored.pop(builtin.id, None)
        if override:
            models = list(dict.fromkeys([*builtin.models, *override.get("models", [])]))
            merged.append(
                ProviderEntry(
                    id=builtin.id,
                    name=override.get("name") or builtin.name,
                    type=builtin.type,
                    base_url=override.get("base_url") or builtin.base_url,
                    api_key_env=override.get("api_key_env") or builtin.api_key_env,
                    models=models,
                    default_model=override.get("default_model") or builtin.default_model,
                )
            )
        else:
            merged.append(
                ProviderEntry(
                    id=builtin.id,
                    name=builtin.name,
                    type=builtin.type,
                    base_url=builtin.base_url,
                    api_key_env=builtin.api_key_env,
                    models=list(builtin.models),
                    default_model=builtin.default_model,
                )
            )
    for entry in stored.values():
        merged.append(
            ProviderEntry(
                id=entry["id"],
                name=entry["name"],
                type=entry.get("type", TYPE_OPENAI_COMPATIBLE),
                base_url=entry.get("base_url", ""),
                api_key_env=entry.get("api_key_env", ""),
                models=list(entry.get("models", [])),
                default_model=entry.get("default_model", ""),
            )
        )
    return merged


def get_provider(provider_id: str) -> ProviderEntry | None:
    for entry in load_registry():
        if entry.id == provider_id:
            return entry
    return None


def _persist(entry: ProviderEntry) -> None:
    stored = {item["id"]: item for item in load_stored()}
    stored[entry.id] = entry.to_json()
    save_stored(list(stored.values()))


def add_provider(
    *,
    provider_id: str,
    name: str,
    base_url: str = "",
    api_key_env: str = "",
    default_model: str = "",
    models: list[str] | None = None,
    type: str = TYPE_OPENAI_COMPATIBLE,
) -> ProviderEntry:
    entry = ProviderEntry(
        id=provider_id.strip(),
        name=name.strip() or provider_id.strip(),
        type=type,
        base_url=base_url.strip(),
        api_key_env=api_key_env.strip(),
        models=[item.strip() for item in (models or []) if item.strip()],
        default_model=default_model.strip(),
    )
    if not entry.id:
        raise ValueError("provider id cannot be empty")
    if entry.type == TYPE_OPENAI_COMPATIBLE and not entry.base_url:
        raise ValueError("an OpenAI-compatible provider needs a base URL")
    if entry.api_key_env and _looks_like_a_secret(entry.api_key_env):
        raise ValueError("api key env must be a variable NAME, not a key value")
    if entry.default_model and entry.default_model not in entry.models:
        entry.models.insert(0, entry.default_model)
    _persist(entry)
    return entry


def remove_provider(provider_id: str) -> None:
    """Registry-only removal. Tasks, history and credentials are untouched."""
    stored = {item["id"]: item for item in load_stored() if item["id"] != provider_id}
    save_stored(list(stored.values()))


def add_model(provider_id: str, model: str) -> ProviderEntry:
    entry = get_provider(provider_id)
    if entry is None:
        raise ValueError(f"unknown provider '{provider_id}'")
    model = model.strip()
    if not model:
        raise ValueError("model id cannot be empty")
    if model not in entry.models:
        entry.models.append(model)
    entry.default_model = entry.default_model or model
    _persist(entry)
    return entry


def remove_model(provider_id: str, model: str) -> ProviderEntry:
    entry = get_provider(provider_id)
    if entry is None:
        raise ValueError(f"unknown provider '{provider_id}'")
    entry.models = [item for item in entry.models if item != model]
    if entry.default_model == model:
        entry.default_model = entry.models[0] if entry.models else ""
    _persist(entry)
    return entry


def set_default_model(provider_id: str, model: str) -> ProviderEntry:
    entry = get_provider(provider_id)
    if entry is None:
        raise ValueError(f"unknown provider '{provider_id}'")
    if model not in entry.models:
        entry.models.append(model)
    entry.default_model = model
    _persist(entry)
    return entry


def resolve_provider_spec(provider_id: str, model: str | None = None) -> dict:
    """The public config the facade needs. Carries no secret, only an env NAME."""
    entry = get_provider(provider_id)
    if entry is None:
        return {"profile": provider_id or "auto", "model": model}
    profile = entry.id if entry.id in FACADE_PROFILES else "openai-compatible"
    return {
        "profile": profile,
        "model": model or entry.default_model or None,
        "base_url": entry.base_url or None,
        "api_key_env": entry.api_key_env or None,
    }
