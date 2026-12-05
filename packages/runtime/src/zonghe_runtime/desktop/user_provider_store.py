"""User-defined provider profiles — secret-free JSON persistence in the Desktop state root.

Owner decision 2026-10-04: the four built-in placeholder providers were removed and providers
became user-created. This store keeps the **non-secret** half of each profile (display name,
model id, base URL); the API key lives only in the Windows Credential Manager
(`zonghe_runtime.desktop.credential_store`) and never in this file.

Persistence shape (`providers.json`, atomic replace):

    {"schema": "zonghe-desktop-user-providers/1",
     "selected_provider_id": "...",
     "profiles": [{"provider_id": ..., "name": ..., "model": ..., "base_url": ...}, ...]}

A corrupt or missing file loads as "no providers" — the settings page then shows the honest
first-run state (an empty list and an add form) instead of an error dialog.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

_SCHEMA = "zonghe-desktop-user-providers/1"

#: A provider id doubles as a Credential Manager target suffix, so it is restricted to a
#: conservative slug: lowercase alphanumerics and dashes, 1–64 chars, starting alphanumeric.
PROVIDER_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

#: A safety valve, not a licence: twelve profiles are far past any single-operator need and
#: bound the settings page height and the credential-target namespace.
MAX_PROVIDERS = 12


class UserProviderError(ValueError):
    """A user-input rejection from the add/update path. The UI renders `str(exc)` directly."""


@dataclass(frozen=True)
class UserProviderProfile:
    """The secret-free half of one user-defined provider."""

    provider_id: str
    name: str
    model: str
    base_url: str


def slugify_provider_id(name: str) -> str:
    """Derive a candidate id from a display name. The store guarantees uniqueness.

    ASCII names slugify the obvious way (``"Relay #1!"`` -> ``"relay-1"``). A name with no
    ASCII alphanumerics at all -- a pure-Chinese display name such as ``"我的中转站"``, which
    is the ordinary case for this product's owner -- must still yield a non-empty id inside
    ``PROVIDER_ID_PATTERN``. Stripping the non-ASCII characters left ``""``, and every such
    provider then collapsed onto the same literal ``"provider"`` id, distinguished only by a
    numeric suffix; the id *is* the Credential Manager target suffix, so distinct providers
    sharing a derived id is a real defect, not a cosmetic one.

    The fallback keeps the slug conservative: each remaining character contributes its
    Unicode code point in hex, joined by dashes (``"我的中转站"`` -> ``"u6211-u7684-..."``).
    The result is still ``[a-z0-9-]``, still starts alphanumeric (``u``), and is still what
    ``PROVIDER_ID_PATTERN`` accepts -- so nothing downstream has to learn a second shape.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    if not slug:
        points = [f"u{ord(char):x}" for char in name.strip() if not char.isspace()]
        slug = "-".join(points)
    return slug[:64]


def _validate_profile_fields(name: str, model: str, base_url: str) -> None:
    if not name or not name.strip():
        raise UserProviderError("请填写显示名称。")
    if not model or not model.strip():
        raise UserProviderError("请填写模型 ID。")
    if not base_url or not base_url.strip():
        raise UserProviderError("请填写 Base URL。")
    base_url = base_url.strip()
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise UserProviderError("Base URL 必须以 https:// 或 http:// 开头。")
    host = re.match(r"^[a-z][a-z0-9+.-]*://([^/]+)", base_url, re.IGNORECASE)
    if not host or not host.group(1):
        raise UserProviderError("Base URL 缺少主机名。")


class UserProviderStore:
    """CRUD over the user's own provider profiles. No credential value ever passes through."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root).expanduser().resolve() if root is not None else self.default_root()
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "providers.json"

    @staticmethod
    def default_root() -> Path:
        """The same directory the Desktop task store uses by default, so state stays together."""
        return (Path.home() / "AppData" / "Local" / "Zonghe" / "desktop").resolve()

    # -- persistence ---------------------------------------------------------------

    def _load(self) -> tuple[list[UserProviderProfile], str]:
        if not self.path.exists():
            return [], ""
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            return [], ""
        if not isinstance(payload, dict) or payload.get("schema") != _SCHEMA:
            return [], ""
        profiles: list[UserProviderProfile] = []
        raw = payload.get("profiles")
        for item in raw if isinstance(raw, list) else []:
            if not isinstance(item, dict):
                continue
            provider_id, name = item.get("provider_id"), item.get("name")
            model, base_url = item.get("model"), item.get("base_url")
            if (
                isinstance(provider_id, str) and PROVIDER_ID_PATTERN.match(provider_id)
                and isinstance(name, str) and name.strip()
                and isinstance(model, str) and model.strip()
                and isinstance(base_url, str) and base_url.strip()
            ):
                profiles.append(
                    UserProviderProfile(
                        provider_id=provider_id, name=name, model=model, base_url=base_url
                    )
                )
        selected = payload.get("selected_provider_id")
        return profiles, (selected if isinstance(selected, str) else "")

    def _save(self, profiles: list[UserProviderProfile], selected_provider_id: str) -> None:
        payload = {
            "schema": _SCHEMA,
            "selected_provider_id": selected_provider_id,
            "profiles": [
                {
                    "provider_id": profile.provider_id,
                    "name": profile.name,
                    "model": profile.model,
                    "base_url": profile.base_url,
                }
                for profile in profiles
            ],
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    # -- CRUD -----------------------------------------------------------------------

    def list(self) -> tuple[UserProviderProfile, ...]:
        return tuple(self._load()[0])

    def get(self, provider_id: str) -> UserProviderProfile | None:
        for profile in self._load()[0]:
            if profile.provider_id == provider_id:
                return profile
        return None

    def selected_id(self) -> str:
        profiles, selected = self._load()
        if any(profile.provider_id == selected for profile in profiles):
            return selected
        return profiles[0].provider_id if profiles else ""

    def set_selected_id(self, provider_id: str) -> None:
        profiles, _ = self._load()
        if not any(profile.provider_id == provider_id for profile in profiles):
            raise UserProviderError("provider id is not in the user catalogue")
        self._save(profiles, provider_id)

    def add(self, *, name: str, model: str, base_url: str) -> UserProviderProfile:
        _validate_profile_fields(name, model, base_url)
        profiles, selected = self._load()
        if len(profiles) >= MAX_PROVIDERS:
            raise UserProviderError(f"自定义 Provider 数已达上限（{MAX_PROVIDERS}）。")
        candidate = slugify_provider_id(name) or "provider"
        provider_id = candidate
        suffix = 2
        while any(profile.provider_id == provider_id for profile in profiles):
            provider_id = f"{candidate}-{suffix}"
            suffix += 1
        profile = UserProviderProfile(
            provider_id=provider_id, name=name.strip(), model=model.strip(), base_url=base_url.strip()
        )
        profiles.append(profile)
        self._save(profiles, selected or provider_id)
        return profile

    def update(
        self,
        provider_id: str,
        *,
        name: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> UserProviderProfile:
        profiles, selected = self._load()
        index = next(
            (i for i, profile in enumerate(profiles) if profile.provider_id == provider_id), None
        )
        if index is None:
            raise UserProviderError("provider id is not in the user catalogue")
        current = profiles[index]
        updated = replace(
            current,
            name=(name.strip() if name is not None else current.name),
            model=(model.strip() if model is not None else current.model),
            base_url=(base_url.strip() if base_url is not None else current.base_url),
        )
        _validate_profile_fields(updated.name, updated.model, updated.base_url)
        profiles[index] = updated
        self._save(profiles, selected)
        return updated

    def remove(self, provider_id: str) -> bool:
        profiles, selected = self._load()
        remaining = [profile for profile in profiles if profile.provider_id != provider_id]
        if len(remaining) == len(profiles):
            return False
        self._save(remaining, selected if selected != provider_id else "")
        return True
