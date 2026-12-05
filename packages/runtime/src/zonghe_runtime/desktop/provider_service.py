"""Secret-free provider presentation and explicit Desktop connectivity probing."""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Callable
from urllib.parse import urlsplit

from ..runtime.openai_compatible import OpenAICompatibleAdapter
from ..runtime.providers import (
    ProviderFailure,
    ProviderFailureKind,
    ProviderSpec,
)
from .credential_store import CredentialStore, CredentialStoreError
from .user_provider_store import UserProviderProfile, UserProviderStore


@dataclass(frozen=True)
class ProviderOption:
    """Provider metadata that is safe to render in the Desktop."""

    provider_id: str
    name: str
    model: str
    base_origin: str
    configured: bool | None
    selected: bool


@dataclass(frozen=True)
class ProviderProbeResult:
    """Safe scalar facts from one explicit connectivity request."""

    provider_id: str
    model: str
    status: str
    failure_kind: str | None
    status_code: int | None
    request_id_present: bool
    request_count: int
    retries: int
    latency_ms: int
    input_tokens: int | None
    output_tokens: int | None


AdapterFactory = Callable[..., OpenAICompatibleAdapter]


def _base_origin(base_url: str) -> str:
    """Return only scheme, host and explicit port; discard path, query and user info."""

    parsed = urlsplit(base_url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{host}{port}"


def _spec_from_profile(profile: UserProviderProfile) -> ProviderSpec:
    """Materialise the frozen spec of one user-defined provider.

    `api_key_env` keeps its §31 role — a *name*, never a value. For user-defined providers the
    Desktop resolves the credential from the Windows Credential Manager via the store's
    `resolve`, so this name is catalogue metadata (digest stability) rather than a live lookup.
    """
    env_stem = profile.provider_id.upper().replace("-", "_")
    return ProviderSpec(
        provider_id=profile.provider_id,
        model=profile.model,
        base_url=profile.base_url,
        api_key_env=f"ZONGHE_PROVIDER_{env_stem}_API_KEY",
        note=f"user-defined provider ({profile.name})",
    )


class ProviderService:
    """The sole Desktop boundary for provider configuration and diagnostics.

    The catalogue is **user-defined** (owner decision 2026-10-04; no built-in providers). The
    service retains provider IDs and safe results only. A credential value remains inside the
    store and is materialised by the adapter's resolver only while constructing an HTTP request.
    """

    def __init__(
        self,
        store: CredentialStore,
        *,
        profiles: UserProviderStore | None = None,
        adapter_factory: AdapterFactory = OpenAICompatibleAdapter,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        self._store = store
        self._profiles = profiles if profiles is not None else UserProviderStore()
        self._adapter_factory = adapter_factory
        self._clock = clock
        self._selected_provider_id = self._profiles.selected_id()
        self._configured_cache: dict[str, bool | None] = {}

    @property
    def selected_provider_id(self) -> str:
        return self._selected_provider_id

    def spec(self, provider_id: str | None = None) -> ProviderSpec:
        """The frozen spec of one user-defined provider (default: the selected one)."""
        return self._spec(provider_id)

    def _profile(self, provider_id: str | None = None) -> UserProviderProfile:
        selected = self._selected_provider_id if provider_id is None else provider_id
        profile = self._profiles.get(selected)
        if profile is None:
            raise ProviderFailure(
                "provider is not in the user catalogue; add one in Settings → 模型",
                kind=ProviderFailureKind.CAPABILITY_UNSUPPORTED,
                provider_id=selected,
            )
        return profile

    def _spec(self, provider_id: str | None = None) -> ProviderSpec:
        return _spec_from_profile(self._profile(provider_id))

    def _option(self, profile: UserProviderProfile) -> ProviderOption:
        if profile.provider_id not in self._configured_cache:
            try:
                configured = self._store.configured(profile.provider_id)
            except CredentialStoreError:
                configured = None
            self._configured_cache[profile.provider_id] = configured
        return ProviderOption(
            provider_id=profile.provider_id,
            name=profile.name,
            model=profile.model,
            base_origin=_base_origin(profile.base_url),
            configured=self._configured_cache[profile.provider_id],
            selected=profile.provider_id == self._selected_provider_id,
        )

    def catalogue(self) -> tuple[ProviderOption, ...]:
        """Return user-provider metadata and configured booleans; never resolve a key.

        Empty on first run — the honest state. The settings page renders an add form instead
        of pretending a provider exists.
        """

        return tuple(self._option(profile) for profile in self._profiles.list())

    def _invalidate(self) -> None:
        self._configured_cache.clear()

    # -- user-defined catalogue management -------------------------------------------

    def add_provider(self, *, name: str, model: str, base_url: str) -> ProviderOption:
        """Create a user provider, persist it, and select it. Raises `UserProviderError` on
        invalid input; that error is a UI message, not a provider failure."""
        profile = self._profiles.add(name=name, model=model, base_url=base_url)
        self._invalidate()
        self._selected_provider_id = profile.provider_id
        self._profiles.set_selected_id(profile.provider_id)
        return self._option(profile)

    def update_provider(
        self,
        provider_id: str,
        *,
        name: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> ProviderOption:
        self._profiles.update(provider_id, name=name, model=model, base_url=base_url)
        self._invalidate()
        return self._option(self._profiles.get(provider_id))

    def remove_provider(self, provider_id: str) -> bool:
        """Remove the profile and its stored credential. Selection falls back to another
        user provider, or to none — never to a stale id."""
        removed = self._profiles.remove(provider_id)
        if not removed:
            return False
        try:
            self._store.delete(provider_id)
        except CredentialStoreError:
            pass
        self._invalidate()
        if self._selected_provider_id == provider_id:
            self._selected_provider_id = self._profiles.selected_id()
        return True

    def select(self, provider_id: str) -> ProviderOption:
        option = self._option(self._profile(provider_id))
        self._selected_provider_id = option.provider_id
        self._profiles.set_selected_id(option.provider_id)
        return option

    def save_key(self, provider_id: str, secret: str) -> None:
        self._profile(provider_id)
        self._store.save(provider_id, secret)
        self._configured_cache[provider_id] = True

    def delete_key(self, provider_id: str | None = None) -> bool:
        profile = self._profile(provider_id)
        deleted = self._store.delete(profile.provider_id)
        self._configured_cache[profile.provider_id] = False
        return deleted

    def adapter(
        self,
        provider_id: str | None = None,
        *,
        max_retries: int | None = None,
    ) -> OpenAICompatibleAdapter:
        """Build an adapter without resolving its credential."""

        spec = self._spec(provider_id)
        if max_retries is not None:
            if type(max_retries) is not int or max_retries < 0:
                raise ValueError("max_retries must be a non-negative integer")
            spec = replace(spec, rate_limit=replace(spec.rate_limit, max_retries=max_retries))
        return self._adapter_factory(
            spec,
            credential_resolver=self._store.resolve,
        )

    @staticmethod
    def _probe_spec(spec: ProviderSpec) -> ProviderSpec:
        return replace(
            spec,
            streaming=False,
            connect_timeout_s=min(spec.connect_timeout_s, 5.0),
            request_timeout_s=min(spec.request_timeout_s, 15.0),
            rate_limit=replace(spec.rate_limit, max_retries=0),
        )

    def probe(self, provider_id: str | None = None) -> ProviderProbeResult:
        """Make exactly one bounded request after an explicit Desktop action.

        Only :class:`ProviderFailure` crosses as a failed probe. Programming errors remain errors so
        the UI cannot turn a product defect into a plausible provider-status message.
        """

        spec = self._probe_spec(self._spec(provider_id))
        adapter = self._adapter_factory(
            spec,
            credential_resolver=self._store.resolve,
        )
        started = self._clock()
        failure: ProviderFailure | None = None
        try:
            adapter.probe_connection()
        except ProviderFailure as exc:
            failure = exc
        elapsed_ms = max(0, round((self._clock() - started) * 1000))
        facts = adapter.facts
        usage = facts.last_usage
        return ProviderProbeResult(
            provider_id=spec.provider_id,
            model=spec.model,
            status="FAILED" if failure is not None else "CONNECTED",
            failure_kind=failure.kind.value if failure is not None else None,
            status_code=(
                failure.status_code
                if failure is not None and failure.status_code is not None
                else facts.last_status_code
            ),
            request_id_present=(
                facts.last_request_id_present
                or (bool(failure.request_id) if failure is not None else False)
            ),
            request_count=facts.requests,
            retries=facts.retries,
            latency_ms=elapsed_ms,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
        )
