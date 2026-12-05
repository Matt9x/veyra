from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pydantic import ValidationError

from . import retry_policy
from .contracts import ActorDecision, ActorDecisionKind, ProviderPricing, ProviderProfile, ProviderResponse
from .protocol import WARNING_DUPLICATE_REPRESENTATION, is_accepted, normalize_decision
from .tools import render_apply_patch_contract

# Endpoints and credentials are read from the environment only. No key or
# endpoint is ever hardcoded in source, config, or fixtures committed to the
# repository; `config/providers.example.json` stores variable *names* only.
SENSENOVA_BASE_URL = "https://token.sensenova.cn/v1"
# Official DeepSeek OpenAI-compatible endpoint (no /v1 suffix required by the API).
DEEPSEEK_BASE_URL = "https://api.deepseek.com"

ENV_PROVIDER_PROFILES: dict[str, dict[str, Any]] = {
    "agnes": {
        "provider_id": "agnes",
        "api_key_env": "AGNES_API_KEY",
        "base_url_env": "AGNES_BASE_URL",
        "model_env": "AGNES_MODEL",
        "fixed_base_url": None,
    },
    "sensenova": {
        "provider_id": "sensenova",
        "api_key_env": "SENSENOVA_API_KEY",
        "base_url_env": None,
        "model_env": "SENSENOVA_MODEL",
        "fixed_base_url": SENSENOVA_BASE_URL,
    },
    "deepseek": {
        "provider_id": "deepseek",
        "api_key_env": "DEEPSEEK_API_KEY",
        "base_url_env": "DEEPSEEK_BASE_URL",
        "model_env": "DEEPSEEK_MODEL",
        "fixed_base_url": DEEPSEEK_BASE_URL,
    },
    # Legacy fallback: any other OpenAI-compatible endpoint.
    "openai-compatible": {
        "provider_id": "openai-compatible",
        "api_key_env": "OPENAI_API_KEY",
        "base_url_env": "OPENAI_BASE_URL",
        "model_env": "OPENAI_MODEL",
        "fixed_base_url": None,
    },
}

PROFILE_DETECTION_ORDER = ("agnes", "sensenova", "deepseek", "openai-compatible")


def credential_env_names() -> tuple[str, ...]:
    """Every environment variable a supported provider profile can actually consume.

    H5: ``doctor`` used to advertise a hand-typed roster that included ``VERITAS_API_KEY``,
    ``AZURE_OPENAI_API_KEY`` and ``ANTHROPIC_API_KEY`` -- names no authentication path
    reads. A diagnostic that names an inert slot teaches the user to set something that
    does nothing, so the roster is derived from the profiles below instead of being copied
    beside them. Order follows :data:`PROFILE_DETECTION_ORDER`, not the dict, so the report
    reads in the same order a credential is looked for.
    """
    names: list[str] = []
    for profile_name in PROFILE_DETECTION_ORDER:
        profile = ENV_PROVIDER_PROFILES[profile_name]
        for key in ("api_key_env", "base_url_env", "model_env"):
            name = profile.get(key)
            if name and name not in names:
                names.append(name)
    return tuple(names)

MISSING_CREDENTIAL_HINT = (
    "No provider credential was found in the environment. Set exactly one of:\n"
    "  AGNES_API_KEY + AGNES_BASE_URL + AGNES_MODEL        (default profile)\n"
    f"  SENSENOVA_API_KEY + SENSENOVA_MODEL                (base URL fixed to {SENSENOVA_BASE_URL})\n"
    f"  DEEPSEEK_API_KEY + DEEPSEEK_MODEL                  (base URL fixed to {DEEPSEEK_BASE_URL})\n"
    "  OPENAI_API_KEY + OPENAI_BASE_URL + OPENAI_MODEL     (legacy OpenAI-compatible fallback)\n"
    "Keys must be exported in the shell; they are never read from files in this repository."
)


def build_provider(spec: dict, *, system_prompt: str = "Return exactly one JSON ActorDecision object."):
    """THE canonical provider builder.

    Every entry point -- first run, fresh-process resume, CLI and TUI -- resolves
    a provider through this one function, so they cannot interpret the same
    specification differently. ``spec`` carries only public fields:

        profile, model, base_url, api_key_env

    and ``api_key_env`` is an environment-variable NAME, never a key value.
    """
    return OpenAICompatibleProvider.from_env(
        profile=spec.get("profile", "auto"),
        model=spec.get("model"),
        base_url=spec.get("base_url"),
        api_key_env=spec.get("api_key_env"),
        system_prompt=system_prompt,
    )


def missing_credential_message(api_key_env: str) -> str:
    return f"missing credential: environment variable {api_key_env} is not set or empty. {MISSING_CREDENTIAL_HINT}"


def resolve_profile_name(profile: str | None = None) -> str:
    """Pick the profile to use: explicit name, else the first one with a credential set."""
    if profile and profile not in ("auto", ""):
        if profile not in ENV_PROVIDER_PROFILES:
            raise ProviderConfigError(
                f"unknown provider profile '{profile}'; choose one of {sorted(ENV_PROVIDER_PROFILES)}"
            )
        return profile
    for name in PROFILE_DETECTION_ORDER:
        if os.environ.get(ENV_PROVIDER_PROFILES[name]["api_key_env"]):
            return name
    raise ProviderConfigError(MISSING_CREDENTIAL_HINT)


# Bounded capture of the bytes that failed the response contract. Long enough to
# see a contradicting second envelope in practice, short enough to stay cheap
# telemetry. A capture that reaches this length is a PREFIX of the model output,
# never the whole of it -- `incidents.py` marks such captures as truncated so a
# replay never mistakes a prefix for the full response.
RAW_SNIPPET_CAP = 500


def pricing_config_path() -> Path | None:
    """Where optional token pricing lives, or None when nothing is configured.

    H-PRE HP3: pricing belongs to provider configuration, never to the runner.
    ``$VERITAS_PRICING_CONFIG`` wins; otherwise ``config/pricing.json`` is used
    when present. Neither file holds credentials.
    """
    override = os.environ.get("VERITAS_PRICING_CONFIG")
    if override:
        candidate = Path(override)
        return candidate if candidate.is_file() else None
    candidate = Path(__file__).resolve().parents[2] / "config" / "pricing.json"
    return candidate if candidate.is_file() else None


def load_pricing(provider_id: str, model_id: str) -> ProviderPricing | None:
    """Load pricing for one provider/model pair.

    Returns ``None`` whenever pricing is absent, unreadable, or simply does not
    list this pair. Cost derived from ``None`` is reported as ``None`` -- the
    ledger never guesses a price.
    """
    path = pricing_config_path()
    if path is None:
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    profiles = payload.get("profiles") if isinstance(payload, dict) else None
    if not isinstance(profiles, dict):
        return None
    entry = profiles.get(f"{provider_id}/{model_id}")
    if not isinstance(entry, dict):
        return None
    try:
        return ProviderPricing.model_validate(entry)
    except ValidationError:
        return None


def resolve_provider_settings(
    *,
    profile: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key_env: str | None = None,
) -> ProviderProfile:
    """Resolve a complete provider profile from the environment.

    Explicit arguments win over environment values. A missing credential or
    endpoint fails loudly with the exact variable names to set; the resolved
    key is never read, logged, or returned here.
    """
    if api_key_env:
        # Legacy `--api-key-env` path: derive the sibling variables by prefix.
        prefix = api_key_env.upper()
        if prefix.startswith("AGNES"):
            resolved = dict(ENV_PROVIDER_PROFILES["agnes"])
        elif prefix.startswith("SENSENOVA"):
            resolved = dict(ENV_PROVIDER_PROFILES["sensenova"])
        elif prefix.startswith("DEEPSEEK"):
            resolved = dict(ENV_PROVIDER_PROFILES["deepseek"])
        else:
            resolved = dict(ENV_PROVIDER_PROFILES["openai-compatible"])
        resolved["api_key_env"] = api_key_env
        if not os.environ.get(api_key_env):
            raise ProviderConfigError(missing_credential_message(api_key_env))
    else:
        name = resolve_profile_name(profile)
        resolved = dict(ENV_PROVIDER_PROFILES[name])

    api_key_env_name = resolved["api_key_env"]
    if not os.environ.get(api_key_env_name):
        raise ProviderConfigError(missing_credential_message(api_key_env_name))

    if base_url:
        resolved_url = base_url
    elif resolved.get("base_url_env") and os.environ.get(resolved["base_url_env"]):
        # An explicit endpoint override (e.g. a proxy) wins over the profile default.
        resolved_url = os.environ[resolved["base_url_env"]]
    elif resolved.get("fixed_base_url"):
        resolved_url = resolved["fixed_base_url"]
    else:
        base_url_env = resolved["base_url_env"]
        resolved_url = os.environ.get(base_url_env, "")
        if not resolved_url:
            raise ProviderConfigError(
                f"{api_key_env_name} is set but {base_url_env} is missing. "
                f"Export {base_url_env} or pass --base-url. {MISSING_CREDENTIAL_HINT}"
            )

    resolved_model = model or os.environ.get(resolved["model_env"], "")
    if not resolved_model:
        raise ProviderConfigError(
            f"no model id resolved for profile '{resolved['provider_id']}'. "
            f"Export {resolved['model_env']} or pass --model."
        )

    return ProviderProfile(
        provider_id=resolved["provider_id"],
        base_url=resolved_url.rstrip("/"),
        model_id=resolved_model,
        api_key_env=api_key_env_name,
        pricing=load_pricing(resolved["provider_id"], resolved_model),
    )


# ---- Token telemetry -------------------------------------------------------
# Provider usage payloads are not standardised. Fields are mapped by alias and
# anything the provider does not expose is reported as UNKNOWN -- never as 0.
UNKNOWN_USAGE = "UNKNOWN"

# Two provider conventions exist for prompt tokens, and conflating them silently
# corrupts any cross-provider comparison:
#
#   gross    -- `prompt_tokens` ALREADY includes the cache-hit portion
#               (DeepSeek's OpenAI-compatible endpoint)
#   disjoint -- `input` EXCLUDES it, reported separately as `cacheRead`
#               (the Pi runtime's usage payload)
#
# Mapping both onto one field name made the same quantity differ by ~40x between
# two runtimes. `input_tokens` is now always the canonical GROSS value, and the
# convention actually observed is recorded alongside it.
USAGE_INPUT_GROSS_ALIASES: tuple[str, ...] = ("prompt_tokens", "promptTokens")
USAGE_INPUT_NET_ALIASES: tuple[str, ...] = ("input", "inputTokens", "input_tokens")

USAGE_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "input_tokens": ("prompt_tokens", "promptTokens", "input_tokens", "inputTokens", "input"),
    "output_tokens": ("output_tokens", "completion_tokens", "outputTokens", "completionTokens", "output"),
    "cached_input_tokens": (
        "cached_input_tokens",
        "prompt_cache_hit_tokens",
        "cache_read_input_tokens",
        "cached_tokens",
        "cacheRead",
    ),
    "reasoning_tokens": ("reasoning_tokens", "reasoning_output_tokens", "reasoning"),
    "total_tokens": ("total_tokens", "totalTokens", "total"),
}

USAGE_NESTED_ALIASES: dict[str, tuple[str, ...]] = {
    "cached_input_tokens": ("prompt_tokens_details", "input_tokens_details"),
    "reasoning_tokens": ("completion_tokens_details", "output_tokens_details"),
}


def _first_int(payload: dict, aliases: tuple[str, ...]) -> int | None:
    for alias in aliases:
        if isinstance(payload.get(alias), int):
            return payload[alias]
    return None


def normalize_usage(raw: dict | None) -> dict[str, object]:
    """Map one provider usage payload onto the five canonical token fields."""
    if not isinstance(raw, dict) or not raw:
        return {}
    mapped: dict[str, object] = {}
    for field, aliases in USAGE_FIELD_ALIASES.items():
        value = _first_int(raw, aliases)
        if value is None:
            for container in USAGE_NESTED_ALIASES.get(field, ()):
                nested = raw.get(container)
                if isinstance(nested, dict):
                    value = _first_int(nested, aliases)
                    if value is not None:
                        break
        mapped[field] = value if value is not None else UNKNOWN_USAGE
    mapped["raw_keys"] = sorted(str(key) for key in raw)

    # Canonicalise the prompt-token convention to GROSS so that two runtimes
    # accounting the same traffic differently are comparable.
    gross = _first_int(raw, USAGE_INPUT_GROSS_ALIASES)
    net = _first_int(raw, USAGE_INPUT_NET_ALIASES)
    cached = mapped.get("cached_input_tokens")
    cached_present = isinstance(cached, int)
    if gross is not None:
        mapped["input_tokens"] = gross
        mapped["input_tokens_net"] = gross - cached if cached_present else gross
        mapped["input_tokens_convention"] = "gross"
    elif net is not None:
        if cached_present:
            mapped["input_tokens"] = net + cached
            mapped["input_tokens_net"] = net
            mapped["input_tokens_convention"] = "net_disjoint"
        else:
            mapped["input_tokens"] = net
            mapped["input_tokens_net"] = net
            mapped["input_tokens_convention"] = "unknown"
    else:
        mapped["input_tokens_net"] = UNKNOWN_USAGE
        mapped["input_tokens_convention"] = "unknown"
    return mapped


def merge_usage(totals: dict[str, object], usage: dict | None) -> dict[str, object]:
    """Accumulate usage across requests, preserving UNKNOWN for missing fields."""
    mapped = normalize_usage(usage)
    if not mapped:
        return totals
    incomplete = totals.setdefault("incomplete_fields", [])
    conventions = totals.setdefault("input_tokens_conventions", [])
    convention = mapped.get("input_tokens_convention")
    if convention and convention not in conventions:
        conventions.append(convention)
    for field in (*USAGE_FIELD_ALIASES, "input_tokens_net"):
        value = mapped.get(field)
        if isinstance(value, int):
            current = totals.get(field)
            if isinstance(current, int):
                totals[field] = current + value
            else:
                # first usable value wins over an earlier UNKNOWN marker (some
                # providers return "UNKNOWN" for a field on one request and a
                # real number on the next; int('UNKNOWN') would crash the run)
                totals[field] = value
        elif field not in totals:
            totals[field] = UNKNOWN_USAGE
        if value == UNKNOWN_USAGE and field not in incomplete:
            incomplete.append(field)  # type: ignore[union-attr]
    raw_keys = totals.setdefault("raw_keys", [])
    for key in mapped.get("raw_keys", []):  # type: ignore[union-attr]
        if key not in raw_keys:
            raw_keys.append(key)  # type: ignore[union-attr]
    return totals


class ProviderError(RuntimeError):
    def __init__(self, message: str, *, error_class: str = "provider_error", status_code: int | None = None, retryable: bool = False, safe_retry_metadata: dict[str, Any] | None = None, request_id: str | None = None):
        super().__init__(message)
        self.error_class = error_class
        self.status_code = status_code
        self.retryable = retryable
        self.safe_retry_metadata = safe_retry_metadata or {}
        self.request_id = request_id


class ProviderConfigError(ProviderError):
    """Raised when a run cannot resolve a provider profile from the environment."""

    def __init__(self, message: str):
        super().__init__(message, error_class="provider_config_error", retryable=False)


class ProviderAdapter(Protocol):
    provider_id: str
    model_id: str

    def decide(self, context: str) -> ActorDecision:
        """Return exactly one validated ActorDecision."""

    def decide_response(self, context: str) -> ProviderResponse:
        """Return a decision plus safe provider metadata."""


class ScriptedProvider:
    """Deterministic local provider for contract and fixture runs."""

    provider_id = "scripted"
    model_id = "fixture"

    @property
    def manifest(self) -> dict[str, Any]:
        return {"provider_id": self.provider_id, "model_id": self.model_id, "capabilities": {"tool_calls": True}, "config_hash": "fixture"}

    def __init__(self, decisions: Iterable[ActorDecision]):
        self._decisions = list(decisions)
        self.requests = 0

    def decide_response(self, context: str) -> ProviderResponse:
        self.requests += 1
        if not self._decisions:
            raise ProviderError("scripted provider has no decision left")
        return ProviderResponse(decision=self._decisions.pop(0), request_id=f"fixture-{self.requests}", finish_reason="stop")

    def decide_response_payload(self, context: str) -> dict[str, Any]:
        """Synthesize the wire envelope for the next scripted decision.

        Phase A (ADR-0024 decision 5): the v2 path decodes an envelope, so a
        scripted fixture must speak the same wire form a live provider does --
        otherwise "the protocol is v2" would be untestable offline. This is a
        re-ENCODING of the decision the fixture already declared, never an
        inference about it, and it consumes the schedule exactly once so v1 and
        v2 fixtures advance identically.
        """
        self.requests += 1
        if not self._decisions:
            raise ProviderError("scripted provider has no decision left")
        decision = self._decisions.pop(0)
        message: dict[str, Any] = {"role": "assistant", "content": None}
        tool_calls: list[dict[str, Any]] = []
        if decision.kind == ActorDecisionKind.TOOL_CALL and decision.name:
            call_id = f"call-{self.requests}"
            arguments = json.dumps(decision.args or {}, ensure_ascii=False, sort_keys=True)
            tool_calls.append({"id": call_id, "type": "function", "function": {"name": decision.name, "arguments": arguments}})
            # PC-04 parity: a native tool-call turn states its one-line
            # BLOCKING_UNKNOWN declaration in the assistant text. The adapter
            # transports it verbatim; the single interpreter stays in the runner.
            if decision.rationale:
                message["content"] = decision.rationale
        else:
            # Proposals travel as the JSON decision envelope, exactly as the
            # packaged system prompt asks a live model to return them.
            message["content"] = json.dumps(
                decision.model_dump(mode="json", exclude_none=True), ensure_ascii=False, sort_keys=True
            )
        if tool_calls:
            message["tool_calls"] = tool_calls
        return {
            "id": f"fixture-{self.requests}",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {},
        }

    def decide(self, context: str) -> ActorDecision:
        return self.decide_response(context).decision


def _assistant_message_text(message: Any) -> str | None:
    """The assistant's own textual turn, when the payload carries one.

    PC-04: a native ``tool_calls`` response has exactly one place to state the
    one-line ``BLOCKING_UNKNOWN:`` declaration -- the assistant message text.
    The adapter transports that text verbatim and interprets nothing: the single
    interpreter stays ``runner.declares_unknown`` (prefix + minimum length). It
    is a re-encoding of the same decision the JSON envelope states explicitly as
    ``rationale``, not an inference about what the text means.

    Returns ``None`` when there is no usable text, so an ordinary tool call keeps
    ``rationale = None``.
    """
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
    if not isinstance(content, str):
        return None
    text = content.strip()
    return text or None


class OpenAICompatibleProvider:
    """One conservative OpenAI-compatible Chat Completions adapter.

    The credential is read only at egress. It is never included in the model
    context, tool arguments, exception text, or telemetry payload.
    """

    provider_id = "openai-compatible"
    # Diagnostic only: last duplicate-representation warning seen by the decoder.
    last_protocol_warning: str | None = None
    _decision_format = (
        "Return ONLY one JSON object, with no markdown. "
        "Allowed shapes: "
        '{"kind":"tool_call","name":"TOOL","args":{...}}; '
        '{"kind":"propose_finish","criterion_evidence_refs":{"C1":["evidence"]},"rationale":"..."}; '
        '{"kind":"request_input","question":"..."}; '
        '{"kind":"propose_criterion","criterion_proposal":{"proposal_id":"label","description":"...",'
        '"evidence_method":"file","evidence_paths":["README.md"]},"rationale":"why it is needed"}. '
        'A tool call may carry an optional "rationale": omit it normally; include it ONLY to declare '
        'a specific unknown that blocks action, as "BLOCKING_UNKNOWN: <the specific unknown>". '
        "When a native tool call is emitted instead of this JSON object, that same one-line "
        "declaration goes in the assistant message text. "
        "Never return DONE."
    )
    _tool_contract = (
        "Internal tool names are exact: list_files(path), read_file(path), search(query,path), "
        "apply_patch(changes), run_command(argv,cwd,timeout_s), git_status(), git_diff(), run_tests(commands). "
        "Do not invent aliases such as edit_file, list_directory, or search_files. "
        + render_apply_patch_contract()
        + " "
        "read_file displays lines as 'N: text' for evidence only; never write the N: prefix back, and pass one physical source line per patch list item. "
        "run_tests args must be {\"commands\":[[\"python\",\"-m\",\"unittest\",\"-q\"]]}; "
        "run_command args must be {\"argv\":[...],\"cwd\":\".\",\"timeout_s\":120}."
    )

    def __init__(
        self,
        *,
        profile: ProviderProfile | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        system_prompt: str = "Return exactly one JSON ActorDecision object.",
        timeout_s: int = 90,
        max_retries: int = 4,
    ):
        if max_retries < 0:
            raise ProviderError("max_retries cannot be negative")
        if profile is not None:
            base_url = profile.base_url
            model = profile.model_id
            api_key_env = profile.api_key_env
            system_timeout = profile.request_timeout
            self.completion_path = profile.completion_path
            self.capability_flags = profile.capability_flags
            self.provider_id = profile.provider_id
        else:
            system_timeout = timeout_s
            self.completion_path = "/chat/completions"
            self.capability_flags = {"tool_calls": True, "json_mode": True}
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        if not self.base_url.startswith(("https://", "http://")):
            raise ProviderError("base_url must use http or https")
        if self.base_url.endswith("/chat/completions"):
            raise ProviderError("base_url must stop before /chat/completions")
        self.model_id = model or os.environ.get("OPENAI_MODEL", "")
        if not self.model_id:
            raise ProviderError("model is required; set OPENAI_MODEL or pass model")
        self.api_key_env = api_key_env
        self.system_prompt = system_prompt
        self.timeout_s = system_timeout
        self.max_retries = max_retries # WP12 (OPT14): run-level controls wired by the caller's normal entry
        # point (AgentRunner). None adds no run-level cancellation/deadline;
        # an ambiguous transport outcome still fails closed rather than replaying.
        # PW-3.2 (STREAMING): off by default; the runner sets it after resolving
        # the flag. An unset attribute behaves identically (getattr default False).
        self.stream_enabled = False
        self._run_cancel_check = None
        self._run_deadline_s = None
        self.last_retry_metadata: dict[str, Any] = {}
        # H-PRE HP3: pricing comes from the provider profile/config; absent
        # pricing yields estimated_cost=None, never a guess.
        self.pricing = profile.pricing if profile is not None else None
        if self.timeout_s <= 0:
            raise ProviderError("timeout_s must be positive")

    def system_message(self) -> str:
        """The exact system message sent on the wire (H-PRE HP1 hashes this)."""
        return self.system_prompt + "\n\n" + self._decision_format + "\n\n" + self._tool_contract

    @property
    def system_prompt_hash(self) -> str:
        return hashlib.sha256(self.system_message().encode("utf-8")).hexdigest()[:16]

    @property
    def tool_schema_hash(self) -> str:
        from .context_compiler import tool_schema_fingerprint

        return hashlib.sha256(f"{tool_schema_fingerprint()}\n{self._tool_contract}".encode("utf-8")).hexdigest()[:16]

    @classmethod
    def from_env(
        cls,
        *,
        profile: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        api_key_env: str | None = None,
        system_prompt: str = "Return exactly one JSON ActorDecision object.",
        timeout_s: int = 90,
    ) -> "OpenAICompatibleProvider":
        """Build the adapter from environment-provided settings only."""
        resolved = resolve_provider_settings(profile=profile, model=model, base_url=base_url, api_key_env=api_key_env)
        return cls(profile=resolved, system_prompt=system_prompt, timeout_s=timeout_s)

    @property
    def manifest(self) -> dict[str, Any]:
        public = {
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "base_url": self.base_url,
            "completion_path": self.completion_path,
            "api_key_env": self.api_key_env,
            "timeout_s": self.timeout_s,
            "capabilities": self.capability_flags,
        }
        public["config_hash"] = hashlib.sha256(json.dumps(public, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        return public

    def decide_response_payload(self, context: str, *, stream_transport: Callable[[Any, float | None], Any] | None = None) -> dict[str, Any]:
        """The COMPLETE wire envelope for one request (ADR-0024 point 8).

        Phase A (ADR-0024 decision 5): this is the surface the v2 consumption path
        decodes, and the RUNNER owns that decode (`ProviderTurnV2.from_payload`),
        so this method's whole job is to hand the envelope over untouched. It is
        the same request `decide_response` always made; only the split between
        "fetch" and "interpret" moves, which is exactly what the v1/v2 stacks
        differ on. No second request is issued and nothing here interprets the
        payload -- the request id fallback is transport metadata, not decoding.

        PW-3.2: when the caller resolved the STREAMING flag and supplied a
        stream transport, the SSE branch aggregates the event stream into the
        same envelope; the default path is untouched.
        """
        self.last_retry_metadata = {}
        if getattr(self, "stream_enabled", False) and stream_transport is not None:
            return self._streaming_payload(stream_transport=stream_transport, request=None)
        api_key = os.environ.get(self.api_key_env)
        if not api_key:
            raise ProviderError(missing_credential_message(self.api_key_env), error_class="missing_credential", retryable=False)
        payload = {
            "model": self.model_id,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": self.system_prompt + "\n\n" + self._decision_format + "\n\n" + self._tool_contract},
                {"role": "user", "content": context},
            ],
        }
        response_payload, response_headers = self._send_with_retry(
            lambda: Request(
                f"{self.base_url}/{self.completion_path.lstrip('/')}",
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                method="POST",
            )
        )
        if isinstance(response_payload, dict) and response_payload.get("id") is None:
            request_id = response_headers.get("x-request-id")
            if request_id:
                response_payload = {**response_payload, "id": request_id}
        return response_payload

    # --- PW-3.2 (STREAMING, default OFF) -------------------------------------
    #
    # The SSE branch aggregates ordered Chat-Completions chunks into the SAME
    # payload shape the non-streaming path returns. Presentation-only: the
    # branch returns ONE payload after the stream ends -- per-chunk fragments
    # are display material and never reach an execution path, because the only
    # consumer is the frozen assemble/decode gate that already runs on the
    # non-streaming payload. A stream without [DONE] is a transport error: a
    # cut stream must not silently look complete.

    def _streaming_payload(
        self,
        *,
        stream_transport: Callable[[Any, float | None], Any],
        request: Any,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Read one SSE event stream and return the aggregated wire payload."""
        response = stream_transport(request, timeout)
        content_parts: list[str] = []
        tool_calls: dict[int, dict[str, Any]] = {}
        finish_reason: str | None = None
        usage: dict[str, Any] = {}
        saw_done = False
        buffer = ""
        with response as stream:
            while True:
                raw = stream.read1(65_536)
                if not raw:
                    break
                buffer += raw.decode("utf-8", errors="strict")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[len("data:"):].strip()
                    if data == "[DONE]":
                        saw_done = True
                        continue
                    try:
                        event = json.loads(data)
                    except json.JSONDecodeError as exc:
                        raise ProviderError(
                            "provider returned invalid JSON in the stream",
                            error_class="invalid_json",
                        ) from exc
                    if not isinstance(event, dict):
                        continue
                    event_usage = event.get("usage")
                    if isinstance(event_usage, dict) and event_usage:
                        usage = event_usage
                    choices = event.get("choices") or []
                    choice = choices[0] if isinstance(choices, list) and choices else {}
                    event_finish = choice.get("finish_reason")
                    if event_finish:
                        finish_reason = event_finish
                    delta = choice.get("delta") or {}
                    if isinstance(delta, dict):
                        text = delta.get("content")
                        if isinstance(text, str):
                            content_parts.append(text)
                        for fragment in delta.get("tool_calls") or []:
                            if not isinstance(fragment, dict):
                                continue
                            index = int(fragment.get("index", 0))
                            slot = tool_calls.setdefault(
                                index, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
                            )
                            if fragment.get("id"):
                                slot["id"] = fragment["id"]
                            function = fragment.get("function") or {}
                            if function.get("name"):
                                slot["function"]["name"] = function["name"]
                            if isinstance(function.get("arguments"), str):
                                slot["function"]["arguments"] += function["arguments"]
        if not saw_done:
            raise ProviderError(
                "provider stream ended without [DONE]",
                error_class="transport_error",
            )
        message: dict[str, Any] = {"role": "assistant", "content": "".join(content_parts)}
        if tool_calls:
            message["tool_calls"] = [
                tool_calls[index] for index in sorted(tool_calls)
            ]
        return {
            "id": "streamed",
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": usage,
        }

    def decide_response(self, context: str) -> ProviderResponse:
        response_payload = self.decide_response_payload(context)
        try:
            decision = self._decode_payload(response_payload)
        except ProviderError as exc:
            exc.safe_retry_metadata = {**self.last_retry_metadata, **exc.safe_retry_metadata}
            raise
        container = response_payload.get("data", response_payload)
        choice = container.get("choices", [{}])[0] if isinstance(container.get("choices"), list) and container.get("choices") else {}
        return ProviderResponse(
            decision=decision,
            usage=container.get("usage", {}) if isinstance(container, dict) else {},
            finish_reason=choice.get("finish_reason") if isinstance(choice, dict) else None,
            request_id=(response_payload.get("id") if isinstance(response_payload, dict) else None),
            protocol_warning=self.last_protocol_warning,
            safe_retry_metadata=self.last_retry_metadata,
        )

    def decide(self, context: str) -> ActorDecision:
        return self.decide_response(context).decision

    _MAX_BACKOFF_S = 60.0

    def set_run_controls(self, *, cancel_check=None, deadline_s=None) -> None:
        """WP12: wire the run-level cancel source and the request-window deadline.

        ``cancel_check`` is a zero-arg callable consulted around every retry
        wait (a set cancel interrupts the wait and the request, typed as a
        NON-retryable ProviderError). ``deadline_s`` bounds the total time of
        one logical request INCLUDING waits: the first attempt starts against
        ``now + deadline_s`` and each wait must finish before it. Both are
        per-provider state because they describe one run's controls; the
        runner installs them at the same place it installs the budget.
        """
        if cancel_check is not None and not callable(cancel_check):
            raise ProviderError("cancel_check must be callable", retryable=False)
        if deadline_s is not None and (type(deadline_s) not in (int, float) or not math.isfinite(deadline_s) or deadline_s <= 0):
            raise ProviderError("deadline_s must be a positive number", retryable=False)
        self._run_cancel_check = cancel_check
        self._run_deadline_s = deadline_s

    def _run_cancel_event(self):
        check = self._run_cancel_check
        if check is None:
            return None

        class _CheckEvent:
            def is_set(self_inner):
                return bool(check())

        return _CheckEvent()

    def _send_with_retry(
        self,
        request_factory,
        *,
        cancel_event=None,
        deadline=None,
        ledger: "retry_policy.RetryLedger | None" = None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """One logical request with bounded retries for explicit 429/5xx replies.

        Retry-After supports delta-seconds and HTTP-date. Missing/partial
        transport replies have unproven usage and are never replayed; explicit
        controls may only tighten the run controls.

        WP12 controls are optional: a cancel event
        interrupts the wait (typed non-retryable error), a monotonic deadline
        bounds the total time, and a ledger records the attempt history. The
        classification and the backoff arithmetic are unchanged -- the policy
        lives in :mod:`veritas.retry_policy`.
        """
        ledger = ledger if ledger is not None else retry_policy.RetryLedger()
        self.last_retry_metadata = {}
        sent_any = False
        chunks: list[bytes] = []
        if deadline is not None and (type(deadline) not in (int, float) or not math.isfinite(deadline)):
            raise ProviderError("deadline must be a finite monotonic value", error_class="provider_config_error", retryable=False)
        # Explicit controls may only tighten the run controls. Capture this
        # request's sources so a later task cannot alter an in-flight request.
        events = [event for event in (cancel_event, self._run_cancel_event()) if event is not None]

        class _CombinedCancel:
            def is_set(self_inner):
                return any(event.is_set() for event in events)

        cancel_event = _CombinedCancel() if events else None
        if self._run_deadline_s is not None:
            run_deadline = time.monotonic() + float(self._run_deadline_s)
            deadline = run_deadline if deadline is None else min(deadline, run_deadline)

        def stop_reason():
            if cancel_event is not None and cancel_event.is_set():
                return "cancelled"
            if deadline is not None and time.monotonic() >= deadline:
                return "deadline_exceeded"
            return None

        def timeout_remaining(*, sent=False):
            if deadline is None:
                return self.timeout_s
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                ledger.record(attempt=attempt, outcome="deadline_exceeded")
                raise stopped("deadline_exceeded", sent=sent)
            return min(self.timeout_s, remaining)

        def metadata(*, sent: bool, payload=None):
            # Keep only measured token counters, never model content, headers,
            # credentials or arbitrary usage extensions in an error receipt.
            raw = payload.get("data", payload) if isinstance(payload, dict) else {}
            usage = raw.get("usage", {}) if isinstance(raw, dict) else {}
            usage = usage if isinstance(usage, dict) else {}
            safe = {}
            aliases = {name for names in USAGE_FIELD_ALIASES.values() for name in names}
            for name in aliases:
                value = usage.get(name)
                if type(value) is int and value >= 0:
                    safe[name] = value
            for container_names in USAGE_NESTED_ALIASES.values():
                for name in container_names:
                    values = usage.get(name)
                    if isinstance(values, dict):
                        counters = {key: value for key, value in values.items() if key in aliases and type(value) is int and value >= 0}
                        if counters:
                            safe[name] = counters
            sent = sent or sent_any
            self.last_retry_metadata = {
                "retry_ledger": ledger.as_dict(),
                "request_sent": sent,
                "usage_state": "REPORTED" if safe else "UNKNOWN" if sent else "NOT_SENT",
                "usage": safe,
            }
            return self.last_retry_metadata

        def received_payload():
            # Every stop/failed-read exit sees the same accumulated bytes.
            # Only a complete JSON body can contribute measured usage; a
            # fragment containing token-looking fields remains UNKNOWN.
            try:
                return json.loads(b"".join(chunks).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def stopped(reason, *, sent: bool):
            return ProviderError(
                "provider request cancelled" if reason == "cancelled" else "provider request exceeded its total deadline",
                error_class=reason, retryable=False, safe_retry_metadata=metadata(sent=sent, payload=received_payload()),
            )

        for attempt in range(self.max_retries + 1):
            chunks = []
            reason = stop_reason()
            if reason:
                ledger.record(attempt=attempt, outcome=reason)
                raise stopped(reason, sent=False)
            request = request_factory()
            try:
                reason = stop_reason()
                if reason:
                    ledger.record(attempt=attempt, outcome=reason)
                    raise stopped(reason, sent=False)
                timeout = timeout_remaining()
                sent_any = True
                with urlopen(request, timeout=timeout) as response:
                    headers = dict(response.headers)
                    reader = getattr(response, "read1", response.read)
                    while True:
                        reason = stop_reason()
                        if reason:
                            ledger.record(attempt=attempt, outcome=reason)
                            raise stopped(reason, sent=True)
                        # urllib's HTTPResponse read1 performs one buffered
                        # read. Reapply the remaining timeout to its live socket
                        # before each read; no helper thread abandons a handle.
                        # Cancellation during a blocking connect/read is observed
                        # when that bounded operation returns, not instantaneously.
                        sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
                        if sock is not None:
                            sock.settimeout(timeout_remaining(sent=True))
                        chunk = reader(65_536)
                        if chunk:
                            chunks.append(chunk)
                        reason = stop_reason()
                        if reason:
                            ledger.record(attempt=attempt, outcome=reason)
                            raise stopped(reason, sent=True)
                        if not chunk:
                            break
                    payload = json.loads(b"".join(chunks).decode("utf-8"))
                reason = stop_reason()
                if reason:
                    ledger.record(attempt=attempt, outcome=reason)
                    raise stopped(reason, sent=True)
                ledger.record(attempt=attempt, outcome="ok")
                metadata(sent=True, payload=payload)
                return payload, headers
            except HTTPError as exc:
                retry_after = next((value for key, value in (exc.headers or {}).items() if str(key).lower() == "retry-after"), None)
                retryable = retry_policy.is_retryable_status(exc.code)
                extra = {"retry_after": retry_after} if retry_after else {}
                ledger.record(attempt=attempt, outcome=f"HTTP_{exc.code}")
                last_error = ProviderError(
                    f"provider HTTP error {exc.code}",
                    error_class=f"HTTP_{exc.code}",
                    status_code=exc.code,
                    retryable=retryable,
                    safe_retry_metadata={**metadata(sent=True), **extra},
                    request_id=exc.headers.get("x-request-id"),
                )
                exc.close()
            except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
                # urllib cannot prove that a request timed out before reaching
                # the provider. A missing/partial reply has UNKNOWN usage and
                # must not cause an invisible second paid request.
                reason = stop_reason() or "transport_error"
                ledger.record(attempt=attempt, outcome=reason)
                if reason != "transport_error":
                    raise stopped(reason, sent=True) from None
                raise ProviderError(
                    f"provider transport error {type(exc).__name__}", error_class="transport_error",
                    retryable=False, safe_retry_metadata=metadata(sent=True, payload=received_payload()),
                ) from None
            except (UnicodeDecodeError, json.JSONDecodeError):
                ledger.record(attempt=attempt, outcome="invalid_json")
                raise ProviderError("provider returned invalid JSON", error_class="invalid_json", safe_retry_metadata=metadata(sent=True)) from None
            if not last_error.retryable or attempt >= self.max_retries:
                raise last_error
            delay = retry_policy.backoff_delay(
                attempt,
                retry_after=retry_policy.parse_retry_after(
                    (last_error.safe_retry_metadata or {}).get("retry_after")
                ),
            )
            ledger.attempts[-1]["delay_s"] = delay
            try:
                retry_policy.cancellable_wait(delay, deadline=deadline, cancel_event=cancel_event)
            except retry_policy.RetryCancelled as exc:
                raise stopped("cancelled", sent=True) from exc
            except retry_policy.RetryDeadlineExceeded as exc:
                raise stopped("deadline_exceeded", sent=True) from exc
        raise last_error  # pragma: no cover - loop always returns or raises

    @staticmethod
    def _decode_payload(response_payload: dict[str, Any]) -> ActorDecision:
        try:
            container = response_payload.get("data", response_payload)
            message = container["choices"][0]["message"]
            tool_calls = message.get("tool_calls") or [] if isinstance(message, dict) else []
            if tool_calls:
                function = tool_calls[0]["function"]
                arguments = function["arguments"]
                if isinstance(arguments, str):
                    arguments = json.loads(arguments)
                # PC-04: carry the assistant text through as the decision's
                # rationale. Without this the escape hatch the runner advertises
                # (option C, "BLOCKING_UNKNOWN: ...") has no carrier at all on
                # this path, so a provider-neutral contract could not be honoured
                # by anything except the JSON envelope. Transported verbatim;
                # admission is still decided only by runner.declares_unknown.
                return ActorDecision(
                    kind="tool_call",
                    name=function["name"],
                    args=arguments,
                    rationale=_assistant_message_text(message),
                )
            content = message if isinstance(message, str) else message["content"]
            if isinstance(content, list):
                content = "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
            if not isinstance(content, str):
                raise ValueError("message content is not text")
            cleaned = content.strip()
            if cleaned.startswith("```"):
                lines = cleaned.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].strip() == "```":
                    lines = lines[:-1]
                cleaned = "\n".join(lines).strip()
            normalized = normalize_decision(cleaned)
            if not is_accepted(normalized):
                # The bytes arrived (transport succeeded) but the runtime cannot
                # interpret them. That is a RUNTIME protocol failure, not an
                # infrastructure failure: it must keep consuming the in-run format
                # repair budget and it must stay in the denominator.
                raise ProviderError(
                    f"provider response contract error {normalized.outcome}",
                    error_class="response_contract",
                    safe_retry_metadata={
                        "protocol_outcome": normalized.outcome,
                        "protocol_conflicts": normalized.conflicts[:5],
                        # Closure evidence policy: a bounded raw snippet is what
                        # lets a post-hoc audit distinguish "provider returned no
                        # envelope" from "parser misjudged" without guessing.
                        # Model output only, capped; telemetry, no behavior change.
                        "raw_snippet": cleaned[:RAW_SNIPPET_CAP],
                    },
                )
            OpenAICompatibleProvider.last_protocol_warning = normalized.warning if normalized.warning == WARNING_DUPLICATE_REPRESENTATION else None
            return ActorDecision.model_validate(normalized.payload)
        except ValidationError as exc:
            safe_errors = [{"loc": list(error.get("loc", ())), "type": error.get("type", "validation_error")} for error in exc.errors()]
            raise ProviderError("provider response contract error ValidationError", error_class="response_contract", safe_retry_metadata={"validation_errors": safe_errors}) from None
        except ProviderError:
            raise
        except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ProviderError(f"provider response contract error {type(exc).__name__}", error_class="response_contract") from None
