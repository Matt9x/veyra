"""The provider vocabulary — data, a failure boundary, and telemetry. **No transport, no HTTP.**

R7 §6 gives the shape:

    ModelAdapter protocol
            ↑
    OpenAICompatibleAdapter
            ↑
    ProviderSpec ← user-defined profiles (Desktop settings), zero built-ins

This module is the bottom layer of that picture. The four built-in placeholder providers
(sensenova / aliyun-qwen / agnes / nvidia) were **removed by owner decision 2026-10-04** — the
owner could not obtain credentials for any of them. Providers are now created by the owner in
the Desktop settings page and persisted (secret-free) by
`zonghe_runtime.desktop.user_provider_store`; API keys live only in the Windows Credential
Manager. An empty provider list is the honest first-run state.

§54 still requires that provider ids, model ids and base URLs exist in adapter/config/
telemetry and **nowhere else** — not in Scheduler rules, not in Frontier term semantics, not
in Core decision logic, not in Broker authorization, not in Z0/Z1, not in DONE eligibility. A
structural control sweeps for exactly that; with the catalogue gone, product source now
contains no vendor names at all.

**What this module refuses to be.** §6 forbids four copy-pasted protocol implementations, and §23
forbids a `ProviderManager` / `ModelManager` / `StreamManager` / `TokenManager` / `RetryManager`
primitive. There is no manager here: a provider is a frozen value, a failure is a typed exception, a
usage report is a frozen value. User-defined providers differ in **data** — id, model, base URL,
key location, timeouts, rate policy — and the code that talks to them is one adapter.

**Read from Core, not copied (§3).** `project-0010-Veritas` already ships a production provider
client (`src/veritas/provider.py`, 701 lines) with `ENV_PROVIDER_PROFILES`, `ProviderError`,
`normalize_usage` and a `Retry-After`-honouring retry loop. That is a *sibling* implementation, and
it is read here as a source idea, never transplanted:

| adopted | why |
| --- | --- |
| stdlib `urllib.request` as the transport | Core's precedent, and it keeps the Runtime's declared dependency surface at `pydantic` alone (§13: "do not add a large provider framework") |
| a typed failure carrying `retryable` + safe retry metadata | a failure that cannot say whether it may be retried forces the caller to guess |
| honour `Retry-After`, classify 429 and 5xx as retryable, bounded attempts | §20/§21 |
| an alias table for usage fields | vendors spell the same quantity differently, and `normalize_usage`'s own comment records that conflating two conventions made the same quantity differ by ~40x between two runtimes |

| rejected | why |
| --- | --- |
| Core's `ActorDecision` JSON envelope and `normalize_decision` | that is Core's decision contract; the Runtime's seam is `ModelAdapter → Proposal`, and importing a second decision vocabulary would be the leak §7 forbids |
| Core's `raw_snippet` escape hatch in error metadata | §45 forbids persisting raw provider responses by default and §26 forbids storing reasoning text; a snippet is raw provider output |
| Core's `UNKNOWN` sentinel | the Runtime already has a signed vocabulary for "no observation": R1's `VACUOUS` / `NO_DATA` discipline, which §28 names explicitly |

**Credentials.** A `ProviderSpec` stores the *name* of the environment variable and never a value
(§31). `ProviderSpec.digest()` is therefore secret-free by construction, and a control asserts it.
"""

from __future__ import annotations

import re

import hashlib
import json
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping

# ======================================================================================
# §19 — the provider-neutral failure boundary
# ======================================================================================


class ProviderFailureKind(str, Enum):
    """The provider-neutral failure vocabulary. **One** giant `PROVIDER_ERROR` is refused.

    §19: *"Create one provider-neutral failure boundary. … Do not expose vendor exception classes to
    RuntimeLoop. Do not use one giant `PROVIDER_ERROR` if doing so erases recovery semantics."*

    The distinction that earns its keep is `RATE_LIMITED` versus everything else: §20/§52 require
    that a 429 is isolated from task semantics, so a caller that could not tell 429 apart from a
    malformed response could not honour that. The rest separate *infrastructure* failures (which
    §21 allows a bounded retry for) from *semantic* ones (which it does not).

    Nothing here is a Runtime verdict, a criterion failure or a Core decision. §12: provider health
    is execution infrastructure state.
    """

    RATE_LIMITED = "RATE_LIMITED"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    MISSING_CREDENTIAL = "MISSING_CREDENTIAL"
    TIMEOUT = "TIMEOUT"
    CONNECTION_FAILED = "CONNECTION_FAILED"
    SERVER_ERROR = "SERVER_ERROR"
    MALFORMED_RESPONSE = "MALFORMED_RESPONSE"
    STREAM_INTERRUPTED = "STREAM_INTERRUPTED"
    CAPABILITY_UNSUPPORTED = "CAPABILITY_UNSUPPORTED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    CONTEXT_LENGTH_EXCEEDED = "PROVIDER_CONTEXT_LENGTH_EXCEEDED"


#: §21: which failures a bounded retry is permitted for. Infrastructure only.
#: A `MALFORMED_RESPONSE` is deliberately absent: retrying a semantic failure would spend calls
#: hoping the model behaves differently, which is not a retry policy, it is a re-roll.
RETRYABLE_KINDS: frozenset[ProviderFailureKind] = frozenset(
    {
        ProviderFailureKind.RATE_LIMITED,
        ProviderFailureKind.TIMEOUT,
        ProviderFailureKind.CONNECTION_FAILED,
        ProviderFailureKind.SERVER_ERROR,
    }
)


class ProviderFailure(RuntimeError):
    """The one failure type that crosses the adapter boundary.

    Carries enough for a caller to *decide* (kind, retryable, how long to wait) and nothing that
    could leak a credential. `detail` is redacted before it is stored, at construction, so there is
    no window in which an unredacted message exists on the object (§9/§44).

    `retry_after_s` is parsed from `Retry-After` when the endpoint supplies it; §20 says to honour it,
    and the retry loop caps it rather than sleeping for an hour because a server said so.
    """

    def __init__(
        self,
        message: str,
        *,
        kind: ProviderFailureKind,
        provider_id: str,
        status_code: int | None = None,
        retry_after_s: float | None = None,
        request_id: str | None = None,
        secrets: tuple[str, ...] = (),
    ) -> None:
        self.kind = kind
        self.provider_id = provider_id
        self.status_code = status_code
        self.retry_after_s = retry_after_s
        self.request_id = request_id
        self.detail = redact(message, secrets)
        super().__init__(f"{kind.value} [{provider_id}] {self.detail}")

    @property
    def retryable(self) -> bool:
        return self.kind in RETRYABLE_KINDS

    def as_facts(self) -> dict[str, object]:
        """Telemetry-shaped, secret-free, and safe to log.

        §47 lists the observable metrics. This is the per-failure half of them, and it carries the
        redacted `detail` rather than a raw response body (§45).
        """
        return {
            "provider_id": self.provider_id,
            "failure_kind": self.kind.value,
            "status_code": self.status_code,
            "retryable": self.retryable,
            "retry_after_s": self.retry_after_s,
            "request_id": self.request_id,
            "detail": self.detail,
        }


#: What a redacted secret is replaced with. A constant so a control can assert its presence and a
#: reader can see that something was removed rather than that something was absent.
REDACTED = "[REDACTED]"


@dataclass(frozen=True)
class VisionDeployment:
    provider_id: str
    model: str
    protocol: str
    base_url: str
    image_tokens: int

    def matches(self, spec, protocol):
        return (protocol in ("openai_responses", "chat_completions")
                and (self.provider_id, self.model, self.protocol, self.base_url) ==
                (spec.provider_id, spec.model, protocol, spec.base_url))


_IMAGE_ECHO = re.compile(r"(?i)data\s*:\s*image/|[A-Za-z0-9+/]{32,}={0,2}")


def contains_image_echo(text, encodings):
    for match in _IMAGE_ECHO.finditer(text):
        part = match.group()
        if part.lower().startswith("data"):
            if ":" in part:
                return True
        if any(part[:32] in encoded or part[-32:] in encoded for encoded in encodings):
            return True
    return False


def redact(text: str, secrets: tuple[str, ...]) -> str:
    """Replace every occurrence of every secret with :data:`REDACTED`.

    §9 forbids an API key in a log, an error detail, a context, a snapshot, pytest output or a doc.
    The cheapest way to be wrong about that is to redact at the *edge* — one place, and the day a new
    error path is added the redaction is forgotten. So the redaction happens where the failure is
    *constructed*, and the control that proves it is a sabotage (§44) rather than a code review.

    Only non-empty secrets are replaced, and the replacement is length-blind: the output must not
    reveal how long the key was.
    """
    if not text:
        return text
    out = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, REDACTED)
    return out


def credential_present(spec: "ProviderSpec", *, environ: Mapping[str, str] | None = None) -> bool:
    """Is the spec's key variable set and non-empty? **Never returns the value.**

    §50 requires the final report to say which keys were present *without printing values*, and §9
    allows exactly this diagnostic (`credential_present = true/false`). The boolean is the whole
    output on purpose.
    """
    env = os.environ if environ is None else environ
    return bool(env.get(spec.api_key_env, ""))


def credential_for(spec: "ProviderSpec", *, environ: Mapping[str, str] | None = None) -> str:
    """Read the credential from the environment. The only place a key value is ever materialised.

    Raises :class:`ProviderFailure` with `MISSING_CREDENTIAL` rather than returning `""`, so a
    caller cannot accidentally proceed with an empty bearer token and receive a confusing 401.
    The failure carries no secret, so redaction is trivially satisfied here.
    """
    env = os.environ if environ is None else environ
    value = env.get(spec.api_key_env, "")
    if not value:
        raise ProviderFailure(
            f"no credential in the environment variable {spec.api_key_env}",
            kind=ProviderFailureKind.MISSING_CREDENTIAL,
            provider_id=spec.provider_id,
        )
    return value


# ======================================================================================
# §15 — capabilities are measured, never assumed
# ======================================================================================


class CapabilityValue(str, Enum):
    """§15's four honest values. Note what is **absent**: no score, no rating, no confidence."""

    YES = "YES"
    NO = "NO"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_MEASURED = "NOT_MEASURED"


class Capability(str, Enum):
    """The §15 matrix fields, plus the two the adapter needs to choose a path.

    `structured_response_fallback` is added because §17 permits an adapter-level fallback and
    requires it to be *labelled distinctly* from native tool calling — a label is only meaningful if
    it is a measured field rather than a comment.
    """

    BASIC_CHAT = "basic_chat"
    NATIVE_TOOL_CALL = "native_tool_call"
    STREAMING = "streaming"
    USAGE_PROMPT_TOKENS = "usage_prompt_tokens"
    USAGE_COMPLETION_TOKENS = "usage_completion_tokens"
    USAGE_CACHED_TOKENS = "usage_cached_tokens"
    REASONING_TOKEN_FIELD = "reasoning_token_field"
    STRUCTURED_RESPONSE_FALLBACK = "structured_response_fallback"


@dataclass(frozen=True)
class CapabilityMatrix:
    """One provider's measured capabilities. Frozen, so a measurement cannot drift into a hope."""

    values: Mapping[Capability, CapabilityValue] = field(default_factory=dict)

    def get(self, capability: Capability) -> CapabilityValue:
        """Absent means `NOT_MEASURED`, never `YES` and never `NO`.

        The distinction is the whole point of §15: a provider that was never probed must not read as
        one that was probed and refused.
        """
        return self.values.get(capability, CapabilityValue.NOT_MEASURED)

    def with_measured(self, **kwargs: CapabilityValue) -> "CapabilityMatrix":
        """A new matrix with the named capabilities replaced. Immutable update, no mutation."""
        merged = dict(self.values)
        for name, value in kwargs.items():
            merged[Capability(name)] = value
        return CapabilityMatrix(values=merged)

    def as_dict(self) -> dict[str, str]:
        return {
            capability.value: self.get(capability).value
            for capability in Capability
        }


#: §15: a provider starts out **entirely unmeasured**. Nothing is assumed on its behalf, which is why
#: this is the default rather than a hand-written table of guesses.
UNMEASURED: CapabilityMatrix = CapabilityMatrix(values={})


# ======================================================================================
# §28/§29 — usage telemetry, provider-local
# ======================================================================================


#: §28: the honest value for a field the provider did not report. **Not zero.** A zero would claim
#: the provider measured nothing; `NO_DATA` claims the provider said nothing, which is a different
#: fact and the one the R1 `VACUOUS` discipline already requires.
NO_DATA = "NO_DATA"

#: §28: where a number came from. Only two values are permitted, and `PROVIDER_REPORTED` is only
#: ever attached to a number the provider actually sent.
PROVIDER_REPORTED = "PROVIDER_REPORTED"


@dataclass(frozen=True)
class UsageTelemetry:
    """Provider-reported token counts, with the origin of each field.

    §27 keeps the layers separate: `ContextCompiler` budgets in **characters** (`R4_LOCAL_CHARS_V1`)
    and a provider adapter reports **provider tokens**. There is no assumption that one Qwen token
    equals one DeepSeek token equals one Agnes token, and nothing here is ever used as a Runtime
    budget or a scheduling input (§30).

    §28: *"Do not estimate and call it provider-reported. If a provider returns no usage: `NO_DATA`,
    not zero."* So every field is `int | None`, `None` renders as `NO_DATA`, and a field is only ever
    populated from a value the provider sent under a recognised alias.
    """

    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    cached_input_tokens: int | None = None
    reasoning_tokens: int | None = None

    @property
    def any_reported(self) -> bool:
        return any(
            value is not None
            for value in (
                self.input_tokens,
                self.output_tokens,
                self.total_tokens,
                self.cached_input_tokens,
                self.reasoning_tokens,
            )
        )

    def field(self, name: str) -> int | None:
        return getattr(self, name)

    def cache_pair(self) -> tuple[int, int] | None:
        inputs, cached = self.input_tokens, self.cached_input_tokens
        if type(inputs) is int and type(cached) is int and 0 <= cached <= inputs:
            return inputs, cached
        return None

    def as_dict(self) -> dict[str, object]:
        """`{field: value-or-NO_DATA}` plus a per-field origin map. Safe to log: numbers only."""
        names = (
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cached_input_tokens",
            "reasoning_tokens",
        )
        out: dict[str, object] = {}
        origin: dict[str, str] = {}
        for name in names:
            value = self.field(name)
            out[name] = NO_DATA if value is None else value
            origin[name] = NO_DATA if value is None else PROVIDER_REPORTED
        out["origin"] = origin
        return out


#: §29: vendor spellings of the same quantity. Read from Core's alias table as a source idea, and
#: narrowed: R7 maps only the five fields §28 names, and it does **not** carry Core's gross/net
#: canonicalisation because the Runtime never compares token counts across providers — §53 forbids
#: requiring equal token counts, and §27 forbids assuming the units are comparable.
USAGE_ALIASES: dict[str, tuple[str, ...]] = {
    "input_tokens": ("prompt_tokens", "input_tokens", "promptTokens", "inputTokens"),
    "output_tokens": ("completion_tokens", "output_tokens", "completionTokens", "outputTokens"),
    "total_tokens": ("total_tokens", "totalTokens"),
    "cached_input_tokens": ("cached_tokens", "prompt_cache_hit_tokens", "cache_read_input_tokens"),
    "reasoning_tokens": ("reasoning_tokens", "reasoning_output_tokens"),
}

#: Fields some vendors nest one level down instead of at the top of `usage`.
USAGE_NESTED_ALIASES: dict[str, tuple[str, ...]] = {
    "cached_input_tokens": ("prompt_tokens_details", "input_tokens_details"),
    "reasoning_tokens": ("completion_tokens_details", "output_tokens_details"),
}


def _first_int(payload: object, aliases: tuple[str, ...]) -> int | None:
    if not isinstance(payload, dict):
        return None
    for alias in aliases:
        value = payload.get(alias)
        # `bool` is an `int` subclass in Python; a `true` is not a token count.
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def normalize_usage(raw: object) -> UsageTelemetry:
    """Map one provider `usage` payload onto the five canonical fields.

    Anything unrecognised is left as `None` (→ `NO_DATA`), never coerced and never defaulted to
    zero. An absent payload and an empty payload are the same fact: the provider said nothing.
    """
    if not isinstance(raw, dict) or not raw:
        return UsageTelemetry()
    resolved: dict[str, int | None] = {}
    for name, aliases in USAGE_ALIASES.items():
        value = _first_int(raw, aliases)
        if value is None:
            for container in USAGE_NESTED_ALIASES.get(name, ()):
                value = _first_int(raw.get(container), aliases)
                if value is not None:
                    break
        resolved[name] = value
    return UsageTelemetry(**resolved)


def cache_attempt_from_log(chained):
    from ..abi import RuntimeEventKind
    entry = chained.entry
    if entry.kind is not RuntimeEventKind.MODEL_TURN or "MODEL_CACHE_ATTEMPT" not in entry.detail:
        return None
    try:
        detail = json.loads(entry.detail)
    except (ValueError, TypeError):
        return None
    if isinstance(detail, dict) and detail.get("event") == "MODEL_CACHE_ATTEMPT" and detail.get("version") == 1:
        return detail
    return None


def cache_telemetry(samples, session_id, run_id, *, missing_runs=False):
    """Aggregate the versioned, durable attempt facts for one authorized task lineage."""
    attempts = {}
    for sample in samples:
        if sample.get("version") != 1 or sample.get("phase") not in ("started", "finished"):
            continue
        key = (sample.get("run_id"), sample.get("attempt_id"))
        if not all(isinstance(value, str) and value for value in key):
            continue
        if key not in attempts or sample["phase"] == "finished":
            attempts[key] = sample
    if not attempts:
        return None
    provider = [sample for sample in attempts.values() if sample.get("cache_source") == "provider"]
    local = [sample for sample in attempts.values() if sample.get("cache_source") == "local_model_cache"
             and sample["phase"] == "finished"]
    known = []
    for sample in provider:
        pair = UsageTelemetry(input_tokens=sample.get("input_tokens"),
                              cached_input_tokens=sample.get("cached_input_tokens")).cache_pair()
        if pair is not None and sample["phase"] == "finished":
            known.append(pair)
    inputs = sum(pair[0] for pair in known)
    cached = sum(pair[1] for pair in known)
    ratio = cached / inputs if inputs else None
    complete = bool(provider) and len(known) == len(provider) and not missing_runs
    recent = next((sample for sample in reversed(tuple(attempts.values())) if sample["run_id"] == run_id), None)
    sources = {sample.get("measurement_source") for sample in attempts.values()}
    return dict(
        schemaVersion=1, sessionId=session_id, runId=run_id, providerRequests=len(provider),
        scope="ROOT_MODEL_TURN_ATTEMPTS",
        providerCachedInputTokens=cached if complete else None, cacheHitRatio=ratio if complete else None,
        localHits=len(local), coreModelRequests=len(local) + sum(sample.get("core_model_requests", 0) for sample in provider),
        localEligibility=recent.get("local_eligibility") if recent else None,
        costStatus="OFFLINE_ZERO" if sources == {"fixture"} and not missing_runs else "UNKNOWN",
        knownSubset=dict(knownSamples=len(known), totalSamples=len(provider),
                         inputTokens=inputs if known else None, cachedInputTokens=cached if known else None,
                         cacheHitRatio=ratio, missingRuns=missing_runs),
        recentAttempt=recent,
    )


# ======================================================================================
# §31 — the provider specification: frozen, secret-free, digestible
# ======================================================================================


@dataclass(frozen=True)
class RateLimitProfile:
    """§20 — the local pacing policy. SenseNova is the reason this type exists.

    The owner's operational note: SenseNova is prone to HTTP 429 under qualification traffic. §20
    requires qualification traffic to be **serialised** with a conservative local pacing policy, so
    the profile is data on the spec rather than a constant inside the transport.
    """

    #: Minimum wall-clock interval between two calls to this provider. `0.0` = no local pacing.
    min_interval_s: float = 0.0
    #: How many automatic retries a retryable failure earns. §20 caps SenseNova at 2.
    max_retries: int = 2
    #: Ceiling on any honoured `Retry-After`, so a server cannot park the run for an hour.
    max_retry_after_s: float = 30.0


@dataclass(frozen=True)
class ProviderSpec:
    """One provider, as **data**. §6: differences are data, not four forks of the same code.

    §31 forbids storing an API key value; this type stores `api_key_env`, the *name* of the variable.
    Equality and :meth:`digest` are therefore secret-free by construction, and a control asserts that
    the digest of a spec is unchanged by the presence or absence of a credential in the environment.
    """

    provider_id: str
    model: str
    base_url: str
    api_key_env: str
    #: §22: explicit and bounded. No request is ever issued without both of these.
    connect_timeout_s: float = 10.0
    request_timeout_s: float = 60.0
    #: Whether the adapter should ask for a streamed response. §23 permits it at the adapter layer.
    streaming: bool = False
    rate_limit: RateLimitProfile = field(default_factory=RateLimitProfile)
    capabilities: CapabilityMatrix = UNMEASURED
    #: Free-text operational note for a human reading the catalogue. Never parsed.
    note: str = ""

    def endpoint(self) -> str:
        """The `/chat/completions` URL for this provider (§14). Trailing slashes are tolerated."""
        return self.base_url.rstrip("/") + "/chat/completions"

    def capability(self, capability: Capability) -> CapabilityValue:
        return self.capabilities.get(capability)

    def digest(self) -> str:
        """A stable, secret-free digest of everything that makes this provider distinct.

        §31: *"Config equality/digest must not contain secrets."* It cannot: the only credential-shaped
        field is a variable name. The digest exists so a log entry can say *which* configuration
        produced a run without storing the configuration.
        """
        payload = {
            "provider_id": self.provider_id,
            "model": self.model,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "connect_timeout_s": self.connect_timeout_s,
            "request_timeout_s": self.request_timeout_s,
            "streaming": self.streaming,
            "min_interval_s": self.rate_limit.min_interval_s,
            "max_retries": self.rate_limit.max_retries,
        }
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()[:16]


# ======================================================================================
# §4 — the catalogue is USER-DEFINED (owner decision 2026-10-04)
# ======================================================================================
#
# The four built-in placeholder providers (sensenova / aliyun-qwen / agnes / nvidia) were
# removed — the owner could not obtain credentials for any of them. Providers are now created
# by the owner in the Desktop settings page and persisted (secret-free) by
# `zonghe_runtime.desktop.user_provider_store`; API keys live only in the Windows Credential
# Manager (`zonghe_runtime.desktop.credential_store`). There is deliberately **no** code-side
# catalogue left: an empty provider list is the honest first-run state, and every provider
# id, model and base URL in a running process comes from user data, never from product
# source. The structural discipline becomes simpler, not weaker: product code contains no
# vendor names at all, and `ProviderSpec` stays the single shape a provider can take.


# ======================================================================================
# §12 — provider status vocabulary
# ======================================================================================


class ProviderStatus(str, Enum):
    """§12 — honest result states for a provider's *availability*, never for the task.

    §12: *"Do not turn provider availability into: task FAIL / criterion failure / Core verdict.
    Provider health is execution infrastructure state."* This enum therefore has no member that could
    be mistaken for a task outcome, and the qualification matrix reports one of these per provider.
    """

    QUALIFIED = "QUALIFIED"
    SMOKE_PASSED = "SMOKE_PASSED"
    RATE_LIMITED_EXTERNAL = "RATE_LIMITED_EXTERNAL"
    AUTH_FAILED = "AUTH_FAILED"
    UNAVAILABLE_EXTERNAL = "UNAVAILABLE_EXTERNAL"
    CAPABILITY_UNSUPPORTED = "CAPABILITY_UNSUPPORTED"
    #: No credential was present, so nothing about this provider was measured. §50: a provider with
    #: zero real calls cannot be reported as real-qualified — this is the state that says so.
    NOT_MEASURED = "NOT_MEASURED"
