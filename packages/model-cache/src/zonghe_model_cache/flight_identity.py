"""MC3 execution profile and flight key -- the coordination identity.

## The distinction this module exists to make

```
MC1 CacheKeyMaterial  answers: "Are these two model requests identical for durable memoization?"
MC3 FlightKey         answers: "Is it safe for these two CALLERS to share the SAME in-progress
                                provider computation?"
```

These are **not** the same question, and the second is strictly stricter. MC1 deliberately excludes
transport-only fields -- timeouts, proxy, credential source, retry/backoff, attempt ids -- because they do
not change what the model was asked. That is correct for durable exact-response identity.

But an in-flight computation has **operational ownership**: which credential is used, which route traffic
takes, which timeout governs, which retry policy governs. If two callers with different operational profiles
shared one flight, one caller policy would silently govern the other. That is a coupling of failure,
cancellation and security boundaries, so MC3 refuses it:

```
same CacheKey  does NOT imply  same FlightKey
```

The bias is deliberately conservative. A false duplicate provider call costs money; incorrect sharing can
couple two callers that should never have been coupled.

## Secrets -- structural, not heuristic (MC3-R1 section 2-6)

No credential VALUE may enter a FlightKey. Earlier revisions tried to guarantee that with a
secret-shaped-substring screen over raw caller strings. **That is not a security boundary**: a screen only
catches secrets whose text happens to match a known marker, and it leaves the API able to accept arbitrary
secret text in the first place.

MC3-R1 replaces the heuristic with a **typed data-flow impossibility**:

* the credential dimension is an opaque :class:`CredentialIdentityToken`;
* the proxy-credential dimension is an opaque :class:`ProxyCredentialIdentityToken`;
* both are minted by :func:`new_credential_identity` / :func:`new_proxy_credential_identity`, which take
  **no secret bytes and no secret text at all**;
* neither type is constructible from a caller-supplied string -- constructing one from raw text raises
  `INVALID_EXECUTION_PROFILE`.

So an arbitrary secret value -- marker-shaped or not -- simply has nowhere to enter identity material: the
API does not accept it. That is a property of the types, not of a regex.

The marker screen is retained ONLY as optional defense-in-depth diagnostics on the remaining free-text
policy fields (timeouts, retry policy), and is explicitly NOT the proof that secrets cannot enter a
FlightKey.

## UNSPECIFIED is not a default (MC3-R1 section 7-8)

`UNSPECIFIED` means "this caller did not state a policy". It does **not** mean "the provider default". MC3
has no measured, frozen provider-default mapping, so it refuses to assume one:

```
UNSPECIFIED  !=  EXPLICIT("<any policy, including one literally named default-v1>")
```

Each applicable field is therefore a tagged :class:`PolicyField` -- either `UNSPECIFIED` or
`EXPLICIT("<identity>")` -- and the two produce **different** profile digests. Do not normalize an
unspecified policy to a default unless a future Runtime integration supplies a frozen, measured equivalence.

## Process-local only

The FlightKey is **process-local coordination identity**. It is NOT a durable cache identity, is NOT
persisted in MC2, and is NOT exported as authority. A process restart forgetting every flight is expected
and correct.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from .canonical_json import canonical_json_bytes
from .flight_errors import InvalidExecutionProfile

__all__ = [
    "EXECUTION_PROFILE_DOMAIN",
    "FLIGHT_KEY_DOMAIN",
    "CredentialIdentityToken",
    "ProxyCredentialIdentityToken",
    "ProxyRouteIdentity",
    "new_credential_identity",
    "new_proxy_credential_identity",
    "PolicyField",
    "UNSPECIFIED",
    "explicit",
    "ExecutionProfile",
    "FlightKey",
    "flight_key_for",
    "canonical_profile_bytes",
    "profile_digest",
    "flight_key_digest",
    "DEFAULT_PROFILE",
    "SECRET_SHAPED_MARKERS",
]

#: Process-local coordination domains. Distinct from MC1/MC2 digest domains on purpose: a flight identity
#: must never be confused with a durable request or entry identity.
EXECUTION_PROFILE_DOMAIN = "zonghe.flight-profile/v2"
FLIGHT_KEY_DOMAIN = "zonghe.flight-key/v1"

#: Defense-in-depth ONLY. This screen is applied to the remaining free-text policy fields (timeout and
#: retry policy identities) so an obviously secret-shaped value is refused loudly rather than silently
#: fingerprinted. It is explicitly NOT the reason secrets cannot enter a FlightKey -- that guarantee comes
#: from the opaque token types below, whose constructors accept no secret material at all.
SECRET_SHAPED_MARKERS = (
    "sk-",
    "bearer ",
    "authorization:",
    "api_key=",
    "apikey=",
    "token=",
    "secret=",
    "password=",
)

#: Prefix used for opaque process-local token values. The value is random, so it carries no information
#: about, and no fingerprint of, any credential.
_TOKEN_PREFIX = "opq-"

#: Minimum entropy of a minted token, in bytes. Opaque means opaque.
_TOKEN_BYTES = 32


def _refuse_raw_text(kind: str, action: str) -> "InvalidExecutionProfile":
    return InvalidExecutionProfile(
        f"{kind} cannot be constructed from raw text or secret material; use {action} to mint an opaque "
        f"process-local token instead. MC3 refuses to accept credential text as operational identity, so an "
        f"arbitrary secret value -- marker-shaped or not -- has no path into a FlightKey.",
        detail=f"kind={kind}",
    )


@dataclass(frozen=True)
class CredentialIdentityToken:
    """An OPAQUE, process-local operational credential identity.

    This is the ONLY accepted shape for the credential dimension of an execution profile. It exists so that
    "no credential value can enter a FlightKey" is a **structural** property rather than a string screen:

    * it is minted by :func:`new_credential_identity`, which takes no secret bytes or text;
    * it cannot be built from a caller-supplied string -- doing so raises `INVALID_EXECUTION_PROFILE`;
    * it is opaque: the stored value is random and carries no information about any credential;
    * it is safe for repr: only a short derivation of the opaque value is shown, never anything supplied by
      a caller;
    * it is hashable and comparable, so FlightKey construction and equality work normally;
    * it is process-local coordination and confers no authority.

    A future Runtime integration is responsible for reusing the SAME token for calls that genuinely share
    one credential ownership context. MC3 does not derive this token from an API key, token, Authorization
    header, secret text, or `hash(secret)`.
    """

    #: Opaque random value. Never derived from caller input.
    opaque: str = field(default_factory=lambda: _TOKEN_PREFIX + secrets.token_hex(_TOKEN_BYTES))
    #: Non-secret diagnostic kind label.
    kind: str = "credential-profile"

    def __post_init__(self) -> None:
        if not isinstance(self.opaque, str) or not self.opaque.startswith(_TOKEN_PREFIX):
            raise _refuse_raw_text("CredentialIdentityToken", "new_credential_identity()")
        if len(self.opaque) < len(_TOKEN_PREFIX) + 32:
            raise _refuse_raw_text("CredentialIdentityToken", "new_credential_identity()")

    @property
    def digest(self) -> str:
        """A stable, non-secret identity digest used inside the profile encoding."""
        return hashlib.sha256(
            b"zonghe.credential-token/v1\x00" + self.kind.encode("ascii") + b"\x00" + self.opaque.encode("ascii")
        ).hexdigest()

    def __repr__(self) -> str:
        return f"CredentialIdentityToken(kind={self.kind!r}, id={self.digest[:16]})"


@dataclass(frozen=True)
class ProxyCredentialIdentityToken:
    """An OPAQUE, process-local proxy-auth ownership identity.

    Proxy authentication is a **separate ownership dimension** from the proxy route. Two callers can use the
    same endpoint while authenticating as different principals; letting them share a flight would couple
    their credentials, failures and cancellations. The route says *where* traffic goes; this token says
    *whose authority* the proxy hop uses.

    Like :class:`CredentialIdentityToken` it is opaque, minted with no secret input, not constructible from
    raw text, safe for repr, and non-authority. It is never derived from a proxy username or password.
    """

    opaque: str = field(default_factory=lambda: _TOKEN_PREFIX + secrets.token_hex(_TOKEN_BYTES))
    kind: str = "proxy-credential"

    def __post_init__(self) -> None:
        if not isinstance(self.opaque, str) or not self.opaque.startswith(_TOKEN_PREFIX):
            raise _refuse_raw_text("ProxyCredentialIdentityToken", "new_proxy_credential_identity()")
        if len(self.opaque) < len(_TOKEN_PREFIX) + 32:
            raise _refuse_raw_text("ProxyCredentialIdentityToken", "new_proxy_credential_identity()")

    @property
    def digest(self) -> str:
        return hashlib.sha256(
            b"zonghe.proxy-credential-token/v1\x00"
            + self.kind.encode("ascii")
            + b"\x00"
            + self.opaque.encode("ascii")
        ).hexdigest()

    def __repr__(self) -> str:
        return f"ProxyCredentialIdentityToken(kind={self.kind!r}, id={self.digest[:16]})"


def new_credential_identity() -> CredentialIdentityToken:
    """Mint a fresh opaque credential identity. Takes NO secret bytes and NO secret text.

    This is deliberately the only blessed entry point: because it accepts no argument, there is no
    parameter through which an API key, token, Authorization header or secret string could reach identity
    material.
    """
    return CredentialIdentityToken()


def new_proxy_credential_identity() -> ProxyCredentialIdentityToken:
    """Mint a fresh opaque proxy-credential identity. Takes NO secret bytes and NO secret text."""
    return ProxyCredentialIdentityToken()


@dataclass(frozen=True)
class ProxyRouteIdentity:
    """A NON-SECRET routing identity: where traffic goes, not whose authority it carries.

    Only non-secret routing facts belong here -- scheme, host, port, and an optional trusted route/profile
    id. A route is not a credential.

    If an input endpoint carries userinfo (``scheme://user:pass@host``) then the URL also encodes **proxy
    authentication**, which is a separate ownership dimension. In that case either the caller supplies an
    opaque :class:`ProxyCredentialIdentityToken`, or MC3 **fails closed** and refuses to coalesce. The URL's
    userinfo is never retained, and the token is never derived from that username or password.
    """

    scheme: str
    host: str
    port: int | None = None
    route_profile_id: str | None = None

    def __post_init__(self) -> None:
        if not self.scheme or not self.host:
            raise InvalidExecutionProfile("proxy route identity requires a scheme and a host")
        if not isinstance(self.scheme, str) or not isinstance(self.host, str):
            raise InvalidExecutionProfile("proxy route scheme/host must be non-secret strings")
        # A route identity is non-secret by construction: userinfo is not representable.
        for value in (self.scheme, self.host, self.route_profile_id):
            if value is None:
                continue
            if "@" in value:
                raise InvalidExecutionProfile(
                    "a proxy route identity must not contain userinfo; proxy authentication belongs to a "
                    "ProxyCredentialIdentityToken, not to the route",
                    detail=f"host={self.host[:32]!r}",
                )

    def as_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "route_profile_id": self.route_profile_id,
        }

    def __repr__(self) -> str:
        return f"ProxyRouteIdentity(scheme={self.scheme!r}, host={self.host!r}, port={self.port!r})"


@dataclass(frozen=True)
class _UnspecifiedPolicy:
    """The UNSPECIFIED policy sentinel type. Distinct from every EXPLICIT value."""

    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return "UNSPECIFIED"


#: The single UNSPECIFIED sentinel. A caller that does not state a policy gets this, NOT a default.
UNSPECIFIED = _UnspecifiedPolicy()


@dataclass(frozen=True)
class PolicyField:
    """A tagged policy field: either UNSPECIFIED or EXPLICIT("<identity>").

    This type exists to make the owner ruling structural:

    ```
    UNSPECIFIED transport/operational policy  !=  EXPLICITLY_SPECIFIED policy
    ```

    There is no code path that normalizes UNSPECIFIED to a default, because the two states are different
    constructor arms with different encodings. In particular, an explicitly specified policy literally named
    `default-v1` is NOT equal to UNSPECIFIED: MC3 has no frozen, measured provider-default mapping, so it
    refuses to assume one.
    """

    value: Any = UNSPECIFIED

    def __post_init__(self) -> None:
        if isinstance(self.value, _UnspecifiedPolicy):
            return
        if not isinstance(self.value, str) or not self.value:
            raise InvalidExecutionProfile(
                "a policy field must be either UNSPECIFIED or a non-empty policy identity string",
                detail=f"type={type(self.value).__name__}",
            )
        lowered = self.value.lower()
        for marker in SECRET_SHAPED_MARKERS:
            if marker in lowered:
                raise InvalidExecutionProfile(
                    "a policy identity looks like SECRET MATERIAL; policy identities are non-secret names",
                    detail=f"value={self.value[:24]!r}",
                )

    @property
    def specified(self) -> bool:
        return not isinstance(self.value, _UnspecifiedPolicy)

    def as_dict(self) -> dict[str, Any]:
        if isinstance(self.value, _UnspecifiedPolicy):
            return {"state": "UNSPECIFIED"}
        return {"state": "EXPLICIT", "value": self.value}

    def __repr__(self) -> str:
        if isinstance(self.value, _UnspecifiedPolicy):
            return "UNSPECIFIED"
        return f"EXPLICIT({self.value!r})"


def explicit(value: str) -> PolicyField:
    """Tag a policy identity as EXPLICIT. Distinct from UNSPECIFIED by construction."""
    return PolicyField(value)


@dataclass(frozen=True)
class ExecutionProfile:
    """Coordination-only operational identity for an in-flight provider computation.

    Two callers may share a flight only if every dimension matches exactly.

    The credential and proxy-credential dimensions are **opaque tokens**, not strings: there is deliberately
    no way to express them with raw caller text, so no credential value can reach identity material. The
    remaining dimensions are tagged :class:`PolicyField` values, so UNSPECIFIED and EXPLICIT never collapse
    into one identity.

    Deliberately ABSENT: the stream flag (already key-relevant in the MC1 CacheKey -- double-counting it
    here would create two identities for one distinction), raw credentials, prompts, usage, run/task/event
    ids, and anything that smacks of Core authority.
    """

    #: OPAQUE credential identity. Never a secret; not constructible from raw text.
    credential_identity: CredentialIdentityToken | _UnspecifiedPolicy = UNSPECIFIED
    #: NON-SECRET routing identity for the proxy hop.
    proxy_route_identity: ProxyRouteIdentity | _UnspecifiedPolicy = UNSPECIFIED
    #: OPAQUE proxy-auth ownership identity -- a SEPARATE dimension from the route.
    proxy_credential_identity: ProxyCredentialIdentityToken | _UnspecifiedPolicy = UNSPECIFIED
    #: Connect-timeout policy identity.
    connect_timeout_policy: PolicyField | _UnspecifiedPolicy = UNSPECIFIED
    #: Request/read-timeout policy identity.
    request_timeout_policy: PolicyField | _UnspecifiedPolicy = UNSPECIFIED
    #: Retry policy identity.
    retry_policy_identity: PolicyField | _UnspecifiedPolicy = UNSPECIFIED

    def __post_init__(self) -> None:
        for name, value in self._dimensions().items():
            if isinstance(value, _UnspecifiedPolicy):
                continue
            if name in ("credential_identity", "proxy_credential_identity"):
                expected = (
                    CredentialIdentityToken
                    if name == "credential_identity"
                    else ProxyCredentialIdentityToken
                )
                if not isinstance(value, expected):
                    raise _refuse_raw_text(
                        f"ExecutionProfile.{name}",
                        "new_credential_identity()"
                        if name == "credential_identity"
                        else "new_proxy_credential_identity()",
                    )
                continue
            if name == "proxy_route_identity":
                if not isinstance(value, ProxyRouteIdentity):
                    raise InvalidExecutionProfile(
                        "ExecutionProfile.proxy_route_identity must be a ProxyRouteIdentity "
                        "(scheme/host/port/route id) -- a raw URL string is not accepted, because a proxy "
                        "URL can carry userinfo that belongs to a separate credential dimension",
                        detail=f"type={type(value).__name__}",
                    )
                continue
            if not isinstance(value, PolicyField):
                raise InvalidExecutionProfile(
                    f"ExecutionProfile.{name} must be a PolicyField; pass explicit(<id>) or leave "
                    f"UNSPECIFIED. A bare string is rejected so that 'unspecified' and 'explicitly "
                    f"specified' cannot be confused.",
                    detail=f"type={type(value).__name__}",
                )

    def _dimensions(self) -> dict[str, Any]:
        return {
            "credential_identity": self.credential_identity,
            "proxy_route_identity": self.proxy_route_identity,
            "proxy_credential_identity": self.proxy_credential_identity,
            "connect_timeout_policy": self.connect_timeout_policy,
            "request_timeout_policy": self.request_timeout_policy,
            "retry_policy_identity": self.retry_policy_identity,
        }

    def as_dict(self) -> dict[str, Any]:
        """The profile as a canonical, secret-free mapping in a fixed field order.

        Every dimension is encoded with an explicit state tag, so UNSPECIFIED can never be confused with an
        EXPLICIT value during digest computation.
        """
        out: dict[str, Any] = {}
        for name, value in self._dimensions().items():
            if isinstance(value, _UnspecifiedPolicy):
                out[name] = {"state": "UNSPECIFIED"}
            elif isinstance(value, (CredentialIdentityToken, ProxyCredentialIdentityToken)):
                out[name] = {"state": "EXPLICIT", "token": value.digest, "kind": value.kind}
            elif isinstance(value, ProxyRouteIdentity):
                out[name] = {"state": "EXPLICIT", "route": value.as_dict()}
            else:
                out[name] = value.as_dict()
        return out

    def __repr__(self) -> str:
        """A diagnostic form carrying identity names and opaque digests only -- no secrets, no bodies."""
        parts = []
        for name, value in self._dimensions().items():
            if isinstance(value, _UnspecifiedPolicy):
                continue
            parts.append(f"{name}={value!r}")
        return "ExecutionProfile(" + ", ".join(parts) + ")"


#: The all-unspecified profile. Every dimension is UNSPECIFIED -- which is NOT the same as any explicit
#: policy, including one named "default-v1".
DEFAULT_PROFILE = ExecutionProfile()


def canonical_profile_bytes(profile: ExecutionProfile) -> bytes:
    """Canonical bytes of the profile, with every dimension state-tagged.

    Nothing is omitted: an UNSPECIFIED dimension is encoded as an explicit UNSPECIFIED state, so it can
    never collide with an EXPLICIT dimension, and two different code paths cannot produce one identity.
    """
    return canonical_json_bytes(profile.as_dict())


@lru_cache(maxsize=None)
def profile_digest(profile: ExecutionProfile) -> str:
    """``SHA256("zonghe.flight-profile/v2" || 0x00 || canonical_profile_bytes)``.

    Cached: an `ExecutionProfile` is an immutable frozen dataclass, so this is a pure function of
    its value; the all-unspecified default profile in particular is re-digested on every flight
    registration and never changes.
    """
    return hashlib.sha256(
        EXECUTION_PROFILE_DOMAIN.encode("ascii") + b"\x00" + canonical_profile_bytes(profile)
    ).hexdigest()


@dataclass(frozen=True)
class FlightKey:
    """Coordination identity for one shareable in-flight provider computation.

    Composed of the exact MC1 cache-key bytes AND a coordination-only execution-profile digest. The cache
    key half is carried as **bytes** so this module depends on MC1 identity without re-deriving or
    reinterpreting it: `CacheKeyMaterial` is not modified, and no transport field is added to it.
    """

    cache_key_bytes: bytes
    execution_profile_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.cache_key_bytes, bytes) or not self.cache_key_bytes:
            raise InvalidExecutionProfile("flight key requires non-empty cache key bytes")
        if len(self.execution_profile_digest) != 64:
            raise InvalidExecutionProfile("execution profile digest must be a full 256-bit hex digest")

    def as_dict(self) -> dict[str, Any]:
        """A safe diagnostic view: digests only, never the underlying key material verbatim."""
        return {
            "cache_key_digest": hashlib.sha256(self.cache_key_bytes).hexdigest(),
            "execution_profile_digest": self.execution_profile_digest,
        }

    def __repr__(self) -> str:
        view = self.as_dict()
        return (
            f"FlightKey(cache_key={view['cache_key_digest'][:16]}, "
            f"profile={view['execution_profile_digest'][:16]})"
        )


@lru_cache(maxsize=None)
def flight_key_digest(key: FlightKey) -> str:
    """``SHA256("zonghe.flight-key/v1" || 0x00 || cache_key_bytes || 0x00 || profile_digest)``.

    Cached: `FlightKey` is an immutable frozen dataclass, so this is a pure function of its value;
    one registration computes it several times and every waiter repeats the work.
    """
    payload = key.cache_key_bytes + b"\x00" + key.execution_profile_digest.encode("ascii")
    return hashlib.sha256(FLIGHT_KEY_DOMAIN.encode("ascii") + b"\x00" + payload).hexdigest()


def flight_key_for(cache_key_bytes: bytes, profile: ExecutionProfile | None = None) -> FlightKey:
    """Build a FlightKey from MC1 cache-key bytes plus an execution profile.

    `profile=None` means the all-unspecified profile, which is the common single-caller-context case -- and
    it is NOT equal to any explicitly specified policy. The cache-key bytes are the canonical
    `CacheKeyMaterial` bytes from MC2; MC3 does not reimplement that encoding.
    """
    return FlightKey(
        cache_key_bytes=cache_key_bytes,
        execution_profile_digest=profile_digest(profile if profile is not None else DEFAULT_PROFILE),
    )
