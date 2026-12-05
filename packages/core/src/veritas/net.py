"""ADR-0049: outbound network discipline -- and nothing else.

Deliberately NOT here: caching, crawl politeness, robots.txt, proxy chains,
credential forwarding, and any business parsing. This module owns exactly one
question: **may this request go out, and what comes back bounded and redacted?**

Rules, each with the reason it exists:

    timeout_s          an outbound call must never hang the run
    max_response_bytes truncation is LOUD (flagged), never silent
    max_redirects      a redirect loop is not a slow page
    content_allowlist  only representations we can honestly turn into text
    private/loopback   refused by default (SSRF): reaching the user's own
                       network from a model-chosen URL is the classic hole
    redaction          URL and body pass the same redaction discipline the rest
                       of the product uses (PATH-REDACTION-MANIFEST)

`fetch` performs NO IO in this module's default path -- it validates first, so a
denied URL costs nothing. Actual IO is injected (`get=` callable) so tests are
deterministic and no test can accidentally reach the network.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

DEFAULT_TIMEOUT_S = 30
DEFAULT_MAX_RESPONSE_BYTES = 262_144
DEFAULT_MAX_REDIRECTS = 3

#: Representations this module will honestly present as text.
DEFAULT_CONTENT_ALLOWLIST: tuple[str, ...] = (
    "text/plain",
    "text/markdown",
    "text/html",
    "application/json",
    "application/xml",
    "text/xml",
)


class NetworkRefused(RuntimeError):
    """A request that must not go out. Raised before any IO."""


@dataclass(frozen=True)
class NetLimits:
    timeout_s: int = DEFAULT_TIMEOUT_S
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    content_allowlist: tuple[str, ...] = DEFAULT_CONTENT_ALLOWLIST
    #: Refuse private/loopback/link-local targets. Turning this off is an
    #: explicit, auditable decision -- not a default anyone inherits by accident.
    allow_private_networks: bool = False


def _host_is_private(host: str, resolver=None) -> bool:
    """True when the host resolves into a network we refuse by default.

    A literal IP is checked directly. A name is resolved, and a name that does
    not resolve is treated as PRIVATE (fail closed): we cannot prove it is
    public, and "cannot prove" must not become "allowed".

    ``resolver`` exists so a caller can supply the *same* resolution it will use
    for the connection. Checking one address and connecting to another is a
    time-of-check/time-of-use gap; tests also need it to stay offline.
    """
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            resolved = (resolver or socket.gethostbyname)(host)
        except OSError:
            return True  # unresolvable -> fail closed
        try:
            literal = ipaddress.ip_address(resolved)
        except ValueError:
            return True
    return (
        literal.is_private
        or literal.is_loopback
        or literal.is_link_local
        or literal.is_reserved
        or literal.is_multicast
        or literal.is_unspecified
    )


def validate_url(url: str, limits: NetLimits | None = None, *, resolver=None) -> str:
    """Refuse a URL that must not be fetched. Returns the normalized URL.

    Raises NetworkRefused for: a non-http(s) scheme, a missing host, a
    private/loopback target (SSRF) unless explicitly allowed, and a malformed URL.
    """
    limits = limits or NetLimits()
    if not isinstance(url, str) or not url.strip():
        raise NetworkRefused("a URL is required")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise NetworkRefused(f"only http/https may be fetched, got scheme {parsed.scheme or '(none)'!r}")
    if not parsed.hostname:
        raise NetworkRefused("the URL has no host")
    if not limits.allow_private_networks and _host_is_private(parsed.hostname, resolver):
        raise NetworkRefused(
            f"refusing a private/loopback/link-local target ({parsed.hostname}); "
            "set allow_private_networks=True to override deliberately"
        )
    return parsed.geturl()


def truncate(value: str, limit: int) -> tuple[str, bool]:
    """Bound a payload. Returns (text, was_truncated) -- truncation is LOUD.

    A silent truncation would let a caller believe it saw the whole document.
    The flag is part of the result, not a log line nobody reads.
    """
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def fetch(url: str, *, limits: NetLimits | None = None, get=None, redact=None, resolver=None) -> dict:
    """Fetch one URL under the outbound discipline.

    `get` is the injected IO callable: `get(url, timeout_s, max_redirects) ->
    {"status": int, "content_type": str, "body": str}`. Keeping IO injected is
    what makes this testable without touching the network.

    Returns a bounded, redacted result dict with an explicit `truncated` flag.
    Raises NetworkRefused for anything that must not go out.
    """
    limits = limits or NetLimits()
    target = validate_url(url, limits, resolver=resolver)
    if get is None:
        raise NetworkRefused("no transport was provided; refusing to guess one")

    response = get(target, limits.timeout_s, limits.max_redirects)
    content_type = str(response.get("content_type") or "").split(";")[0].strip().lower()
    if content_type and limits.content_allowlist and content_type not in limits.content_allowlist:
        raise NetworkRefused(
            f"content type {content_type!r} is not in the allowlist {list(limits.content_allowlist)}"
        )

    body = str(response.get("body") or "")
    apply_redaction = redact if redact is not None else (lambda value: value)
    body, was_truncated = truncate(apply_redaction(body), limits.max_response_bytes)
    return {
        "url": apply_redaction(target),
        "status": response.get("status"),
        "content_type": content_type,
        "body": body,
        "truncated": was_truncated,
    }
