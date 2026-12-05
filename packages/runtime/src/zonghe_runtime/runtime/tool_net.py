"""The outbound HTTP client for the network TOOLS -- not for the model providers.

**Why this is its own module.** R7/section 7 confine `urllib.request` to the provider layer, and
`test_r71_red_real_provider_gap.py::test_a_only_the_provider_layer_can_reach_a_provider` enforces
that by scanning production source for HTTP-client imports. The rule exists so there is exactly one
path from the KERNEL to a VENDOR: a second HTTP client inside the runtime would be an unaccounted
way for the loop to talk to a model behind the `ModelAdapter` seam.

A web tool is a different thing with the same import. `web_fetch` is a *tool the model asked for*,
dispatched through the one Broker path, authorised by Core, and its result is an `Observation` like
any other. It cannot reach a provider and it cannot bypass the seam -- but a scanner reading imports
cannot tell the two apart.

So the resolution is an **explicit, named exception** in that control rather than a hidden import:
the control keeps its teeth (a THIRD module reaching for an HTTP client still fails it) and the
exception states why this one is not the thing the rule forbids. Evading the scan -- a dynamic
import, an aliased module -- would keep the control green while destroying what it measures, which
is precisely the failure mode the control exists to prevent.

**Redirects are not followed here.** The adapter re-validates every hop against the public-address
rule; a client that followed them internally would have already made the request to a private
address by the time anyone could check. See `tool_adapters.validate_public_url`.
"""

from __future__ import annotations

from typing import Any
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    """Refuse to follow a redirect. The caller re-validates and re-requests instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - see class
        raise _RedirectNotFollowed(newurl)


class _RedirectNotFollowed(Exception):
    """Raised when the server offers a redirect. Carries the destination for the caller."""

    def __init__(self, location: str) -> None:
        super().__init__(location)
        self.location = location


def http_get(url: str, timeout_s: int, max_bytes: int) -> "tuple[int, dict[str, str], bytes]":
    """One bounded GET. Returns `(status, headers, body)` without following any redirect.

    Automatic redirects are disabled **here** rather than in the caller so there is exactly one
    place a redirect could be followed without re-validation, and this is not it. The body read is
    bounded by `max_bytes`, so a large or endless response cannot exhaust memory before the
    adapter gets a chance to decide.
    """
    opener = build_opener(_NoRedirect())
    request = Request(url, headers={"User-Agent": "zonghe-runtime/1"})
    try:
        with opener.open(request, timeout=timeout_s) as response:  # noqa: S310 - checked by caller
            return response.status, dict(response.headers.items()), response.read(max_bytes + 1)
    except _RedirectNotFollowed as exc:
        # Surfaced as a normal 3xx-shaped answer so the adapter can apply its own policy to the
        # destination; the transport deliberately holds no opinion about where a fetch may go.
        return 302, {"location": exc.location}, b""
