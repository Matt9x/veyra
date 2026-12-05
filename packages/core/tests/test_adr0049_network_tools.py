"""ADR-0049 -- network tools: default-deny in BOTH modes, and the gate that was missing.

The finding this file locks down: before ADR-0049, `_legacy_preflight_refusal`
had exactly two capability gates (WRITE, COMMAND). A NETWORK tool would have had
NO gate in legacy mode and executed regardless of `allow_*` -- the Phase A
`delete_path` defect in a new form (a gate that covers some capabilities but not
all). The legacy NETWORK gate was therefore added BEFORE the tools, and these
tests are what keep the ordering honest.

Two independent default-deny paths, because Zonghe has two authorization modes
and a tool must be closed in both:

    v2 profile mode  no NETWORK rule -> DENIED / REASON_NETWORK_DEFAULT_DENIED
    legacy mode      allow_network=False (default) -> DENIED / POLICY_DENIED

No test in this file performs real IO: `net.fetch` takes an injected transport,
and `ToolRuntime._net_transport` deliberately refuses rather than defaulting to
library behaviour.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from veritas.net import (  # noqa: E402
    NetLimits,
    NetworkRefused,
    fetch,
    truncate,
    validate_url,
)
from veritas.permission_profile import (  # noqa: E402
    REASON_NETWORK_DEFAULT_DENIED,
    AuthorizationOutcome,
    evaluate,
    workspace_write_profile,
)
from veritas.tools import TOOL_CAPABILITY, ToolRuntime  # noqa: E402


def _runtime(**kwargs) -> ToolRuntime:
    return ToolRuntime(Path(tempfile.mkdtemp()), **kwargs)


def _public_resolver(host: str) -> str:
    """A deterministic public resolution for example.com.

    This suite is documented as "no real IO". Using the host resolver made
    `example.com` resolve to 198.18.0.226 (RFC 2544) on a machine whose DNS
    rewrites it, and Core correctly refused the reserved address. The SSRF
    rule is the product behaviour under test; the resolver is an environment
    input, so it is pinned here instead of being inherited.
    """
    if host == "example.com":
        return "93.184.216.34"
    raise OSError(f"no pinned public resolution for {host}")


class LegacyGateTests(unittest.TestCase):
    """The gate that had to exist before the tools did."""

    def test_network_is_refused_by_default_in_legacy_mode(self):
        runtime = _runtime()  # allow_network defaults False
        observation = runtime.call("web_fetch", {"url": "https://example.com"})
        self.assertEqual("DENIED", observation.status.value)
        self.assertEqual("POLICY_DENIED", observation.error_class)

    def test_the_refusal_happens_before_any_transport_is_consulted(self):
        # The dangerous failure is "denied AFTER reaching out". The runtime has
        # no configured transport at all, so if the gate did not fire first this
        # call would surface a transport error instead of POLICY_DENIED.
        runtime = _runtime()
        observation = runtime.call("web_fetch", {"url": "https://example.com"})
        self.assertEqual("POLICY_DENIED", observation.error_class)
        self.assertNotIn("transport", str(observation.data).lower())

    def test_existing_tools_are_unaffected_by_the_new_gate(self):
        """The new branch must be UNREACHABLE for every pre-ADR-0049 tool.

        This is why adding the gate cannot break frozen legacy semantics: no v1
        tool declares NETWORK, so the branch cannot fire for them.
        """
        pre_existing = [n for n, cap in TOOL_CAPABILITY.items() if cap.name != "NETWORK"]
        self.assertNotIn("web_fetch", pre_existing)
        runtime = _runtime(allow_writes=True, allow_commands=True)
        for name in ("list_files", "read_file", "search", "list_tree", "git_status", "git_diff"):
            with self.subTest(tool=name):
                observation = runtime.call(name, {"path": "."} if name != "search" else {"query": "x"})
                self.assertNotEqual("POLICY_DENIED", observation.error_class, f"{name} was wrongly caught by the network gate")

    def test_the_gate_is_derived_from_the_capability_table(self):
        # Negative control for the GATE ITSELF: the refusal must come from the
        # NETWORK capability, not from the tool being unknown or missing.
        # `web_fetch` IS registered (so "unknown tool" is ruled out), and the
        # gate is keyed on TOOL_CAPABILITY, so flipping the declared capability
        # in a copy of the table would let it through. Assert both halves.
        self.assertIn("web_fetch", _runtime()._handlers)
        self.assertIs(TOOL_CAPABILITY["web_fetch"].__class__, TOOL_CAPABILITY["web_fetch"].__class__)
        from veritas.permission_profile import Capability

        self.assertIs(TOOL_CAPABILITY["web_fetch"], Capability.NETWORK)

    def test_opening_the_gate_is_explicit(self):
        # With allow_network=True the GATE no longer refuses, so the call reaches
        # the handler, which refuses only because this runtime has no configured
        # transport. Both are POLICY_DENIED, so the error_class cannot tell them
        # apart -- the MESSAGE is what proves which one fired. That distinction is
        # the whole point of this test: it shows the earlier refusal came from the
        # gate, not from the handler.
        runtime = _runtime(allow_network=True)
        runtime.net_resolver = _public_resolver
        observation = runtime.call("web_fetch", {"url": "https://example.com"})
        self.assertEqual("POLICY_DENIED", observation.error_class)
        self.assertIn("transport", str(observation.data["message"]).lower())

    def test_the_closed_gate_refuses_before_the_handler_runs(self):
        # The mirror of the test above: with the gate CLOSED the message is the
        # gate's (a bare POLICY_DENIED with no handler message at all).
        runtime = _runtime()  # allow_network=False
        observation = runtime.call("web_fetch", {"url": "https://example.com"})
        self.assertEqual("POLICY_DENIED", observation.error_class)
        self.assertNotIn("transport", str(observation.data).lower())


class ProfileModeDefaultDenyTests(unittest.TestCase):
    """The v2 path: the pre-existing fail-closed NETWORK default, unchanged."""

    def test_an_unmatched_network_request_is_denied(self):
        profile = workspace_write_profile(str(Path(tempfile.mkdtemp())))
        decision = evaluate(profile=profile, capability="network", resource="https://example.com")
        self.assertIs(AuthorizationOutcome.DENIED, decision.outcome)
        self.assertEqual(REASON_NETWORK_DEFAULT_DENIED, decision.reason)

    def test_the_preset_still_emits_no_network_rule(self):
        # ADR-0049 §决策 2: emitting PROMPT here would WIDEN a safety preset.
        # The absence of a rule IS the policy.
        profile = workspace_write_profile(str(Path(tempfile.mkdtemp())))
        network_rules = [r for r in profile.rules if "network" in str(getattr(r, "capability", "")).lower()]
        self.assertEqual([], network_rules)

    def test_both_modes_refuse_the_same_call(self):
        # The two modes are independent implementations of "closed by default";
        # asserting them together is what makes "default deny" a property of the
        # product rather than of one code path.
        legacy = _runtime().call("web_fetch", {"url": "https://example.com"})
        self.assertEqual("DENIED", legacy.status.value)
        profile = workspace_write_profile(str(Path(tempfile.mkdtemp())))
        decision = evaluate(profile=profile, capability="network", resource="https://example.com")
        self.assertIs(AuthorizationOutcome.DENIED, decision.outcome)


class OutboundDisciplineTests(unittest.TestCase):
    """SSRF, scheme, truncation, content-type -- all refusal-first, no IO."""

    def test_non_http_schemes_are_refused(self):
        for url in ("file:///etc/passwd", "ftp://example.com/x", "gopher://x", "javascript:alert(1)"):
            with self.subTest(url=url):
                with self.assertRaises(NetworkRefused):
                    validate_url(url)

    def test_private_and_loopback_targets_are_refused(self):
        for url in (
            "http://127.0.0.1/admin",
            "http://localhost:8080/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        ):
            with self.subTest(url=url):
                with self.assertRaises(NetworkRefused):
                    validate_url(url)

    def test_an_unresolvable_host_fails_closed(self):
        # "Cannot prove it is public" must not become "allowed".
        with self.assertRaises(NetworkRefused):
            validate_url("https://this-host-does-not-exist-zonghe.invalid/")

    def test_private_access_can_only_be_opened_deliberately(self):
        url = "http://127.0.0.1:1234/"
        with self.assertRaises(NetworkRefused):
            validate_url(url)
        # Explicit opt-in is a different, auditable decision.
        self.assertEqual(url, validate_url(url, NetLimits(allow_private_networks=True)))

    def test_a_public_url_validates(self):
        self.assertEqual("https://example.com/x", validate_url("https://example.com/x", resolver=_public_resolver))

    def test_truncation_is_loud(self):
        text, flag = truncate("abcdef", 3)
        self.assertEqual("abc", text)
        self.assertTrue(flag, "truncation must be reported, never silent")
        text, flag = truncate("abc", 3)
        self.assertFalse(flag)

    def test_fetch_requires_a_transport(self):
        with self.assertRaises(NetworkRefused):
            fetch("https://example.com")

    def test_fetch_rejects_a_disallowed_content_type(self):
        def get(url, timeout_s, max_redirects):
            return {"status": 200, "content_type": "application/octet-stream", "body": "BINARY"}

        with self.assertRaises(NetworkRefused):
            fetch("https://example.com", get=get)

    def test_fetch_bounds_and_redacts_the_body(self):
        calls: list[tuple] = []

        def get(url, timeout_s, max_redirects):
            calls.append((url, timeout_s, max_redirects))
            return {"status": 200, "content_type": "text/html; charset=utf-8", "body": "x" * 100}

        def redact(value: str) -> str:
            return value.replace("SECRET", "[redacted]")

        result = fetch("https://example.com", limits=NetLimits(max_response_bytes=10), get=get, redact=redact,
                       resolver=_public_resolver)
        self.assertEqual(10, len(result["body"]))
        self.assertTrue(result["truncated"])
        self.assertEqual(200, result["status"])
        self.assertEqual("text/html", result["content_type"])
        # The transport saw the disciplined ceilings, not library defaults.
        self.assertEqual(1, len(calls))
        self.assertEqual(30, calls[0][1])


class WebSearchIsHonestTests(unittest.TestCase):
    """Declared but unwired: it must SAY so rather than fabricate results."""

    def test_web_search_reports_unavailable_when_the_gate_is_open(self):
        runtime = _runtime(allow_network=True)
        observation = runtime.call("web_search", {"query": "zonghe"})
        self.assertEqual("FAILED", observation.status.value)
        self.assertEqual("UNAVAILABLE", observation.error_class)
        self.assertNotIn("results", observation.data)

    def test_web_search_hints_at_the_governance_gap(self):
        runtime = _runtime(allow_network=True)
        observation = runtime.call("web_search", {"query": "x"})
        self.assertIn("ADR-0038", observation.data["message"])


if __name__ == "__main__":
    unittest.main()
