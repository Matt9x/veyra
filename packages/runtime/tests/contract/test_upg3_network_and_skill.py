"""UPG3 - the public-network and skill adapters, and the SSRF boundary they enforce.

Plan section 5.2:

    "public web retrieval only enables the configured safe network tool, blocking private/metadata
     addresses and redirect escapes."

That sentence has two halves and both are tested here. Blocking a literal private IP is the easy
half. The **redirect escape** is the half that actually breaks real implementations: the first URL is
public, it passes the check, and the server then answers with a `Location:` pointing at cloud
metadata. A transport that follows redirects internally has already made the request by the time
anyone could re-validate.

So these tests inject the transport and assert the *destination* was refused, rather than mocking the
network and hoping.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.tool_adapters import (
    NetworkRefused,
    SkillAdapter,
    WebFetchAdapter,
    validate_public_url,
)
from zonghe_runtime.runtime.tools import ToolInvocation


#: What a "public" name resolves to in these tests. The real environment maps every name into
#: 198.18.0.0/15, so the guard correctly refuses everything; pinning the resolver is what lets these
#: tests assert the GUARD rather than this machine's DNS interception.
PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "169.254.169.254"


def _pin_resolution(mapping):
    """Replace the module resolver for one test, returning the original so it can be restored."""
    import zonghe_runtime.runtime.tool_adapters as adapters

    original = adapters._resolve_host
    adapters._resolve_host = lambda host: mapping.get(host, host)
    return original


def _invocation(attempt_id: str, **args) -> ToolInvocation:
    return ToolInvocation(attempt_id=attempt_id, tool_id="t", args_digest="d", args=args)


def _response(status=200, body=b"hello", content_type="text/plain", location=None):
    def transport(url, timeout_s, max_bytes):
        headers = {"content-type": content_type}
        if location is not None:
            headers["location"] = location
        return status, headers, body

    return transport


class TestPrivateTargetsAreRefusedBeforeAnyRequest(unittest.TestCase):
    """A refusal must happen before IO, so the request is never made."""

    def test_loopback_link_local_and_rfc1918_are_refused(self):
        for url in (
            "http://127.0.0.1/x",
            "http://localhost/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(NetworkRefused):
                    validate_public_url(url)

    def test_a_non_http_scheme_is_refused(self):
        for url in ("ftp://example.com/x", "file:///etc/passwd", "javascript:alert(1)"):
            with self.subTest(url=url):
                with self.assertRaises(NetworkRefused):
                    validate_public_url(url)

    def test_an_unresolvable_name_fails_closed(self):
        """We cannot prove it is public, and "cannot prove" must not become "allowed"."""
        with self.assertRaises(NetworkRefused):
            validate_public_url("http://this-name-does-not-resolve.invalid/x")

    def test_the_request_is_never_made_for_a_refused_url(self):
        """The guard is before the effect: a refused target produces no transport call at all."""
        calls = []

        def spy(url, timeout_s, max_bytes):
            calls.append(url)
            return 200, {"content-type": "text/plain"}, b"should not happen"

        adapter = WebFetchAdapter(workspace_root=Path(mkdtemp()), transport=spy)
        outcome = adapter.invoke(_invocation("a1", url="http://169.254.169.254/latest/meta-data/"))

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")
        self.assertEqual(calls, [], "the transport was called for a refused private target")


class TestARedirectCannotEscape(unittest.TestCase):
    """The escape that a naive implementation has already performed by the time it is noticed."""

    def setUp(self):
        self._original = _pin_resolution({"example.com": PUBLIC_IP})

    def tearDown(self):
        import zonghe_runtime.runtime.tool_adapters as adapters

        adapters._resolve_host = self._original

    def test_a_redirect_to_metadata_is_refused(self):
        adapter = WebFetchAdapter(
            workspace_root=Path(mkdtemp()),
            transport=_response(302, b"", location="http://169.254.169.254/latest/meta-data/"),
        )

        outcome = adapter.invoke(_invocation("a1", url="https://example.com"))

        self.assertTrue(outcome.failed, "a redirect to metadata must not be followed")
        self.assertEqual(outcome.effect_receipt, "")
        self.assertIn("private", outcome.payload)

    def test_a_redirect_to_a_public_host_is_followed_and_reported(self):
        """The guard must not be a blanket refusal of redirects -- that would break normal use."""
        hops = []

        def transport(url, timeout_s, max_bytes):
            hops.append(url)
            if len(hops) == 1:
                return 302, {"location": "https://example.com/final"}, b""
            return 200, {"content-type": "text/plain"}, b"arrived"

        adapter = WebFetchAdapter(workspace_root=Path(mkdtemp()), transport=transport)
        outcome = adapter.invoke(_invocation("a1", url="https://example.com"))

        self.assertFalse(outcome.failed)
        self.assertEqual(outcome.payload, "arrived")
        self.assertIn("example.com/final", outcome.effect_receipt)

    def test_a_redirect_loop_is_bounded(self):
        adapter = WebFetchAdapter(
            workspace_root=Path(mkdtemp()),
            transport=_response(302, b"", location="https://example.com/again"),
        )

        outcome = adapter.invoke(_invocation("a1", url="https://example.com"))

        self.assertTrue(outcome.failed)
        self.assertIn("too many redirects", outcome.payload)


class TestContentTypeAndSizeAreBounded(unittest.TestCase):
    def setUp(self):
        self._original = _pin_resolution({"example.com": PUBLIC_IP})

    def tearDown(self):
        import zonghe_runtime.runtime.tool_adapters as adapters

        adapters._resolve_host = self._original
    def test_a_non_text_content_type_is_refused(self):
        adapter = WebFetchAdapter(
            workspace_root=Path(mkdtemp()),
            transport=_response(200, b"\x89PNG", content_type="image/png"),
        )

        outcome = adapter.invoke(_invocation("a1", url="https://example.com"))

        self.assertTrue(outcome.failed)
        self.assertIn("image/png", outcome.payload)

    def test_an_http_error_status_is_a_failure_not_an_empty_page(self):
        adapter = WebFetchAdapter(
            workspace_root=Path(mkdtemp()), transport=_response(404, b"", content_type="text/plain")
        )

        outcome = adapter.invoke(_invocation("a1", url="https://example.com"))

        self.assertTrue(outcome.failed)
        self.assertIn("404", outcome.payload)

    def test_text_is_returned_with_a_receipt(self):
        adapter = WebFetchAdapter(
            workspace_root=Path(mkdtemp()), transport=_response(200, b"hello world")
        )

        outcome = adapter.invoke(_invocation("a1", url="https://example.com/page"))

        self.assertFalse(outcome.failed)
        self.assertEqual(outcome.payload, "hello world")
        self.assertIn("fetch:https://example.com/page:", outcome.effect_receipt)


class TestSkillLoadingIsContained(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        target = self.root / ".agents" / "skills" / "demo"
        target.mkdir(parents=True)
        (target / "SKILL.md").write_text("# Demo skill\n\nbody text", encoding="utf-8")
        self.adapter = SkillAdapter(workspace_root=self.root)

    def test_a_skill_body_loads_by_name(self):
        outcome = self.adapter.invoke(_invocation("a1", name="demo"))

        self.assertFalse(outcome.failed)
        self.assertIn("body text", outcome.payload)
        self.assertIn("skill:", outcome.effect_receipt)

    def test_a_traversal_shaped_name_is_refused(self):
        """The name is the one argument here, so it is where traversal would arrive.

        This asserts the refusal is the **syntax** refusal, not merely "the lookup found nothing".
        Both layers matter and they fail for different reasons: the syntax rule rejects the argument
        before a path is built at all, and `resolve_in_workspace` contains the result afterwards. A
        negative control that removed the syntax rule left this test green, because containment still
        refused the traversal -- so asserting only `failed` could not tell which guard was working.
        Naming the reason is what makes the first layer observable.
        """
        for name in ("../secret", "..", "a/b", "demo/../.."):
            with self.subTest(name=name):
                outcome = self.adapter.invoke(_invocation("a1", name=name))
                self.assertTrue(outcome.failed)
                self.assertEqual(outcome.effect_receipt, "")
                self.assertIn(
                    "may contain only",
                    outcome.payload,
                    "the refusal must come from the name-syntax rule, not from a failed lookup",
                )

    def test_a_traversal_name_never_reaches_a_filesystem_lookup(self):
        """The stronger property: containment alone must not be the only thing standing here."""
        outcome = self.adapter.invoke(_invocation("a1", name="../../outside"))

        self.assertIn("may contain only", outcome.payload)
        self.assertNotIn("no skill named", outcome.payload)

    def test_an_unknown_skill_is_refused_not_empty(self):
        """An absent skill must not read as an empty one."""
        outcome = self.adapter.invoke(_invocation("a1", name="no-such-skill"))

        self.assertTrue(outcome.failed)
        self.assertIn("no skill named", outcome.payload)


if __name__ == "__main__":
    unittest.main()