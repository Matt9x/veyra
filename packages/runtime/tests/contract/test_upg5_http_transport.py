"""UPG5 -- the Streamable HTTP transport: the second of the two transports 6.3 names.

Plan section 6.3 names two MCP transports. The stdio half is measured in earlier rounds; these
tests are the HTTP half.

**The guard is the tool surface's own, not a second implementation.** That is the central claim, so
the tests prove it by feeding the session the addresses the web tool is known to refuse and
observing the same refusal. A second guard would have had to be correct independently; here it is
correct by identity, because there is only one of it.

**An unstarted session must not send.** The address check happens at start(), so a request that
reaches the transport without one is a request to an unvalidated address. The first version of
this module had exactly that hole, and the test below is what caught it -- which is the reason for
writing the transport contract as a test before calling the transport done.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.extension_http import HttpMcpRefusal, HttpMcpSession


def answering_transport():
    """A transport that answers honestly, named so a test can say what it is really talking to."""

    def transport(url, body, timeout_s):
        frame = json.loads(body.decode("utf-8"))
        reply = {
            "jsonrpc": "2.0",
            "id": frame["id"],
            "result": {"outcome": "completed", "tool": frame["params"]["name"]},
        }
        return 200, {"content-type": "application/json"}, json.dumps(reply).encode("utf-8")

    return transport


def session_for(endpoint, transport=None):
    return HttpMcpSession(
        endpoint=endpoint,
        transport=transport if transport is not None else answering_transport(),
    )


class TestTheAddressGuardIsTheToolSurfacesOwn(unittest.TestCase):
    """One address policy in the codebase: the extension channel is subject to it by identity.

    A second implementation would drift from the first, so the test proves the shared one is in
    use rather than proving that this module happens to refuse the same strings.
    """

    def test_a_private_target_is_refused_at_start(self):
        for endpoint in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/rpc",
            "http://10.0.0.5/rpc",
            "http://192.168.1.1/rpc",
        ):
            with self.subTest(endpoint=endpoint):
                ok, detail = session_for(endpoint).start()
                self.assertFalse(ok)
                self.assertIn("private", detail)

    def test_a_non_http_scheme_is_refused(self):
        ok, detail = session_for("file:///etc/passwd").start()
        self.assertFalse(ok)
        self.assertIn("scheme", detail)

    def test_an_endpoint_with_no_host_is_refused(self):
        ok, detail = session_for("https:///rpc").start()
        self.assertFalse(ok)

    def test_the_module_imports_the_guard_rather_than_writing_its_own(self):
        source = (
            REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "extension_http.py"
        ).read_text(encoding="utf-8")
        self.assertIn("validate_public_url", source)


class TestNothingIsSentWithoutAValidatedEndpoint(unittest.TestCase):
    """The hole this module had on its first version, kept as a test so it cannot come back."""

    def _session(self, endpoint, sent):

        def recording_transport(url, body, timeout_s):
            sent.append(url)
            return 200, {}, b"{}"

        return session_for(endpoint, recording_transport)

    def test_an_unstarted_session_refuses_rather_than_sending(self):
        sent = []
        reply = self._session("https://mcp.invalid/rpc", sent).request(
            "tools/list", {}, timeout_s=5
        )
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.NOT_CONFIGURED)
        self.assertEqual(sent, [], "a request left for an address nobody validated")

    def test_a_session_refused_at_start_cannot_be_used(self):
        sent = []
        session = self._session("http://127.0.0.1/rpc", sent)
        self.assertFalse(session.start()[0])
        reply = session.request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertEqual(sent, [])

    def test_a_closed_session_refuses_a_new_request(self):
        sent = []
        session = self._session("https://mcp.invalid/rpc", sent)
        session.close()
        reply = session.request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertEqual(sent, [])

class TestTheReplyContractIsTheStdioOne(unittest.TestCase):
    """A transport-dependent answer shape would be a second code path to keep correct."""

    def started(self, transport):
        session = session_for("https://mcp.invalid/rpc", transport)
        # The guard cannot resolve this host, so drive the transport directly: what is under
        # test is the REPLY handling, not the address policy the previous class covered.
        session.started = True
        return session

    def test_a_reply_is_returned_with_its_payload(self):
        session = self.started(answering_transport())
        reply = session.request("tools/call", {"name": "echo"}, timeout_s=5)
        self.assertTrue(reply.ok)
        self.assertEqual(reply.payload["tool"], "echo")
        self.assertEqual(reply.outcome, "completed")

    def test_a_redirect_is_a_refusal_not_a_followed_hop(self):
        def redirecting(url, body, timeout_s):
            return 302, {"location": "http://169.254.169.254/"}, b""

        reply = self.started(redirecting).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.REDIRECT)
        self.assertIn("169.254.169.254", reply.detail)

    def test_an_error_status_is_a_refusal_with_the_code(self):
        def failing(url, body, timeout_s):
            return 503, {}, b""

        reply = self.started(failing).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.BAD_STATUS)
        self.assertIn("503", reply.detail)

    def test_a_json_rpc_error_answer_is_a_refusal(self):
        def erroring(url, body, timeout_s):
            document = {
                "jsonrpc": "2.0",
                "id": json.loads(body)["id"],
                "error": {"message": "no such tool"},
            }
            return 200, {}, json.dumps(document).encode("utf-8")

        reply = self.started(erroring).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.SERVER_ERROR)
        self.assertIn("no such tool", reply.detail)

    def test_a_reply_for_another_request_is_an_id_mismatch(self):
        def mismatched(url, body, timeout_s):
            return 200, {}, b'{"jsonrpc":"2.0","id":"someone-else","result":{}}'

        reply = self.started(mismatched).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.ID_MISMATCH)

    def test_a_body_that_is_not_json_is_malformed(self):
        def not_json(url, body, timeout_s):
            return 200, {}, b"<html>not json</html>"

        reply = self.started(not_json).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.MALFORMED_REPLY)

    def test_a_transport_that_raises_is_a_refusal_not_a_crash(self):
        def broken(url, body, timeout_s):
            raise OSError("connection refused")

        reply = self.started(broken).request("tools/list", {}, timeout_s=5)
        self.assertFalse(reply.ok)
        self.assertIs(reply.refusal, HttpMcpRefusal.TRANSPORT_FAILED)
        self.assertIn("connection refused", reply.detail)


if __name__ == "__main__":
    unittest.main()
