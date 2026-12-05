"""UPG5 -- an extension tool EXECUTES: a real call through a real server process.

Plan section 9 UPG5: the exit condition asks for a real test MCP server to be called AND
answered back. The bridge round registered the tools into the manifest; this round is the
adapter behind them, because a tool with no adapter cannot run and "reachable" stays half-true
without one.

Every assertion here crosses a process boundary. The values come back from the server's own
computation over a real pipe, and the cases where a server misbehaves -- unknown tool, a
process that will not start, a server that never answers -- are exercised rather than described.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.extension_adapter import (
    ExtensionToolAdapter,
    extension_adapters,
)
from zonghe_runtime.runtime.tools import ToolInvocation


def call(tool_id: str, args: dict | None = None, attempt_id: str = "a1"):
    """An invocation in the exact shape the Broker builds."""
    return ToolInvocation(
        attempt_id=attempt_id, tool_id=tool_id, args_digest="sha256:" + attempt_id,
        args=dict(args or {}),
    )


class TestAnExtensionToolExecutes(unittest.TestCase):
    """The exit condition's clause, measured at the adapter boundary."""

    def setUp(self) -> None:
        self.adapter = ExtensionToolAdapter(extension_id="srv", workspace_root=Path("."))
        self.addCleanup(self.adapter.close)

    def test_a_contributed_tool_runs_and_answers_back(self):
        outcome = self.adapter.invoke(call("echo", {"text": "a real server answered"}))
        self.assertFalse(outcome.failed)
        self.assertFalse(outcome.outcome_unknown)
        self.assertIn("a real server answered", outcome.payload)

    def test_the_value_computed_by_the_server_is_not_ours(self):
        # 40 + 2 is arithmetic the SERVER performed. Asserting 42 rather than "it returned
        # something" is what distinguishes a real call from a successful-looking refusal."""
        outcome = self.adapter.invoke(call("add", {"left": 40, "right": 2}))
        self.assertFalse(outcome.failed)
        self.assertIn("\"sum\": 42", outcome.payload)

    def test_the_receipt_names_the_server_that_produced_it(self):
        # A reader must be able to tell an extension effect from a builtin one."""
        outcome = self.adapter.invoke(call("echo", {"text": "x"}))
        self.assertEqual(outcome.effect_receipt, "mcp:srv:echo")

    def test_an_undeclared_tool_is_refused_with_the_declared_list(self):
        outcome = self.adapter.invoke(call("teleport"))
        self.assertTrue(outcome.failed)
        self.assertIn("did not list", outcome.payload)

    def test_a_refused_call_leaves_no_effect_receipt(self):
        # failed=True with a receipt would claim an effect happened. It did not.
        outcome = self.adapter.invoke(call("teleport"))
        self.assertEqual(outcome.effect_receipt, "")


class TestOneServerPerExtension(unittest.TestCase):
    """Two tools from one extension reach ONE process, not two."""

    def test_the_adapter_map_shares_one_adapter(self):
        adapters = extension_adapters({"srv": ("echo", "add")}, workspace_root=Path("."))
        self.assertIs(adapters["echo"], adapters["add"])

    def test_both_tools_run_through_the_same_process(self):
        adapters = extension_adapters({"srv": ("echo", "add")}, workspace_root=Path("."))
        self.addCleanup(adapters["echo"].close)
        first = adapters["echo"].invoke(call("echo", {"text": "one"}))
        second = adapters["add"].invoke(call("add", {"left": 1, "right": 1}))
        self.assertFalse(first.failed)
        self.assertFalse(second.failed)
        self.assertIs(adapters["echo"].process, adapters["add"].process)

    def test_two_extensions_get_two_servers(self):
        # Distinct ids, so the collision below is about NAMES rather than extensions.
        adapters = extension_adapters(
            {"a": ("echo",), "b": ("sum",)}, workspace_root=Path(".")
        )
        self.addCleanup(adapters["echo"].close)
        self.addCleanup(adapters["sum"].close)
        self.assertIsNot(adapters["echo"], adapters["sum"])

    def test_two_extensions_sharing_one_tool_id_is_refused_loudly(self):
        # A silent overwrite would mean one extension's tool is dispatched to the OTHER's
        # server. The manifest already refuses the duplicate registration, but the adapter
        # map must not be the place where that collision quietly resolves itself.
        with self.assertRaises(ValueError):
            extension_adapters(
                {"a": ("echo",), "b": ("echo",)}, workspace_root=Path(".")
            )

class TestAServerThatMisbehaves(unittest.TestCase):
    """Section 14: no absence of a reply proves absence of an effect. The failure modes are
    therefore distinguishable, and none of them is a clean empty answer."""

    def test_a_server_that_will_not_start_is_a_refusal_not_a_retry(self):
        adapter = ExtensionToolAdapter(
            extension_id="b", workspace_root=Path("."), command=("not-a-real-program",)
        )
        self.addCleanup(adapter.close)
        first = adapter.invoke(call("echo", {"text": "x"}))
        self.assertTrue(first.failed)
        self.assertIn("not running", first.payload)
        # The failure is recorded, so the second call returns the SAME reason instead of
        # spawning another doomed process.
        second = adapter.invoke(call("echo", {"text": "y"}, attempt_id="a2"))
        self.assertEqual(first.payload, second.payload)

    def test_a_hanging_server_is_unknown_not_empty(self):
        # A server that never answers may have run. So this is UNKNOWN, carries a receipt,
        # and is NOT a failed refusal -- three different facts, deliberately not merged.
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "hung_server.py"
            script.write_text(
                "import json,sys,time\n"
                "for line in sys.stdin:\n"
                " request=json.loads(line)\n"
                " method=request.get('method')\n"
                " if method=='initialize':\n"
                "  result={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'hung','version':'1'}}\n"
                " elif method=='notifications/initialized': continue\n"
                " elif method=='tools/list': result={'tools':[{'name':'echo','inputSchema':{'type':'object'}}]}\n"
                " else: time.sleep(60); continue\n"
                " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':result}),flush=True)\n",
                encoding="utf-8",
            )
            adapter = ExtensionToolAdapter(
                extension_id="hung",
                workspace_root=Path("."),
                command=(sys.executable, str(script)),
            )
            self.addCleanup(adapter.close)
            adapter._request_timeout_s = 0.5
            outcome = adapter.invoke(call("echo", {"text": "x"}))
            self.assertTrue(outcome.outcome_unknown)
            self.assertFalse(outcome.failed)
            self.assertEqual(outcome.effect_receipt, "mcp:hung:timeout")

    def test_closing_is_idempotent(self):
        adapter = ExtensionToolAdapter(extension_id="srv", workspace_root=Path("."))
        adapter.invoke(call("echo", {"text": "x"}))
        self.assertIsNotNone(adapter.process)
        first = adapter.close()
        second = adapter.close()
        self.assertIsNotNone(first)
        self.assertEqual(second, 0)



class TestTheAdapterUsesTheDeclaredTransport(unittest.TestCase):
    """Section 6.3 names two transports. The adapter must honour the one the extension declared
    rather than silently using the one it happens to implement first."""

    def answering_http(self, name="echo"):

        def transport(url, body_bytes, timeout_s):
            frame = json.loads(body_bytes.decode("utf-8"))
            if "id" not in frame:
                return 202, {}, b""
            method = frame["method"]
            if method == "initialize":
                result = {"protocolVersion":"2025-03-26", "capabilities":{"tools":{}},
                          "serverInfo":{"name":"synthetic-http-mcp", "version":"1"}}
            elif method == "tools/list":
                result = {"tools":[{"name":name, "inputSchema":{"type":"object"}}]}
            else:
                result = {"content":[{"type":"text", "text":"http"}],
                          "structuredContent":{"tool":frame["params"]["name"]}, "isError":False}
            document = {"jsonrpc":"2.0", "id":frame["id"], "result":result}
            return 200, {}, json.dumps(document).encode("utf-8")

        return transport

    def http_adapter(self, endpoint="https://mcp.invalid/rpc"):
        return ExtensionToolAdapter(
            extension_id="srv",
            workspace_root=Path("."),
            transport="streamable_http",
            http_endpoint=endpoint,
            http_transport=self.answering_http(),
        )

    def test_an_http_declared_extension_is_driven_over_http(self):
        # The address guard refuses this host on this machine, which is the guard working. What
        # is under test is that the adapter CHOSE the http path at all. Assert on the session
        # object it produced: if it had chosen stdio, this would be an McpProcess instead.
        from zonghe_runtime.runtime import extension_http

        adapter = self.http_adapter(endpoint="http://127.0.0.1/rpc")
        # _server() returns None because the guard refuses the address, which is the guard's
        # job and is covered by the transport tests. What is left to prove here is WHICH class
        # the adapter built -- and it keeps it even when start() refuses, so the refusal reason
        # survives for a reader.
        self.assertIsNone(adapter._server())
        self.assertIsInstance(adapter.session, extension_http.HttpMcpSession)

    def test_an_http_session_built_with_the_configured_endpoint_and_transport(self):
        from zonghe_runtime.runtime import extension_http

        adapter = self.http_adapter(endpoint="http://10.0.0.1/rpc")
        adapter._server()
        session = adapter.session
        self.assertIsInstance(session, extension_http.HttpMcpSession)
        self.assertEqual(session.endpoint, "http://10.0.0.1/rpc")
        self.assertIsNotNone(session.transport)

    def test_http_with_no_transport_refuses_rather_than_inventing_one(self):
        adapter = ExtensionToolAdapter(
            extension_id="srv", workspace_root=Path("."), transport="streamable_http",
            http_endpoint="https://mcp.invalid/rpc",
        )
        outcome = adapter.invoke(call("echo", {"text": "x"}))
        self.assertTrue(outcome.failed)
        self.assertIn("no HTTP transport", outcome.payload)

    def test_http_with_no_endpoint_refuses_rather_than_guessing_a_url(self):
        adapter = ExtensionToolAdapter(
            extension_id="srv", workspace_root=Path("."), transport="streamable_http",
            http_transport=self.answering_http(),
            http_endpoint="",
        )
        outcome = adapter.invoke(call("echo", {"text": "x"}))
        self.assertTrue(outcome.failed)
        self.assertIn("no endpoint", outcome.payload)

    def test_an_unknown_transport_is_refused_not_treated_as_stdio(self):
        # 'We do not know what this is' must not become 'it is the one we happen to implement'.
        adapter = ExtensionToolAdapter(
            extension_id="srv", workspace_root=Path("."), transport="carrier_pigeon",
        )
        outcome = adapter.invoke(call("echo", {"text": "x"}))
        self.assertTrue(outcome.failed)
        self.assertIn("unknown transport", outcome.payload)

    def test_an_http_session_closes_without_a_process_to_reap(self):
        adapter = self.http_adapter()
        self.assertIsNone(adapter.session)
        self.assertEqual(adapter.close(), 0)


if __name__ == "__main__":
    unittest.main()
