"""ADR-0060 I1 increment 1 -- the stdio MCP transport client.

Real subprocess, real stdio JSON-RPC. The fixture server
(tests/fixtures_mcp_server.py) implements the 2024-11-05 stdio subset:
initialize handshake with the pinned protocol version,
notifications/initialized, tools/list, tools/call, and a slow tool that
sleeps past any deadline.

What this suite pins:
  - the handshake is verified BOTH ways (client sends its version; a server
    answering a different protocol version is refused, not negotiated);
  - tools/list returns the manifest-shaped list; tools/call returns content
    plus the isError flag the caller must honor (tool-result-class material,
    never authority -- the governance half stays in extensions.py);
  - a deadline is real: a slow tool raises McpClientError with the timeout
    named, and the client stays usable afterwards (drain, not deadlock);
  - shutdown kills the child: the process never outlives the client.

Governance is deliberately NOT here: no authorize, no trust decision, no
capability mapping. Registering what list_tools returns into the boundary
is increment 2, via extensions.ExtensionRuntime (manifest hash anchoring).
"""

from __future__ import annotations

import queue
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from veritas.mcp_client import McpClientError, McpStdioClient


SERVER = Path(__file__).resolve().parent / "fixtures_mcp_server.py"


def _argv() -> list:
    return [sys.executable, "-I", str(SERVER)]


class HandshakeTests(unittest.TestCase):
    def test_initialize_completes_and_tools_list_returns_the_manifest(self):
        with McpStdioClient(_argv()) as client:
            tools = client.list_tools(timeout_s=10)
            self.assertEqual([tool["name"] for tool in tools], ["echo", "slow"])
            self.assertTrue(all("inputSchema" in tool for tool in tools))

    def test_a_server_speaking_another_protocol_version_is_refused(self):
        # negative control: the client must not silently negotiate downward
        inner = [
            "import json,sys",
            "for line in sys.stdin:",
            "    m = json.loads(line)",
            "    if m.get('method') == 'initialize':",
            "        r = {'jsonrpc': '2.0', 'id': m['id'], 'result': {'protocolVersion': '1999-01-01'}}",
            "        print(json.dumps(r), flush=True)",
        ]
        process = subprocess.Popen(
            [sys.executable, "-c", "\n".join(inner)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8",
        )
        client = McpStdioClient.__new__(McpStdioClient)
        client._argv = _argv()
        client._next_id = 1
        client._closed = False
        client._process = process
        client._queue = queue.Queue()
        client._reader = threading.Thread(target=client._drain, daemon=True)
        client._reader.start()
        with self.assertRaises(McpClientError) as caught:
            client.initialize(timeout_s=10)
        self.assertIn("1999-01-01", str(caught.exception))
        client.close()


class ToolCallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = McpStdioClient(_argv())
        self.addCleanup(self.client.close)

    def test_call_tool_returns_content_and_the_error_flag(self):
        result = self.client.call_tool("echo", {"text": "hello"}, timeout_s=10)
        self.assertFalse(result["is_error"])
        self.assertEqual(result["content"][0]["text"], '{"text": "hello"}')

    def test_a_deadline_is_real_and_names_the_timeout(self):
        with self.assertRaises(McpClientError) as caught:
            self.client.call_tool("slow", {}, timeout_s=1)
        self.assertIn("1s", str(caught.exception))
        # the client survives the missed deadline: the next short call still
        # gets a clean error instead of hanging forever
        with self.assertRaises(McpClientError):
            self.client.call_tool("slow", {}, timeout_s=1)


class ShutdownTests(unittest.TestCase):
    def test_close_kills_the_child_process(self):
        client = McpStdioClient(_argv())
        process = client._process
        client.close()
        self.assertIsNotNone(process.poll())
        # double close is a no-op, not an error
        client.close()

    def test_a_server_that_never_spawns_fails_loudly(self):
        with self.assertRaises(McpClientError):
            McpStdioClient([sys.executable, "-I", "definitely-not-a-real-script-xyz.py"], startup_timeout_s=2)


if __name__ == "__main__":
    unittest.main()
