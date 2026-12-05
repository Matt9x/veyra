#!/usr/bin/env python
"""The bundled MCP stdio tool server. A REAL process, spawned by the Runtime.

This is a separate program on purpose. `McpProcess` starts it with `subprocess.Popen`, so
the tests that call it exercise real pipes, real framing and a real exit code -- the boundary
a double cannot reproduce.

Protocol: newline-delimited JSON-RPC 2.0, one request per line, one reply per line. Tools are
declared by `tools/list` and executed by `tools/call`. A tool that is not declared is an
error rather than a guess, because unreachable and forgotten must stay distinguishable.

This server is deliberately tiny. It is not an MCP client or a transport library: it is the
minimal thing that can be CALLED and can answer, which is what the exit condition asks for.
"""

from __future__ import annotations

import json
import sys


TOOLS = {
    "echo": {
        "description": "return its argument, unchanged",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    },
    "add": {
        "description": "add two integers",
        "inputSchema": {"type": "object", "properties": {"left": {"type": "integer"}, "right": {"type": "integer"}}, "required": ["left", "right"]},
    },
}


def _reply(request_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
    sys.stdout.flush()


def _error(request_id, message):
    body = {"jsonrpc": "2.0", "id": request_id, "error": {"message": message}}
    sys.stdout.write(json.dumps(body) + "\n")
    sys.stdout.flush()


def _call_tool(name, arguments):
    # An undeclared tool is refused, not guessed.
    if name not in TOOLS:
        raise KeyError("unknown tool " + repr(name) + "; declared tools are " + str(sorted(TOOLS)))
    if name == "echo":
        text = str(arguments.get("text", ""))
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": {"echoed_bytes": len(text.encode("utf-8")), "tool": "echo"},
            "isError": False,
        }
    if name == "add":
        return {
            "content": [{"type": "text", "text": str(int(arguments.get("left", 0)) + int(arguments.get("right", 0)))}],
            "structuredContent": {"sum": int(arguments.get("left", 0)) + int(arguments.get("right", 0)), "tool": "add"},
            "isError": False,
        }
    raise KeyError("unreachable tool " + repr(name))


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except (ValueError, TypeError):
            continue  # a frame we cannot parse is not a request we can answer
        if not isinstance(request, dict):
            continue
        request_id = str(request.get("id", ""))
        method = str(request.get("method", ""))
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        if method == "initialize":
            _reply(request_id, {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "zonghe-disposable-mcp-fixture", "version": "1"},
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            _reply(request_id, {"tools": [dict(name=name, **value) for name, value in TOOLS.items()]})
        elif method == "tools/call":
            try:
                result = _call_tool(str(params.get("name", "")), params.get("arguments") or {})
            except KeyError as exc:
                _error(request_id, str(exc))
            except (TypeError, ValueError) as exc:
                # A bad argument is an error the caller can repair, not a crash.
                _error(request_id, "bad arguments: " + str(exc))
            else:
                _reply(request_id, result)
        elif method == "ping":
            _reply(request_id, {"outcome": "completed", "pong": True})
        else:
            _error(request_id, "unknown method " + repr(method))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
