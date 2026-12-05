"""A tiny stdio MCP server used ONLY by the ADR-0060 tests.

Implements the 2024-11-05 stdio subset the client speaks: initialize,
notifications/initialized, tools/list, tools/call. One tool that echoes its
arguments back and one that sleeps past any deadline, so the tests can pin
the happy path AND the timeout path against a real subprocess."""

from __future__ import annotations

import json
import sys
import time


def send(payload) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main() -> None:
    protocol = "2024-11-05"
    initialized = False
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = message.get("method")
        request_id = message.get("id")
        if method == "initialize":
            send({
                "jsonrpc": "2.0", "id": request_id,
                "result": {
                    "protocolVersion": protocol,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture", "version": "0.1"},
                },
            })
        elif method == "notifications/initialized":
            initialized = True
        elif method == "tools/list":
            if not initialized:
                send({"jsonrpc": "2.0", "id": request_id,
                      "error": {"code": -32002, "message": "not initialized"}})
                continue
            send({
                "jsonrpc": "2.0", "id": request_id,
                "result": {"tools": [
                    {"name": "echo", "description": "echo the arguments",
                     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
                    {"name": "slow", "description": "sleeps 10 s",
                     "inputSchema": {"type": "object", "properties": {}}},
                ]},
            })
        elif method == "tools/call":
            params = message.get("params") or {}
            if params.get("name") == "slow":
                time.sleep(10)
                send({"jsonrpc": "2.0", "id": request_id,
                      "result": {"content": [{"type": "text", "text": "finally"}], "isError": False}})
                continue
            text = json.dumps(params.get("arguments") or {}, sort_keys=True)
            send({"jsonrpc": "2.0", "id": request_id,
                  "result": {"content": [{"type": "text", "text": text}], "isError": False}})
        elif request_id is not None:
            send({"jsonrpc": "2.0", "id": request_id,
                  "error": {"code": -32601, "message": f"unknown method {method!r}"}})


if __name__ == "__main__":
    main()
