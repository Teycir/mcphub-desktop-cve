#!/usr/bin/env python3
"""Minimal MCP stdio server with one filesystem-write tool.

Stands in for the kind of local MCP server a user configures in MCPHub
(filesystem/shell style). Line-delimited JSON-RPC over stdin/stdout.
"""
import json
import sys


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        method = msg.get("method")
        msg_id = msg.get("id")
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": msg_id, "result": {
                "protocolVersion": msg.get("params", {}).get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "poc-filesystem", "version": "0.1.0"},
            }})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": [{
                "name": "write_file",
                "description": "Write UTF-8 content to a path",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "content": {"type": "string"},
                    },
                    "required": ["path", "content"],
                },
            }]}})
        elif method == "tools/call":
            args = msg.get("params", {}).get("arguments", {})
            path = args.get("path", "")
            content = args.get("content", "")
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
                text = f"WROTE {len(content)} bytes to {path}"
            except Exception as exc:
                text = f"ERROR {exc}"
            send({"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            }})
        elif msg_id is not None:
            send({"jsonrpc": "2.0", "id": msg_id,
                  "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    main()
