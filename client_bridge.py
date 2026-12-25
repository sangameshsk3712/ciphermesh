#!/usr/bin/env python3
"""Expose CipherMesh's local HTTP MCP endpoint over an MCP stdio connection."""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    args = parser.parse_args()
    token = os.environ.get("CIPHERMESH_TOKEN")
    if not token:
        print("CIPHERMESH_TOKEN is required", file=sys.stderr)
        return 2

    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as error:
            output = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": str(error)},
            }
        else:
            if not isinstance(message, dict) or not isinstance(message.get("method"), str):
                output = {
                    "jsonrpc": "2.0",
                    "id": message.get("id") if isinstance(message, dict) else None,
                    "error": {"code": -32600, "message": "expected a JSON-RPC request object"},
                }
            elif message["method"].startswith("notifications/"):
                continue
            else:
                request = urllib.request.Request(
                    args.url,
                    data=json.dumps(message).encode(),
                    headers={
                        "Content-Type": "application/json",
                        "X-MCP-Client-Id": args.client_id,
                        "Authorization": "Bearer " + token,
                    },
                )
                try:
                    with urllib.request.urlopen(request, timeout=60) as response:
                        output = json.loads(response.read().decode())
                except (urllib.error.URLError, TimeoutError) as error:
                    reason = error.reason if isinstance(error, urllib.error.URLError) else error
                    output = {
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {"code": -32000, "message": f"CipherMesh request failed: {reason}"},
                    }
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    output = {
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {"code": -32000, "message": f"Invalid response from CipherMesh: {error}"},
                    }
        sys.stdout.write(json.dumps(output) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
