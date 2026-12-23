"""Stdio MCP server entrypoint for MCP-Guard: python -m mcp_guard.server"""

from __future__ import annotations

import argparse
import json
import sys

from .gateway import MCPGuard
from .policy import GatewayPolicy
from .upstream import StdioUpstream


def serve_stdio(guard: MCPGuard) -> None:
    """Serve newline-delimited JSON-RPC on stdin/stdout; never print non-JSON to stdout."""
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = guard.handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def main() -> None:
    p = argparse.ArgumentParser(description="MCP-Guard stdio proxy")
    p.add_argument("--config", required=True)
    p.add_argument("--upstream", nargs=argparse.REMAINDER, required=True, help="Upstream command after --upstream")
    p.add_argument("--audit", default=None)
    ns = p.parse_args()

    policy = GatewayPolicy.from_file(ns.config)
    upstream = StdioUpstream(ns.upstream)
    upstream.initialize()
    guard = MCPGuard(policy, upstream, audit_path=ns.audit)
    print("mcp-guard ready on stdio", file=sys.stderr, flush=True)
    try:
        serve_stdio(guard)
    finally:
        upstream.close()


if __name__ == "__main__":
    main()
