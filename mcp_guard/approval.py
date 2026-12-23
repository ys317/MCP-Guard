"""HMAC approval authority for human-in-the-loop MCP tool calls."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any, Callable


def args_digest(tool: str, args: dict[str, Any]) -> str:
    raw = json.dumps({"tool": tool, "args": args}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ApprovalAuthority:
    def __init__(self, secret: str | bytes, ttl_seconds: int = 120, clock: Callable[[], float] | None = None):
        b = secret.encode() if isinstance(secret, str) else secret
        if len(b) < 16:
            raise ValueError("secret must be >= 16 bytes")
        self.secret = b
        self.ttl = ttl_seconds
        self.clock = clock or time.time
        self._used: set[str] = set()
        self._exp: dict[str, float] = {}
        self._lock = threading.Lock()

    def _sig(self, body: str) -> str:
        return base64.urlsafe_b64encode(hmac.new(self.secret, body.encode(), hashlib.sha256).digest()).decode().rstrip("=")

    def mint(self, tool: str, args: dict[str, Any], ttl_seconds: int | None = None) -> str:
        payload = {
            "tool": tool, "args_hash": args_digest(tool, args),
            "exp": int(self.clock()) + (self.ttl if ttl_seconds is None else ttl_seconds),
            "nonce": secrets.token_urlsafe(16),
        }
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")
        return f"{body}.{self._sig(body)}"

    def verify(self, token: str, tool: str, args: dict[str, Any]) -> tuple[bool, str]:
        try:
            body, sig = token.split(".", 1)
            if not hmac.compare_digest(sig, self._sig(body)):
                return False, "bad_signature"
            payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode())
        except Exception:
            return False, "malformed_token"
        if payload.get("tool") != tool:
            return False, "tool_mismatch"
        if not hmac.compare_digest(str(payload.get("args_hash", "")), args_digest(tool, args)):
            return False, "args_mismatch"
        now = self.clock()
        if float(payload.get("exp", 0)) <= now:
            return False, "expired"
        nonce = str(payload.get("nonce", ""))
        with self._lock:
            for n, exp in list(self._exp.items()):
                if exp <= now:
                    self._exp.pop(n, None)
                    self._used.discard(n)
            if nonce in self._used:
                return False, "replay_detected"
            self._used.add(nonce)
            self._exp[nonce] = float(payload["exp"])
        return True, "ok"


def main() -> None:
    p = argparse.ArgumentParser(description="Mint an HITL approval token for MCP-Guard")
    p.add_argument("--tool", required=True)
    p.add_argument("--args", required=True, help="JSON object of tool arguments")
    p.add_argument("--secret", default=os.environ.get("MCP_GUARD_APPROVAL_SECRET", ""))
    p.add_argument("--ttl", type=int, default=120)
    ns = p.parse_args()
    print(ApprovalAuthority(ns.secret, ns.ttl).mint(ns.tool, json.loads(ns.args)))


if __name__ == "__main__":
    main()
