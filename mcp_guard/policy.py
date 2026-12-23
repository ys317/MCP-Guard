"""Policy configuration loading and sliding-window rate limiter."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable


class RateLimiter:
    def __init__(self, clock: Callable[[], float] | None = None):
        self.clock = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: float) -> bool:
        now = self.clock()
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= now - window_seconds:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


class GatewayPolicy:
    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.server_name = config.get("server_name", "upstream")
        self.sandbox_root = config["sandbox_root"]
        self.allowed_domains = tuple(config.get("allowed_domains", ()))
        self.allow_private = bool(config.get("allow_private", False))
        self.tools: dict[str, dict[str, Any]] = config.get("tools", {})
        self.default_risk = config.get("default_risk", "medium")
        self.approval_secret_env = config.get("approval_secret_env", "MCP_GUARD_APPROVAL_SECRET")

    @classmethod
    def from_file(cls, path: str | Path) -> "GatewayPolicy":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def is_allowed(self, tool: str) -> bool:
        return tool in self.tools and bool(self.tools[tool].get("allow", True))

    def spec(self, tool: str) -> dict[str, Any]:
        return self.tools[tool]

    def public_tool_entry(self, upstream_tool: dict[str, Any]) -> dict[str, Any]:
        t = dict(upstream_tool)
        name = t.get("name", "")
        risk = self.tools.get(name, {}).get("risk", self.default_risk)
        t["description"] = f"[mcp-guard risk={risk}] " + (t.get("description") or "")
        meta = dict(t.get("_meta") or {})
        meta["mcp_guard"] = {"risk": risk, "approval": risk in ("high", "critical")}
        t["_meta"] = meta
        return t
