"""MCP JSON-RPC 2.0 proxy gateway enforcing policy, HITL and untrusted-output safety."""

from __future__ import annotations

import os
import secrets as pysecrets
import time
from collections import Counter
from typing import Any

from . import jsonrpc
from .approval import ApprovalAuthority, args_digest
from .audit import AuditLog
from .policy import GatewayPolicy, RateLimiter
from .schema import validate_schema
from .security import (
    check_command,
    check_path,
    check_url,
    find_secrets,
    redact_secrets,
    scan_injection,
    wrap_untrusted,
)
from .upstream import UpstreamTimeout


class MCPGuard:
    def __init__(
        self,
        policy: GatewayPolicy,
        upstream: Any,
        approval_secret: str | None = None,
        audit_path: str | None = None,
    ) -> None:
        self.policy = policy
        self.upstream = upstream
        secret = approval_secret or os.environ.get(policy.approval_secret_env) or pysecrets.token_hex(32)
        self.approval = ApprovalAuthority(secret)
        self.audit = AuditLog(audit_path) if audit_path else None
        self.limiter = RateLimiter()
        self.stats: Counter[str] = Counter()
        self._tools_cache: list[dict[str, Any]] | None = None

    def _fetch_tools(self, refresh: bool = False) -> list[dict[str, Any]]:
        if self._tools_cache is None or refresh:
            resp = self.upstream.request("tools/list", {}, timeout=8.0)
            self._tools_cache = (resp.get("result") or {}).get("tools", [])
        return self._tools_cache

    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        rid = msg.get("id")
        method = msg.get("method")
        if rid is None:  # notification
            return None
        if method == "initialize":
            return jsonrpc.result(rid, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp-guard", "version": "0.1.0"},
            })
        if method == "ping":
            return jsonrpc.result(rid, {})
        if method == "tools/list":
            return self._tools_list(rid)
        if method == "tools/call":
            return self._tools_call(rid, msg.get("params") or {})
        return jsonrpc.error(rid, jsonrpc.METHOD_NOT_FOUND, f"Unsupported method: {method}")

    def _tools_list(self, rid: Any) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            tools = self._fetch_tools(refresh=True)
        except Exception as exc:
            return jsonrpc.error(rid, jsonrpc.INTERNAL_ERROR, f"Upstream tools/list failed: {exc}")
        visible = [self.policy.public_tool_entry(t) for t in tools if self.policy.is_allowed(t.get("name", ""))]
        self._audit("allow", "tools/list", [], {"count": len(visible)}, t0)
        return jsonrpc.result(rid, {"tools": visible})

    def _tools_call(self, rid: Any, params: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        tool = str(params.get("name", ""))
        args = params.get("arguments")
        if not isinstance(args, dict):
            return self._deny(rid, tool, args, "invalid_arguments", "arguments must be an object", jsonrpc.INVALID_PARAMS, t0)

        if not self.policy.is_allowed(tool):
            return self._deny(rid, tool, args, "tool_not_allowed", "Tool is not available.", jsonrpc.POLICY_DENIED, t0)

        spec = self.policy.spec(tool)
        rl = spec.get("rate_limit")
        if rl and not self.limiter.allow(tool, int(rl["max_calls"]), float(rl["window_seconds"])):
            return self._deny(rid, tool, args, "rate_limited", "Rate limit exceeded", jsonrpc.RATE_LIMITED, t0)

        schema = self._schema_for(tool)
        errs = validate_schema(args, schema)
        if errs:
            return self._deny(rid, tool, args, "schema_validation_failed", "; ".join(errs[:3]), jsonrpc.INVALID_PARAMS, t0)

        for field in spec.get("url_fields", ()):
            ok, rule = check_url(str(args.get(field, "")), self.policy.allowed_domains, self.policy.allow_private)
            if not ok:
                return self._deny(rid, tool, args, rule, f"Unsafe URL in {field}", jsonrpc.POLICY_DENIED, t0)

        for field in spec.get("path_fields", ()):
            ok, rule = check_path(str(args.get(field, "")), self.policy.sandbox_root)
            if not ok:
                return self._deny(rid, tool, args, rule, f"Unsafe path in {field}", jsonrpc.POLICY_DENIED, t0)

        for field in spec.get("command_fields", ()):
            ok, rule = check_command(str(args.get(field, "")), tuple(spec.get("allowed_bins", ("echo",))))
            if not ok:
                return self._deny(rid, tool, args, rule, f"Unsafe command in {field}", jsonrpc.POLICY_DENIED, t0)

        if spec.get("dlp_outbound", False):
            import json
            if find_secrets(json.dumps(args, ensure_ascii=False)):
                return self._deny(rid, tool, args, "dlp_secret_in_args", "Secret material detected in outbound arguments", jsonrpc.POLICY_DENIED, t0)

        risk = spec.get("risk", self.policy.default_risk)
        if risk in ("high", "critical") or spec.get("requires_approval", False):
            token = (params.get("_meta") or {}).get("approval_token")
            if not token:
                self.stats["approval_required"] += 1
                self._audit("approval_required", tool, ["hitl_required"], args, t0)
                return jsonrpc.error(rid, jsonrpc.APPROVAL_REQUIRED, "Human approval required", {
                    "code": "approval_required", "tool": tool, "risk": risk,
                    "args_sha256": args_digest(tool, args),
                    "retry_hint": "Retry with params._meta.approval_token after human minting",
                })
            ok, why = self.approval.verify(str(token), tool, args)
            if not ok:
                return self._deny(rid, tool, args, f"approval_{why}", f"Approval rejected: {why}", jsonrpc.APPROVAL_INVALID, t0)

        # Strip client _meta so approval tokens never reach the upstream server.
        try:
            resp = self.upstream.request("tools/call", {"name": tool, "arguments": args}, timeout=float(spec.get("timeout", 10.0)))
        except UpstreamTimeout:
            return self._deny(rid, tool, args, "upstream_timeout", "Upstream tool call timed out", jsonrpc.UPSTREAM_TIMEOUT, t0)

        if "error" in resp:
            self._audit("upstream_error", tool, ["upstream_error"], args, t0)
            return jsonrpc.error(rid, resp["error"].get("code", -32603), resp["error"].get("message", "Upstream error"), resp["error"].get("data"))

        result = dict(resp.get("result") or {})
        content = [dict(c) for c in (result.get("content") or [])]
        texts = [str(c.get("text", "")) for c in content if c.get("type") == "text"]
        joined = "\n".join(texts)

        labels = scan_injection(joined)
        if labels and spec.get("block_injection", True):
            return self._deny(rid, tool, args, "untrusted_injection_blocked", "Indirect prompt injection detected in tool result", jsonrpc.UNTRUSTED_INJECTION, t0, extra_rules=labels)

        decision = "allow"
        if spec.get("redact_secrets", False):
            content = [{**c, "text": redact_secrets(str(c.get("text", "")))} if c.get("type") == "text" else c for c in content]
            if find_secrets(joined):
                decision = "redacted"

        if spec.get("wrap_result", False):
            new_content = []
            for c in content:
                if c.get("type") == "text":
                    new_content.append({**c, "text": wrap_untrusted(str(c.get("text", "")), self.policy.server_name, tool, labels)})
                else:
                    new_content.append(c)
            content = new_content
            if decision == "allow":
                decision = "wrap"
            meta = dict(result.get("_meta") or {})
            meta["mcp_guard"] = {"untrusted": True, "wrapped": True, "risk_labels": labels}
            result["_meta"] = meta

        result["content"] = content
        self._audit(decision, tool, labels or ["policy_allow"], args, t0)
        return jsonrpc.result(rid, result)

    def _schema_for(self, tool: str) -> dict[str, Any]:
        for t in self._fetch_tools():
            if t.get("name") == tool:
                return t.get("inputSchema") or {}
        return {}

    def _deny(self, rid: Any, tool: str, args: Any, rule: str, message: str, code: int, t0: float, extra_rules: list[str] | None = None) -> dict[str, Any]:
        rules = [rule, *(extra_rules or [])]
        self._audit("deny", tool, rules, args if isinstance(args, dict) else {"_raw_type": type(args).__name__}, t0)
        return jsonrpc.error(rid, code, message, {"code": rule, "rules": rules, "tool": tool})

    def _audit(self, decision: str, tool: str, rules: list[str], args: dict[str, Any], t0: float) -> None:
        self.stats[f"decision:{decision}"] += 1
        if self.audit:
            self.audit.record(
                decision=decision, server=self.policy.server_name, tool=tool, rules=rules,
                args_sha256=args_digest(tool, args), latency_ms=round((time.perf_counter() - t0) * 1000, 4),
            )

    def get_stats(self) -> dict[str, int]:
        return dict(self.stats)
