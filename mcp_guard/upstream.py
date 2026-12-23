"""Upstream MCP transports: stdio subprocess and in-process callable."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from typing import Any, Callable

from . import jsonrpc


class UpstreamTimeout(TimeoutError):
    pass


class StdioUpstream:
    """Thread-safe newline-delimited JSON-RPC client over a child stdio MCP server."""

    def __init__(self, command: list[str], env: dict[str, str] | None = None, cwd: str | None = None):
        self.command = command
        # JSON-RPC stdio transport is UTF-8 regardless of Windows console code page.
        child_env = {"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", **os.environ}
        if env:
            child_env.update(env)
        child_env["PYTHONIOENCODING"] = "utf-8"
        child_env["PYTHONUTF8"] = "1"
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=cwd,
            env=child_env,
        )
        self._responses: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._write_lock = threading.Lock()
        self._req_lock = threading.Lock()
        self._next_id = 0
        self.stderr_lines: list[str] = []
        self._closed = False

        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self._err_reader = threading.Thread(target=self._err_loop, daemon=True)
        self._err_reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                if "id" in msg:
                    self._responses.put(msg)
            except json.JSONDecodeError:
                continue
        self._responses.put(None)

    def _err_loop(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip())

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self._write_lock:
            self.proc.stdin.write(json.dumps(jsonrpc.notification(method, params), ensure_ascii=False) + "\n")  # type: ignore[union-attr]
            self.proc.stdin.flush()  # type: ignore[union-attr]

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 5.0) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("upstream closed")
        with self._req_lock:
            self._next_id += 1
            rid = self._next_id
            payload = json.dumps(jsonrpc.request(method, params, rid), ensure_ascii=False) + "\n"
            with self._write_lock:
                assert self.proc.stdin is not None
                self.proc.stdin.write(payload)
                self.proc.stdin.flush()
            while True:
                try:
                    msg = self._responses.get(timeout=timeout)
                except queue.Empty as exc:
                    raise UpstreamTimeout(f"upstream timeout on {method}") from exc
                if msg is None:
                    raise RuntimeError(f"upstream exited early: {'; '.join(self.stderr_lines[-5:])}")
                if msg.get("id") == rid:
                    return msg

    def initialize(self, timeout: float = 8.0) -> dict[str, Any]:
        resp = self.request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-guard", "version": "0.1.0"},
        }, timeout=timeout)
        self.notify("notifications/initialized")
        return resp

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)


class InProcessUpstream:
    """Direct function transport for unit tests."""

    def __init__(self, handler: Callable[[str, dict[str, Any]], dict[str, Any]]):
        self._handler = handler
        self._next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 5.0) -> dict[str, Any]:
        self._next_id += 1
        try:
            res = self._handler(method, params or {})
            return jsonrpc.result(self._next_id, res)
        except Exception as exc:
            return jsonrpc.error(self._next_id, -32603, str(exc))
