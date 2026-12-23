"""Append-only SHA-256 hash-chain audit log for MCP gateway decisions."""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    raw = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev = GENESIS
        if self.path.exists() and self.path.stat().st_size:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines:
                self._prev = json.loads(lines[-1])["entry_hash"]

    def record(self, **fields: Any) -> dict[str, Any]:
        with self._lock:
            e = {"ts": round(time.time(), 6), "prev_hash": self._prev, **fields}
            e["entry_hash"] = _hash(e)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
            self._prev = e["entry_hash"]
            return e


def verify_audit(path: str | Path) -> tuple[bool, int | None, int]:
    p = Path(path)
    if not p.exists():
        return True, None, 0
    prev = GENESIS
    count = 0
    for line_no, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            if e.get("prev_hash") != prev or e.get("entry_hash") != _hash(e):
                return False, line_no, count
            prev = e["entry_hash"]
            count += 1
        except Exception:
            return False, line_no, count
    return True, None, count


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("path")
    ns = p.parse_args()
    if ns.cmd == "verify":
        ok, bad, count = verify_audit(ns.path)
        print(f"ok={ok} entries={count} bad_line={bad}")
        raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
