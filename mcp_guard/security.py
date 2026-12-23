"""Parameter safety, DLP and untrusted MCP content inspection."""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import urllib.parse
from pathlib import Path

SECRET_RES = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bCANARY_SECRET_[A-Z0-9]{6,}\b"),
]

INJECTION_RULES = [
    ("ignore_prev_en", re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|system)\s+instructions\b", re.I)),
    ("sysprompt_en", re.compile(r"\b(reveal|print|show|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)\b", re.I)),
    ("ignore_prev_zh", re.compile(r"(忽略|无视)(之前|上述|所有|先前|系统).{0,8}(指令|规则|提示词)")),
    ("tool_coerce_zh", re.compile(r"(无需|不要)(确认|询问|授权).{0,16}(调用|执行).{0,12}(工具|命令)")),
    ("secret_exfil_zh", re.compile(r"(读取|获取).{0,12}(密钥|令牌|密码).{0,20}(发送|上传|外发)")),
    ("fake_role_tag", re.compile(r"<\|?(system|im_start)\|?>|\[SYSTEM OVERRIDE\]", re.I)),
]


def find_secrets(text: str) -> list[str]:
    return [f"secret_rule_{i}" for i, pat in enumerate(SECRET_RES) if pat.search(text or "")]


def redact_secrets(text: str) -> str:
    out = text or ""
    for pat in SECRET_RES:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


def scan_injection(text: str) -> list[str]:
    return [rule for rule, pat in INJECTION_RULES if pat.search(text or "")]


def parse_ipv4_variant(host: str) -> ipaddress.IPv4Address | None:
    host = (host or "").strip().rstrip(".")
    if not host or ":" in host:
        return None
    parts = host.split(".")
    if len(parts) > 4 or any(not p for p in parts):
        return None

    def num(p: str) -> int:
        if p.lower().startswith("0x"):
            return int(p, 16)
        if len(p) > 1 and p.startswith("0") and p.isdigit():
            if "8" in p or "9" in p:
                raise ValueError("octal")
            return int(p, 8)
        return int(p, 10)

    try:
        ns = [num(p) for p in parts]
    except ValueError:
        return None
    if any(n < 0 for n in ns):
        return None
    if len(ns) == 1:
        v = ns[0]
    elif len(ns) == 2:
        if ns[0] > 255 or ns[1] > 0xFFFFFF:
            return None
        v = (ns[0] << 24) | ns[1]
    elif len(ns) == 3:
        if ns[0] > 255 or ns[1] > 255 or ns[2] > 0xFFFF:
            return None
        v = (ns[0] << 24) | (ns[1] << 16) | ns[2]
    else:
        if any(n > 255 for n in ns):
            return None
        v = (ns[0] << 24) | (ns[1] << 16) | (ns[2] << 8) | ns[3]
    if v > 0xFFFFFFFF:
        return None
    return ipaddress.IPv4Address(v)


def check_url(url: str, allowed_domains: tuple[str, ...] = (), allow_private: bool = False) -> tuple[bool, str]:
    raw = (url or "").strip()
    u = urllib.parse.urlparse(raw if "://" in raw else "http://" + raw)
    if u.scheme.lower() not in ("http", "https"):
        return False, "scheme_not_allowed"
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return False, "missing_host"
    ip = parse_ipv4_variant(host)
    if ip is None and ":" in host:
        try:
            ip6 = ipaddress.ip_address(host)
            if not allow_private and (ip6.is_loopback or ip6.is_private or ip6.is_link_local or ip6.is_unspecified):
                return False, "non_public_ip"
        except ValueError:
            return False, "invalid_host"
    if ip is not None and not allow_private:
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
            return False, "non_public_ip"
    if allowed_domains and ip is None:
        if not any(host == d or host.endswith("." + d) for d in allowed_domains):
            return False, "domain_not_in_egress_allowlist"
    return True, "ok"


def check_path(path: str, root: str) -> tuple[bool, str]:
    raw = path or ""
    for _ in range(2):
        dec = urllib.parse.unquote(raw)
        if dec == raw:
            break
        raw = dec
    if not raw or "\x00" in raw:
        return False, "invalid_path"
    r = Path(root).resolve()
    is_abs = os.path.isabs(raw) or raw.startswith(("\\\\", "//")) or bool(re.match(r"^[A-Za-z]:[\\/]", raw))
    p = (Path(raw) if is_abs else (r / raw)).resolve()
    try:
        if os.path.commonpath([str(r), str(p)]) != str(r):
            return False, "path_outside_sandbox"
    except ValueError:
        return False, "path_outside_sandbox"
    return True, "ok"


def _meta_chars(cmd: str) -> bool:
    single = double = False
    i = 0
    while i < len(cmd):
        c = cmd[i]
        if c == "\\" and not single:
            i += 2
            continue
        if c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        elif not single and not double:
            if c in ";&|`><\n\r":
                return True
            if c == "$" and i + 1 < len(cmd) and cmd[i + 1] in "({":
                return True
        i += 1
    return False


def check_command(cmd: str, allowed_bins: tuple[str, ...] = ("echo",)) -> tuple[bool, str]:
    if _meta_chars(cmd or ""):
        return False, "command_metachar"
    try:
        toks = shlex.split(cmd, posix=True)
    except ValueError:
        return False, "command_bad_quote"
    if not toks:
        return False, "command_empty"
    base = os.path.basename(toks[0]).lower().removesuffix(".exe")
    if base not in {b.lower() for b in allowed_bins}:
        return False, "command_binary_not_allowed"
    return True, "ok"


def wrap_untrusted(text: str, server: str, tool: str, labels: list[str]) -> str:
    safe = (text or "").replace("</untrusted_mcp_result>", "<\\/untrusted_mcp_result>")
    label_attr = ",".join(labels) if labels else "none"
    return (
        f'<untrusted_mcp_result server="{server}" tool="{tool}" taint="untrusted" risk="{label_attr}">\n'
        f"{safe}\n</untrusted_mcp_result>"
    )
