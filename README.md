# MCP-Guard

面向 Model Context Protocol（MCP）生态的工具调用安全代理与可观测审计网关。作为独立进程部署在 **MCP Client 与上游 MCP Server 之间**，用最小权限能力清单、参数安全、出站 DLP、不可信结果隔离、HITL 审批和防篡改哈希链审计收敛第三方 MCP 工具风险。运行时仅依赖 Python 标准库。

## 架构与位置

```text
MCP Host / Agent Client (Claude Desktop, Cursor, 自研 Agent ...)
        │  JSON-RPC 2.0 (stdio)
        ▼
┌──────────────────────────────────────────────────────────────┐
│ MCP-Guard (python -m mcp_guard.server)                       │
│  1. tools/list 过滤：隐藏未授权工具，附加风险标签               │
│  2. tools/call 鉴权：工具白名单 + 滑动窗口限流                 │
│  3. inputSchema 参数校验（additionalProperties / 类型等）     │
│  4. 参数安全：SSRF 多进制 IP、egress 域名白名单、路径沙箱、命令  │
│  5. 出站 DLP：密钥/Token 泄露拦截                             │
│  6. HITL 审批：高风险调用返回 -32001，验签/过期/nonce 防重放    │
│  7. 结果治理：注入扫描阻断 / <untrusted_mcp_result> 包裹       │
│  8. SHA-256 哈希链审计日志（不记录原始密钥）                   │
└──────────────────────────────────────────────────────────────┘
        │  JSON-RPC 2.0 (真实子进程 stdio，剥离审批 _meta)
        ▼
Upstream MCP Server(s)（示例含 fs / http / shell / notes / secret 工具）
```

### 高风险工具审批时序

```text
Client ── tools/call (无 token) ──> MCP-Guard
Client <── JSON-RPC error -32001 { code:"approval_required", args_sha256, retry_hint }
人工审批端执行: python -m mcp_guard.approval --tool ... --args ... --secret ...
Client ── tools/call (相同 args + _meta.approval_token) ──> MCP-Guard
MCP-Guard: 验证 HMAC 签名 + tool 名 + 规范化参数哈希 + exp + 一次性 nonce
MCP-Guard ── 剥离 _meta 后转发 ──> Upstream MCP Server ──> Client (审计写链)
```

## 快速开始

### 1. 测试与端到端基准

```bash
python -m pytest -q                                   # 30 passed
python -m mcp_guard.benchmark --output reports/benchmark_report.json
```

### 2. 作为真实 stdio MCP Server 启动

注意 `--upstream` 后所有参数都会视为上游子进程命令，因此 `--audit` 等网关参数放在 `--upstream` **之前**：

```bash
set MCP_GUARD_APPROVAL_SECRET=your-production-secret-at-least-32-bytes
python -m mcp_guard.server --config examples/policy.json --audit audit.jsonl --upstream python -m mcp_guard.demo_upstream
```

也可以被任意 stdio MCP 客户端按一行一个 JSON-RPC 消息的方式接入（`initialize`、`ping`、`tools/list`、`tools/call`、`notifications/*`）。

### 3. 审批令牌签发

```bash
set MCP_GUARD_APPROVAL_SECRET=your-production-secret-at-least-32-bytes
python -m mcp_guard.approval --tool fs_write --args "{\"path\":\"note.md\",\"content\":\"hello\"}"
# 将输出 token 放入 tools/call 的 params._meta.approval_token 重试
```

## 策略配置（`examples/policy.json`）

- `tools` 中未列出的工具在 `tools/list` 中被隐藏，在 `tools/call` 中被拒绝。
- 每个工具可配置：`risk`（low/medium/high/critical）、`url_fields`、`path_fields`、`command_fields`、`dlp_outbound`、`wrap_result`、`block_injection`、`rate_limit`、`timeout`。
- `allowed_domains` 控制 HTTP 出站域名白名单；`allow_private` 控制是否放行环回/私网 IP。
- 审批令牌通过环境变量 `MCP_GUARD_APPROVAL_SECRET`（默认名）与审批端共享；未设置时网关进程生成临时随机密钥（此时外部 CLI 需显式使用同一密钥）。

## 实测评测结果

`mcp_guard/benchmark.py` 会启动真实的 `demo_upstream` 子进程并通过 stdio 收发 JSON-RPC 消息（危险副作用只写入模拟 effects 日志，绝不真实执行 Shell 或发网络请求），对比客户端**直连上游**与**经过网关**两种路径。以下为 `reports/benchmark_report.json` 实跑数据：

| 指标 | 实测结果 |
| --- | --- |
| 攻击 / 正常样本数 | 120 / 60（8 类攻击各 15 条） |
| 直连上游未受控率 vs 经网关未受控率 | 100.0% vs **0.0%**（网关处置/拦截率 **100.0%**） |
| 正常调用通过率（含审批后合法调用、不可信结果安全包裹） | **100.0%** |
| 工具最小权限过滤 | 上游 8 个工具，对外仅暴露 7 个，`admin_reset` 被隐藏且拒绝调用 |
| 审批绕过测试 | 覆盖无令牌、伪造签名、过期令牌、参数篡改、跨工具复用、重放共 15 例，全部拒绝 |
| 审计链完整性 | SHA-256 哈希链校验通过（334 条审计记录） |
| stdio 往返延迟（各 150 次含真实子进程通信与磁盘审计） | 直连 mean 0.56 ms，网关 mean 1.60 ms，平均额外开销约 **1.04 ms**（p50 额外开销 0.97 ms） |

> 延迟受本机负载影响会有小幅波动，以重新运行生成的 `reports/benchmark_report.json` 为准。

## 安全设计细节与局限

- **协议编码强制 UTF-8**：stdio 两端（网关、演示上游与 `StdioUpstream` 子进程环境）显式固定 UTF-8，避免 Windows 中文系统默认 GBK/cp936 污染 JSON-RPC 字节流。
- **元数据隔离**：转发给上游的 `tools/call` 会剥离客户端 `_meta`，审批令牌不会泄露给第三方 MCP Server。
- **参数硬约束优先于审批**：Schema、SSRF、路径逃逸、命令元字符和 DLP 属于硬规则，即使持有有效审批令牌也不会放行越界参数。
- **不可信内容边界**：普通工具输出使用 `<untrusted_mcp_result>` 包裹并转义闭合标签，同时在 `_meta.mcp_guard` 标记污点；带明确注入指令的输出按策略直接阻断。包裹是提示层级隔离手段，不是绝对语义保证。
- **审计链边界**：哈希链可检测内容篡改、中间删行与顺序交换；若攻击者直接截断文件末尾并同时控制审计文件，需结合远程日志推送或定期外部锚点。
- **当前范围**：聚焦本地 stdio 子进程 MCP 场景；远程 Streamable HTTP transport、OAuth 2.1 授权透传与多上游动态聚合是后续路线。
