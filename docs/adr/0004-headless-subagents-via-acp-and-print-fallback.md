---
Status: accepted
---

# 基于 ACP 主通道与 print 模式备用的无头子 Agent 编排

`braces` 通过无头方式拉起子 Agent（`braces agent-exec` 及同语义 MCP 工具 `braces_dispatch_agent`）：主通道采用官方 Rust SDK `agent-client-protocol`（ACP），以 `current_dir(view)` 启动并在会话中确定性应答 `session/request_permission`、全量审计 `session/update` 越界访问与隐藏文件 token shingle 泄漏指纹；对未进入 ACP 注册表的 Agent 提供 print 模式无头命令模板作为备用通道。

## Considered Options

- **仅依赖 IDE 原生子 Agent 面板 / Hook 拦截**：无法统一动态指定 `$TMPDIR` 视图工作目录，且 Hook 在 Shell 逃逸场景下不构成安全边界。
- **ACP 主通道 + print 备用模板（采纳）**：ACP 官方注册表已覆盖主流编码 Agent（含 `antigravity-acp`、`claude-acp`、`codex-acp`、`cursor`、`gemini`、`opencode`、`github-copilot-cli` 等），结构化工具调用事件便于 Fail-Closed 越界审计；print 模板仅关闭交互确认并保持沙箱开启。

## Consequences

- 引入 `tokio` 与 `agent-client-protocol` 依赖（与 `rmcp` 共用 async 运行时）。
- 盲测子会话以无头进程运行，不直接出现在宿主 IDE 的原生子 Agent 面板中，结果通过 MCP 与回写补丁返回给 `Orchestrator`。
- 禁止连接共享本地守护进程（如强制 `--no-server`），且仅在验证 deny 规则依然生效后才允许使用自动批准类参数。
