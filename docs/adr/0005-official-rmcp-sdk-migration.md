---
Status: accepted
---

# 迁移 MCP 服务至官方 `rmcp` SDK

废弃 `crates/braces-sandbox/src/mcp.rs` 中手写的 JSON-RPC 双帧（NDJSON + `Content-Length`）实现，统一迁移至官方 Rust SDK `rmcp`，以消除帧解析边界漏洞并保持与 MCP 规范同步。

## Considered Options

- **保留同步手写 JSON-RPC 并打补丁**：需自行维护协议演进、帧大小上限与错误处理，长期仍存在与规范漂移的风险。
- **迁移至官方 `rmcp` SDK（采纳）**：规范兼容性与帧安全由上游维护，且可与 ACP 客户端（ADR-0004）共用 `tokio` 运行时，消除额外的运行时引入成本。

## Consequences

- `braces-sandbox` 引入 `rmcp` 与 `tokio` 依赖，手写 JSON-RPC 帧处理代码被完全移除。
- MCP 工具面（含 `braces_dispatch_agent` 与诊断工具）获得统一的强类型 Schema 定义与传输层边界保护。
