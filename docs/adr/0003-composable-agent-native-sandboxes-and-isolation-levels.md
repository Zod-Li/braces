---
Status: accepted
---

# 组合式 Agent 原生沙箱与 `IsolationLevel` 分级

`braces` 不替代也不包裹 Agent 自带的运行时沙箱，而是将角色策略编译为各 Agent 原生沙箱/权限配置（如 Claude Code `--settings`、Codex `default_permissions`、Gemini CLI `SEATBELT_PROFILE`、Antigravity `--sandbox --settings`），在调用前执行金丝雀配置自检，并按实际达成的隔离能力如实记录 `IsolationLevel`（`I0`–`I3`）写入收据。`braces` 自身的 Seatbelt/`landlock` 沙箱仅约束由 `braces` 亲自启动的进程（`TestBroker`、外部 linter/证明器）。

## Considered Options

- **由 `braces` 包裹 Agent Shell（v1.1 方案）**：将 Agent 的 Shell 命令改写为 `braces sandbox run -- ...`，在 Agent 自带沙箱开启时触发 macOS Seatbelt 嵌套报错（`sandbox_apply: Operation not permitted`），并被迫自研 Linux UserNS/seccomp 容器。
- **组合式原生沙箱 + 如实分级（采纳）**：保持 Agent 自带沙箱开启，`braces` 只负责前置策略编译、金丝雀自检与事后审计；达不到 `blind-tdd` 默认下限 `I2` 的 Agent 拒绝承担盲测角色或改走 `I3`（专用 OS 用户或容器/VM）。

## Consequences

- M1 必须移除 `crates/braces-sandbox/src/hooks/mod.rs` 中对 Agent Shell 命令的 `braces sandbox run` 改写。
- Windows 仅能达到 `I0`/`I1`，在 `blind-tdd` 模式下默认拒绝；子 Agent 的网络访问作为残余风险记入收据，需强保证时升级至 `I3`。
