---
Status: accepted
---

# 按 `AssuranceLevel` 分层的形式化证明驱动架构

`braces-formal` 对全部形式化验证工具采取“只做驱动、不做自研前端”策略：接入 Verus、Kani、CrossHair/`deal`、Aeneas+Lean 4、Rocq、Apalache、TLC，并按严格定义的 `AssuranceLevel`（`CodeProved` > `CodeBoundedChecked` > `SpecProvedUnbounded` > `SpecModelChecked` > `Unverified` 底线）分层授信。TLA+ 结构提取由手写 `sany_lex.rs` 替换为 `tree-sitter-tlaplus 1.5.0` + SANY（`.tla` 变更必跑 SANY），迹精化删除 `<= 500` 步手写字面量编码器并统一走 CommunityModules `Json.tla` `ndJsonDeserialize`；工具链按 SHA-256 与容器镜像 digest 锁定，CI 重跑作为唯一信任锚。

## Considered Options

- **自研 `SmtDbcDriver` 前端 + 自研远程证明执行器 + DSSE 证明收据**：等价于为多门语言重造验证器与构建集群，超出微内核边界。
- **分层证明驱动 + CI 信任锚（采纳）**：各证明器按其原生语义与独立检查器（如 `lean4checker`、`coqchk`、Kani unwinding assertions）输出证据，严禁玩具模型、未批准 `external_body`/`assume`/`admit` 冒充 `CodeProved`。

## Consequences

- 消除小迹编码器与手写 TLA+ 词法器（`sany_lex.rs`）的双路径 bug，修复坏 spec 返回 `rc=0` 的假绿灯。
- Aeneas 仅覆盖安全 Rust 子集，`CodeProved` 覆盖范围如实标注；缺少证明器或策略未命中时降级为 `Unverified` 或 Fail-Closed 阻断。
