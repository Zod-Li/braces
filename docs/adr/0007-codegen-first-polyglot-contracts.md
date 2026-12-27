---
Status: accepted
---

# 跨语言契约转向单一 Schema + Codegen 优先

跨语言数据与接口契约以“单一 schema 源 + 代码生成”（`sqlc`、`sea-orm-cli`、`prisma`、`protobuf`、`OpenAPI`）为主路径：`braces contracts check` 通过重新生成并与已提交代码比对漂移来保证一致性，演进破坏性检查交由 `buf breaking`、`oasdiff`、`atlas migrate lint`。现有 `contracts/` 与 `sql_check*` 格代数检查器冻结为存量 brownfield 仓库兜底，不再扩展 bijection/dataflow 格代数（仅修复已证实的星形锚点非传递性 bug）。

## Considered Options

- **持续扩展跨语言数值/数据流格代数**：在无共享类型系统的多语言源码间静态推导等价性易产生误报漏报且维护成本高。
- **单一 Schema + Codegen 优先（采纳）**：让“正确的事成为容易的事”，通过确定性代码生成从源头消除跨语言类型漂移。

## Consequences

- 契约检查器代码规模停止膨胀，新项目通过声明 codegen 命令与演进检查工具获得确定性门禁。
- 尚未迁移至 codegen 的存量仓库仍可沿用现有检查器，并在修复两两比较逻辑后消除非传递性漏检。
