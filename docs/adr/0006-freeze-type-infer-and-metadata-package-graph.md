---
Status: accepted
---

# 冻结 `type_infer` 并改用包管理器元数据构建包图

冻结 `crates/braces-syntax` 中约 8,141 行的自研 `type_infer` 引擎并按语言接入进度逐步删除，需要类型信息的静态分析规则交由各生态原生类型化 linter（`clippy`/`dylint`、`typescript-eslint`、`pyright`/`mypy`+`ruff`、`go/analysis`/`golangci-lint`、Error Prone）产出 SARIF 供 `braces` 汇总与棘轮判决。同时，包图优先从包管理器元数据（`cargo metadata`、`go list -json -deps`、pnpm/npm workspace）获取，包内模块边界交给 `dependency-cruiser`/`import-linter`/`ArchUnit`/`go-arch-lint`，死代码检测交由各生态工具并删除自研 `rta.rs`。

## Considered Options

- **继续扩展 `type_infer` 与 4 套自研编译器 Typed-IR 桥接层**：工程量等同维护多套半成品编译器前端，难以覆盖泛型、trait 解析与宏展开。
- **外部类型化 linter + 包管理器元数据（采纳）**：复用编译器原生语义精度，直接修复同层跨包环路漏检与 seam 死代码误判问题，`tree-sitter` import 提取仅作无元数据时的兜底。

## Consequences

- `braces` 新增外部 linter 编排与 SARIF 2.1.0 摄取模块，`type_infer` 禁止新增特性并在 `v2.0.0` 实证达成删除量 `-54.9%`（同时删除 `rta.rs` `-446` LOC）。
- Tier-A（`< 25ms`）继续仅跑单文件 `ast-grep` 规则与包图环路检测，类型化 linter 归入 Tier-B1/B2/C 执行。
