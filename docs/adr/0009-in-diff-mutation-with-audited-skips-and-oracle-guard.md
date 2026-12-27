---
Status: accepted
---

# Diff 范围变异门禁、带审计 Skip 注解与 `Oracle Tautology` 拦截

变异测试编排各生态成熟工具的 diff 过滤能力（`cargo-mutants --in-diff`、Stryker `--mutate`、PIT `scmMutationCoverage`、`mutmut`），删除 `diff_scope.rs` 自研包络逻辑；门禁要求 diff 内存活的变异体必须被测试杀死或附带理由与过期时间的 skip 注解，不设全局击杀率门槛（`ignored`/`skipped` 计为存活）。盲测执行统一经由沙箱化的 `TestBroker`，仅返回结构化 `{test_id, outcome}` 并启用 `Oracle Tautology` 关联检查（拦截将报错中的 `got=V` 直接回填为断言常量的提交）。

## Considered Options

- **等价变异四件套（TCE + 差分 SMT + `EquivalenceJudge` + Wilson 下界）**：等价变异判定本身不可判定，系统复杂度极高且引入额外角色攻击面。
- **Diff 范围 + 审计 Skip + `TestBroker`（采纳）**：参考 Google 规模化变异实践，将人工裁决收敛到带过期时间的显式 skip 注解，并阻断盲测预言机退化。

## Consequences

- 删除 `EquivalenceJudge` 角色与自研包络逻辑，`braces-mutate` 聚焦编排与门禁判决。
- `BlindTester` 无法通过自由文本 panic/stdout 窥探生产实现细节，降低信息泄漏与 `Oracle Tautology` 风险。
