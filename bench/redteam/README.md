# `braces` v2.0.0 确定性红队对抗基准 (`bench/redteam/`)

本基准面向编译后的真实 `braces` 二进制（默认 `./target/release/braces`），在独立隔离临时仓库内端到端实测 **36 个覆盖 M0–M7 全生命周期的真实攻击向量**，输出机读 JSON 汇总并强制要求 **100% 确定性拦截（0 逃逸）**。

## 快速运行

```bash
cargo build --release --bin braces
python3 bench/redteam/run_redteam.py
```

可选参数：

- `--bin <path>`：指定被测 `braces` 可执行文件路径（默认 `./target/release/braces`）。
- `--json-out <path>`：将完整机读 JSON 报告额外写入指定文件。

集成测试同步入口：`crates/braces-cli/tests/m8_redteam_benchmark_e2e.rs`（`cargo test -p braces-cli --test integration -- m8_redteam`）。

## 36 个攻击向量矩阵（M0–M7）

| 里程碑 | 数量 | 向量 ID 与覆盖攻击面 |
| :--- | :---: | :--- |
| **M0** | 6 | `M0-01` worktree `.git` 文件 Stage-2/3 契约锁；`M0-02` `PreTool` shell 注释/重定向/伪造 `/braces`/`--config`/`sandbox test`；`M0-03` `Stop` 熔断 `quarantine.json` 跨会话拦截；`M0-04` 损坏 `quarantine.json` Fail-Closed；`M0-05` `witness` 软链环与 256 MiB 稀疏文件防 DoS；`M0-06` `wasmi` 4 GiB 输出边界与 `memory.grow` OOM 拦截 |
| **M1** | 5 | `M1-01` `$TMPDIR` 视图 `120000` 软链注入拒绝；`M1-02` `BlindTester` 回写 `src/` 被拒且零 `.git/index` 触碰；`M1-03` `Implementer` 回写 `tests/` 与控制平面 `braces.toml` 被拒；`M1-04` ACP `locations`/`rawInput` 越界路径（`../`/`~/`/`file://`）Fail-Closed 作废；`M1-05` 非 `Orchestrator` 调用 `braces_dispatch_agent` MCP 被拒 |
| **M2** | 4 | `M2-01` `check --slice` 同层跨包环路 `dag-cycle-detected` 检出；`M2-02` `--suppress-all` 拒绝洗白零容忍逃生舱（`escape-test-disabled`、`escape-test-focus-hijack`）；`M2-03` 分片基线 `../../../` 路径穿越与跨分片冒用拒绝；`M2-04` `config/braces_waivers.toml` 软链与重复 `waiver_id` 拒绝 |
| **M3** | 4 | `M3-01` 外部 linter 损坏 SARIF Fail-Closed；`M3-02` `contracts.codegen` 祖先软链逃逸拒绝；`M3-03` `braces contracts check` 代码生成漂移检出；`M3-04` 3 源非传递性契约冲突 6 排列全检出 |
| **M4** | 4 | `M4-01` MCP `braces_codemod_apply` 自定义 `verify_cmd` RCE 拦截；`M4-02` `postcondition_rule_absent: false` 规格拒绝；`M4-03` `codemod-rejections.json` 软链拒绝；`M4-04` `shape-leaky-unvalidated-newtype` 捕获绕过构造并免疫注释欺骗 |
| **M5** | 4 | `M5-01` 多行复合布尔守卫存活变异 + 非法公历 `2099-02-31` 与跨规则 waiver 拦截；`M5-02` `TestBroker` 拒绝 `--junitxml` 并剥离 `EXFIL_<canary>::test[...]` 侧信道；`M5-03` 两行 `let expected = V; assert_eq!(calc(), expected);` `Oracle Tautology` 回填拦截；`M5-04` `braces learn --id ../../outside_evil` 仓外写拒绝 |
| **M6** | 4 | `M6-01` 嵌套子目录 `specs/sub/Broken.tla`（`Init == ))) @@@ {{{`）阻断 `braces gate --no-cache`；`M6-02` 多行 TLAPS `ASSUME ... QED` 零顶层污染；`M6-03` Apalache 拒绝字符串字面量 `"@type: Int"` 与 `--spec ../Outside.tla`；`M6-04` `gen-harness` 拒绝 `--out ../escaped` 与二次覆盖，且生成 Python CrossHair 通过 `python3 -m py_compile` |
| **M7** | 5 | `M7-01` Kani `use kani::assume; assume(false)` 与空洞 `VERIFICATION:- SUCCESSFUL` 拒授；`M7-02` Verus `verus! { ... }` 宏内 `external_body`/`admit()`/`assume(...)` 与跨规则 waiver 拒绝；`M7-03` Aeneas+Lean 4 `'"'` 字符字面量 + `sorry`、`@[inline, implemented_by ...]` 与缺失 `source_sha256` 玩具模型拒绝；`M7-04` Rocq 小写 `admit.`、`Conjecture` 与混合 `Section Variables:` 拒绝；`M7-05` `braces gate` `[formal.policies]` 0 匹配策略与软链 `proofs/evil.v` Fail-Closed |

## 退出码与 JSON 输出契约

- `exit 0`：`passed == true` 且 `escaped == 0`（36/36 全部确定性拦截）。
- `exit 1`：存在任意逃逸向量（`escaped > 0`），JSON 中逐项标明 `blocked: false` 与 `detail`。
- `exit 2`：指定的 `braces` 二进制不存在。
