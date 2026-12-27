# `braces v2.0.0` 架构规格书

> 本文归档 `braces v2.0.0` 的核心架构设计、边界约束与 `M0–M8` 实证落地状态。核心领域术语见 [GLOSSARY.md](../../../GLOSSARY.md)，关键架构决策见 [docs/adr/](../../adr/)。
> 旧版设计中的 `bracesd` 守护进程、自研 Linux 容器、AST 投影合并、CRDT 账本、自研 SMT 前端、等价变异四件套、六角色模型均已移除。

---

## 0. 定位与原则

`braces` = **编排 + 棘轮 + 角色隔离 + 统一判决**。

1. **不重写生态里已有的分析器、沙箱、证明器。** 它们产出 SARIF/JSON，`braces` 负责汇总、去重、棘轮、判决。
2. **只在没有成熟方案的地方自研**：角色隔离编排、棘轮、判决、跨语言的“代码形态”规则包、`TestBroker`。
3. **同一个问题只走一条代码路径**（例如 TLA+ 迹只走 `ndJsonDeserialize`）。
4. **不做 Agent 沙箱的平替。** 隔离 = `Projected View` 里“文件根本不存在” + 编译进 Agent 自带沙箱的策略 + ACP 审计 + 回写验证；Hook 和提示词只用来提升体验。`braces` 自己的沙箱只约束 `braces` 亲自启动的进程。

### 核心决策索引

| 决策 | 结论 | ADR |
| :--- | :--- | :--- |
| 微内核定位 | 只做编排/棘轮/隔离/判决，不重写生态分析器与证明器 | [ADR-0001](../../adr/0001-orchestrator-microkernel-over-custom-analyzers.md) |
| 主体与视图 | 3 个 `Principal` + `$TMPDIR` 工作区直拷 `Projected View` | [ADR-0002](../../adr/0002-three-principal-model-and-tmpdir-direct-views.md) |
| 沙箱与隔离等级 | 保持 Agent 原生沙箱开启，策略编译 + `IsolationLevel`（`I0`–`I3`）分级 | [ADR-0003](../../adr/0003-composable-agent-native-sandboxes-and-isolation-levels.md) |
| 无头子 Agent | 主通道 ACP + 备用 print 模板，禁止包裹 Agent Shell | [ADR-0004](../../adr/0004-headless-subagents-via-acp-and-print-fallback.md) |
| MCP 协议栈 | 迁移到官方 Rust SDK `rmcp` | [ADR-0005](../../adr/0005-official-rmcp-sdk-migration.md) |
| 静态分析与包图 | 冻结 `type_infer`，改用外部类型化 linter + 包管理器元数据 | [ADR-0006](../../adr/0006-freeze-type-infer-and-metadata-package-graph.md) |
| 跨语言契约 | 单一 schema + codegen 优先；现有格代数冻结为存量兜底 | [ADR-0007](../../adr/0007-codegen-first-polyglot-contracts.md) |
| 棘轮与豁免 | 按包分片 `(rule, file)` 计数 `Suppression Baseline` + 纯 TOML `Waiver` | [ADR-0008](../../adr/0008-sharded-count-suppressions-and-plain-toml-waivers.md) |
| 变异测试与盲测 | `in-diff` 变异 + 带理由过期时间的 skip 注解 + `TestBroker` / `Oracle Tautology` 拦截 | [ADR-0009](../../adr/0009-in-diff-mutation-with-audited-skips-and-oracle-guard.md) |
| 形式化方法 | 全部接入驱动（TLC、Apalache、Kani、Verus、CrossHair、Aeneas+Lean、Rocq），按 `AssuranceLevel` 分层 | [ADR-0010](../../adr/0010-assurance-stratified-formal-proof-drivers.md) |

---

## 1. 架构

保持四层单向 DAG，各 crate 的职责调整如下：

```mermaid
flowchart TD
    subgraph L0["L0 braces-ir"]
        IR["Manifest schema, SARIF 2.1.0, AssuranceLevel (4 levels + Unverified), baseline schema"]
    end
    subgraph L1["L1 analysis"]
        SYN["braces-syntax: ast-grep rule packs, shape metrics (type_infer frozen)"]
        SEM["braces-semantic: package graph from cargo metadata / go list / workspace manifests"]
        DB["braces-db: redb cache (no daemon)"]
    end
    subgraph L2["L2 enforcement"]
        SBX["braces-sandbox: view materializer, native policy compiler, ACP client + audit, rmcp server, own sandbox for braces-spawned processes only"]
        RAT["braces-ratchet: per-package suppression baseline"]
        MUT["braces-mutate: orchestrate cargo-mutants / Stryker / PIT / mutmut, in-diff gate"]
        FRM["braces-formal: drivers for TLC, Apalache, Kani, Verus, CrossHair, Lean, Rocq"]
        EXT["new: external linter runner + SARIF ingest"]
    end
    subgraph L3["L3 surface"]
        CLI["braces-cli"]
    end
    L0 --> L1 --> L2 --> L3
```

**`v2.0.0` 实证代码规模与性能指标**：
- **生产代码规模**：`66,658` 非注释 LOC（`232` 文件，`braces dag` 实证 `dead_symbols=0`，零回归保全 `80/80` 规则）。
- **已落地删减明细**：删除 `rta.rs`（`-446` LOC）、`type_infer/` 删减 `-54.9%`、删除手写 TLA+ 词法器 `sany_lex.rs` 与 `<= 500` 步手写迹字面量编码器、M8 Step 3A 去重删减 `-793` LOC。
- **语料性能实证**：冷扫延迟 `-14.1%`，峰值 RSS `-4.8%`。

---

## 2. 延迟预算

| 层级 | 触发时机 | 目标 p95 | 内容 | 依据 |
| :--- | :--- | :---: | :--- | :--- |
| Tier-A | `PostTool` / MCP 诊断 | `< 25ms` | 单文件 `ast-grep` 规则 + 包图环路检测 | 实测 `check --slice` 中位数 `17.44ms`，已达标 |
| Tier-B1 | `Stop` / `braces check` | `< 800ms` | 切片规则 + 增量类型化 linter（仅在有缓存守护时，如 `tsc --watch`） | 实测热 `gate` `368ms` |
| Tier-B2 | `pre-commit` / `braces gate` | `2–15s` | 受影响包的类型化 linter、`cargo-mutants --in-diff` 快速子集、`.tla` 改动时跑 SANY | |
| Tier-C | CI / Merge Queue | 分钟级 | 完整变异、Fuzz、TLC/Apalache、Kani/Verus/Lean/Rocq；镜像按 digest 锁定 | |

---

## 3. 角色隔离与无头子 Agent

> **定位**：`braces` 不是 Agent 运行时沙箱，也不替代 Agent 自带的沙箱。Agent 的沙箱负责“运行时能做什么”（执行、网络、写入）；`braces` 负责“能看到什么、配置是否达标、结果能不能被接受”。`braces` 只在调用前编译策略、调用中审计、调用后验证，**从不包裹 Agent 进程**。

### 3.1 三个运行时主体（`Principal`）

| `Principal` | 读 | 写 |
| :--- | :--- | :--- |
| `Orchestrator`（根会话） | 全仓 | `docs/**`、`specs/**`、未锁定 `contracts/**`；直接写 `src`/`tests` 由 `PreToolUse` 拦截并提示派发 |
| `Implementer` | `Projected View`（不含盲测文件） | 视图内除盲测文件、`control_plane_paths` 以外的路径 |
| `BlindTester` | `Projected View`（盲测文件 + 公开 API 面） | 仅盲测文件 |

- **内联测试**（Rust `#[cfg(test)]`、`import.meta.vitest`、Zig `test`、`doctest`）归 `Implementer` 所有，是白盒测试，不作为盲测预言机。
- 盲测只存在于独立测试文件；`blind-tdd` profile 下 `forbid_inline_tests_and_mocks` 只约束**新增盲测**放在哪里。

### 3.2 `Projected View` 物化（工作区直拷，零主仓 `.git` 触碰）

不绕主仓 `git add -A / write-tree / git archive`（避免向主仓 `.git/objects/` 写入悬空松散对象、撑爆 `.git/` 体积或误吃 `.gitattributes` 的 `export-ignore`），直接复用仓库已依赖的 `ignore::WalkBuilder` + `globset`：

1. **目录外置**：视图目录建在系统临时目录 `$TMPDIR/braces-views/<repo_id>/<tx>/`，不放入主仓 `<gitdir>`。
2. **工作区直拷**：按 `.gitignore` 与角色过滤规则直接将允许可见的工作区文件 `clonefile`（macOS APFS 写时复制）/ `copy` 到视图目录——天然跳过 `.git/` 与被隐藏文件，保留未提交改动，**对主仓 `.git/` 全程零读写**。
3. **隔离基线初始化**（仅用于在视图内生成回写 diff，防全局 GPG/SSH 签名弹窗或全局 `core.hooksPath` 阻塞无头运行）：
   ```bash
   GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
     git -C <view> init -q && git -C <view> add -A && \
     git -C <view> -c user.name=braces -c user.email=braces@local -c commit.gpgsign=false \
     commit --no-gpg-sign --no-verify -qm base
   ```

- **视图不带原仓库历史**，执行 `git show HEAD:tests/...` 拿不到被隐藏的文件。
- `BlindTester` 的公开 API 面用现成工具生成：`cargo public-api`、`tsc --emitDeclarationOnly`、`stubgen`/`griffe`、`go doc -all`。
- 视图就是子 Agent 的工作区：被隐藏的文件在工作区里**根本不存在**。这一层不依赖任何沙箱。

### 3.3 策略编译：把角色策略翻译成 Agent 原生沙箱/权限配置

`braces` 为每次调用生成 Agent 原生配置，**保持 Agent 自带沙箱开启**，只追加约束：工作区 = 视图；禁读真实仓库路径、Agent 自身的会话历史目录（如 `~/.claude/projects/**`）、`.env`；禁写 `control_plane_paths`。

| Agent | 原生约束手段（M1 逐项 PoC 核实） | 约束覆盖面 | 可达等级 |
| :--- | :--- | :--- | :---: |
| Claude Code | `--settings <生成文件>`：`sandbox.enabled` + `sandbox.filesystem.denyRead`（管 Bash 子进程）+ `permissions.deny: Read(...)`（管内置 Read 工具，它运行在沙箱外） | 工具 + Shell（OS 级） | `I2` |
| Codex | `-c default_permissions=braces_<role>` + `[permissions.braces_<role>.filesystem]` 中 `"<repo>" = "deny"`（编译为 Seatbelt / Landlock） | 工具 + Shell（OS 级） | `I2` |
| Gemini CLI | `-s` + `SEATBELT_PROFILE=braces`，视图内生成 `.gemini/sandbox-macos-braces.sb` | Shell（OS 级）；工具层待核实 | `I1`–`I2` |
| Antigravity CLI | `--sandbox` + `--settings`：`allowNonWorkspaceAccess=false`、`permissions` deny 规则（官方文档写明 deny 在所有模式下生效） | 工具 + 终端沙箱 | `I1`–`I2`（待核实终端沙箱是否限制读） |
| OpenCode | 视图内 `opencode.json`：`permission.external_directory = "deny"` | 仅工具层，Shell 可绕过 | `I1` |
| Cursor / Copilot / 其他 | 待调研 | — | 默认 `I0` |

**配置自检（确定性）**：能直接调用宿主沙箱 runner 的（如对生成的 SBPL 执行 `sandbox-exec -f <profile> cat <canary>`、Codex 的沙箱调试子命令），在调用前先用金丝雀文件实测一遍，失败则拒绝启动。这只是验证配置是否生效，不是由 `braces` 来包裹 Agent。

### 3.4 隔离等级 `IsolationLevel`（写入收据，按角色设下限）

| 等级 | 含义 | 来源 |
| :--- | :--- | :--- |
| `I0` | 只有 `Projected View`：工作区内不存在隐藏文件，但 Agent 能读工作区外的路径 | 任何 Agent |
| `I1` | Agent 工具层禁止访问工作区外路径，Shell 不受限 | OpenCode 等 |
| `I2` | Agent 自带的 OS 沙箱已禁读真实仓库和历史目录 | Claude Code、Codex 等 |
| `I3` | 组合式隔离：专用 OS 用户（文件权限）或容器/VM（Docker、OrbStack、Lima、Apple `container`、devcontainer），**Agent 自带沙箱照常运行在其内部** | 成熟工具，`braces` 只负责启动 |

- `blind-tdd` 默认要求 `BlindTester`、`Implementer` 达到 `I2`；达不到的 Agent 要么拒绝承担该角色，要么改走 `I3`。阈值可在 `braces.toml` 配置。
- 收据记录实际达到的等级，`braces gate` 按策略判定，**不夸大**。

### 3.5 拉起与审计：主通道 ACP

ACP 官方注册表（46 个 Agent，含 `antigravity-acp`、`claude-acp`、`codex-acp`、`cursor`、`gemini`、`github-copilot-cli`、`opencode` 等）与官方 Rust SDK `agent-client-protocol`（基于 `tokio`，与 `rmcp` 共用运行时）作为主通道。

`braces agent-exec --role <role> --agent <registry-id | 自定义命令>`，以及同语义的 MCP 工具 `braces_dispatch_agent`：

1. 物化视图（3.2），生成原生配置（3.3），执行配置自检。
2. 以 `current_dir(view)` 拉起 Agent（**不加 `braces` 沙箱**）；ACP `session/new { cwd: view, mcpServers: [braces mcp serve --role <role>] }` → `session/prompt`。
3. **权限决策**：Agent 发来的 `session/request_permission` 由 `braces` 按角色策略确定性应答。这是 Agent 主动征询的决策点，`braces` 不拦截系统调用。
4. **越界审计**：`session/update` 中每个 `tool_call` 的 `kind`/`locations`/`rawInput` 全部落盘；`locations` 指向视图外的路径（真实仓库、历史目录）→ 本次结果作废（Fail-Closed）。`execute` 类命令里出现视图外绝对路径时同样作废，但这一项只是启发式审计，不算安全边界。
5. **泄漏指纹**：对隐藏文件计算 token shingle 指纹，若出现在 `Implementer` 的 diff 或会话输出中 → 拒收，并和 `Oracle Tautology` 检查（6.3）合并上报。

### 3.6 备用通道：print 模式模板

用于不在 ACP 注册表中的 Agent。**只关闭交互确认，保持 Agent 沙箱开启**：

| Agent | 无头命令（沙箱保持开启） |
| :--- | :--- |
| Antigravity CLI | `agy -p … --output-format json --sandbox --settings <json> --no-server` |
| Claude Code | `claude -p … --output-format json --settings <json> --mcp-config <f> --strict-mcp-config` |
| Codex | `codex exec … --json -C <view> --sandbox workspace-write -c default_permissions=braces_<role>` |
| Gemini CLI | `SEATBELT_PROFILE=braces gemini -s -p … --output-format json` |
| OpenCode | `opencode run … --format json --dir <view>` |
| Copilot CLI | `copilot -p … --additional-mcp-config <json>`（约束手段待调研） |
| 其他 | `braces.toml` 中 `[agents.<name>] cmd = [...]`，默认按 `I0` 记录 |

自动批准类参数（如 `--dangerously-skip-permissions`、`--approval-mode yolo`）只有在确认“该 Agent 的 deny 规则在此模式下依然生效”之后才允许使用，并逐个写进 M1 PoC。

### 3.7 回写与销毁

视图内执行 `git -C <view> diff --binary HEAD` 提取补丁 → 用 `--name-only` 按角色写权限校验（`Implementer` 不得改盲测文件，`BlindTester` 只能改盲测文件，二者都不得改 `control_plane_paths`）→ 在真实仓库执行 `git -C <repo> apply --3way` 仅合入主仓工作区（不碰主仓 `.git/index` 与 `git log`），冲突即失败并交回 `Orchestrator` 处理 → 完成后立即清理销毁临时视图目录 `$TMPDIR/braces-views/<repo_id>/<tx>/`。

### 3.8 已知落地风险

| 风险 | 处理 |
| :--- | :--- |
| **现网 v1.1 与 Agent 沙箱冲突**：[hooks/mod.rs](../../../crates/braces-sandbox/src/hooks/mod.rs#L316-L317) 把 Agent 的每条 Shell 命令改写为 `braces sandbox run --role … -- /bin/sh -c …`（Seatbelt）。Agent 自带沙箱开启时会形成嵌套，macOS 直接 `sandbox_apply: Operation not permitted` | **M1 移除这项“包裹 Agent Shell”的行为**；`braces` 自己的沙箱只用于 `braces` 亲自启动的进程（`TestBroker`、外部 linter/证明器） |
| 共享本地守护进程（如 `agy` 默认连接已运行的共享 server，配置与工作区可能不是本次生成的） | 强制 `--no-server` / `--process-per-session`；审计到工作区不符即作废 |
| 子 Agent 有网络访问能力，理论上可以从远程仓库拉到测试代码 | 残余风险，记录在收据中；需要强保证时用 `I3`（容器网络策略） |
| Windows | 只能达到 `I0`/`I1`，`blind-tdd` 默认拒绝 |

### 3.9 宿主原生 worktree

Claude Code `isolation: worktree`、Antigravity `Workspace: branch` 只用于非盲场景的并行写隔离，**不作为盲测边界**（共享对象库；Claude worktree 默认从 `baseRef` 起，不含未提交改动）。

---

## 4. Layer 1：代码形态

1. **Codemod**：语法级改写用已集成的 `ast-grep`（YAML `fix:` / `rewriters` / `transform`）；语义级（重命名、作用域卫生）用 LSP `textDocument/rename`、rust-analyzer SSR、`gopls`、`ts-morph`、`LibCST`、`OpenRewrite`；导入整理用 `goimports`、`ruff --select I --fix`、TS `organizeImports`。事务性 = 临时 worktree + 逐文件“应用 → 编译器 JSON 检查”循环，失败的文件写入 `codemod-rejections.json`。`codemods/*.yml` 必须声明 `postcondition_rule_absent`。只保留廉价的“注释数量差分”检查。只读的 `check`/`gate` 与显式触发的 `codemod apply` 分离。
2. **精化类型全构造路径检查**（自研规则包，`ast-grep` 实现）：枚举同模块全部构造入口（关联函数、自由函数、`From`/`TryFrom`、`Default`、serde `try_from`、Python `__post_init__`/Pydantic validator、TS `as Brand`、Go 包内字面量），发现绕过校验的路径即报 `shape-leaky-unvalidated-newtype`。值层面的证明交给 L4（Rust 用 Kani harness，Python 用 CrossHair）。
3. **形态度量**（自研，规模小）：控制态比特 $B(\text{Product}) = \sum_i B(F_i)$、$B(\text{Sum}) = \log_2 \sum_k 2^{B(V_k)}$；多跳透传浅模块；局部闭包分支计入宿主函数圈复杂度。`complexity.rs` 保留（候选库 `rust-code-analysis` 与现有 `tree-sitter` 版本冲突）。

---

## 5. Layer 2：静态分析

1. **类型化规则 → 外部 linter + SARIF**：Rust `clippy` + `dylint`；TS `typescript-eslint` 类型化规则；Python `pyright`/`mypy` + `ruff`；Go `go/analysis` + `golangci-lint` 模块插件；Java `Error Prone`。`braces` 统一负责调用、缓存、SARIF 摄取、指纹与棘轮。`type_infer`（8,141 行）冻结，按语言接入进度逐步删除。
2. **包图**：数据取自包管理器元数据（`cargo metadata`、`go list -json -deps`、pnpm/npm workspace），由此修复同层跨包环路漏检；包内模块边界交给 `dependency-cruiser`、`import-linter`、`ArchUnit`、`go-arch-lint`；`tree-sitter` import 提取只作兜底。
3. **死代码**：Go `deadcode`、TS `knip`、Python `vulture`、Rust `dead_code` + `unreachable_pub` + `cargo-machete`；删除自研 `rta.rs`。
4. **跨语言契约（codegen 优先）**：
   - 主路径：单一 schema 源 + 生成代码（`sqlc`、`sea-orm-cli`、`prisma`、`protobuf`、`OpenAPI`）。`braces contracts check` = 重新生成后与已提交代码做 diff，有漂移即失败。
   - 演进检查：`buf breaking`、`oasdiff`、`atlas migrate lint`。
   - 现有 `contracts/` 与 `sql_check*` 冻结，只用于尚未接入 codegen 的存量仓库，**不再扩展 bijection/dataflow 格代数**；顺手修复已证实的非传递性 bug（星形锚点比较改为两两比较）。
5. **棘轮基线（`Suppression Baseline` 与 `Waiver`）**：采用 ESLint bulk suppressions 模型——按包分片、按 `(rule, file)` 计数、排序 JSON；`--suppress-all` 建立基线，`--prune-suppressions` 收紧；合并冲突时直接重新生成。代码内抑制必须引用 `config/braces_waivers.toml` 中的 `waiver_id`（含 `owner` 与 `expires`，不做签名）。

---

## 6. Layer 3：测试

1. **braces 自身**：`cargo-nextest` + 把 185 个集成测试二进制合并为每个 crate 一个；快照/金样测试用 `insta`；PBT 用 `proptest`；Fuzz 用 `cargo-fuzz`/`bolero`，覆盖 5 个攻击面（`tree-sitter` 解析、YAML/TOML/SARIF 编解码、SQL/契约、TLA+ 迹、`wasmi` 宿主）。
2. **变异测试**：编排 `cargo-mutants --in-diff`、Stryker（`--mutate` 行区间）、PIT（`scmMutationCoverage`）、`mutmut`。门禁规则：**diff 内存活的变异体，要么被测试杀死，要么带理由和过期时间的 skip 注解**；不设全局击杀率门槛。`ignored`/`skipped` 计为存活。删除 `diff_scope.rs` 中的自研包络逻辑。
3. **`TestBroker` 与 `Oracle Tautology` 拦截**：在临时全量副本中应用测试 diff 并在沙箱里运行，只向 `BlindTester` 返回结构化结果 `{test_id, outcome}`，不回传自由文本的 panic/stdout。**Oracle 关联检查**：报错里出现 `got=V` 后，若下一次提交把断言常量改成 `V`，直接拒绝。
4. **Stop 熔断**：重试耗尽时写入隔离标记并阻止提交，不再返回 `Allow`。

---

## 7. Layer 4：形式化（全部接入，只做驱动）

| `AssuranceLevel` | 授予条件 | 驱动 |
| :--- | :--- | :--- |
| `CodeProved` | 证明对象就是生产代码，无 `assume`/`admit`/未批准的 `external_body`，独立检查器通过 | Verus；Kani（开启 unwinding assertions + 可达性检查）；Aeneas → Lean 4（`#print axioms` 白名单 + `lean4checker`）；Rocq（`Print Assumptions` + `coqchk`） |
| `CodeBoundedChecked` | 生产代码在声明的边界内检查通过 | Kani（有界）；CrossHair / `deal`（Python）；CBMC/ESBMC（C） |
| `SpecProvedUnbounded` | 归纳不变式在无界参数上得证 | Apalache inductive 模式 |
| `SpecModelChecked` | 有界模型检查 + 实现迹精化 | TLC；迹由 `turmoil`/`madsim`/`shuttle`/`loom` 产出，按 TLA+ 标准迹验证方法（TraceSpec + `Json.tla` `ndJsonDeserialize`）校验 |
| `Unverified` | 证明器缺失、未执行或未命中策略时的底线等级（不得冒充通过） | 降级底线 / Fail-Closed 拦截 |

- TLA+ 结构提取：已采用 `tree-sitter-tlaplus 1.5.0` 替换手写 `sany_lex.rs`；语义校验用 SANY。
- 迹编码：删除 `<= 500` 步的手写字面量编码器；Set/Seq 等类型映射在 spec 侧的 TraceSpec 中完成；禁止省略 `VARIABLES` 字段。
- `braces gate` 在 `.tla` 改动时必须跑 SANY（修复“坏 spec 也 `rc=0`”）。
- 工具链：jar/二进制按 SHA-256 锁定；CI 使用按 digest 锁定的镜像。不做 DSSE/PKI，不自建远程执行器；本地收据由沙箱禁写保护，CI 重跑作为唯一信任锚。

---

## 8. 外部依赖清单

| 类别 | 依赖 |
| :--- | :--- |
| 已落地核心 Rust crate | `rmcp 3.17.0`、`agent-client-protocol 5.10.0`、`tokio 1.55`、`landlock 0.4.8`（仅用于 `braces` 自身启动的进程）、`tree-sitter-tlaplus 1.5.0`、`insta 1`（dev）、`proptest 1.12` |
| 调用的外部工具（按需，缺失时如实降级） | git、`ast-grep`（已内嵌）、`clippy`/`dylint`、`typescript-eslint`、`pyright`/`ruff`、`golangci-lint`、Error Prone、`knip`/`vulture`/`deadcode`、`dependency-cruiser`/`import-linter`/ArchUnit、`cargo-mutants`/Stryker/PIT/`mutmut`、`cargo-public-api`/`tsc`/`stubgen`、`tla2tools` + CommunityModules、Apalache、Kani、Verus、CrossHair、Lean 4、Rocq、`sqlc`/`buf`/`oasdiff`/`atlas` |
| 运维 | `cargo-nextest`、GitHub Actions、`actions/attest-build-provenance` |

---

## 9. 排期

```mermaid
flowchart LR
    M0["M0 0-day fixes, test loop, CI, rmcp"] --> M1["M1 Role isolation + headless ACP agents"]
    M0 --> M2["M2 Package graph + suppression baseline"]
    M2 --> M3["M3 External typed linters + codegen contracts"]
    M3 --> M4["M4 Codemod + shape v2"]
    M1 --> M5["M5 Mutation in-diff + fuzz + TestBroker"]
    M3 --> M6["M6 TLA+ v2 + Kani/CrossHair harnesses"]
    M5 --> M7["M7 Verus / Aeneas-Lean / Rocq drivers"]
    M6 --> M7
    M4 --> M8["M8 Corpus regression + red-team benchmark"]
    M7 --> M8
```

| 里程碑 | 交付物 | 验收标准 |
| :--- | :--- | :--- |
| **M0** | 修复：`PreTool` `.contains("braces sandbox run ")` 注释逃逸与提权；worktree `.git` 文件导致 Stage-2/3 契约锁失效（改用 `git rev-parse --absolute-git-dir --git-common-dir`）；Stop 熔断后放行；`wasmi` 4GiB OOM + `StoreLimits`；`witness.rs` 全仓遍历与软链递归。MCP 迁移到 `rmcp`（帧处理问题一并消除）。`nextest` + 合并测试二进制 + `insta`；新增 `.github/workflows/ci.yml`；发布二进制只由 CI 构建并出具来源证明。清理空文件 `docs/DESIGN.md`、`docs/PRODUCT.md`、`docs/SECURITY.md`、`crates/braces-sandbox/.git` 和死字段 `idle_timeout_secs` | 现网 0-day PoC 全部拦截；`cargo nextest run --workspace` `< 15s` |
| **M1** | 视图物化（3.2）；各 Agent 原生策略编译器 + 配置自检（3.3）；`IsolationLevel` 判定（3.4）；ACP 客户端 `agent-exec` + `braces_dispatch_agent`、权限决策、越界审计、泄漏指纹（3.5）；print 模板（3.6）；回写（3.7）；**移除 v1.1 对 Agent Shell 的 `braces sandbox run` 包裹**；`braces` 自身沙箱（Seatbelt / `landlock`）只用于 `TestBroker` 和外部工具；角色收敛为 3 个 | **兼容矩阵**：`antigravity-acp`、`claude-acp`、`codex-acp`、`gemini`、`cursor`、`opencode`、`github-copilot-cli` 7 个 Agent 在 macOS 与 Linux 上，**Agent 自带沙箱开启**且零嵌套报错；每个 Agent 达到其声明的等级（金丝雀读取被 Agent 自身沙箱拒绝，或越界被审计捕获后作废）；越权写在回写阶段 100% 被拒 |
| **M2** | 包图改用包管理器元数据；ESLint 式分片基线 + waiver TOML | `check --slice` 检出同层跨包环路；双分支基线合并零手工冲突 |
| **M3** | 外部类型化 linter 编排与 SARIF 摄取（Rust/TS/Python/Go/Java）；死代码工具接入并删除 `rta.rs`；codegen 漂移检查 + `buf breaking`/`oasdiff`/`atlas`；修复契约非传递性 bug | `type_infer` 删除量 `>= 50%`；已证实的 L2 误报/漏报样例全部转绿 |
| **M4** | `ast-grep fix` + LSP rename + 逐文件校验循环；精化类型全构造路径检查；形态度量 v2 | 400 文件迁移含 2 处冲突：398 个提交、2 个进入 rejections、零注释丢失 |
| **M5** | 变异 in-diff 编排 + skip 注解门禁；删除包络逻辑；5 个 fuzz target；`TestBroker` 沙箱化 + `Oracle Tautology` 检查 | 多行布尔守卫存活变异漏检 0；fuzz `10^7` 次迭代零 panic/OOM |
| **M6** | `tree-sitter-tlaplus 1.5.0` 替换 `sany_lex.rs`；SANY 接入 gate；迹验证只走 `Json.tla`；Apalache 驱动；为精化构造函数生成 Kani/CrossHair harness | 缺省字段、TLAPS 污染、坏 spec、`i64::MIN - 1`、反向守卫等对抗样例全部拦截 |
| **M7** | Verus、Aeneas+Lean、Rocq 可选驱动；`AssuranceLevel`（4 级 + `Unverified` 底线）门禁 | `assume(false)`、`@[implemented_by]`、`external_body`、玩具模型冒充 `CodeProved` 全部被拒 |
| **M8** | 多语言真实仓库语料回归（冷扫 `-14.1%`、峰值 RSS `-4.8%`、`dead_symbols=0`、`80/80` 规则零回归）+ Agent 红队基准 `bench/redteam/` | 红队向量（`>= 32` 项 M0–M7 向量）100% 确定性拦截；语料零 panic、精确率零回归 |

---

## 10. 残余风险（明确接受或待定）

1. 子 Agent 有网络访问能力，可以从远程仓库拉到隐藏测试（M1 接受并写入收据；需要强保证时用 `I3`）。
2. 隔离强度取决于各 Agent 自带沙箱的能力，`braces` 只如实分级，不替代。
3. Aeneas 只支持安全 Rust 的子集，`CodeProved` 的覆盖面有限，如实标注。
4. 外部 linter/证明器缺失时只能降级为“未验证”，不得冒充通过。
5. Windows 不支持盲测模式。

---

## 11. S1–S5 外科手术加固实证收口状态（`v2.0.0`）

| 里程碑 | 核心加固项 | 关键结果 |
| :--- | :--- | :--- |
| **S1** | `clippy::string_slice = "deny"`、独立 `fuzz/` crate、`WaiverFile` / AST `InlineSuppression`、`deadcode`/`cargo-machete`、外部工具缺失 `EXIT_INDETERMINATE (3)` | `E08/E09/E11/E12/E18` 全绿 |
| **S2** | 物理删除双轨遗产代码（净删减约 3 万行）、`Principal` 三主体统一、分片符号级 `Suppression Baseline` V2、`WildcardReexport`、`pkg_metadata_cache` 失效修复 | `E01/E02/E06/E10` 全绿，Canary 冷扫 `-45.3%`、RSS `-55.5%` |
| **S3** | `landlock 0.4.8`、`watchdog.rs` `Stdio::null()` 防 `SIGTTIN`、`Projected View` 外置 `GIT_DIR`、Rust 两阶段 `TestBroker`、`proptest!` 嵌套断言、`[mutation]` Fail-Closed | `E13–E17` 全绿，`test_assertions` `3027 -> 3583` |
| **S4** | 多语言 newtype 绕过检测（Rust/TS/Py/Go）、角色感知 `codemod apply` 与多语言不短路 overlay 校验、`braces codemod rename` stdio LSP、`dag-intra-package-cycle` 并清零 `braces` 自身全部 10 处同包文件循环、`slice_eval` 反向依赖 | `E03/E04/E05/E07` 全绿，Canary `20/20`、`16/16` 回放、RSS `-48.4%` |
| **S5** | `Apalache` 标识符防注入与 `NoError` 确认、`.cfg` 未闭合注释与 0-inv 拒检、`trace_refinement >= 2` 帧、`discovery.rs` 复用流式哈希与临时目录拒检、`Aeneas+Lean 4` / `Rocq` 递归局部 import 审计与隔离 `.olean` 校验、新增 `CrossHair` 驱动、非永真 `gen-harness`、原子收据与 `.github/workflows/ci.yml` fuzz 步骤 | `E19–E22` 全绿，总矩阵 `22/22 PASS` |
