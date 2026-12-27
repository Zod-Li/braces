# `braces` 快速上手与工程接入指南（QuickStart）

`braces` 是一个单二进制、语言无关的质量棘轮（Quality Ratchet）与 AI Coding Agent 治理引擎。内置 **10 种语言、74 条开箱即用最佳实践规则**（均配备带具体反例与纠偏指导的 `description`，详见 [packs/README.md](../packs/README.md)），同时支持跨文件架构分层 DAG、多语言契约同构校验、状态机形式化验证与 AI Agent Hook/MCP 隔离。

---

## 1. 安装 `braces`

### 方式一：零前置交互式安装（`pnpm dlx` / `npx`，推荐）

无需安装 Rust 工具链，自动下载经 `SHA-256` 校验的预编译原生二进制，并弹出交互式搜索多选 TUI（支持关键词搜索过滤、`Space` 勾选、`Ctrl+A` 全选），一步勾选 **AI Agents / Skills / 语言规则包** 并完成 `braces onboard`：

```bash
# pnpm
pnpm dlx braces-cli

# npm / npx
npx braces-cli

# 非交互模式（CI / 自动化脚本）
pnpm dlx braces-cli --yes --agents claude-code,antigravity,cursor --skills blind-tdd,code-review --languages rust,typescript

# 仅预览将生成的文件，不落盘
pnpm dlx braces-cli --yes --dry-run
```

> 也可以用 `pnpm dlx braces-cli gate` / `pnpm dlx braces-cli list-rules` 直接透传任意原生 `braces` 子命令；本地开发时可通过 `BRACES_BIN=./target/release/braces` 指定本地二进制。

### 方式二：从源码编译安装（`cargo`，`rustc >= 1.90`）

```bash
# 方式 A：从当前本地源码安装到 ~/.cargo/bin/braces（推荐本地开发试用）
cargo install --path crates/braces-cli --locked

# 方式 B：从 Git 仓库直接安装
cargo install --git https://github.com/Zod-Li/braces braces-cli --locked

# 方式 C：仅编译 Release 单二进制（产物位于 ./target/release/braces）
cargo build --release
```

验证安装并查看内置规则清单：

```bash
braces --version
braces list-rules
braces list-rules --lang python   # 按语言筛选（支持 rust/python/go/java/kotlin/ts/tsx/js/bash/sql）
```

---

## 2. 一条命令开箱即用接入任意存量工程（Zero-Trust Agent Runtime）

对于已有大量历史代码的仓库，**无需逐项配置，也无需依赖 Agent 自觉读取 Skill**——一条 `braces onboard` 直接完成配置生成、存量债务锁定（旧账暂存、新账零容忍）、5 大 Agent 零信任 Hook/MCP/Skills 装配与可执行 Git `pre-commit` 安装：

```bash
cd /path/to/your-repo

# 先预览将生成/初始化的全部产物（可选）
braces onboard --dry-run

# 一键完成：braces.toml + 棘轮基线 + 5 大 Agent Hook/MCP/Skills + .git/hooks/pre-commit + 现场 gate 验收
braces onboard
```

若需分步手动执行，亦保留全部原子 CLI 入口：

```bash
braces init                  # 1. 仅生成 braces.toml
braces scan                  # 2. 全仓扫描并查看反例诊断（why: ...）
braces ratchet init          # 3. 锁定存量基线（提交 braces.toml 与 config/braces_fingerprints.json）
braces sync-agents           # 4. 生成 5 大 Agent 原生 Hook/MCP/Skills 与可执行 Git pre-commit 钩子
braces gate                  # 5. 单次缓存全量门禁（test-rules + check + dag + contracts + Stage-3 锁）
```

当你后续清理了部分历史违规代码，运行收紧命令将基线水位线永久下压：

```bash
braces ratchet tighten
```

### 常见 `braces.toml` 裁剪项

```toml
schema_version = "2.0"

[project]
name = "my-service"
# 可选严格度档位：starter / strict-architecture / blind-tdd / mission-critical
profiles = ["starter"]
# 约束 AGENTS.md / CLAUDE.md 等提示词文档行数，迫使规则下沉为确定性 AST/类型检查
prompt_max_lines = { "AGENTS.md" = 80 }

[rules]
use_builtin_packs = true
# 精准关闭个别名不适用的内置规则
disabled_rules = ["ts-no-console-log", "rs-no-panic-in-lib"]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]

# 整包关闭某种语言的内置规则（支持 canonical 名称及常见别名）
[languages.bash]
enabled = false

[ratchet.entropy]
max_cyclomatic = 10
max_cognitive = 12
max_params = 5
max_func_loc = 60
max_file_loc = 600

[ratchet.escape_hatches]
forbid_new_without_reason = true
# 关键核心目录开启零容忍：即使基线也不能绕过，必须清零
zero_tolerance_in = ["src/core/**"]
max_assertion_net_drop = 0
```

---

## 3. 扩展自定义规则（两种方式）

`braces` 强制执行 **规则自测元不变量**：每一条自定义规则都必须配备至少 1 个 `valid`（不得误报）和 1 个 `invalid`（必须命中）用例，否则 `braces test-rules` 与 `braces check` 会直接拒绝放行。

### 方式 A：手写 YAML AST 规则 + 配套测试

在 `lint/rules/<rule-id>.yml` 编写规则，在 `lint/rule-tests/<rule-id>-test.yml` 编写验证用例：

```yaml
# lint/rules/py-no-float-money.yml
id: py-no-float-money
language: python
severity: error
message: "Disallow converting money/rates via float(...); use Decimal(...) instead"
description: "Counterexample: `float('0.1') + float('0.2')` yields `0.30000000000000004`, corrupting monetary rounding and equality checks. Remedy: parse exact decimal text via `Decimal(...)` at the ingestion boundary."
rule:
  pattern: float($X)
ignores:
  - "**/tests/**"
  - "**/test_*.py"
```

```yaml
# lint/rule-tests/py-no-float-money-test.yml
id: py-no-float-money
valid:
  - 'amount = Decimal("12.34")'
invalid:
  - 'amount = float("12.34")'
```

支持可选 `semantic:` 类型谓词（例如只在 `$X` 为 `double`/`float` 时匹配 `new BigDecimal($X)`，详见 [packs/java/rules/java-no-bigdecimal-float-or-double.yml](../packs/java/rules/java-no-bigdecimal-float-or-double.yml)）。编写后立即验证：

```bash
braces test-rules
braces scan
```

### 方式 B：从线上故障反例自动合成规则（`braces learn`）

当你修复了一次 Bug，只需提供“改前（坏样本）”和“改后（好样本）”两个代码片段文件，`braces learn` 会自动泛化 AST 元变量、生成规则与测试、在全仓语料回测误报率，并写入 `lint/rules/` 与 `lint/rule-tests/`：

```bash
# 先预览合成结果与全仓回测命中数
braces learn \
  --id py-no-unsafe-pickle \
  --lang python \
  --before /tmp/bad.py \
  --after /tmp/good.py \
  --message "Disallow pickle.loads on untrusted data"

# 确认无误报后追加 --write 落盘，并验证
braces learn \
  --id py-no-unsafe-pickle \
  --lang python \
  --before /tmp/bad.py \
  --after /tmp/good.py \
  --message "Disallow pickle.loads on untrusted data" \
  --write

braces test-rules
```

---

## 4. 集成 AI Coding Agent、守护缓存与 CI/CD

### 4.1 一键编译 5 大 AI Coding Agent 的事件驱动零信任 Runtime

```bash
# 先预览会生成哪些配置文件、内置 Skills 与 Git 钩子
braces sync-agents --dry-run

# 写入本地仓库并自动安装 .git/hooks/pre-commit（0o755）
braces sync-agents
```

根据 `[project].agents`（默认全量 5 个）生成原生宿主协议配置（`PreTool` 阻断绕过与越权读写、`PostTool` 单文件毫秒级增量反馈、`Stop` 全量 `braces gate` 打回与防死循环熔断、`.githooks/pre-commit` + `.git/hooks/pre-commit` 本地提交硬门禁）：
- `claude-code` -> `.claude/settings.json`（`PreToolUse` / `PostToolUse` / `Stop` + MCP）+ `.claude/skills/*/SKILL.md`
- `antigravity` -> `.agents/hooks.json`（原生 protojson `PreToolUse` / `PostToolUse` / `Stop`）+ `.agents/plugins/braces/{plugin.json,mcp_config.json}` + `.agents/skills/*/SKILL.md`
- `cursor` -> `.cursor/hooks.json`（含 `beforeReadFile` / `beforeShellExecution` / `beforeMCPExecution` `failClosed: true` + `afterFileEdit` + `stop`）+ `.cursor/mcp.json`
- `codex` -> `.codex/config.toml` + `.agents/skills/*/SKILL.md`
- `opencode` -> `opencode.json` + `.agents/skills/*/SKILL.md`
- `git` -> `.githooks/pre-commit` + 自动写入 `.git/hooks/pre-commit`（执行 `braces gate --path .`）

### 4.2 生成 CI / 本地合并队列门禁脚本

```bash
# GitHub Actions
braces init-ci --provider github-actions --out .github/workflows/braces.yml

# GitLab CI
braces init-ci --provider gitlab-ci --out .gitlab-ci.yml

# 本地 Merge Queue 脚本
braces init-ci --provider local-merge-queue --out scripts/braces-gate.sh
```

### 4.3 开启本地 `bracesd` 后台缓存守护进程（可选）

对于大型仓库，可启动增量缓存守护进程（默认空闲 300s 自动退出）：

```bash
braces daemon start
braces daemon status
```

---

## 5. 实战指南：接入 Trading / 量化交易工程

量化与交易系统除通用代码卫生外，最忌讳 **未来函数前视偏差、资金精度丢失、裸时间依赖、字符串枚举状态漂移、策略层绕过风控直接下单、以及开盘时段误发版**。以下是一套可直接落地的 Trading 工程接入模板。

### 5.1 推荐的 Trading `braces.toml` 基础骨架

```toml
schema_version = "2.0"

[project]
name = "trading-core"
profiles = ["strict-architecture", "blind-tdd", "mission-critical"]
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]
prompt_max_lines = { "AGENTS.md" = 80 }
ignores = [".git/**", "target/**", ".venv/**", "__pycache__/**", "dist/**"]

[ratchet]
baseline_file = "config/braces_fingerprints.json"

[ratchet.entropy]
max_cyclomatic = 10
max_cognitive = 12
max_params = 5
max_func_loc = 60
max_file_loc = 600
enforce_shallow_wrappers = true
enforce_boolean_traps = true

[ratchet.escape_hatches]
forbid_new_without_reason = true
# 核心账务/风控/订单执行目录零容忍：严禁任何未清零违规、unwrap/Any/吞异常
zero_tolerance_in = [
    "crates/order-gate/src/**",
    "crates/risk-engine/src/**",
    "services/execution/**",
    "python/alpha_features/**",
]
max_assertion_net_drop = 0

[rules]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
use_builtin_packs = true

# 单向架构分层 DAG：低 rank 不可反向依赖高 rank，防止策略层绕过风控直连券商适配层
[architecture.dag]
enabled = true
public_seam_names = ["contracts", "ports", "api", "models", "schemas"]
entrypoints = ["crates/trading-daemon/src/main.rs"]
enforce_entrypoint_reachability = false
layers = [
    { name = "L0_contracts", rank = 0, packages = ["trading-contracts"] },
    { name = "L1_risk_ledger", rank = 1, packages = ["risk-engine", "ledger-core"] },
    { name = "L2_execution", rank = 2, packages = ["order-gate", "broker-adapter"] },
    { name = "L3_strategy_cli", rank = 3, packages = ["strategy-runner", "trading-daemon"] },
]
```

### 5.2 必配 Trading 领域规则（直接复制到 `lint/rules/` 与 `lint/rule-tests/`）

#### ① 禁止特征工程/回测使用未来函数前视偏差（Python）

```yaml
# lint/rules/py-no-lookahead-shift-bfill.yml
id: py-no-lookahead-shift-bfill
language: python
severity: error
message: "Disallow negative .shift(-N) or .bfill() in feature pipelines to prevent lookahead bias"
rule:
  any:
    - pattern: $DF.shift(-$N)
    - pattern: $DF.shift(periods=-$N)
    - pattern: $DF.bfill($$$ARGS)
ignores:
  - "**/tests/**"
  - "**/test_*.py"
  - "**/*_test.py"
```

```yaml
# lint/rule-tests/py-no-lookahead-shift-bfill-test.yml
id: py-no-lookahead-shift-bfill
valid:
  - 'lagged = df["close"].shift(1)'
  - 'filled = df["close"].ffill()'
invalid:
  - 'future = df["close"].shift(-1)'
  - 'leaked = df["close"].bfill()'
```

#### ② 禁止用大小写字符串比较买卖方向（Rust）

```yaml
# lint/rules/rs-no-stringly-side.yml
id: rs-no-stringly-side
language: rust
severity: error
message: "Disallow case-insensitive string comparisons for trade side; use an explicit enum"
rule:
  pattern: $S.eq_ignore_ascii_case($LIT)
constraints:
  LIT:
    regex: '^"(?i)(long|short|buy|sell)"$'
ignores:
  - "**/tests/**"
  - "**/*_test.rs"
```

```yaml
# lint/rule-tests/rs-no-stringly-side-test.yml
id: rs-no-stringly-side
valid:
  - 'fn f(s: Side) -> bool { matches!(s, Side::Long) }'
  - 'fn g(v: &str) -> bool { v.eq_ignore_ascii_case("nyse") }'
invalid:
  - 'fn h(side: &str) -> bool { side.eq_ignore_ascii_case("LONG") }'
```

#### ③ 禁止核心回测/领域层直接读取系统墙钟（Python / Java）

```yaml
# lint/rules/py-no-wallclock-in-domain.yml
id: py-no-wallclock-in-domain
language: python
severity: warning
message: "Disallow ambient wall-clock reads in domain/backtest code; inject an explicit as_of timestamp or Clock"
rule:
  any:
    - pattern: datetime.now($$$ARGS)
    - pattern: datetime.utcnow()
    - pattern: time.time()
ignores:
  - "**/tests/**"
  - "**/test_*.py"
  - "**/*_test.py"
```

```yaml
# lint/rule-tests/py-no-wallclock-in-domain-test.yml
id: py-no-wallclock-in-domain
valid:
  - 'now = as_of'
invalid:
  - 'now = datetime.now(tz=UTC)'
  - 't0 = time.time()'
```

> Java 项目可参考 [examples/java-spring-fintech](../examples/java-spring-fintech) 中的 `Clock` 注入实践与内置 `java-no-bigdecimal-float-or-double` 规则，杜绝 `double` 构造 `BigDecimal` 造成的金额精度漂移。

### 5.3 跨语言交易模型契约同构校验（SQL / Rust / Python / Go / TypeScript）

当订单/持仓 Schema 同时存在于 PostgreSQL DDL、Rust 核心引擎、Python 策略层与 Go 网关时，在 `braces.toml` 绑定 `[[contracts.bindings]]` 并执行 `braces contracts`（完整可运行示例见 [examples/polyglot-service](../examples/polyglot-service)）：

```toml
[[contracts.bindings]]
name = "OrderRecordContract"
invariants = [
    "bijective_enums",
    "lossless_numeric_precision",
    "aligned_nullability",
    "complete_fields",
    "unix_nanos_only",
]
sources = [
  { lang = "sql",    path = "db/001_orders.sql", symbol = "order_records" },
  { lang = "rust",   path = "rust/src/models.rs", symbol = "OrderRecord" },
  { lang = "python", path = "python/contracts.py", symbol = "OrderRecord" },
  { lang = "go",     path = "go/models.go", symbol = "OrderRecord" },
]
```

### 5.4 订单状态机原生 TLA+ 模型检测与回放 Trace 精化校验

针对订单预留/成交/撤单状态机，使用标准原生 `specs/*.tla` + `.cfg` + `specs/tests/*.cfg` 与 `specs/traces/*.jsonl`，由 `braces formal` 驱动真实 `TLC` 执行穷举模型检测、`-coverage 1` 零死动作反空洞检验与 JSONL 轨迹精化校验（完整示例见 [examples/rust-order-gate](../examples/rust-order-gate)）：

```bash
# 检查已发现的 TLA+ 规约与传递闭包哈希
braces formal inspect

# 运行原生 TLA+ 模型检测、负向违背测试与回放 Trace 精化（通过 BRACES_TLC_JAR 或 --tlc-jar 指定 tla2tools.jar）
BRACES_TLC_JAR=/path/to/tla2tools.jar braces formal test

# 单独校验指定 JSONL 交易回放 Trace 是否满足规约状态转移与不变量
BRACES_TLC_JAR=/path/to/tla2tools.jar braces formal verify-traces \
  --spec OrderReservation \
  --traces specs/traces/valid_order_trace.jsonl
```

### 5.5 每日开发与合并前门禁工作流

```bash
braces test-rules                                    # 1. 规则自测全绿
braces check                                         # 2. 质量棘轮 + 逃生舱 + 复杂度门禁
braces dag                                           # 3. 架构分层防越权依赖
braces contracts                                     # 4. 跨语言 Schema/精度/枚举同构校验
braces mutate diff --base origin/main                # 5. Diff 级外部变异测试门禁（cargo-mutants/Stryker/PITest）
braces formal test                                   # 6. 原生 TLA+ / TLC 模型检测与迹精化
```

---

## 6. 常用命令速查

| 命令 | 用途 |
| --- | --- |
| `braces onboard [--dry-run] [--force]` | 一条命令完成 `braces.toml` + 棘轮基线 + 5 大 Agent Runtime/Skills + Git `pre-commit` + `gate` 验收 |
| `braces gate [--toolchain] [--format json]` | 单次缓存全量确定性门禁（`test-rules` + `check` + `dag` + `contracts` + Stage-3 契约锁） |
| `braces init [--force]` | 自动识别仓库语言并仅生成 `braces.toml` |
| `braces list-rules [--lang <L>] [--format json]` | 查看当前生效的规则清单与反例说明（`description`） |
| `braces test-rules` | 校验所有内置与仓库规则的 `valid`/`invalid` 自测及反例说明完整性 |
| `braces scan [--sarif out.sarif]` | 全仓扫描并输出带反例反馈的诊断（支持 SARIF 2.1.0） |
| `braces ratchet init / tighten / stats` | 初始化、收紧或查看债务基线快照 |
| `braces check` | 执行棘轮门禁（阻断新增违规、熵回归、测试断言缩水） |
| `braces dag` / `braces contracts` | 检查单向分层架构与多语言模型契约同构 |
| `braces learn --id ... --lang ... --before ... --after ... --write` | 从改前/改后样本自动合成新规则并全仓回测 |
| `braces sync-agents` / `braces init-ci` | 一键生成 5 大 AI Agent Hook/MCP 与 CI 流水线 |
