# `braces` 多语言生态语料库矩阵与评测器架构规格书

> **版本**：`v1.1`（对应 `bench/corpus/corpus.toml` `schema_version = "1.1"`）  
> **定位**：对标 `rustc` Crater、`mypy_primer` 与 `Ruff` Ecosystem Check，在七层确定性工程金字塔中承担 **`L3` 生态差分与黄金基准** 及 **`L6` 密封可复现评测闭环**。

---

## 1. 设计目标与工程定位

合成单测与规则自测（`braces test-rules`）仅能验证“已知语法模式”，无法覆盖真实野生开源工程中的复杂目录拓扑、深层泛型/遮蔽作用域、历史存量债务、巨型单文件与非标构建产物。常态化多语言生态语料库解决四类核心工程问题：

1. **普适性与零崩溃守护**：在 10 种内置规则语言的 120 个真实高星仓库上持续验证零 Panic、零超时、合法 SARIF 2.1.0 输出与非 UTF-8/二进制文件容错。
2. **语义精确率（0%-FP）校准**：通过跨版本 Primer Diff 自动呈现每条 `rule_id` 在 120 个真实工程上的 `+findings / -findings` 漂移，在合入前拦截跨文件类型推导（`ScopedTypeEnv` / `WorkspaceTypeIndex`）或 AST 规则引入的误报回归。
3. **重定位棘轮与增量缓存验证**：通过真实 Git 历史重构回放（`HEAD~30 -> HEAD`）与冷/热 `redb` 缓存字节级差分，确保重构搬迁不误杀、缓存失效无脏读。
4. **抗抖动性能与内存水位门禁**：通过多轮中位数采样（`--runs N`）与引擎内部耗时（`cold_engine_ms`）双阈值门禁，精准拦截超线性性能退化（如 $O(M \times N)$ 重复 AST 遍历）与 RSS 内存膨胀，同时屏蔽短期 CPU 降频抖动噪声。

---

## 2. 10 语言 × 4 拓扑象限 × 3 仓 = 120 仓分层抽样矩阵

### 2.1 选型准入标准
- **真实生产代码优先**：严格排除 Awesome 清单、纯文档站、教程合集；优先选择社区广泛使用、工程结构成熟的代表性开源项目。
- **确定性 40 位 Commit SHA 强锁定**：所有 120 个仓库均通过 `git ls-remote` 验证可达并锁定完整 40 位 `HEAD` SHA，严禁漂移追踪上游动态分支，确保跨时间、断网环境 100% 可复现。
- **四象限均衡配额（每语言 12 仓 = 4 象限 × 3 仓）**：

| 拓扑象限 (`archetype`) | 配额 | 工程特征 | 重点检验的 `braces` 能力 |
| --- | --- | --- | --- |
| `core-lib` | 3 仓/语言（共 30 仓） | 中小型基础库、CLI、核心 SDK（1k–20k LOC） | 惯用法零误报、错误传播、逃生舱精确率 |
| `framework-service` | 3 仓/语言（共 30 仓） | Web 框架、异步运行时、ORM、网络/DI 服务 | 装饰器/注解/协程/泛型、`ScopedTypeEnv` 跨文件类型推导 |
| `large-monorepo` | 3 仓/语言（共 30 仓） | 超大代码库、编译器、多模块 Monorepo（50k–300k+ LOC） | `WorkspacePackageRegistry`、并发吞吐、`redb` 加速比与峰值 RSS |
| `polyglot-boundary` | 3 仓/语言（共 30 仓） | 多语言混编、历史存量债务、SQL 迁移、万行单文件 | 默认忽略策略、脏输入/压缩产物隔离、`ratchet init -> check` 闭环 |

### 2.2 10 种语言 120 仓完整候选矩阵

> 标记说明：`★` = `canary` 快跑集（每语言 2 仓，共 20 仓）；`↺` = `ratchet_replay` Git 历史重构回放集（每语言 3 仓，共 30 仓）。

| 语言 | `core-lib` (3) | `framework-service` (3) | `large-monorepo` (3) | `polyglot-boundary` (3) |
| --- | --- | --- | --- | --- |
| `rust` | `serde-rs/serde`, `dtolnay/anyhow`, `sharkdp/fd` | `tokio-rs/axum` ★↺, `hyperium/hyper`, `rayon-rs/rayon` | `BurntSushi/ripgrep` ★↺, `rust-lang/cargo`, `tokio-rs/tokio` | `clap-rs/clap`, `sharkdp/bat`, `tokio-rs/tracing` ↺ |
| `python` | `pallets/click`, `Textualize/rich`, `encode/httpx` | `fastapi/fastapi` ★↺, `pallets/flask` ★↺, `tornadoweb/tornado` ↺ | `django/django`, `sqlalchemy/sqlalchemy`, `celery/celery` | `psf/requests`, `pydantic/pydantic`, `pytest-dev/pytest` |
| `go` | `spf13/cobra` ★, `uber-go/zap` ↺, `prometheus/client_golang` | `gin-gonic/gin` ★↺, `gofiber/fiber`, `go-chi/chi` | `kubernetes/client-go`, `caddyserver/caddy`, `labstack/echo` | `cli/cli` ↺, `junegunn/fzf`, `stretchr/testify` |
| `java` | `google/gson` ★↺, `FasterXML/jackson-core`, `brettwooldridge/HikariCP` | `google/guice`, `resilience4j/resilience4j`, `square/retrofit` ↺ | `apache/commons-lang` ↺, `netty/netty`, `mockito/mockito` | `spring-projects/spring-petclinic` ★, `junit-team/junit5`, `mybatis/mybatis-3` |
| `kotlin` | `square/okio` ★, `arrow-kt/arrow`, `cashapp/turbine` | `InsertKoinIO/koin` ↺, `JetBrains/Exposed`, `ktorio/ktor` ↺ | `Kotlin/kotlinx.coroutines`, `detekt/detekt`, `kotest/kotest` | `square/okhttp` ★↺, `Kotlin/kotlinx.serialization`, `square/moshi` |
| `typescript` | `colinhacks/zod` ★↺, `pmndrs/zustand`, `fabian-hiller/valibot` | `honojs/hono` ★↺, `nestjs/nest`, `TanStack/query` | `trpc/trpc`, `vitest-dev/vitest`, `reduxjs/redux-toolkit` ↺ | `sveltejs/svelte`, `vitejs/vite`, `drizzle-team/drizzle-orm` |
| `tsx` | `emilkowalski/sonner`, `pmndrs/jotai`, `floating-ui/floating-ui` | `TanStack/router` ↺, `ariakit/ariakit`, `recharts/recharts` | `radix-ui/primitives` ★↺, `mantinedev/mantine`, `chakra-ui/chakra-ui` | `excalidraw/excalidraw` ★, `shadcn-ui/ui` ↺, `xyflow/xyflow` |
| `javascript` | `chalk/chalk`, `tj/commander.js`, `iamkun/dayjs` | `expressjs/express` ★↺, `fastify/fastify`, `koajs/koa` | `webpack/webpack` ↺, `mochajs/mocha`, `moment/luxon` | `axios/axios` ★↺, `lodash/lodash`, `sinonjs/sinon` |
| `bash` | `bats-core/bats-core` ★↺, `tmux-plugins/tpm`, `arzzen/git-quick-stats` ↺ | `pyenv/pyenv`, `rbenv/rbenv`, `bpkg/bpkg` | `ohmyzsh/ohmyzsh`, `Bash-it/bash-it`, `dokku/dokku` | `nvm-sh/nvm` ★↺, `acmesh-official/acme.sh`, `dylanaraps/neofetch` |
| `sql` | `pgvector/pgvector` ★↺, `pgpartman/pg_partman`, `pgmq/pgmq` | `PostgREST/postgrest` ★↺, `dbt-labs/dbt-utils`, `citusdata/pg_cron` | `timescale/timescaledb`, `citusdata/citus`, `supabase/postgres-meta` | `supabase/auth`, `supabase/pg_graphql`, `amacneil/dbmate` ↺ |

---

## 3. 评测器架构设计与五重免标注预言机

### 3.1 模块分层（`bench/corpus/`）

```text
scripts/corpus-primer.sh            # 固化一键开发者与 CI 入口（validate / baseline / diff / ab / replay）
bench/corpus/
├── corpus.toml                     # 唯一真理源：120 仓 40 位 SHA + 4 象限 + Canary/Replay 标签
├── braces_corpus.py                # 零外部依赖 Python 3.11+ CLI（validate / matrix / pin / sync / run / replay / snapshot / check-diff / compare-revs / diff）
├── corpus_manifest.py              # 清单强校验（10×12、4×3 象限、40 位 SHA、唯一性）与多维筛选
├── corpus_git.py                   # 隔离本地克隆缓存（~/.cache/braces-corpus）、重命名文件对提取、detached worktree 管理
├── corpus_runner.py                # 多轮中位数冷/热扫、SARIF 校验、缓存差分、棘轮闭环、路径级重定位历史回放
├── corpus_diff.py                  # 双阈值引擎耗时/RSS/规则漂移 Primer Diff 计算与中文 Markdown 渲染
└── corpus_primer.py                # 命名基线存储与 Git 版本 A/B 隔离编译缓存（~/.cache/braces-corpus/bins/）
```

### 3.2 三轨执行模型
- **`canary` 轨（20 仓）**：每语言覆盖 2 个高信噪比代表仓，本地镜像就绪后约 10–30 秒完成，作为每次修改 `braces-syntax` / `braces-semantic` / `packs/` 的日常快速回归。
- **`full` 轨（120 仓）**：覆盖全部 10 语言 × 4 象限 × 3 仓，作为发版前与 Nightly 全量回归门禁。
- **`replay` 轨（30 仓）**：在隔离 `git worktree` 中拉取 `default_replay_depth = 30` 步真实提交历史，在最老检查点执行 `braces ratchet init`，沿真实提交检查点推进至 `HEAD`，逐点验证 `braces check` 与重命名路径上的指纹重定位召回率。

### 3.3 五重免标注自动化预言机（Zero-Label Automated Oracles）

| 预言机 | 验证方式 | 阻断判定 |
| --- | --- | --- |
| **Oracle 1：零崩溃与 SARIF 契约** | `init`、`scan --no-cache --sarif`、`scan`、`ratchet init` 均返回 `rc == 0` 且 SARIF 2.1.0 结构合法 | 任意仓库新增失败即阻断 |
| **Oracle 2：存量棘轮一键闭环** | `braces ratchet init` 后立即执行 `braces check` 必须返回 `rc == 0` | 任意仓库由通变挂即阻断 |
| **Oracle 3：冷热缓存字节级等价** | 剥离耗时与缓存计数后，`--no-cache` 冷扫与 `redb` 热扫（及历史回放每步 `check` vs `check --no-cache`）输出 100% 相等 | 任意仓库出现 `cache_eq == false` 即阻断 |
| **Oracle 4：Primer 规则告警漂移** | 按 `(rule_id, repo)` 聚合 `+findings / -findings` 并按变化绝对值倒排展示 | 净增告警超过 `--max-new-findings-delta` 即阻断 |
| **Oracle 5：抗热抖动性能与 RSS 双阈值** | 支持 `--runs N` 取中位数；对比引擎内部 `cold_engine_ms` 与峰值 `cold_rss_mb` | 总引擎耗时同时满足 `> +25%` 且 `> +1500ms`，或单仓出现 `> +100%` 且 `> +800ms` 超线性离群点，或 RSS 同时满足 `> +25%` 且 `> +40MB` 时阻断；低于绝对噪声底线的波动仅记为 `[WARN]` |

---

## 4. 固化的差分对比命令与 CI/Nightly 规范

所有日常与自动化对比操作均已固化为单命令入口（默认隔离缓存于 `~/.cache/braces-corpus`，可通过 `BRACES_CORPUS_CACHE` 覆盖）：

```bash
# 1. 校验 10×12=120 仓矩阵配额与 40 位 SHA
./scripts/corpus-primer.sh validate

# 2. 固化当前 main 基线快照（默认 --runs 2 --with-replay）
./scripts/corpus-primer.sh baseline canary

# 3. 修改 braces 源码或规则后，一键对比当前工作区与 main 基线（自动编译 + Primer Diff + 回归门禁）
./scripts/corpus-primer.sh diff canary

# 4. 任意两个 Git 提交的自动 A/B 隔离编译对比（自动缓存历史二进制）
./scripts/corpus-primer.sh ab HEAD~1 canary

# 5. 发版前 / Nightly 全量 120 仓基线与回归
./scripts/corpus-primer.sh baseline full
./scripts/corpus-primer.sh diff full
```
