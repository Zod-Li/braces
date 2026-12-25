# `braces` 常态化多语言开源基准验证套件（10×12 = 120 仓）

本目录固化了面向 `braces` 的常态化真实开源语料库评测体系（类 `rustc` Crater / `mypy_primer`），覆盖 `braces` 全部 **10 种内置规则语言 × 4 工程拓扑象限 × 3 仓 = 120 仓**，并锁死完整 **40 位 Git Commit SHA**。详细架构与矩阵选型规范见 [docs/architecture/specs/corpus-evaluator.md](../../docs/architecture/specs/corpus-evaluator.md)。

## 目录结构

| 文件 | 职责 |
| --- | --- |
| [corpus.toml](./corpus.toml) | `10×12 = 120` 仓锁定清单（`schema_version = "1.1"`；含 **20 仓 `canary`**、**30 仓 `ratchet_replay`**、每语言 4 象限各 3 仓） |
| [braces_corpus.py](./braces_corpus.py) | 零依赖 Python 3.11+ CLI（`validate` / `matrix` / `pin` / `sync` / `run` / `replay` / `snapshot` / `check-diff` / `compare-revs` / `diff`） |
| [corpus_manifest.py](./corpus_manifest.py) | `10×12` 配额、4 象限均衡、40 位 SHA 校验与矩阵渲染 |
| [corpus_git.py](./corpus_git.py) | 隔离本地缓存（`~/.cache/braces-corpus`）、重命名文件对提取与 detached `git worktree` 管理 |
| [corpus_runner.py](./corpus_runner.py) | 多轮中位数冷/热扫（`--runs N`）、SARIF 2.1.0、缓存字节级差分、棘轮闭环与路径级重定位历史回放 |
| [corpus_diff.py](./corpus_diff.py) | 基于引擎内部耗时 `cold_engine_ms` 与双阈值抗热抖动的自动 Primer Diff 报告生成器 |
| [corpus_primer.py](./corpus_primer.py) | 命名基线快照存储与历史 Git 提交隔离编译缓存（`~/.cache/braces-corpus/bins/`） |
| [scripts/corpus-primer.sh](../../scripts/corpus-primer.sh) | 固化的单命令开发者与 CI 统一入口 |

---

## 固化的一键差分对比命令

```bash
# 1. 校验 10×12=120 仓清单完整性并打印 10×4 矩阵分布
./scripts/corpus-primer.sh validate

# 2. 固化当前基线快照（默认 canary 20 仓 + --runs 2 中位数 + 历史回放，保存至 ~/.cache/braces-corpus/baselines/）
./scripts/corpus-primer.sh baseline canary

# 3. 修改 braces 源码或规则后，一键对比当前工作区与 main 基线（含双阈值回归门禁）
./scripts/corpus-primer.sh diff canary

# 4. 任意历史 Git 提交 vs 当前工作区的自动隔离编译 A/B 对比
./scripts/corpus-primer.sh ab HEAD~1 canary

# 5. 发版前 / Nightly 全量 120 仓同步、基线与回归
./scripts/corpus-primer.sh sync full
./scripts/corpus-primer.sh baseline full
./scripts/corpus-primer.sh diff full
```

> 可通过环境变量 `BRACES_CORPUS_CACHE` 覆盖本地隔离缓存路径，通过 `BRACES_CORPUS_RUNS` 调整中位数采样轮次（默认 `2`）。
