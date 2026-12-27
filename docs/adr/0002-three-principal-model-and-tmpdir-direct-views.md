---
Status: accepted
---

# 三主体模型与 `$TMPDIR` 工作区直拷视图

将运行时主体收敛为 `Orchestrator`、`Implementer`、`BlindTester` 三个 `Principal`，并通过 `ignore::WalkBuilder` + `globset` 将允许可见的工作区文件直接 `clonefile`/`copy` 到 `$TMPDIR/braces-views/<repo_id>/<tx>/` 物化 `Projected View`，在视图内初始化无历史的隔离 git 基线用于生成回写补丁。同文件内联测试（如 `#[cfg(test)]`、`doctest`）归类为 `Implementer` 拥有的白盒测试，盲测仅存在于独立测试文件，彻底消除 AST 脱敏与三路合并。

## Considered Options

- **六角色 + 三通道 AST 投影合并**：引入 `Architect`/`Contract`/`Verifier`/`EquivalenceJudge` 与等行号 AST 脱敏回拼。策略矩阵过于复杂，且宿主路径改写并非安全边界。
- **宿主原生 `git worktree` / `git archive`**：`worktree` 共享对象库导致 `git show HEAD:tests/...` 泄漏隐藏测试；`git add -A / write-tree` 会向主仓 `.git/objects/` 写入悬空松散对象并受 `.gitattributes` 的 `export-ignore` 影响。
- **三主体 + `$TMPDIR` 工作区直拷（采纳）**：对主仓 `.git/` 全程零读写，天然保留未提交改动且视图内不含历史与被隐藏文件；回写经 `--name-only` 角色写权限校验后通过 `git apply --3way` 仅合入主仓工作区。

## Consequences

- `BlindTester` 看到的公开 API 面由 `cargo public-api`、`tsc --emitDeclarationOnly`、`stubgen`/`griffe`、`go doc -all` 等成熟工具生成。
- 视图物化不依赖任何沙箱即可保证工作区内不存在被隐藏文件，且销毁仅需清理临时目录。
