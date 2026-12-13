---
name: zen-architecture
description: 自顶向下深模块与契约优先工作流：先执行 4D 爆炸半径分级、人类架构 ACCEPT 审批与 Stage-2 SHA-256 契约锁定，再进入实施与校验。
---

# Zen Architecture 确定性架构工作流

1. **4D 爆炸半径路由分类**：
   ```bash
   braces guard classify --changed <file1> <file2> --loc-delta <lines>
   ```
   - `fast-track`：单域小改动，直接实现并运行 `braces check`。
   - `zen-contract-first` / `human-l1-required`：必须先沉淀公开契约/Seam 骨架。

2. **人类 L1 ACCEPT 审批（禁止在 Agent 上下文内自批）**：
   ```bash
   braces guard accept --spec <spec_path> --approver "<human_handle>" --rationale "<reason>"
   ```

3. **锁定 Stage-2 契约并在 Stage-3 校验未被篡改**：
   ```bash
   braces guard lock-contracts --out .git/braces/contracts.lock.json --files <contract_files...>
   braces guard verify-stage3 --lock .git/braces/contracts.lock.json
   ```

4. **收敛分层 DAG 与跨语言契约同构**：
   ```bash
   braces dag --path .
   braces contracts --path .
   braces check --path .
   ```
