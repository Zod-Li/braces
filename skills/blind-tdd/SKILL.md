---
name: blind-tdd
description: OS 内核级双盲测试与验证隔离规范：Worker 无法读取测试用例，Blind-TDD 子 Agent 无法读取私有业务实现，并以增量变异验证测试真伪。
---

# Blind TDD 双盲隔离与增量变异门禁

1. **以 Worker 角色运行实现与检查（内核封锁 `tests/**` 读取与契约写入）**：
   ```bash
   braces sandbox run --role worker -- <command>
   ```

2. **以 Blind-TDD 角色独立派生测试用例生成与契约验证（仅开放公开 Seam/契约）**：
   ```bash
   braces sandbox run --role blind-tdd -- <test_command>
   ```

3. **运行内循环 `< 10s` Diff-Scoped 增量变异与防删断言检查**：
   ```bash
   braces mutate diff
   braces check --path .
   ```
