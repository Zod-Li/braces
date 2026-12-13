---
name: code-review
description: 基于确定性扫描、逃生舱零容忍与 In-Toto v1.0 证明束的自动化代码审查清单。
---

# Deterministic Code Review 审查协议

1. **校验 AST 规则自测集、棘轮基线、DAG 分层与契约同构**：
   ```bash
   braces test-rules --path .
   braces check --path . --sarif braces.sarif
   braces dag --path .
   braces contracts --path .
   ```

2. **校验 Stage-3 契约未被篡改并签发 In-Toto v1.0 证明**：
   ```bash
   git diff > /tmp/pr.diff
   braces attest sign --diff-file /tmp/pr.diff --role verifier
   ```
