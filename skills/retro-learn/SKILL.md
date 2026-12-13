---
name: retro-learn
description: 从人类纠偏或 Bug 修复的前后样本中提取 AST 规则、自动回测全仓误报率并固化进 L2 门禁，同时控制 AGENTS.md 熵预算。
---

# Retro Learn 反例自免疫工作流

1. **从错误样本与修复样本自动合成 AST 规则与 `valid`/`invalid` 自测**：
   ```bash
   braces learn \
     --id <rule-id> \
     --lang <rust|java|python|go|ts|kotlin> \
     --before <bad_snippet_file> \
     --after <good_snippet_file> \
     --message "<diagnostic_message>" \
     --write
   ```

2. **验证全套规则自测通过并检查提示词熵预算（`AGENTS.md <= 80` 行）**：
   ```bash
   braces test-rules --path .
   braces check --path .
   ```
