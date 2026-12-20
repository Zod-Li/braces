---
name: retro-learn
description: Synthesize deterministic AST rules from before/after bug-fix pairs, backtest across the repository corpus to verify zero false positives, and enforce AGENTS.md prompt line budgets.
---
<!-- Managed by braces -->

# Retro Learn Counterexample Self-Immunity Workflow

1. **Synthesize an AST rule and `valid`/`invalid` self-tests from a failing/fixed snippet pair**:
   ```bash
   braces learn \
     --id <rule-id> \
     --lang <rust|java|python|go|ts|kotlin> \
     --before <bad_snippet_file> \
     --after <good_snippet_file> \
     --message "<diagnostic_message>" \
     --write
   ```

2. **Verify all rule self-tests pass and check prompt entropy budgets (`AGENTS.md <= 80` lines)**:
   ```bash
   braces test-rules --path .
   braces check --path .
   ```
