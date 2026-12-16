---
name: blind-tdd
description: OS kernel-enforced blind TDD and mutation isolation workflow: workers cannot read test suites, blind-TDD subagents cannot read private production implementations, and diff-scoped mutation verifies test quality.
---

# Blind TDD Isolation & Mutation Gate

> Note: When `braces onboard` / `braces sync-agents` is active, `PreTool` / `PostTool` / `Stop` hooks and `.git/hooks/pre-commit` enforce blind isolation and ratchet gates automatically. Use the CLI entrypoints below for explicit sandboxing and inner-loop mutation verification.

1. **Run implementation and checks as `worker` (kernel blocks reading `tests/**` and writing contracts)**:
   ```bash
   braces sandbox run --role worker -- <command>
   ```

2. **Delegate test authoring and contract verification as `blind-tdd` (access restricted to public seams/contracts)**:
   ```bash
   braces sandbox run --role blind-tdd -- <test_command>
   ```

3. **Run inner-loop `< 10s` diff-scoped mutation testing and unified deterministic gate**:
   ```bash
   braces mutate diff
   braces gate --path .
   ```
