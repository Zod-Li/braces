---
name: blind-tdd
description: OS kernel-enforced blind TDD and Unix-protocol diff-scoped mutation workflow: workers cannot read or write test suites, blind-TDD subagents cannot read private implementations, and external mutation engines audit test strength with role-locked public-symbol projection.
---

# Blind TDD Isolation & Unix-Protocol Mutation Gate

> Note: When `braces onboard` / `braces sync-agents` is active, `PreTool` / `PostTool` / `Stop` hooks and `.git/hooks/pre-commit` enforce blind isolation and ratchet gates automatically.

1. **Run implementation and checks as `worker` (kernel blocks reading/writing `tests/**`, snapshots, specs, and mutation configs)**:
   ```bash
   braces sandbox run --role worker -- <command>
   ```

2. **Delegate test authoring and contract verification as `blind-tdd` (access restricted to public seams/contracts and tests)**:
   ```bash
   braces sandbox run --role blind-tdd -- <test_command>
   ```

3. **Run diff-scoped external mutation testing (`cargo-mutants` / `Stryker` / `PITest` / `mutmut` via `[mutation].command`) and unified deterministic gate**:
   ```bash
   braces mutate diff
   braces gate --path .
   ```
   Under `BRACES_SANDBOX_ROLE=blind-tdd` (CLI or MCP `braces_mutate_diff`), surviving and uncovered mutants are strictly projected upward to top-level public symbol buckets with zero source-line or operator leakage.
