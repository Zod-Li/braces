---
name: blind-tdd
description: OS kernel-enforced blind TDD and mutation isolation workflow: workers cannot read test suites, blind-TDD subagents cannot read private production implementations, and diff-scoped mutation verifies test quality.
---
<!-- Managed by braces -->

# Blind TDD Isolation & Mutation Gate

> Note: When `braces sync-agents` is active, IDE `PreToolUse` / `PostToolUse` / `Stop` hooks enforce role-agnostic zero-trust gates (control-plane immutability, Stage-2 locked contract protection, L1 `force_ask`, AST/ratchet checks, and `braces gate`). Enforce OS kernel-level (`Seatbelt` / `Landlock` + `MerkleWitness`) dual-blind read/write isolation for subprocess commands by wrapping them with `braces sandbox run --role`:

1. **Author contracts as `contract` (Stage 2; kernel blocks reading `tests/**`)**:
   ```bash
   braces sandbox run --role contract -- <typecheck_command>
   ```

2. **Implement production code and checks as `worker` (Stage 3; kernel blocks reading `tests/**` and writing `**/contracts.*` / `**/ports.*`)**:
   ```bash
   braces sandbox run --role worker -- <build_or_check_command>
   ```

3. **Delegate test authoring and verification as `blind-tdd` (Stage 3; kernel blocks private `crates/*/src/**` and verifies protected paths via `MerkleWitness`)**:
   ```bash
   braces sandbox run --role blind-tdd -- <test_command>
   ```

4. **Run inner-loop `< 10s` diff-scoped mutation testing and unified deterministic gate**:
   ```bash
   braces mutate diff
   braces gate --path .
   ```
