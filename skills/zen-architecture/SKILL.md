---
name: zen-architecture
description: Top-down deep-module and contract-first workflow: classify 4D blast radius, obtain human L1 ACCEPT approval, lock Stage-2 SHA-256 contracts, then implement and verify.
---
<!-- Managed by braces -->

# Zen Architecture Deterministic Workflow

> Note: Once Stage-2 contracts are locked in `.git/braces/contracts.lock.json`, the zero-trust `PreTool` and `Stop` hooks automatically block implementation agents from modifying locked contracts.

1. **Classify 4D blast-radius routing track**:
   ```bash
   braces guard classify --changed <file1> <file2> --loc-delta <lines>
   ```
   - `fast-track`: small single-domain change; implement directly and run `braces gate`.
   - `zen-contract-first` / `human-l1-required`: stabilize public contracts/seams first.

2. **Obtain human L1 ACCEPT approval (self-approval inside agent context is forbidden)**:
   ```bash
   braces guard accept --spec <spec_path> --approver "<human_handle>" --rationale "<reason>"
   ```

3. **Lock Stage-2 contracts and verify Stage-3 integrity**:
   ```bash
   braces guard lock-contracts --out .git/braces/contracts.lock.json --files <contract_files...>
   braces guard verify-stage3 --lock .git/braces/contracts.lock.json
   ```

4. **Verify unified deterministic gate (rules, ratchet, layer DAG, polyglot contracts, Stage-3 locks)**:
   ```bash
   braces gate --path .
   ```
