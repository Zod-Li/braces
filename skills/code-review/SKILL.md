---
name: code-review
description: Deterministic code review checklist based on AST rule self-tests, zero-tolerance escape-hatch scans, DAG layering, contract isomorphism, and In-Toto v1.0 attestations.
---
<!-- Managed by braces -->

# Deterministic Code Review Protocol

> Note: The zero-trust `Stop` hook and Git `pre-commit` hook automatically run `braces gate`. Run these CLI commands explicitly for SARIF export and cryptographic PR attestation.

1. **Run the unified single-pass gate (rule self-tests, ratchet, DAG, contracts, Stage-3 contract lock) and export SARIF**:
   ```bash
   braces gate --path .
   braces check --path . --sarif braces.sarif
   ```

2. **Sign an In-Toto v1.0 attestation bound to the exact PR diff**:
   ```bash
   git diff > /tmp/pr.diff
   braces attest sign --diff-file /tmp/pr.diff --role verifier
   ```
