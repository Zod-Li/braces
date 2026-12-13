# braces — Deterministic Agent Engineering Engine (`v1.0.0`)

Single-binary Rust workspace (`edition = "2024"`, MIT License) enforcing 7-layer deterministic quality across coding agents and languages.

## Crate Topology (4-Layer Unidirectional DAG)
- **L0 (`crates/braces-ir`)**: Contracts, manifest schema (`schemars`), `BLAKE3` fingerprints, SARIF 2.1.0 codec, invariant IR.
- **L1 (`crates/braces-db`, `crates/braces-syntax`, `crates/braces-semantic`)**: `redb` + `bracesd` daemon, 8+ embedded Tree-sitter AST engine, escape hatches, structural entropy, DAG firewall, polyglot algebraic contracts.
- **L2 (`crates/braces-ratchet`, `crates/braces-sandbox`, `crates/braces-attest`, `crates/braces-mutate`, `crates/braces-formal`, `crates/braces-learn`)**: Relocation-aware fingerprint ratchet, OS Seatbelt/Landlock/Witness sandbox + 5-agent compiler + MCP server, 4D router & In-Toto attestations, diff-scoped AST mutation, single-source TLA+/PBT/Monitor + TLC trace conformance, counterexample rule synthesizer.
- **L3 (`crates/braces-wasm-host`, `crates/braces-cli`)**: Safe-Rust fuel-metered `wasmi` plugin host, CI/release-window guards, single CLI (`braces`).

## Engineering Invariants
1. **Zero Unsafe & Zero Panics**: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` across all crates.
2. **Strict Blind TDD**: Production `crates/*/src/**` MUST NEVER contain `#[cfg(test)]`, `Mock*`, `InMemory*`, or test hooks. All tests live in `crates/*/tests/*.rs` authored by an isolated Blind TDD subagent.
3. **Zero Unverified Rules & Entropy Ceilings**: Functions stay `<= 60` LOC, `CC <= 10`, `Cognitive <= 12`, `params <= 5`, zero bare `#[allow(...)]`.

## Verification
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --no-fail-fast`
- `braces test-rules && braces check && braces dag`
