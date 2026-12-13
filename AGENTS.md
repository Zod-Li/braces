# braces — Deterministic Agent Engineering Engine

Single-binary Rust workspace (`edition = "2024"`, MIT License) enforcing deterministic quality across coding agents and languages.

## Crate Topology (Strict Unidirectional DAG)
- `crates/braces-ir`: L0 contracts, `braces.toml` schema (`schemars`), `BLAKE3` semantic fingerprints, SARIF 2.1.0 codec.
- `crates/braces-syntax`: L1 embedded 8-language Tree-sitter + `ast-grep-core` rules, escape-hatch ledger, structural entropy metrics.
- `crates/braces-ratchet`: L1 relocation-aware fingerprint ratchet, monotonic tightening, test-assertion delta guard.
- `crates/braces-cli`: L3 single static CLI binary (`braces`).
- `packs/`: Built-in YAML rules and `valid`/`invalid` self-tests (`java`, `rust`, `python`, `go`, `typescript`).

## Engineering Invariants
1. **Zero Unsafe & Zero Panics in Production**: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` across all crates.
2. **Strict Blind TDD**: Production source (`crates/*/src/*.rs`) MUST NEVER contain `#[cfg(test)]`, `Mock*`, `InMemory*`, or test hooks. All tests live in `crates/*/tests/*.rs` authored by an isolated Blind TDD subagent.
3. **Zero Unverified Rules**: Every YAML rule MUST carry a matching rule-test with both `valid` and `invalid` cases.

## Commands
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo run --bin braces -- test-rules && cargo run --bin braces -- check`
