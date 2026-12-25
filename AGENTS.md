# braces — Deterministic Agent Engineering Microkernel (`v1.1.0`)

Single-binary Rust workspace (`edition = "2024"`, MIT License) enforcing coding-time and pre-merge deterministic quality (`L1–L4` + `L6` local inner loop) across coding agents and languages with zero production runtime lock-in.

## Crate Topology (4-Layer Unidirectional DAG)
- **L0 (`crates/braces-ir`)**: Contracts, manifest schema (`schemars`), `BLAKE3` fingerprints, SARIF 2.1.0 codec, semantic IR.
- **L1 (`crates/braces-db`, `crates/braces-syntax`, `crates/braces-semantic`)**: `redb` + `bracesd` daemon, 8+ embedded Tree-sitter AST engine, 0%-FP test/mutation escape hatches, structural entropy, DAG firewall, polyglot algebraic contracts.
- **L2 (`crates/braces-ratchet`, `crates/braces-sandbox`, `crates/braces-attest`, `crates/braces-mutate`, `crates/braces-formal`, `crates/braces-learn`)**: Relocation-aware fingerprint ratchet, OS Seatbelt/Landlock/Witness sandbox + 5-agent compiler + MCP server, 4D router & In-Toto attestations, Unix-protocol diff-scoped external mutation gate + Blind-TDD symbol projection, native `TLA+ / TLC` model checker + trace refinement, counterexample rule synthesizer.
- **L3 (`crates/braces-wasm-host`, `crates/braces-cli`)**: Safe-Rust fuel-metered `wasmi` plugin host, CI templates, single CLI (`braces`).

## Engineering Invariants
1. **Zero Unsafe & Zero Panics**: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` across all crates.
2. **Strict Blind TDD**: Production `crates/*/src/**` MUST NEVER contain `#[cfg(test)]`, `Mock*`, `InMemory*`, or test hooks. All tests live in `crates/*/tests/*.rs` authored by an isolated Blind TDD subagent.
3. **Zero Unverified Rules & Entropy Ceilings**: Functions stay `<= 60` LOC, `CC <= 10`, `Cognitive <= 12`, `params <= 5`, zero bare `#[allow(...)]`.

## Verification
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --no-fail-fast`
- `braces test-rules && braces check && braces dag && braces gate`
