# braces — Deterministic Agent Engineering Microkernel (`v2.0.0`)

Single-binary Rust workspace (`edition = "2024"`, MIT License) enforcing coding-time and pre-merge deterministic quality (`L1–L4` + `L6` local inner loop) across coding agents and languages with zero production runtime lock-in.

## Crate Topology (4-Layer Unidirectional DAG)
- **L0 (`crates/braces-ir`)**: Contracts, manifest schema (`schemars`), `BLAKE3` fingerprints, SARIF 2.1.0 codec, `AssuranceLevel` (`CodeProved` / `CodeBoundedChecked` / `SpecProvedUnbounded` / `SpecModelChecked` / `Unverified`).
- **L1 (`crates/braces-db`, `crates/braces-syntax`, `crates/braces-semantic`)**: `redb` cache (no daemon), embedded `ast-grep` / Tree-sitter rules & codemods (`type_infer` frozen, `-54.9%`), structural entropy & polyglot newtype-bypass checks, package-metadata DAG firewall (incl. `dag-intra-package-cycle`), codegen-first polyglot contracts.
- **L2 (`crates/braces-ratchet`, `crates/braces-sandbox`, `crates/braces-attest`, `crates/braces-mutate`, `crates/braces-formal`, `crates/braces-learn`)**: Sharded `(rule, file)` `Suppression Baseline` & plain TOML `Waiver`s, 3-`Principal` `$TMPDIR` `Projected View` + ACP (`agent-client-protocol 5.10.0`) / print headless dispatch + `rmcp 3.17.0` MCP server + Seatbelt/`landlock` (for `braces`-spawned processes only), 4D guard & attestations, in-diff external mutation gate + `TestBroker` + `Oracle Tautology` guard, formal proof drivers (`tree-sitter-tlaplus 1.5.0`, TLC, Apalache, Kani, Verus, CrossHair, Aeneas+Lean 4, Rocq), counterexample rule synthesizer.
- **L3 (`crates/braces-wasm-host`, `crates/braces-cli`, `fuzz/`)**: Safe-Rust fuel-metered `wasmi` plugin host, CI templates, single CLI (`braces`, incl. `codemod apply`/`rename` stdio LSP & `formal verify --driver`), standalone panic-free fuzz harness.

## Engineering Invariants
1. **Zero Unsafe & Zero Panics**: `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` across all crates.
2. **Strict Blind TDD**: Production `crates/*/src/**` MUST NEVER contain `#[cfg(test)]`, `Mock*`, `InMemory*`, or test hooks. All tests live in `crates/*/tests/*.rs` authored by an isolated Blind TDD subagent.
3. **Zero Unverified Rules & Entropy Ceilings**: Functions stay `<= 60` LOC, `CC <= 10`, `Cognitive <= 12`, `params <= 5`, zero bare `#[allow(...)]`.

## Architecture & Domain References
- **Glossary**: `GLOSSARY.md` (canonical terms: `Principal`, `Projected View`, `IsolationLevel`, `AssuranceLevel`, `Suppression Baseline`, `Waiver`, `TestBroker`, `Oracle Tautology`).
- **v2.0 Microkernel Spec**: `docs/architecture/specs/braces-v2-microkernel.md`.
- **ADRs**: `docs/adr/0001-*.md` through `docs/adr/0010-*.md`.

## Verification
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --no-fail-fast`
- `braces test-rules && braces check && braces dag && braces gate --ci`
- `cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings && cargo test --manifest-path fuzz/Cargo.toml --no-fail-fast`
- Red-team benchmark: `python3 bench/redteam/run_redteam.py`
