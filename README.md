# braces (`v1.0.0`)

> Deterministic, language-agnostic quality ratchet & agent governance engine (`MIT`).

`braces` is a single static Rust binary (`braces`, plus on-demand `bracesd`) enforcing deterministic software engineering invariants across **Claude Code**, **Antigravity**, **Cursor**, **Codex CLI**, and **OpenCode** with zero vendor lock-in.

## Core Capabilities (`M0–M5`)
- **8+ Embedded Languages & Semantic Rules**: Java, Kotlin, Python, Rust, Go, TypeScript/TSX, JavaScript, SQL, YAML, JSON, Bash with AST `ast-grep-core` rules, type predicates, and syntax-verified codemod auto-fixes (`braces fix`).
- **Relocation-Aware `BLAKE3` Fingerprint Ratchet**: Preserves identity across refactors (`Tool + Rule + SymbolQualname + NormalizedAST`), blocks same-file debt swaps, and tracks escape hatches + test-assertion net drops.
- **`redb` + `bracesd` Incremental Cache & Polyglot Contracts**: Millisecond cached scans, unidirectional layer DAG firewall (`braces dag`), entrypoint reachability, and cross-language SQL/Rust/Python/Go/Java/TS contract isomorphism (`braces contracts`).
- **OS Kernel Cognitive Isolation & 5-Agent Protocol**: macOS Seatbelt / Linux Landlock / Merkle Witness (`braces sandbox run`), 5-agent config compiler (`braces sync-agents`), `< 15ms` hooks (`braces hook`), and stdio MCP JSON-RPC 2.0 (`braces mcp serve`).
- **4D Blast-Radius Governance & In-Toto v1.0**: Agent-context-isolated L1 approval (`braces guard accept`), Stage-2 contract locks, and SHA-256 diff-bound attestations (`braces attest`).
- **Diff-Scoped Mutation & Metamorphic Oracles**: `< 10s` AST mutation gate on changed hunks (`braces mutate`) and Hypothesis/`proptest`/jqwik/`rapid`/`fast-check` oracle scaffolding.
- **Single-Source Invariants & TLC Trace Refinement**: Unified `invariants/*.toml` projection to TLA+ `.tla`/`.cfg`, `proptest`, and Rust/Python/Java monitors + JSONL conformance (`braces formal verify-traces --tlc-jar ...`).
- **Counterexample Self-Immunity & Safe WASM Plugins**: `braces learn` rule synthesis + corpus backtest, fuel-metered `wasmi` plugins (`braces plugin`), CI templates (`braces init-ci`), and UTC freeze guards (`braces check-release-window`).

## Quickstart
```bash
cargo build --release
./target/release/braces test-rules
./target/release/braces ratchet init
./target/release/braces check
./target/release/braces dag
```
