# braces (`v1.1.0`)

> Deterministic, language-agnostic quality ratchet & agent governance engine (`MIT`).

`braces` is a single static Rust binary (`braces`, plus on-demand `bracesd`) enforcing deterministic software engineering invariants across **Claude Code**, **Antigravity**, **Cursor**, **Codex CLI**, and **OpenCode** with zero vendor lock-in.

## Core Capabilities (`M0–M5`)
- **10-Language Universal Best-Practice Packs (74 Built-In Rules: 12 Semantic Type-Predicated, 74 Persuasive Counterexample Descriptions)**: Rust, Python, Go, Java, Kotlin, TypeScript, TSX, JavaScript, Bash, and SQL out of the box with AST `ast-grep-core` rules, cross-file semantic type predicates (`WorkspaceTypeIndex`), strictly check-only fail-closed diagnostic feedback with concrete counterexample `description`s (never mutates target source files; coding agents perform all edits in full context guided by exact diagnostics), and per-language/per-rule overrides in `braces.toml` (see [packs/README.md](packs/README.md)).
- **Relocation-Aware `BLAKE3` Fingerprint Ratchet**: Preserves identity across refactors (`Tool + Rule + SymbolQualname + NormalizedAST`), blocks same-file debt swaps, and tracks escape hatches + test-assertion net drops.
- **`redb` + `bracesd` Incremental Cache & Polyglot Contracts**: Millisecond cached scans, unidirectional layer DAG firewall (`braces dag`), entrypoint reachability, and cross-language SQL/Rust/Python/Go/Java/TS contract isomorphism (`braces contracts`).
- **Event-Driven Zero-Trust Agent Runtime & 5-Agent Protocol**: OS kernel Seatbelt / Landlock / Merkle Witness (`braces sandbox run`), turnkey 1-command onboarding (`braces onboard`), native 5-agent hook/MCP/skill/Git-hook compiler (`braces sync-agents`), fail-closed `PreTool`/`PostTool`/`Stop` lifecycle hooks with bounded retry circuit breaker (`braces hook`), unified single-pass gate (`braces gate`), and stdio MCP JSON-RPC 2.0 (`braces mcp serve`).
- **4D Blast-Radius Governance & In-Toto v1.0**: Agent-context-isolated L1 approval (`braces guard accept`), Stage-2 contract locks, and SHA-256 diff-bound attestations (`braces attest`).
- **Unix-Protocol Diff-Scoped External Mutation & Blind-TDD Projection**: Orchestrates real external runners (`cargo-mutants`, `Stryker`, `PITest`, `mutmut`, `braces-jsonl`) strictly on changed production AST hunks (`braces mutate diff`), with 0ms non-mutable diff short-circuit, `SlotCache` pass caching, and role-locked `BlindTdd` public-symbol projection (`braces_mutate_diff`).
- **Native `TLA+ / TLC` Model Checking & Trace Refinement**: Convention-discovered `specs/**/*.tla` + `.cfg` + `tests/*.cfg` + `traces/*.jsonl` (`braces formal inspect|check|test|verify-traces`), transitive `EXTENDS`/`INSTANCE` `BLAKE3` caching, `-coverage 1` zero-count action anti-vacuity, negative violation tests, and `POSTCONDITION BracesTraceAccepted` JSONL trace refinement.
- **Counterexample Self-Immunity & Safe WASM Plugins**: `braces learn` rule synthesis + corpus backtest, fuel-metered `wasmi` plugins (`braces plugin`), and hermetic CI templates (`braces init-ci`).

## Installation
```bash
# Install from local clone (rustc >= 1.90)
cargo install --path crates/braces-cli --locked

# Or install directly from Git
cargo install --git https://github.com/Zod-Li/braces braces-cli --locked

# Or build a standalone release binary (./target/release/braces)
cargo build --release
```

## QuickStart (1-Command Turnkey Onboarding)
See the full onboarding & Trading integration guide in [docs/QUICKSTART.md](docs/QUICKSTART.md) and the 74 built-in rules catalog in [packs/README.md](packs/README.md).

```bash
cd /path/to/your-repo

# 1. One-command turnkey bootstrap:
#    - auto-detects languages & writes braces.toml
#    - snapshots brownfield debt baseline (grandfathers old debt, blocks new debt)
#    - installs zero-trust hooks/MCP/skills for Claude Code, Antigravity, Cursor, Codex, OpenCode
#    - installs executable .githooks/pre-commit & .git/hooks/pre-commit (`braces gate`)
#    - runs live gate verification
braces onboard

# 2. (Optional) Add remote CI / Merge Queue pipeline
braces init-ci --provider github-actions --out .github/workflows/braces.yml

# 3. Active CLI / inspection commands (also enforced automatically by PreTool/PostTool/Stop + Git hooks)
braces list-rules
braces gate
```

## Extending with Custom Rules
- **Declarative YAML**: Add rules under `lint/rules/<id>.yml` and paired `valid`/`invalid` tests under `lint/rule-tests/<id>-test.yml`, then run `braces test-rules`.
- **Counterexample Synthesis**: Auto-synthesize + backtest a rule from a before/after bug fix pair:
  ```bash
  braces learn --id my-rule --lang python --before bad.py --after good.py --message "Disallow unsafe pattern" --write
  ```

## Reference Examples
- [examples/rust-order-gate](examples/rust-order-gate): Rust order-reservation gate + native TLA+ model, negative test, and JSONL trace refinement (`specs/OrderReservation.tla`).
- [examples/java-spring-fintech](examples/java-spring-fintech): Java deterministic `Clock` injection & `BigDecimal` precision guardrails.
- [examples/polyglot-service](examples/polyglot-service): Cross-language SQL / Rust / Python / Go / TypeScript algebraic contract isomorphism.
