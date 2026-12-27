# braces (`v2.0.0`)

> Deterministic Agent Engineering Microkernel — **Orchestration + Ratchet + Role Isolation + Unified Verdict** (`MIT`).

`braces` is a single static Rust binary (`edition = "2024"`, zero `unsafe`, zero panics) that enforces deterministic `L1–L4` quality gates and strict role isolation across **Claude Code**, **Antigravity**, **Codex**, **Gemini CLI**, **Cursor**, **OpenCode**, and **GitHub Copilot CLI** with zero production runtime lock-in.

Instead of rewriting mature ecosystem linters, sandboxes, or theorem provers, `braces` orchestrates them, ingests SARIF/JSON diagnostics, applies a monotonic quality ratchet, and enforces fail-closed verdicts.

## Architecture: 4-Layer Unidirectional Crate DAG

| Layer | Crates | Responsibility |
| :--- | :--- | :--- |
| **L0** | `braces-ir` | Manifest schema (`schemars`), SARIF 2.1.0 codec, `BLAKE3` fingerprints, `AssuranceLevel` (`CodeProved` / `CodeBoundedChecked` / `SpecProvedUnbounded` / `SpecModelChecked` / `Unverified`), baseline schema |
| **L1** | `braces-db`, `braces-syntax`, `braces-semantic` | `redb` cache (no daemon), embedded `ast-grep` / Tree-sitter rule packs & codemods (`type_infer` frozen), structural entropy & refined-type constructor checks, package-metadata DAG firewall (`cargo metadata`, `go list`, workspace manifests), codegen-first polyglot contracts |
| **L2** | `braces-ratchet`, `braces-sandbox`, `braces-attest`, `braces-mutate`, `braces-formal`, `braces-learn` | Sharded `(rule, file)` `Suppression Baseline` & plain TOML `Waiver`s; 3-`Principal` `$TMPDIR` `Projected View` + ACP (`agent-client-protocol 5.10.0`) / print headless dispatch + `rmcp 3.17.0` MCP server + Seatbelt/`landlock` (for `braces`-spawned processes only); 4D guard & attestations; in-diff external mutation + `TestBroker` + `Oracle Tautology` guard; formal drivers (`tree-sitter-tlaplus 1.5.0`, TLC, Apalache, Kani, Verus, CrossHair, Aeneas+Lean 4, Rocq); counterexample rule synthesizer |
| **L3** | `braces-wasm-host`, `braces-cli` | Safe-Rust fuel-metered `wasmi` plugin host (bounded `StoreLimits`), CI templates, single `braces` CLI |

## Four-Layer Deterministic Quality Funnel (`L1–L4`) + Role Isolation

- **Role Isolation & Headless Subagents (`Principal` + `Projected View`)**: Converges runtime authority into 3 `Principal`s (`Orchestrator`, `Implementer`, `BlindTester`). Materializes history-free `Projected View`s in `$TMPDIR` (zero writes to the main `.git/`), compiles role policies into each agent's native sandbox (`IsolationLevel` `I0`–`I3`, never double-wrapping agent shells), dispatches via ACP (`agent-client-protocol 5.10.0`) or print-mode fallback, audits out-of-view access fail-closed, and validates write-back diffs before `git apply --3way`.
- **Layer 1 — Code Shape**: 10-language built-in `ast-grep` rule packs (`80` built-in rules, zero regression), refined-type constructor bypass detection (`shape-leaky-unvalidated-newtype`), control-state bit & complexity/passthrough entropy ceilings, and transactional `codemod apply` separated from read-only `check`/`gate`.
- **Layer 2 — Static Analysis & Ratchet**: Orchestrates external typed linters (`clippy`/`dylint`, `typescript-eslint`, `pyright`/`mypy` + `ruff`, `golangci-lint`, Error Prone) via SARIF 2.1.0, package-metadata DAG cycle detection, codegen-first contract drift checks (`sqlc`, `buf breaking`, `oasdiff`, `atlas`), ESLint-style sharded `(rule, file)` `Suppression Baseline`, and plain TOML `Waiver`s (`config/braces_waivers.toml` with `owner` + `expires`).
- **Layer 3 — Testing, Mutation & Blind-TDD**: Diff-scoped external mutation gating (`cargo-mutants --in-diff`, Stryker, PIT, `mutmut`) requiring surviving in-diff mutants to be killed or explicitly skipped with reason + expiry; sandboxed `TestBroker` returning structured `{test_id, outcome}` only; `Oracle Tautology` correlation guard; fail-closed `Stop` quarantine tombstone.
- **Layer 4 — Stratified Formal Assurance (`AssuranceLevel`)**: Proof drivers without custom theorem-prover frontends — `CodeProved` (Verus, Kani with unwinding assertions, Aeneas+Lean 4, Rocq), `CodeBoundedChecked` (bounded Kani, CrossHair/`deal`, CBMC), `SpecProvedUnbounded` (Apalache inductive), `SpecModelChecked` (TLC + `tree-sitter-tlaplus 1.5.0` + SANY + `Json.tla` `ndJsonDeserialize` trace refinement), and `Unverified` as the honest floor.

## `v2.0.0` Empirical Benchmarks

| Metric | Result |
| :--- | :--- |
| Production Codebase (`crates/*/src/**/*.rs`) | `66,658` non-comment LOC across `232` files, `dead_symbols = 0` (`braces dag`) |
| Legacy Code Eliminated | `rta.rs` (`-446` LOC), `type_infer/` (`-54.9%`), hand-written `sany_lex.rs` & `<= 500` trace literal encoder removed, M8 dedup (`-793` LOC) |
| Corpus Scan Performance (20-repo canary) | Cold scan latency **`-14.1%`**, Peak RSS **`-4.8%`**, `80/80` rules zero regression |
| Red-Team Adversarial Benchmark (`bench/redteam/`) | Executable end-to-end suite covering `M0–M7` bypass vectors (`python3 bench/redteam/run_redteam.py`) |

## Installation

### Option 1: Interactive Zero-Prereq Installer (`pnpm dlx` / `npx`)
```bash
pnpm dlx braces-cli
# or
npx braces-cli
```

### Option 2: Build from Source (`cargo`, `rustc >= 1.90`)
```bash
cargo install --path crates/braces-cli --locked
# or build a standalone release binary (./target/release/braces)
cargo build --release --locked
```

## QuickStart

See [docs/QUICKSTART.md](docs/QUICKSTART.md), [GLOSSARY.md](GLOSSARY.md), [docs/architecture/specs/braces-v2-microkernel.md](docs/architecture/specs/braces-v2-microkernel.md), and [docs/adr/](docs/adr/).

```bash
cd /path/to/your-repo

# 1. Onboard repository, baseline brownfield debt, configure agents & hooks
braces onboard --agents claude-code,antigravity,cursor,codex,opencode --skills blind-tdd,code-review

# 2. Run deterministic quality gates
braces test-rules
braces check
braces dag
braces gate --ci

# 3. Run M0-M7 adversarial red-team benchmark
python3 bench/redteam/run_redteam.py
```

## Extending with Custom Rules
- **Declarative YAML**: Add rules under `lint/rules/<id>.yml` and paired `valid`/`invalid` tests under `lint/rule-tests/<id>-test.yml`, then run `braces test-rules`.
- **Counterexample Synthesis**: Synthesize and backtest a rule from a before/after bug-fix pair:
  ```bash
  braces learn --id my-rule --lang python --before bad.py --after good.py --message "Disallow unsafe pattern" --write
  ```

## Reference Examples
- [examples/rust-order-gate](examples/rust-order-gate): Rust order-reservation gate + native TLA+ model, negative test, and JSONL trace refinement (`specs/OrderReservation.tla`).
- [examples/java-spring-fintech](examples/java-spring-fintech): Java deterministic `Clock` injection & `BigDecimal` precision guardrails.
- [examples/polyglot-service](examples/polyglot-service): Cross-language SQL / Rust / Python / Go / TypeScript contract verification.
