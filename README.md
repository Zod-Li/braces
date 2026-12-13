# braces

> Deterministic, language-agnostic quality ratchet & agent governance engine (`MIT`).

`braces` replaces fragile prompt-only rules and noisy count-based linters with a single static Rust binary embedding Tree-sitter, `ast-grep-core`, `BLAKE3` semantic fingerprints, cross-language escape-hatch accounting, and OASIS SARIF 2.1.0 output.

## M0 Capabilities
- **8+ Embedded Languages**: Java, Kotlin, Python, Rust, Go, TypeScript/TSX, JavaScript, SQL, YAML, JSON, Bash.
- **Relocation-Aware `BLAKE3` Fingerprints**: Refactoring/splitting functions preserves fingerprint identity (`Tool + Rule + SymbolQualname + NormalizedAST`), while same-file debt swaps fail closed.
- **Cross-Language Escape-Hatch Ledger**: Tracks `# noqa`, `# type: ignore`, `@SuppressWarnings`, `#[allow(...)]`, `@ts-ignore`, `//nolint`, `Any`, `unsafe`, `.unwrap()`, silent `catch`/`except: pass`, fabricated `getattr(..., literal)` domain defaults, and test-assertion net drops.
- **Mandatory Rule Self-Tests**: Every rule must include both `valid` and `invalid` test cases verified via `braces test-rules`.
- **SARIF 2.1.0 & JSON Schema**: Standard `braces scan --sarif ...` and `braces schema`.

## Quickstart
```bash
cargo build --release
./target/release/braces test-rules
./target/release/braces ratchet init
./target/release/braces check
```
