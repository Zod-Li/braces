//! Standalone panic-free fuzz entry points covering all 5 `braces` attack surfaces.

use braces_formal::{
    audit_kani_rust_source, audit_lean4_source, audit_rocq_source, audit_verus_source,
    parse_cfg_metadata, parse_jsonl_frames, parse_tla_module, validate_lean4_print_axioms,
    validate_rocq_assumptions,
};
use braces_ir::{BracesManifest, WaiverFile, from_sarif_json, is_valid_iso_date};
use braces_ratchet::{extract_waiver_id, scan_inline_suppressions};
use braces_sandbox::{extract_failure_actual_values, detect_oracle_tautology};
use braces_semantic::{
    parse_cargo_machete_findings, parse_clippy_json_findings, parse_depcruise_json_findings,
    parse_eslint_json_findings, parse_go_arch_lint_json_findings, parse_go_deadcode_json_findings,
    parse_go_vet_json_findings, parse_knip_json_findings, parse_mypy_output_findings,
    parse_pyright_json_findings, parse_sarif_findings,
};
use braces_syntax::{
    BracesLang, count_tree_sitter_comments, load_codemod_spec_yaml, scan_source_header,
};
use braces_wasm_host::execute_wasm_plugin;

/// Attack surface 1: Multi-language Tree-sitter, waiver AST, and formal prover cheat scanners.
pub fn fuzz_surface_source_scanners(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = scan_inline_suppressions("fuzz.rs", &text);
    let _ = scan_inline_suppressions("fuzz.py", &text);
    let _ = scan_inline_suppressions("fuzz.ts", &text);
    let _ = scan_inline_suppressions("fuzz.go", &text);
    let _ = scan_inline_suppressions("fuzz.java", &text);
    let _ = scan_inline_suppressions("fuzz.kt", &text);
    let _ = extract_waiver_id(&text);
    let _ = count_tree_sitter_comments(BracesLang::Rust, &text);
    let _ = scan_source_header(BracesLang::Rust, &text);
    let _ = scan_source_header(BracesLang::Go, &text);
    let _ = audit_lean4_source(&text);
    let _ = validate_lean4_print_axioms(&text);
    let _ = audit_rocq_source(&text);
    let _ = validate_rocq_assumptions(&text);
    let _ = audit_kani_rust_source(&text);
    let _ = audit_verus_source(&text, "fuzz.rs", &[], None, "2026-12-26");
}

/// Attack surface 2: Manifest TOML, Waiver TOML, Codemod YAML, ISO dates, and SARIF 2.1.0 codecs.
pub fn fuzz_surface_codecs(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = toml::from_str::<BracesManifest>(&text);
    let _ = BracesManifest::parse_toml(&text);
    let _ = WaiverFile::parse_toml(&text);
    let _ = is_valid_iso_date(&text);
    let _ = load_codemod_spec_yaml(&text);
    let _ = from_sarif_json(&text);
    let _ = parse_sarif_findings("fuzz", &text);
}

/// Attack surface 3: External linter/dead-code parsers & Oracle tautology guard.
pub fn fuzz_surface_external_and_oracle(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = parse_go_deadcode_json_findings(&text);
    let _ = parse_cargo_machete_findings(&text);
    let _ = parse_depcruise_json_findings(&text);
    let _ = parse_go_arch_lint_json_findings(&text);
    let _ = parse_clippy_json_findings(&text);
    let _ = parse_mypy_output_findings(&text);
    let _ = parse_pyright_json_findings(&text);
    let _ = parse_go_vet_json_findings(&text);
    let _ = parse_eslint_json_findings(&text);
    let _ = parse_knip_json_findings(&text);
    let prior = extract_failure_actual_values(&text);
    let _ = detect_oracle_tautology(&text, &prior);
}

/// Attack surface 4: `tree-sitter-tlaplus` module parser, `.cfg` parser, and NDJSON trace frames.
pub fn fuzz_surface_tla_and_traces(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = parse_tla_module(&text);
    let _ = parse_cfg_metadata(&text);
    let _ = parse_jsonl_frames(data);
}

/// Attack surface 5: Fuel- and memory-bounded `wasmi` plugin host execution.
pub fn fuzz_surface_wasm_host(data: &[u8]) {
    let dir = match tempfile::TempDir::new() {
        Ok(d) => d,
        Err(_) => return,
    };
    let wasm_path = dir.path().join("fuzz.wasm");
    if std::fs::write(&wasm_path, data).is_err() {
        return;
    }
    let src = String::from_utf8_lossy(data);
    let _ = execute_wasm_plugin(&wasm_path, &[("fuzz.rs", "rust", &src)], 100_000);
}
