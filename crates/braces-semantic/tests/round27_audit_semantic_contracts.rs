use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, DiagnosticFinding, FileSemanticFacts,
};
use braces_semantic::{extract_file_semantic_facts_with_registry, verify_contract_bindings};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

fn extract_facts(rel_path: &str, lang: BracesLang, source: &str) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, &DagConfig::default(), None)
}

fn verify_pair(
    files: &[(&str, BracesLang, &str)],
    binding: ContractBindingSpec,
) -> Vec<DiagnosticFinding> {
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|(rel, lang, src)| extract_facts(rel, *lang, src))
        .collect();
    let cfg = ContractsConfig {
        bindings: vec![binding],
    };
    verify_contract_bindings(&facts, &cfg).findings
}

// ============================================================================
// S24 P1-1 — Quoted literal generics in TS <-> Python cross-language contracts
// ============================================================================

#[test]
fn round27_s24_p1_1_ts_and_python_quoted_angle_bracket_generics_align() {
    let ts_src = concat!(
        "export interface Payload {\n",
        "  items: Array<\"a>b\" | \"c\">;\n",
        "  mapping: Record<string, \"x>y\">;\n",
        "  tag: Readonly<\"a>b\">;\n",
        "}\n",
    );
    let py_src = concat!(
        "from typing import Literal\n",
        "from pydantic import BaseModel\n\n",
        "class Payload(BaseModel):\n",
        "    items: list[Literal[\"a]b\", \"c\"]]\n",
        "    mapping: dict[str, Literal[\"x]y\"]]\n",
        "    tag: Literal[\"a]b\"]\n",
    );
    let binding = ContractBindingSpec {
        name: "Payload".to_string(),
        invariants: vec![
            ContractInvariantKind::CompleteFields,
            ContractInvariantKind::AlignedNullability,
            ContractInvariantKind::LosslessNumericPrecision,
        ],
        sources: vec![
            ContractSourceSpec {
                lang: ContractLang::TypeScript,
                path: "web/payload.ts".to_string(),
                symbol: "Payload".to_string(),
            },
            ContractSourceSpec {
                lang: ContractLang::Python,
                path: "py/payload.py".to_string(),
                symbol: "Payload".to_string(),
            },
        ],
        field_aliases: BTreeMap::new(),
    };
    let findings = verify_pair(
        &[
            ("web/payload.ts", BracesLang::TypeScript, ts_src),
            ("py/payload.py", BracesLang::Python, py_src),
        ],
        binding,
    );
    assert!(
        findings.is_empty(),
        "TS quoted angle-bracket generics and Python Literal bracket generics must align with 0 findings, got: {findings:#?}"
    );
}

// ============================================================================
// S24 P1-4 — TS `Brand<Readonly<number>, ...>` & `Brand<Array<string>, ...>`
//            align cleanly with Rust `f64` & `Vec<String>`
// ============================================================================

#[test]
fn round27_s24_p1_4_ts_brand_nested_generics_align_with_rust() {
    let ts_src = concat!(
        "export type Brand<T, B extends string> = T & { readonly __brand: B };\n",
        "export type ReadonlyFloatPrice = Brand<Readonly<number>, \"ReadonlyFloatPrice\">;\n",
        "export type TaggedTags = Brand<Array<string>, \"TaggedTags\">;\n",
        "export interface Quote {\n",
        "  price: ReadonlyFloatPrice;\n",
        "  tags: TaggedTags;\n",
        "}\n",
    );
    let rs_src = concat!(
        "pub struct Quote {\n",
        "    pub price: f64,\n",
        "    pub tags: Vec<String>,\n",
        "}\n",
    );
    let binding = ContractBindingSpec {
        name: "Quote".to_string(),
        invariants: vec![
            ContractInvariantKind::CompleteFields,
            ContractInvariantKind::AlignedNullability,
            ContractInvariantKind::LosslessNumericPrecision,
        ],
        sources: vec![
            ContractSourceSpec {
                lang: ContractLang::TypeScript,
                path: "web/quote.ts".to_string(),
                symbol: "Quote".to_string(),
            },
            ContractSourceSpec {
                lang: ContractLang::Rust,
                path: "src/quote.rs".to_string(),
                symbol: "Quote".to_string(),
            },
        ],
        field_aliases: BTreeMap::new(),
    };
    let findings = verify_pair(
        &[
            ("web/quote.ts", BracesLang::TypeScript, ts_src),
            ("src/quote.rs", BracesLang::Rust, rs_src),
        ],
        binding,
    );
    assert!(
        findings.is_empty(),
        "TS Brand<Readonly<number>, ...> and Brand<Array<string>, ...> must align with Rust f64 and Vec<String>, got: {findings:#?}"
    );
}

// ============================================================================
// S25 P1-2 — TS `Omit</* strip secret */ BaseUser, "secret">` aligns with Rust
// ============================================================================

#[test]
fn round27_s25_p1_2_ts_commented_omit_aligns_with_rust_contract() {
    let ts_src = concat!(
        "export interface BaseUser {\n",
        "  id: string;\n",
        "  email: string;\n",
        "  secret: string;\n",
        "}\n",
        "export type PublicUser = Omit</* strip secret */ BaseUser, \"secret\">;\n",
    );
    let rs_src = concat!(
        "pub struct PublicUser {\n",
        "    pub id: String,\n",
        "    pub email: String,\n",
        "}\n",
    );
    let binding = ContractBindingSpec {
        name: "PublicUser".to_string(),
        invariants: vec![
            ContractInvariantKind::CompleteFields,
            ContractInvariantKind::AlignedNullability,
        ],
        sources: vec![
            ContractSourceSpec {
                lang: ContractLang::TypeScript,
                path: "web/user.ts".to_string(),
                symbol: "PublicUser".to_string(),
            },
            ContractSourceSpec {
                lang: ContractLang::Rust,
                path: "src/user.rs".to_string(),
                symbol: "PublicUser".to_string(),
            },
        ],
        field_aliases: BTreeMap::new(),
    };
    let findings = verify_pair(
        &[
            ("web/user.ts", BracesLang::TypeScript, ts_src),
            ("src/user.rs", BracesLang::Rust, rs_src),
        ],
        binding,
    );
    assert!(
        findings.is_empty(),
        "TS `Omit</* strip secret */ BaseUser, \"secret\">` must resolve and align with Rust PublicUser, got: {findings:#?}"
    );
}
