use std::collections::BTreeMap;
use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractField, ContractInvariantKind,
    ContractLang, ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    dag: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, dag, reg)
}

fn find_field<'a>(
    facts: &'a FileSemanticFacts,
    record: &str,
    field: &str,
) -> Result<&'a ContractField, String> {
    let fields = facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == record => {
                Some(fields.as_slice())
            }
            _ => None,
        })
        .ok_or_else(|| format!("missing record `{record}`"))?;
    fields
        .iter()
        .find(|f| f.canonical_name == field)
        .ok_or_else(|| format!("missing field `{field}` in `{record}`"))
}

// ============================================================================
// Seam S7 Resolution C — ByteArray / byte[] / &'a [u8] / bytes / Uint8Array
//                        all normalize to AlgebraicType::Bytes
// ============================================================================

#[test]
fn round24_s7_resolution_c_bytes_types_normalize_to_algebraic_bytes() -> TestResult {
    let dag = DagConfig::default();

    let kt = extract_facts(
        "src/Blob.kt",
        BracesLang::Kotlin,
        "class Blob(val payload: ByteArray)\n",
        &dag,
        None,
    );
    let java = extract_facts(
        "src/Blob.java",
        BracesLang::Java,
        "public class Blob { private byte[] payload; }\n",
        &dag,
        None,
    );
    let rust = extract_facts(
        "src/blob.rs",
        BracesLang::Rust,
        "pub struct Blob<'a> { pub payload: &'a [u8] }\n",
        &dag,
        None,
    );
    let py = extract_facts(
        "app/blob.py",
        BracesLang::Python,
        "from pydantic import BaseModel\nclass Blob(BaseModel):\n    payload: bytes\n",
        &dag,
        None,
    );
    let ts = extract_facts(
        "web/blob.ts",
        BracesLang::TypeScript,
        "export interface Blob { payload: Uint8Array; }\n",
        &dag,
        None,
    );

    for (label, facts) in [
        ("kotlin ByteArray", &kt),
        ("java byte[]", &java),
        ("rust &'a [u8]", &rust),
        ("python bytes", &py),
        ("ts Uint8Array", &ts),
    ] {
        let f = find_field(facts, "Blob", "payload")?;
        assert_eq!(
            f.ty,
            AlgebraicType::Bytes,
            "{label} must normalize to AlgebraicType::Bytes (not Sequence(Integer)), got: {:?}",
            f.ty
        );
    }

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "blob-bytes-polyglot".to_string(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Kotlin,
                    path: "src/Blob.kt".to_string(),
                    symbol: "Blob".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Java,
                    path: "src/Blob.java".to_string(),
                    symbol: "Blob".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/blob.rs".to_string(),
                    symbol: "Blob".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Python,
                    path: "app/blob.py".to_string(),
                    symbol: "Blob".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: "web/blob.ts".to_string(),
                    symbol: "Blob".to_string(),
                },
            ],
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    let report = verify_contract_bindings(&[kt, java, rust, py, ts], &cfg);
    assert!(
        report.findings.is_empty(),
        "cross-language Bytes contract must produce 0 findings, got: {:?}",
        report.findings
    );
    Ok(())
}

// ============================================================================
// Seam S8 — CommonJS `require` symbol bindings & DAG reachability
// ============================================================================

#[test]
fn round24_s8_commonjs_require_bindings_and_dag_reachability() -> TestResult {
    let tmp = TempDir::new()?;
    let entry_src = concat!(
        "const modNs = require(\"./ns_lib\");\n",
        "const { usedA, usedB: aliasedB } = require(\"./helpers\");\n",
        "const MemberFn = require(\"./member_mod\").OldExport;\n",
        "export function main() {\n",
        "    modNs.usedNs();\n",
        "    usedA();\n",
        "    aliasedB();\n",
        "    MemberFn();\n",
        "}\n",
    );
    let ns_src = concat!(
        "export function usedNs() {}\n",
        "export function deadNs() {}\n",
    );
    let helpers_src = concat!(
        "export function usedA() {}\n",
        "export function usedB() {}\n",
        "export function deadHelper() {}\n",
    );
    let member_src = concat!(
        "export function OldExport() {}\n",
        "export function deadMember() {}\n",
    );

    write_file(tmp.path(), "package.json", "{\"name\": \"demo-app\"}\n")?;
    write_file(tmp.path(), "src/main.ts", entry_src)?;
    write_file(tmp.path(), "src/ns_lib.ts", ns_src)?;
    write_file(tmp.path(), "src/helpers.ts", helpers_src)?;
    write_file(tmp.path(), "src/member_mod.ts", member_src)?;

    let dag = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/main.ts".to_string()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let f_main = extract_facts("src/main.ts", BracesLang::TypeScript, entry_src, &dag, Some(&registry));
    let f_ns = extract_facts("src/ns_lib.ts", BracesLang::TypeScript, ns_src, &dag, Some(&registry));
    let f_helpers = extract_facts("src/helpers.ts", BracesLang::TypeScript, helpers_src, &dag, Some(&registry));
    let f_member = extract_facts("src/member_mod.ts", BracesLang::TypeScript, member_src, &dag, Some(&registry));

    assert!(
        f_main.import_bindings.iter().any(|b| b.local_name == "aliasedB" && b.exported_name == "usedB"),
        "expected destructured CommonJS alias binding `aliasedB -> usedB`, got: {:?}",
        f_main.import_bindings
    );
    assert!(
        f_main.import_bindings.iter().any(|b| b.local_name == "MemberFn" && b.exported_name == "OldExport"),
        "expected member-access CommonJS binding `MemberFn -> OldExport`, got: {:?}",
        f_main.import_bindings
    );

    let report = analyze_architecture_dag_with_extra_edges(&[f_main, f_ns, f_helpers, f_member], &dag, &[])?;
    let dead_msgs: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "dead-unwired-public-symbol")
        .map(|f| f.message.as_str())
        .collect();

    for wired in ["`usedNs`", "`usedA`", "`usedB`", "`OldExport`"] {
        assert!(
            !dead_msgs.iter().any(|m| m.contains(wired)),
            "CommonJS-wired export {wired} must NOT be flagged dead; findings: {dead_msgs:?}"
        );
    }
    for dead in ["`deadNs`", "`deadHelper`", "`deadMember`"] {
        assert!(
            dead_msgs.iter().any(|m| m.contains(dead)),
            "unwired export {dead} must be flagged dead; findings: {dead_msgs:?}"
        );
    }
    Ok(())
}
