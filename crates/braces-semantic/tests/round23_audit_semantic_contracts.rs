use std::collections::BTreeMap;
use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, LayerSpec,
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

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn contract_cfg(
    name: &str,
    sources: Vec<ContractSourceSpec>,
    invariants: Vec<ContractInvariantKind>,
) -> ContractsConfig {
    ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: name.to_owned(),
            sources,
            invariants,
            field_aliases: BTreeMap::new(),
        }],
    }
}

// ============================================================================
// P1-3 — Go `import _ "..."` & Rust `extern crate foo as _;` blank imports
// ============================================================================

#[test]
fn round23_p1_3_go_blank_import_does_not_forge_local_binding_or_wire_dead_symbol() -> TestResult {
    let tmp = TempDir::new()?;
    write_file(tmp.path(), "go.mod", "module example.com/app\ngo 1.22\n")?;

    let main_src = concat!(
        "package main\n\n",
        "import _ \"example.com/app/internal/driver\"\n\n",
        "func main() {\n",
        "    driver.DeadDriverFunc()\n",
        "}\n",
    );
    let local_src = concat!(
        "package main\n\n",
        "type localDriver struct{}\n",
        "func (localDriver) DeadDriverFunc() {}\n",
        "var driver localDriver\n",
    );
    let driver_src = concat!(
        "package driver\n\n",
        "func DeadDriverFunc() {}\n",
    );

    write_file(tmp.path(), "cmd/app/main.go", main_src)?;
    write_file(tmp.path(), "cmd/app/local.go", local_src)?;
    write_file(tmp.path(), "internal/driver/driver.go", driver_src)?;

    let dag = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["cmd/app/main.go".to_string()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let f_main = extract_facts("cmd/app/main.go", BracesLang::Go, main_src, &dag, Some(&registry));
    let f_local = extract_facts("cmd/app/local.go", BracesLang::Go, local_src, &dag, Some(&registry));
    let f_driver = extract_facts(
        "internal/driver/driver.go",
        BracesLang::Go,
        driver_src,
        &dag,
        Some(&registry),
    );

    // Cross-package ImportEdge MUST still be preserved for side-effect blank import
    assert!(
        f_main
            .imports
            .iter()
            .any(|e| e.target_package.ends_with("driver") || e.target_package.contains("internal/driver") || e.target_package == "example.com/app"),
        "blank import must retain dependency ImportEdge, got: {:?}",
        f_main.imports
    );
    // Blank import MUST NOT forge a local symbol binding named `driver` or `_`
    assert!(
        !f_main
            .import_bindings
            .iter()
            .any(|b| b.local_name == "driver" || b.local_name == "_"),
        "blank import `_` must NOT create local symbol binding, got: {:?}",
        f_main.import_bindings
    );

    let report = analyze_architecture_dag_with_extra_edges(&[f_main, f_local, f_driver], &dag, &[])?;
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.file_path == "internal/driver/driver.go"
                && f.message.contains("`DeadDriverFunc`")
        }),
        "`internal/driver.DeadDriverFunc` must be flagged as dead-unwired-public-symbol, got: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn round23_p1_3_rust_extern_crate_blank_alias_emits_edge_without_local_binding() {
    let dag = DagConfig::default();
    let rs_src = concat!(
        "extern crate foo as _;\n",
        "use _::Bar;\n",
        "pub fn entry() {}\n",
    );
    let facts = extract_facts("crates/app/src/lib.rs", BracesLang::Rust, rs_src, &dag, None);

    // Dependency edge to `foo` is preserved (exactly once: from `extern crate`, NOT via `use _::Bar`)
    let foo_edges: Vec<_> = facts
        .imports
        .iter()
        .filter(|e| e.target_package == "foo")
        .collect();
    assert_eq!(
        foo_edges.len(),
        1,
        "`extern crate foo as _;` must emit exactly one dependency edge to `foo` (and `use _::Bar` must not resolve `_` -> `foo`), got: {:?}",
        facts.imports
    );
    assert!(
        !facts
            .import_bindings
            .iter()
            .any(|b| b.local_name == "foo" || b.local_name == "_"),
        "`extern crate foo as _;` must NOT bind `foo` or `_` locally, got: {:?}",
        facts.import_bindings
    );
}

// ============================================================================
// P1-4 & P2-3a — Kotlin header variants must not escape JVM DAG firewall
// ============================================================================

#[test]
fn round23_p1_4_p2_3a_kotlin_header_variants_enforced_by_dag_firewall() -> TestResult {
    let tmp = TempDir::new()?;
    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "core".to_string(),
                rank: 0,
                packages: vec!["com.example.core".to_string()],
            },
            LayerSpec {
                name: "infra".to_string(),
                rank: 1,
                packages: vec!["com.example.infra".to_string()],
            },
        ],
        ..DagConfig::default()
    };

    let files: &[(&str, &str)] = &[
        (
            "src/main/kotlin/com/example/infra/Secret.kt",
            "package com.example.infra\nclass Secret\n",
        ),
        (
            "src/main/kotlin/com/example/core/SpaceColon.kt",
            "@file : JvmName(\"SpaceColon\")\npackage com.example.core\nimport com.example.infra.Secret\nclass A(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/GenericAnno.kt",
            "@file:MyGeneric<List<String>>(\"arg\")\npackage com.example.core\nimport com.example.infra.Secret\nclass B(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/BracketList.kt",
            "@file : [JvmName(\"A\") Suppress(\"B\")]\npackage com.example.core\nimport com.example.infra.Secret\nclass C(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/FourQuote.kt",
            "@file:Suppress(\"\"\"foo\"\"\"\")\npackage com.example.core\nimport com.example.infra.Secret\nclass D(val s: Secret)\n",
        ),
    ];

    for &(rel, content) in files {
        write_file(tmp.path(), rel, content)?;
    }

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|&(rel, content)| extract_facts(rel, BracesLang::Kotlin, content, &dag, Some(&registry)))
        .collect();

    for f in facts.iter().skip(1) {
        assert_eq!(
            f.package, "com.example.core",
            "Kotlin file `{}` must resolve package `com.example.core`",
            f.file_path
        );
    }

    let report = analyze_architecture_dag_with_extra_edges(&facts, &dag, &[])?;
    for &(rel, _) in &files[1..] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.file_path == rel && f.rule_id == "dag-layer-direction-violation"),
            "Kotlin file `{rel}` must not escape DAG firewall, got: {:?}",
            report.findings
        );
    }
    Ok(())
}

// ============================================================================
// P2-2 — Unsigned integer intrinsic NonNegative refinement satisfaction
// ============================================================================

#[test]
fn round23_p2_2_unsigned_int_intrinsic_non_negative_refinement_satisfaction() {
    let dag = DagConfig::default();

    let rs_u64 = extract_facts(
        "src/qty.rs",
        BracesLang::Rust,
        "pub struct Item { pub qty: u64 }\n",
        &dag,
        None,
    );
    let py_nonneg = extract_facts(
        "app/qty.py",
        BracesLang::Python,
        "from pydantic import BaseModel, NonNegativeInt\nclass Item(BaseModel):\n    qty: NonNegativeInt\n",
        &dag,
        None,
    );
    let sql_nonneg = extract_facts(
        "db/qty.sql",
        BracesLang::Sql,
        "CREATE TABLE items (qty BIGINT NOT NULL CHECK (qty >= 0));\n",
        &dag,
        None,
    );

    // Rust u64 <-> Python NonNegativeInt (preserved_refinements + lossless_numeric_precision) -> 0 finding
    let rep_py = verify_contract_bindings(
        &[rs_u64.clone(), py_nonneg],
        &contract_cfg(
            "rs-u64-py-nonneg",
            vec![
                src_spec(ContractLang::Rust, "src/qty.rs", "Item"),
                src_spec(ContractLang::Python, "app/qty.py", "Item"),
            ],
            vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::PreservedRefinements,
            ],
        ),
    );
    assert!(
        rep_py.findings.is_empty(),
        "Rust u64 <-> Python NonNegativeInt must produce 0 findings, got: {:?}",
        rep_py.findings
    );

    // Rust u64 <-> SQL BIGINT CHECK (qty >= 0) (preserved_refinements) -> 0 finding
    let rep_sql = verify_contract_bindings(
        &[rs_u64, sql_nonneg],
        &contract_cfg(
            "rs-u64-sql-nonneg",
            vec![
                src_spec(ContractLang::Rust, "src/qty.rs", "Item"),
                src_spec(ContractLang::Sql, "db/qty.sql", "items"),
            ],
            vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::PreservedRefinements,
            ],
        ),
    );
    assert!(
        rep_sql.findings.is_empty(),
        "Rust u64 <-> SQL CHECK (qty >= 0) must produce 0 findings, got: {:?}",
        rep_sql.findings
    );
}

#[test]
fn round23_p2_2_branded_newtype_and_nonzero_vs_unsigned_still_emit_erased() {
    let dag = DagConfig::default();
    let rs_branded = extract_facts(
        "src/branded.rs",
        BracesLang::Rust,
        "pub struct OrderId(u64);\nimpl OrderId { pub fn try_new(v: u64) -> Result<Self, ()> { if v > 0 { Ok(Self(v)) } else { Err(()) } } }\npub struct Order { pub id: OrderId }\n",
        &dag,
        None,
    );
    let rs_nz = extract_facts(
        "src/nz.rs",
        BracesLang::Rust,
        "use std::num::NonZeroU64;\npub struct Order { pub id: NonZeroU64 }\n",
        &dag,
        None,
    );
    let go_u64 = extract_facts(
        "pkg/order.go",
        BracesLang::Go,
        "package pkg\ntype Order struct { Id uint64 }\n",
        &dag,
        None,
    );

    for (name, rs_facts, rs_path) in [
        ("branded-vs-go-u64", rs_branded, "src/branded.rs"),
        ("nzu64-vs-go-u64", rs_nz, "src/nz.rs"),
    ] {
        let rep = verify_contract_bindings(
            &[rs_facts, go_u64.clone()],
            &contract_cfg(
                name,
                vec![
                    src_spec(ContractLang::Rust, rs_path, "Order"),
                    src_spec(ContractLang::Go, "pkg/order.go", "Order"),
                ],
                vec![
                    ContractInvariantKind::CompleteFields,
                    ContractInvariantKind::PreservedRefinements,
                ],
            ),
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "contract-refinement-erased"),
            "`{name}` must emit contract-refinement-erased, got: {:?}",
            rep.findings
        );
    }
}
