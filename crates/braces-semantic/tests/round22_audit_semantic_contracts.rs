use std::collections::BTreeMap;
use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractField, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, LayerSpec, RefinementKind,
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
    col: &str,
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
        .ok_or_else(|| format!("missing record `{record}` in {:?}", facts.declarations))?;
    fields
        .iter()
        .find(|f| f.canonical_name == col)
        .ok_or_else(|| format!("missing field `{col}` in `{record}`"))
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
// P1-3 — JVM Java / Kotlin / package-info.java DAG & import extraction
// ============================================================================

#[test]
fn round22_p1_3_jvm_java_kotlin_package_info_dag_and_import_extraction() -> TestResult {
    let tmp = TempDir::new()?;
    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_string(),
                rank: 0,
                packages: vec!["com.acme.domain".into(), "com.acme.in.core".into()],
            },
            LayerSpec {
                name: "infra".to_string(),
                rank: 1,
                packages: vec!["com.acme.infra".into(), "staticdata".into()],
            },
        ],
        ..DagConfig::default()
    };

    let files: &[(&str, BracesLang, &str)] = &[
        (
            "src/main/java/com/acme/infra/Secret.java",
            BracesLang::Java,
            "package com.acme.infra;\npublic class Secret {}\n",
        ),
        (
            "src/main/java/staticdata/StaticSecret.java",
            BracesLang::Java,
            "package staticdata;\npublic class StaticSecret {}\n",
        ),
        (
            "src/main/java/com/acme/domain/package-info.java",
            BracesLang::Java,
            "@Deprecated\npackage com.acme.domain;\n",
        ),
        (
            "src/main/java/com/acme/domain/NewlinePkg.java",
            BracesLang::Java,
            "package\n  com.acme.domain;\nimport /*c*/ com.acme.infra.Secret;\npublic class NewlinePkg { Secret s; }\n",
        ),
        (
            "src/main/java/com/acme/domain/InlineCommentPkg.java",
            BracesLang::Java,
            "package /*c*/ com.acme.domain;\nimport staticdata.StaticSecret;\npublic class InlineCommentPkg { StaticSecret s; }\n",
        ),
        (
            "src/main/kotlin/com/acme/in_core/KtCore.kt",
            BracesLang::Kotlin,
            "package com.acme.`in`.core\nimport /* /* nested */ */ com.acme.infra.Secret\nclass KtCore(val s: Secret)\n",
        ),
    ];
    for &(rel, _, content) in files {
        write_file(tmp.path(), rel, content)?;
    }

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|&(rel, lang, content)| extract_facts(rel, lang, content, &dag, Some(&registry)))
        .collect();
    let by_path: BTreeMap<&str, &FileSemanticFacts> =
        facts.iter().map(|f| (f.file_path.as_str(), f)).collect();

    assert_eq!(by_path["src/main/java/com/acme/domain/package-info.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/java/com/acme/domain/NewlinePkg.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/java/com/acme/domain/InlineCommentPkg.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/kotlin/com/acme/in_core/KtCore.kt"].package, "com.acme.in.core");

    let staticdata_imports = &by_path["src/main/java/com/acme/domain/InlineCommentPkg.java"].imports;
    assert!(staticdata_imports.iter().any(|e| e.target_package == "staticdata"));
    assert!(!staticdata_imports.iter().any(|e| e.target_package == "data"));

    let report = analyze_architecture_dag_with_extra_edges(&facts, &dag, &[])?;
    for violating_file in [
        "src/main/java/com/acme/domain/NewlinePkg.java",
        "src/main/java/com/acme/domain/InlineCommentPkg.java",
        "src/main/kotlin/com/acme/in_core/KtCore.kt",
    ] {
        assert!(
            report.findings.iter().any(|f| f.file_path == violating_file && f.rule_id == "dag-layer-direction-violation"),
            "expected dag-layer-direction-violation for `{violating_file}`, got: {:?}",
            report.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-6 — Go `byte`/`rune` and Python `int` <-> Rust unsigned precision checks
// ============================================================================

#[test]
fn round22_p1_6_go_byte_rune_precision_and_signedness() {
    let dag = DagConfig::default();
    let go_facts = extract_facts(
        "pkg/types.go",
        BracesLang::Go,
        "package pkg\ntype Packet struct {\n    Tag byte\n    Code rune\n}\n",
        &dag,
        None,
    );
    let rs_exact = extract_facts(
        "src/exact.rs",
        BracesLang::Rust,
        "pub struct Packet { pub tag: u8, pub code: i32 }\n",
        &dag,
        None,
    );
    let rs_signed_byte = extract_facts(
        "src/signed_byte.rs",
        BracesLang::Rust,
        "pub struct Packet { pub tag: i8, pub code: i32 }\n",
        &dag,
        None,
    );

    let invs = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::LosslessNumericPrecision,
    ];

    // Go byte <-> Rust u8 and Go rune <-> Rust i32 => 0 findings
    let rep_ok = verify_contract_bindings(
        &[go_facts.clone(), rs_exact],
        &contract_cfg(
            "go-byte-rune-ok",
            vec![
                src_spec(ContractLang::Go, "pkg/types.go", "Packet"),
                src_spec(ContractLang::Rust, "src/exact.rs", "Packet"),
            ],
            invs.clone(),
        ),
    );
    assert!(
        rep_ok.findings.is_empty(),
        "Go byte<->Rust u8 and Go rune<->Rust i32 must have 0 findings, got: {:?}",
        rep_ok.findings
    );

    // Go byte <-> Rust i8 => contract-precision-loss
    let rep_loss = verify_contract_bindings(
        &[go_facts, rs_signed_byte],
        &contract_cfg(
            "go-byte-rust-i8",
            vec![
                src_spec(ContractLang::Go, "pkg/types.go", "Packet"),
                src_spec(ContractLang::Rust, "src/signed_byte.rs", "Packet"),
            ],
            invs,
        ),
    );
    assert!(
        rep_loss
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss"),
        "Go byte <-> Rust i8 must emit contract-precision-loss, got: {:?}",
        rep_loss.findings
    );
}

#[test]
fn round22_p1_6_python_int_vs_rust_unsigned_and_positive_int() {
    let dag = DagConfig::default();
    let py_int = extract_facts(
        "app/int_model.py",
        BracesLang::Python,
        "from pydantic import BaseModel\nclass Counter(BaseModel):\n    val: int\n",
        &dag,
        None,
    );
    let py_pos = extract_facts(
        "app/pos_model.py",
        BracesLang::Python,
        "from pydantic import BaseModel, PositiveInt\nclass Counter(BaseModel):\n    val: PositiveInt\n",
        &dag,
        None,
    );
    let rs_unsigned = extract_facts("src/u64_model.rs", BracesLang::Rust, "pub struct Counter { pub val: u64 }\n", &dag, None);
    let rs_nz = extract_facts(
        "src/nzu64_model.rs",
        BracesLang::Rust,
        "use std::num::NonZeroU64;\npub struct Counter { pub val: NonZeroU64 }\n",
        &dag,
        None,
    );
    let rs_signed = extract_facts("src/i64_model.rs", BracesLang::Rust, "pub struct Counter { pub val: i64 }\n", &dag, None);
    let invs = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::LosslessNumericPrecision,
    ];

    for (name, sources) in [
        (
            "py-first-u64",
            vec![
                src_spec(ContractLang::Python, "app/int_model.py", "Counter"),
                src_spec(ContractLang::Rust, "src/u64_model.rs", "Counter"),
            ],
        ),
        (
            "rust-first-u64",
            vec![
                src_spec(ContractLang::Rust, "src/u64_model.rs", "Counter"),
                src_spec(ContractLang::Python, "app/int_model.py", "Counter"),
            ],
        ),
    ] {
        let rep = verify_contract_bindings(&[py_int.clone(), rs_unsigned.clone()], &contract_cfg(name, sources, invs.clone()));
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "contract-precision-loss"),
            "`{name}`: unrefined Python int <-> Rust u64 must emit contract-precision-loss, got: {:?}",
            rep.findings
        );
    }

    let rep_pos = verify_contract_bindings(
        &[py_pos, rs_nz],
        &contract_cfg(
            "py-posint-rust-nzu64",
            vec![
                src_spec(ContractLang::Python, "app/pos_model.py", "Counter"),
                src_spec(ContractLang::Rust, "src/nzu64_model.rs", "Counter"),
            ],
            vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::PreservedRefinements,
            ],
        ),
    );
    assert!(rep_pos.findings.is_empty(), "Python PositiveInt <-> Rust NonZeroU64 must pass: {:?}", rep_pos.findings);

    let rep_signed = verify_contract_bindings(
        &[py_int, rs_signed],
        &contract_cfg(
            "py-int-rust-i64",
            vec![
                src_spec(ContractLang::Python, "app/int_model.py", "Counter"),
                src_spec(ContractLang::Rust, "src/i64_model.rs", "Counter"),
            ],
            invs,
        ),
    );
    assert!(rep_signed.findings.is_empty(), "Python int <-> Rust i64 must pass: {:?}", rep_signed.findings);
}

// ============================================================================
// P1-7 — SQL CHECK CAST precision truncation Fail-Closed
// ============================================================================

#[test]
fn round22_p1_7_sql_check_cast_truncation_fail_closed() -> TestResult {
    let dag = DagConfig::default();
    let py_pos = extract_facts(
        "app/payment.py",
        BracesLang::Python,
        concat!(
            "from decimal import Decimal\n",
            "from pydantic import BaseModel, Field\n",
            "class Payment(BaseModel):\n",
            "    amt: Decimal = Field(gt=0)\n",
        ),
        &dag,
        None,
    );
    let invs = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::PreservedRefinements,
    ];

    for (name, sql_path, ddl) in [
        (
            "cast-trunc-1",
            "db/pay1.sql",
            "CREATE TABLE payment (amt DECIMAL(10, 2) NOT NULL CHECK (amt >= CAST(0.001 AS DECIMAL(10, 2))));\n",
        ),
        (
            "cast-trunc-2",
            "db/pay2.sql",
            "CREATE TABLE payment (amt NUMERIC(10, 2) NOT NULL CHECK (amt >= CAST(0.1 AS NUMERIC(10))));\n",
        ),
    ] {
        let sql_trunc = extract_facts(sql_path, BracesLang::Sql, ddl, &dag, None);
        assert!(
            matches!(find_field(&sql_trunc, "payment", "amt")?.refinement, Some(RefinementKind::SqlCheck(_))),
            "`{name}` must Fail-Closed as SqlCheck"
        );
        let rep = verify_contract_bindings(
            &[sql_trunc, py_pos.clone()],
            &contract_cfg(
                name,
                vec![
                    src_spec(ContractLang::Sql, sql_path, "payment"),
                    src_spec(ContractLang::Python, "app/payment.py", "Payment"),
                ],
                invs.clone(),
            ),
        );
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "contract-refinement-weakened"),
            "`{name}` vs Field(gt=0) must emit contract-refinement-weakened, got: {:?}",
            rep.findings
        );
    }

    let sql_ok = extract_facts(
        "db/pay3.sql",
        BracesLang::Sql,
        "CREATE TABLE payment (amt DECIMAL(10, 2) NOT NULL CHECK (amt >= CAST(0.01 AS DECIMAL(10, 2))));\n",
        &dag,
        None,
    );
    assert_eq!(find_field(&sql_ok, "payment", "amt")?.refinement, Some(RefinementKind::Positive));
    let rep_ok = verify_contract_bindings(
        &[sql_ok, py_pos],
        &contract_cfg(
            "cast-lossless-ok",
            vec![
                src_spec(ContractLang::Sql, "db/pay3.sql", "payment"),
                src_spec(ContractLang::Python, "app/payment.py", "Payment"),
            ],
            invs,
        ),
    );
    assert!(rep_ok.findings.is_empty(), "lossless CAST(0.01 AS DECIMAL(10, 2)) must pass: {:?}", rep_ok.findings);
    Ok(())
}
