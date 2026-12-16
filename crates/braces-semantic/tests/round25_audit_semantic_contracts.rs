use std::collections::BTreeMap;
use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicType, ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec,
    ContractsConfig, DagConfig, FileSemanticFacts, ForbiddenImportRule, LayerSpec, RefinementKind,
};
use braces_semantic::type_norm::normalize_type_rich;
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

// ============================================================================
// P0-2 — Python bare relative import (`from .. import secret`) & backslash
//        continuation (`from secret.\ \n internal import SECRET_KEY`)
// ============================================================================

#[test]
fn round25_p0_2_python_bare_relative_and_backslash_continuation_dag_firewall() -> TestResult {
    let tmp = TempDir::new()?;

    let secret_init = "from .internal import SECRET_KEY\n";
    let secret_internal = "SECRET_KEY = 'top-secret'\n";
    let app_init = "";
    let bypass_rel = "from .. import secret\n\ndef read():\n    return secret.SECRET_KEY\n";
    let bypass_cont = "from secret.\\\n internal import SECRET_KEY\n\ndef leak():\n    return SECRET_KEY\n";

    write_file(tmp.path(), "packages/secret/pyproject.toml", "[project]\nname = \"secret\"\n")?;
    write_file(tmp.path(), "packages/secret/__init__.py", secret_init)?;
    write_file(tmp.path(), "packages/secret/internal.py", secret_internal)?;
    write_file(tmp.path(), "packages/app/pyproject.toml", "[project]\nname = \"app\"\n")?;
    write_file(tmp.path(), "packages/app/__init__.py", app_init)?;
    write_file(tmp.path(), "packages/app/bypass_rel.py", bypass_rel)?;
    write_file(tmp.path(), "packages/app/bypass_cont.py", bypass_cont)?;

    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "app".to_string(),
                rank: 0,
                packages: vec!["app".to_string()],
            },
            LayerSpec {
                name: "secret".to_string(),
                rank: 1,
                packages: vec!["secret".to_string()],
            },
        ],
        deny_imports: vec![
            ForbiddenImportRule {
                from: "app".to_string(),
                deny: vec!["secret".to_string(), "secret.internal".to_string()],
                reason: "app must not import secret".to_string(),
            },
        ],
        ..DagConfig::default()
    };

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let f_sec_init = extract_facts("packages/secret/__init__.py", BracesLang::Python, secret_init, &dag, Some(&registry));
    let f_internal = extract_facts("packages/secret/internal.py", BracesLang::Python, secret_internal, &dag, Some(&registry));
    let f_rel = extract_facts("packages/app/bypass_rel.py", BracesLang::Python, bypass_rel, &dag, Some(&registry));
    let f_cont = extract_facts("packages/app/bypass_cont.py", BracesLang::Python, bypass_cont, &dag, Some(&registry));

    // Verify exact ImportEdge normalization
    assert!(
        f_rel.imports.iter().any(|e| e.target_package == "secret"),
        "`from .. import secret` must produce ImportEdge to `secret`, got: {:?}",
        f_rel.imports
    );
    assert!(
        f_cont
            .imports
            .iter()
            .any(|e| e.target_package == "secret" && e.target_segments == vec!["internal".to_string()]),
        "`from secret.\\ \\n internal import ...` must normalize to `secret` + `[\"internal\"]`, got: {:?}",
        f_cont.imports
    );

    let report = analyze_architecture_dag_with_extra_edges(&[f_sec_init, f_internal, f_rel, f_cont], &dag, &[])?;

    // bypass_rel: layer direction violation + forbidden import
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_rel.py" && f.rule_id == "dag-layer-direction-violation"
        }),
        "bare relative import must trigger dag-layer-direction-violation, got: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_rel.py" && f.rule_id == "dag-forbidden-import"
        }),
        "bare relative import must trigger dag-forbidden-import, got: {:#?}",
        report.findings
    );

    // bypass_cont: private seam violation + exact deny_imports `secret.internal`
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_cont.py" && f.rule_id == "dag-private-seam-violation"
        }),
        "backslash-continued internal import must trigger dag-private-seam-violation, got: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_cont.py" && f.rule_id == "dag-forbidden-import"
        }),
        "backslash-continued internal import must trigger dag-forbidden-import for `secret.internal`, got: {:#?}",
        report.findings
    );
    Ok(())
}

// ============================================================================
// P1-2 — Polyglot Bytes contract alignment & Rust `&'a brand::Token` vs TS brand
// ============================================================================

#[test]
fn round25_p1_2_polyglot_bytes_contract_and_rust_brand_ref_vs_ts_brand() {
    let dag = DagConfig::default();

    // Direct normalize_type_rich checks
    assert_eq!(
        normalize_type_rich("rust", "std::vec::Vec<u8>", "payload").ty,
        AlgebraicType::Bytes
    );
    assert_eq!(
        normalize_type_rich("kotlin", "kotlin.ByteArray", "payload").ty,
        AlgebraicType::Bytes
    );
    assert_eq!(
        normalize_type_rich("rust", "&'a brand::Token", "token").ty,
        AlgebraicType::Named("Token".to_string()),
        "Rust `&'a brand::Token` must resolve to Named(\"Token\") without TS brand truncation"
    );
    let ts_branded = normalize_type_rich(
        "typescript",
        "string & { readonly __brand: \"UserId\" }",
        "user_id",
    );
    assert_eq!(ts_branded.ty, AlgebraicType::Text);
    assert_eq!(ts_branded.refinement, Some(RefinementKind::BrandedNewtype));

    // Cross-language SQL BYTEA <-> Rust std::vec::Vec<u8> <-> Kotlin kotlin.ByteArray contract
    let sql = extract_facts(
        "db/blob.sql",
        BracesLang::Sql,
        "CREATE TABLE blobs (payload BYTEA NOT NULL);\n",
        &dag,
        None,
    );
    let rust = extract_facts(
        "src/blob.rs",
        BracesLang::Rust,
        "pub struct Blob { pub payload: std::vec::Vec<u8> }\n",
        &dag,
        None,
    );
    let kotlin = extract_facts(
        "src/Blob.kt",
        BracesLang::Kotlin,
        "class Blob(val payload: kotlin.ByteArray)\n",
        &dag,
        None,
    );
    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "bytes-sql-rust-kt".to_string(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Sql,
                    path: "db/blob.sql".to_string(),
                    symbol: "blobs".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/blob.rs".to_string(),
                    symbol: "Blob".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Kotlin,
                    path: "src/Blob.kt".to_string(),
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
    let report = verify_contract_bindings(&[sql, rust, kotlin], &cfg);
    assert!(
        report.findings.is_empty(),
        "SQL BYTEA <-> Rust std::vec::Vec<u8> <-> Kotlin kotlin.ByteArray must have 0 findings, got: {:#?}",
        report.findings
    );
}

// ============================================================================
// P2-1 — Rust `#[cfg_attr(all(), path = r#"a,b.rs"#)]` & CJS `.default` reachability
// ============================================================================

#[test]
fn round25_p2_1_rust_cfg_attr_raw_string_path_and_cjs_default_reachability() -> TestResult {
    let tmp = TempDir::new()?;

    // Rust `#[cfg_attr(all(), path = r#"../secret/a,b.rs"#)] mod leak;`
    write_file(tmp.path(), "crates/app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n")?;
    write_file(tmp.path(), "crates/secret/Cargo.toml", "[package]\nname = \"secret\"\nversion = \"0.1.0\"\n")?;
    let rs_lib = "#[cfg_attr(all(), path = r#\"../../secret/src/a,b.rs\"#)]\nmod leak;\n";
    write_file(tmp.path(), "crates/app/src/lib.rs", rs_lib)?;
    write_file(tmp.path(), "crates/secret/src/a,b.rs", "pub fn hidden() {}\n")?;

    let rs_dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "app".to_string(),
                rank: 0,
                packages: vec!["app".to_string()],
            },
            LayerSpec {
                name: "secret".to_string(),
                rank: 1,
                packages: vec!["secret".to_string()],
            },
        ],
        ..DagConfig::default()
    };
    let rs_reg = WorkspacePackageRegistry::discover(tmp.path(), &[], &rs_dag);
    let f_app = extract_facts("crates/app/src/lib.rs", BracesLang::Rust, rs_lib, &rs_dag, Some(&rs_reg));
    assert!(
        f_app.imports.iter().any(|e| e.target_package == "secret"),
        "`#[cfg_attr(all(), path = r#\"../../secret/src/a,b.rs\"#)]` must resolve edge to `secret`, got: {:?}",
        f_app.imports
    );

    // TS/JS CommonJS `const { liveHelper } = require("../core/index").default;` reachability
    let ts_tmp = TempDir::new()?;
    let core_src = "export function liveHelper() {}\nexport function deadHelper() {}\n";
    let app_src = concat!(
        "const { liveHelper } = require(\"../core/index\").default;\n",
        "export function main() {\n",
        "    liveHelper();\n",
        "}\n",
    );
    write_file(ts_tmp.path(), "packages/core/package.json", "{\"name\": \"core\"}\n")?;
    write_file(ts_tmp.path(), "packages/core/index.ts", core_src)?;
    write_file(ts_tmp.path(), "packages/app/package.json", "{\"name\": \"app\"}\n")?;
    write_file(ts_tmp.path(), "packages/app/index.ts", app_src)?;

    let ts_dag = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["packages/app/index.ts".to_string()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_reg = WorkspacePackageRegistry::discover(ts_tmp.path(), &[], &ts_dag);
    let f_core = extract_facts("packages/core/index.ts", BracesLang::TypeScript, core_src, &ts_dag, Some(&ts_reg));
    let f_entry = extract_facts("packages/app/index.ts", BracesLang::TypeScript, app_src, &ts_dag, Some(&ts_reg));

    let rep = analyze_architecture_dag_with_extra_edges(&[f_entry, f_core], &ts_dag, &[])?;
    let dead: Vec<&str> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dead-unwired-public-symbol")
        .map(|f| f.message.as_str())
        .collect();
    assert!(
        !dead.iter().any(|m| m.contains("`liveHelper`")),
        "CJS `.default` destructured `liveHelper` must NOT be flagged dead; findings: {dead:?}"
    );
    assert!(
        dead.iter().any(|m| m.contains("`deadHelper`")),
        "unwired `deadHelper` MUST be flagged dead; findings: {dead:?}"
    );
    Ok(())
}
