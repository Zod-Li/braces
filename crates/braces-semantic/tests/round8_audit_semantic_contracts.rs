use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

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

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r8-sem-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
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
    extract_file_semantic_facts_with_registry(&unit, cfg, reg)
}

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn two_layer_cfg(low: &str, high: &str, seams: &[&str]) -> DagConfig {
    DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec![low.to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec![high.to_owned()],
            },
        ],
        public_seam_names: seams.iter().map(|s| (*s).to_owned()).collect(),
        ..DagConfig::default()
    }
}

// ============================================================================
// P0-1: TS `field?: T | null` norm & cross-file `Required<Child/Combined>`
// ============================================================================

#[test]
fn round8_audit_p0_1_ts_optional_nullable_norm_and_cross_file_required_preserves_null() {
    let dag = DagConfig::default();

    // Scenario A: SQL nullable TEXT aligns cleanly with TS `note?: string | null`
    let sql_users = "CREATE TABLE users (\n    id TEXT NOT NULL,\n    note TEXT\n);\n";
    let ts_users = "export interface User {\n    id: string;\n    note?: string | null;\n}\n";
    let sql_users_f = extract_facts("db/users.sql", BracesLang::Sql, sql_users, &dag, None);
    let ts_users_f = extract_facts("src/user.ts", BracesLang::TypeScript, ts_users, &dag, None);
    let cfg_a = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "UserContract".to_owned(),
            invariants: vec![
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::CompleteFields,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Sql, "db/users.sql", "users"),
                src_spec(ContractLang::TypeScript, "src/user.ts", "User"),
            ],
        }],
    };
    let rep_a = verify_contract_bindings(&[sql_users_f, ts_users_f], &cfg_a);
    assert!(
        rep_a.findings.is_empty(),
        "SQL nullable TEXT vs TS `note?: string | null` must produce 0 findings: {:#?}",
        rep_a.findings
    );
}

#[test]
fn round8_audit_p0_1_cross_file_required_child_and_combined_preserve_explicit_null() {
    let dag = DagConfig::default();

    // Scenario B: cross-file Required<IChild> and Required<Combined> preserve explicit `| null`
    let sql_orders = concat!(
        "CREATE TABLE orders (\n",
        "    id TEXT NOT NULL,\n",
        "    note TEXT NOT NULL,\n",
        "    extra DOUBLE PRECISION NOT NULL\n",
        ");\n",
    );
    let base_ts = concat!(
        "export interface IBase {\n",
        "    id?: string;\n",
        "    note?: string | null;\n",
        "}\n",
        "export interface IChild extends IBase {\n",
        "    extra?: number | null;\n",
        "}\n",
        "export type Combined = IBase & { extra?: number | null };\n",
    );
    let contract_ts = concat!(
        "import type { IChild, Combined } from \"./base\";\n",
        "export type StrictChild = Required<IChild>;\n",
        "export type StrictCombined = Required<Combined>;\n",
    );
    let sql_ord_f = extract_facts("db/orders.sql", BracesLang::Sql, sql_orders, &dag, None);
    let base_f = extract_facts("src/base.ts", BracesLang::TypeScript, base_ts, &dag, None);
    let contract_f = extract_facts(
        "src/contract.ts",
        BracesLang::TypeScript,
        contract_ts,
        &dag,
        None,
    );

    let invs = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::AlignedNullability,
    ];
    let cfg_b = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderChild".to_owned(),
                invariants: invs.clone(),
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/orders.sql", "orders"),
                    src_spec(ContractLang::TypeScript, "src/contract.ts", "StrictChild"),
                ],
            },
            ContractBindingSpec {
                name: "OrderCombined".to_owned(),
                invariants: invs,
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/orders.sql", "orders"),
                    src_spec(
                        ContractLang::TypeScript,
                        "src/contract.ts",
                        "StrictCombined",
                    ),
                ],
            },
        ],
    };
    let rep_b = verify_contract_bindings(&[sql_ord_f, base_f, contract_f], &cfg_b);
    assert!(
        !rep_b
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-type-mismatch"),
        "Required<IChild> and Required<Combined> must produce 0 contract-type-mismatch: {:#?}",
        rep_b.findings
    );
    let null_mismatches: Vec<&braces_ir::DiagnosticFinding> = rep_b
        .findings
        .iter()
        .filter(|f| f.rule_id == "contract-nullability-mismatch")
        .collect();
    assert_eq!(
        null_mismatches.len(),
        4,
        "must detect exactly 4 contract-nullability-mismatch (OrderChild note/extra & OrderCombined note/extra): {:#?}",
        rep_b.findings
    );
    for (contract, field) in [
        ("OrderChild", "note"),
        ("OrderChild", "extra"),
        ("OrderCombined", "note"),
        ("OrderCombined", "extra"),
    ] {
        assert!(
            null_mismatches
                .iter()
                .any(|f| f.message.contains(contract) && f.message.contains(field)),
            "missing nullability mismatch for {contract}.{field}: {null_mismatches:#?}"
        );
    }
}

// ============================================================================
// P1-3: Gradle rootless subpackage structure private seam protection
// ============================================================================

#[test]
fn round8_audit_p1_3_gradle_rootless_subpackages_private_seam_protection() -> TestResult {
    let tmp = TempDir::new("p1-3-gradle-rootless")?;
    tmp.write("settings.gradle", "include ':core', ':app'\n")?;
    tmp.write("core/build.gradle", "plugins { id 'java' }\n")?;
    tmp.write("app/build.gradle", "plugins { id 'java' }\n")?;

    let pub_api_src = "package com.acme.core.api;\npublic class PublicApi {}\n";
    let secret_src =
        "package com.acme.core.internal;\npublic class Secret { public static void leak() {} }\n";
    let app_src = concat!(
        "package com.acme.app;\n",
        "import com.acme.core.internal.Secret;\n",
        "public class AppMain {\n",
        "    public void run() { Secret.leak(); }\n",
        "}\n",
    );
    tmp.write(
        "core/src/main/java/com/acme/core/api/PublicApi.java",
        pub_api_src,
    )?;
    tmp.write(
        "core/src/main/java/com/acme/core/internal/Secret.java",
        secret_src,
    )?;
    tmp.write("app/src/main/java/com/acme/app/AppMain.java", app_src)?;

    let cfg = two_layer_cfg("core", "app", &["api"]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts = [
        extract_facts(
            "core/src/main/java/com/acme/core/api/PublicApi.java",
            BracesLang::Java,
            pub_api_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "core/src/main/java/com/acme/core/internal/Secret.java",
            BracesLang::Java,
            secret_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "app/src/main/java/com/acme/app/AppMain.java",
            BracesLang::Java,
            app_src,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "app/src/main/java/com/acme/app/AppMain.java"
                && f.rule_id == "dag-private-seam-violation"
        }),
        "Gradle rootless subpackages must still enforce dag-private-seam-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-4: TS ESM `.js` extension default import (deprecated vs dead default)
// ============================================================================

#[test]
fn round8_audit_p1_4_ts_esm_js_ext_default_import_deprecated_and_dead_distinction() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["packages/app/main.ts".to_owned()],
        ..DagConfig::default()
    };

    let legacy_src =
        "/** @deprecated use v2 */\nexport default function legacyHandler(): number { return 1; }\n";
    let unused_src = "export default function unusedHandler(): number { return 2; }\n";
    let main_src = concat!(
        "import customLegacy from \"../core/legacy.js\";\n",
        "export function run(): number {\n",
        "    return customLegacy();\n",
        "}\n",
    );

    let legacy_f = extract_facts(
        "packages/core/legacy.ts",
        BracesLang::TypeScript,
        legacy_src,
        &cfg,
        None,
    );
    let unused_f = extract_facts(
        "packages/core/unused.ts",
        BracesLang::TypeScript,
        unused_src,
        &cfg,
        None,
    );
    let main_f = extract_facts(
        "packages/app/main.ts",
        BracesLang::TypeScript,
        main_src,
        &cfg,
        None,
    );

    let rep = analyze_architecture_dag_with_extra_edges(&[legacy_f, unused_f, main_f], &cfg, &[])?;
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("`legacyHandler`")
        }),
        "called deprecated default export via .js extension must NOT report dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage"
                && f.file_path == "packages/app/main.ts"
                && f.message.contains("legacyHandler")
        }),
        "ESM .js default import of @deprecated legacyHandler must report legacy-deprecated-api-usage: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`unusedHandler`")
        }),
        "unreferenced default export unusedHandler must be reported as dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-8: Rust `::std::include!` / `::core::concat!` & Python aliased dyn imports
// ============================================================================

#[test]
fn round8_audit_p1_8_rust_std_core_include_concat_and_python_aliased_dynamic_imports() -> TestResult
{
    let tmp = TempDir::new("p1-8-include-py")?;
    tmp.write(
        "crates/domain/Cargo.toml",
        "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/secret/Cargo.toml",
        "[package]\nname = \"secret\"\nversion = \"0.1.0\"\n",
    )?;
    let dom_src = concat!(
        "::std::include!(\"../../secret/src/internal.rs\");\n",
        "::core::include!(::core::concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../secret/src/internal.rs\"));\n",
        "pub fn run() {}\n",
    );
    let sec_src = "pub fn hidden() {}\n";
    tmp.write("crates/domain/src/lib.rs", dom_src)?;
    tmp.write("crates/secret/src/internal.rs", sec_src)?;

    let rs_cfg = two_layer_cfg("domain", "secret", &[]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &rs_cfg);
    let rs_facts = [
        extract_facts(
            "crates/domain/src/lib.rs",
            BracesLang::Rust,
            dom_src,
            &rs_cfg,
            Some(&reg),
        ),
        extract_facts(
            "crates/secret/src/internal.rs",
            BracesLang::Rust,
            sec_src,
            &rs_cfg,
            Some(&reg),
        ),
    ];
    let rs_rep = analyze_architecture_dag_with_extra_edges(&rs_facts, &rs_cfg, &[])?;
    let rs_hits = rs_rep
        .findings
        .iter()
        .filter(|f| {
            f.file_path == "crates/domain/src/lib.rs"
                && f.rule_id == "dag-layer-direction-violation"
        })
        .count();
    assert_eq!(
        rs_hits, 2,
        "both ::std::include! and ::core::include!(::core::concat!(...)) must trigger layer violations (exact 2): {:#?}",
        rs_rep.findings
    );

    let py_cfg = two_layer_cfg("domain", "infra", &[]);
    let py_files = [
        ("infra/db.py", "def query():\n    return []\n"),
        (
            "domain/a.py",
            "import importlib as il\ndef f(): return il.import_module(\"infra.db\")\n",
        ),
        (
            "domain/b.py",
            "from importlib import import_module as im\ndef f(): return im(\"infra.db\")\n",
        ),
        (
            "domain/c.py",
            "import builtins\ndef f(): return builtins.__import__(\"infra.db\")\n",
        ),
        (
            "domain/d.py",
            "import builtins as bi\ndef f(): return bi.__import__(\"infra.db\")\n",
        ),
        (
            "domain/e.py",
            "from builtins import __import__ as dyn_imp\ndef f(): return dyn_imp(\"infra.db\")\n",
        ),
    ];
    let py_facts: Vec<FileSemanticFacts> = py_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Python, s, &py_cfg, None))
        .collect();
    let py_rep = analyze_architecture_dag_with_extra_edges(&py_facts, &py_cfg, &[])?;
    let py_hits = py_rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-layer-direction-violation")
        .count();
    assert_eq!(
        py_hits, 5,
        "all 5 Python aliased dynamic import forms must trigger dag-layer-direction-violation (exact 5): {:#?}",
        py_rep.findings
    );
    Ok(())
}
