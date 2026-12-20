use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, ForbiddenImportRule,
    LayerSpec,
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
            "braces-hardened-sem-{prefix}-{}-{seq}",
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
    extract_file_semantic_facts_with_registry(&unit, cfg, None)
}

fn two_layer_cfg(low: &str, high: &str) -> DagConfig {
    DagConfig {
        enabled: Some(true),
        public_seam_names: vec!["api".to_owned()],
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
        deny_imports: Vec::new(),
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    }
}

#[test]
fn rust_nested_use_inline_qualified_call_and_cargo_toml_edges_enforce_dag() -> TestResult {
    let tmp = TempDir::new("rust-dag")?;
    tmp.write(
        "crates/core-low/Cargo.toml",
        "[package]\nname = \"core-low\"\nversion = \"0.1.0\"\n[dependencies]\napp-high = { path = \"../app-high\" }\n",
    )?;
    tmp.write(
        "crates/app-high/Cargo.toml",
        "[package]\nname = \"app-high\"\nversion = \"0.1.0\"\n",
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        public_seam_names: vec!["api".to_owned(), "lib".to_owned()],
        layers: vec![
            LayerSpec { name: "L0".to_owned(), rank: 0, packages: vec!["core-low".to_owned()] },
            LayerSpec { name: "L1".to_owned(), rank: 1, packages: vec!["mid-pkg".to_owned()] },
            LayerSpec { name: "L2".to_owned(), rank: 2, packages: vec!["app-high".to_owned()] },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "mid-pkg".to_owned(),
            deny: vec!["reqwest".to_owned()],
            reason: "mid-pkg must remain network-free".to_owned(),
        }],
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let low = extract_facts(
        "crates/core-low/src/lib.rs",
        BracesLang::Rust,
        "use mid_pkg::{sub::{A, B}, C};\npub fn leak() { app_high::secret(); }\n",
        &cfg,
    );
    let mid = extract_facts(
        "crates/mid-pkg/src/lib.rs",
        BracesLang::Rust,
        "use reqwest::Client;\npub struct C;\n",
        &cfg,
    );
    let high = extract_facts(
        "crates/app-high/src/lib.rs",
        BracesLang::Rust,
        "pub fn secret() {}\n",
        &cfg,
    );

    let registry = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let cargo_edges = registry.manifest_edges();
    assert!(
        cargo_edges
            .iter()
            .any(|e| e.source_package == "core-low" && e.target_package == "app-high")
    );

    let report =
        analyze_architecture_dag_with_extra_edges(&[low, mid, high], &cfg, cargo_edges)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation" && f.message.contains("mid-pkg"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"
                && f.message.contains("app-high")
                && f.file_path == "crates/core-low/src/lib.rs")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"
                && f.file_path == "crates/core-low/Cargo.toml")
    );
    assert!(report.findings.iter().any(|f| f.rule_id == "dag-forbidden-import"));
    Ok(())
}

#[test]
fn ts_relative_reexport_and_require_enforce_dag() -> TestResult {
    let ts_cfg = two_layer_cfg("low", "high");
    let ts_low = extract_facts(
        "packages/low/src/index.ts",
        BracesLang::TypeScript,
        r#"import { helper } from "./local";
import { secret } from "../../high/src/mod";
export { leak } from "../../high/src/api";
const req = require("../../high/src/runtime");
"#,
        &ts_cfg,
    );
    let ts_high = extract_facts(
        "packages/high/src/api.ts",
        BracesLang::TypeScript,
        "export const leak = 1;\n",
        &ts_cfg,
    );
    let ts_rep = analyze_architecture_dag_with_extra_edges(&[ts_low, ts_high], &ts_cfg, &[])?;
    let count = ts_rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-layer-direction-violation")
        .count();
    assert!(count >= 3, "expected >= 3 TS DAG violations, got {count}");
    Ok(())
}

#[test]
fn python_relative_import_and_dunder_all_enforce_dag() -> TestResult {
    let py_cfg = two_layer_cfg("low_pkg", "high_pkg");
    let py_low = extract_facts(
        "src/low_pkg/sub/mod.py",
        BracesLang::Python,
        "from ...high_pkg import secret\n__all__ = [\"exported_fn\"]\ndef exported_fn():\n    return secret()\n",
        &py_cfg,
    );
    assert!(py_low.reexports.iter().any(|r| r == "exported_fn"));
    let py_high = extract_facts(
        "src/high_pkg/api.py",
        BracesLang::Python,
        "def secret():\n    return 1\n",
        &py_cfg,
    );
    let py_rep = analyze_architecture_dag_with_extra_edges(&[py_low, py_high], &py_cfg, &[])?;
    assert!(
        py_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "expected Python relative `from ...high_pkg import secret` violation, got: {:#?}",
        py_rep.findings
    );
    Ok(())
}

#[test]
fn java_kotlin_dotted_package_and_go_longest_subpackage_enforce_dag() -> TestResult {
    let jvm_cfg = two_layer_cfg("com.acme.domain", "com.acme.web");
    let java_low = extract_facts(
        "src/main/java/DomainSvc.java",
        BracesLang::Java,
        "package com.acme.domain;\nimport com.acme.web.Controller;\npublic class DomainSvc {}\n",
        &jvm_cfg,
    );
    let kt_low = extract_facts(
        "src/main/kotlin/DomainHelper.kt",
        BracesLang::Kotlin,
        "package com.acme.domain\nimport com.acme.web.Router\nclass DomainHelper\n",
        &jvm_cfg,
    );
    let jvm_high = extract_facts(
        "src/main/java/Controller.java",
        BracesLang::Java,
        "package com.acme.web;\npublic class Controller {}\n",
        &jvm_cfg,
    );
    let jvm_rep =
        analyze_architecture_dag_with_extra_edges(&[java_low, kt_low, jvm_high], &jvm_cfg, &[])?;
    let jvm_count = jvm_rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-layer-direction-violation")
        .count();
    assert!(jvm_count >= 2);

    let go_cfg = two_layer_cfg("pkg/core", "pkg/core/ext");
    let go_low = extract_facts(
        "pkg/core/base.go",
        BracesLang::Go,
        "package core\nimport \"github.com/acme/repo/pkg/core/ext\"\nfunc Run() { ext.Call() }\n",
        &go_cfg,
    );
    let go_high = extract_facts(
        "pkg/core/ext/ext.go",
        BracesLang::Go,
        "package ext\nfunc Call() {}\n",
        &go_cfg,
    );
    let go_rep = analyze_architecture_dag_with_extra_edges(&[go_low, go_high], &go_cfg, &[])?;
    assert!(
        go_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation")
    );
    Ok(())
}

#[test]
fn scoped_dead_symbol_reachability_checks_all_kinds_local_shadow_and_barrel_reexport() -> TestResult
{
    let cfg = DagConfig {
        enabled: Some(true),
        public_seam_names: vec!["lib".to_owned()],
        layers: vec![LayerSpec {
            name: "L0".to_owned(),
            rank: 0,
            packages: vec!["svc".to_owned()],
        }],
        deny_imports: Vec::new(),
        entrypoints: vec![
            "crates/svc/src/lib.rs".to_owned(),
            "crates/svc/src/main.rs".to_owned(),
        ],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let defs = extract_facts(
        "crates/svc/src/defs.rs",
        BracesLang::Rust,
        r"pub fn zombie() {}
pub struct DeadStruct;
pub enum DeadEnum { A }
pub trait DeadTrait {}
pub const DEAD_CONST: u32 = 7;
pub fn barrel_only_fn() {}
pub fn exported_live_fn() {}
",
        &cfg,
    );
    let barrel = extract_facts(
        "crates/svc/src/barrel.rs",
        BracesLang::Rust,
        "pub use crate::defs::barrel_only_fn;\n",
        &cfg,
    );
    let lib_ep = extract_facts(
        "crates/svc/src/lib.rs",
        BracesLang::Rust,
        "pub use crate::defs::exported_live_fn;\n",
        &cfg,
    );
    let main_ep = extract_facts(
        "crates/svc/src/main.rs",
        BracesLang::Rust,
        "fn main() {\n    let zombie = 123;\n    let _ = zombie;\n}\n",
        &cfg,
    );

    let report =
        analyze_architecture_dag_with_extra_edges(&[defs, barrel, lib_ep, main_ep], &cfg, &[])?;
    let dead_msgs: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "dead-unwired-public-symbol")
        .map(|f| f.message.as_str())
        .collect();

    for expected_dead in [
        "zombie",
        "DeadStruct",
        "DeadEnum",
        "DeadTrait",
        "DEAD_CONST",
        "barrel_only_fn",
    ] {
        assert!(
            dead_msgs.iter().any(|m| m.contains(expected_dead)),
            "expected `{expected_dead}` to be flagged dead, got: {dead_msgs:#?}"
        );
    }
    assert!(!dead_msgs.iter().any(|m| m.contains("exported_live_fn")));
    Ok(())
}

fn sample_polyglot_contracts_cfg() -> ContractsConfig {
    ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "Trade".to_owned(),
                invariants: vec![
                    ContractInvariantKind::LosslessNumericPrecision,
                    ContractInvariantKind::CompleteFields,
                    ContractInvariantKind::UnixNanosOnly,
                    ContractInvariantKind::PreservedRefinements,
                ],
                sources: vec![
                    ContractSourceSpec { lang: ContractLang::Sql, path: "db/trade.sql".to_owned(), symbol: "trades".to_owned() },
                    ContractSourceSpec { lang: ContractLang::Rust, path: "rust/trade.rs".to_owned(), symbol: "Trade".to_owned() },
                ],
                field_aliases: BTreeMap::from([("exec_at_ms".to_owned(), "exec_at_ns".to_owned())]),
            },
            ContractBindingSpec {
                name: "Quote".to_owned(),
                invariants: vec![
                    ContractInvariantKind::LosslessNumericPrecision,
                    ContractInvariantKind::PreservedRefinements,
                ],
                sources: vec![
                    ContractSourceSpec { lang: ContractLang::Rust, path: "rust/quote.rs".to_owned(), symbol: "Quote".to_owned() },
                    ContractSourceSpec { lang: ContractLang::Sql, path: "db/quote.sql".to_owned(), symbol: "quote".to_owned() },
                ],
                field_aliases: BTreeMap::new(),
            },
            ContractBindingSpec {
                name: "Broken".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                sources: vec![
                    ContractSourceSpec { lang: ContractLang::Sql, path: "db/broken.sql".to_owned(), symbol: "broken".to_owned() },
                ],
                field_aliases: BTreeMap::new(),
            },
        ],
    }
}

#[test]
fn polyglot_contracts_enforce_type_mismatch_extra_field_precision_refinements_and_sql_errors() {
    let dag = DagConfig::default();

    let sql_ok = extract_facts(
        "db/trade.sql",
        BracesLang::Sql,
        r"CREATE TABLE trades (
  trade_id BIGINT NOT NULL,
  is_active BOOLEAN NOT NULL,
  payload BYTEA NOT NULL,
  qty BIGINT NOT NULL CHECK (qty > 0),
  price NUMERIC(18, 8) NOT NULL,
  exec_at_ns BIGINT NOT NULL
);
",
        &dag,
    );
    let rust_drift = extract_facts(
        "rust/trade.rs",
        BracesLang::Rust,
        r"pub struct Trade {
  pub trade_id: bool,
  pub is_active: String,
  pub payload: String,
  pub qty: i64,
  pub price: f64,
  pub exec_at_ms: i64,
  pub ghost_extra: String,
}
",
        &dag,
    );
    let rust_anchor = extract_facts(
        "rust/quote.rs",
        BracesLang::Rust,
        "pub struct Quote {\n  pub qty: NonZeroU64,\n  pub px: f64,\n}\n",
        &dag,
    );
    let sql_peer = extract_facts(
        "db/quote.sql",
        BracesLang::Sql,
        "CREATE TABLE quote (qty BIGINT NOT NULL, px NUMERIC(18, 8) NOT NULL);\n",
        &dag,
    );
    let sql_broken = extract_facts(
        "db/broken.sql",
        BracesLang::Sql,
        "CREATE TABLE broken (id BIGINT NOT NULL, INVALID SYNTAX ((( ;\n",
        &dag,
    );
    let sql_unbound_broken = extract_facts(
        "db/unbound_broken.sql",
        BracesLang::Sql,
        "CREATE TABLE unbound (id BIGINT NOT NULL, INVALID SYNTAX ((( ;\n",
        &dag,
    );

    let cfg = sample_polyglot_contracts_cfg();

    let report = verify_contract_bindings(
        &[sql_ok, rust_drift, rust_anchor, sql_peer, sql_broken, sql_unbound_broken],
        &cfg,
    );
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        "contract-type-mismatch",
        "contract-extra-field",
        "contract-precision-loss",
        "contract-timestamp-unit-drift",
        "contract-refinement-erased",
        "contract-sql-parse-error",
    ] {
        assert!(
            rule_ids.contains(&expected),
            "expected `{expected}` in contract report, got: {:#?}",
            report.findings
        );
    }
    // Scoped SQL parse errors (Phase 4): only bound `db/broken.sql` emits `contract-sql-parse-error`,
    // never unbound `db/unbound_broken.sql`.
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-sql-parse-error" && f.file_path == "db/broken.sql")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-sql-parse-error" && f.file_path == "db/unbound_broken.sql")
    );
    // Symmetric precision loss on Quote (Float anchor -> Decimal peer).
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("Quote"))
    );
}

#[test]
fn polyglot_contracts_extract_sql_create_type_enum_and_kotlin_data_and_enum_classes() {
    let dag = DagConfig::default();
    let sql_enum = extract_facts(
        "db/side.sql",
        BracesLang::Sql,
        "CREATE TYPE trade_side AS ENUM ('BUY', 'SELL');\n",
        &dag,
    );
    let kt_side = extract_facts(
        "kt/Trade.kt",
        BracesLang::Kotlin,
        "enum class TradeSide { BUY, SELL }\ndata class TradeRow(val tradeId: Long, val isActive: Boolean)\n",
        &dag,
    );

    assert!(kt_side.declarations.iter().any(|d| matches!(
        d,
        AlgebraicDeclaration::Record { name, fields, .. } if name == "TradeRow" && fields.len() == 2
    )));
    assert!(
        kt_side.declarations.iter().any(|d| matches!(
            d,
            AlgebraicDeclaration::Enum { name, variants, .. } if name == "TradeSide" && variants.len() == 2
        )),
        "expected Kotlin enum class TradeSide extraction, got: {:#?}",
        kt_side.declarations
    );

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "TradeSide".to_owned(),
            invariants: vec![ContractInvariantKind::BijectiveEnums],
            sources: vec![
                ContractSourceSpec { lang: ContractLang::Sql, path: "db/side.sql".to_owned(), symbol: "trade_side".to_owned() },
                ContractSourceSpec { lang: ContractLang::Kotlin, path: "kt/Trade.kt".to_owned(), symbol: "TradeSide".to_owned() },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    let report = verify_contract_bindings(&[sql_enum, kt_side], &cfg);
    assert_eq!(report.findings.len(), 0);
}
