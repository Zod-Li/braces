use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, LayerSpec, PackageSurfaceSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex, module_stem_from_path};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
    index: Option<&WorkspaceTypeIndex>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build_with_index(lang, &root, index);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, registry)
}

#[test]
fn kernel_v2_2d_ecosystem_package_discovery_disambiguates_colocated_manifests() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("svc/web"))?;
    std::fs::write(
        root.join("svc/go.mod"),
        "module github.com/acme/go_backend\n\ngo 1.22\n",
    )?;
    std::fs::write(
        root.join("svc/package.json"),
        "{\"name\": \"web-frontend\", \"version\": \"1.0.0\"}\n",
    )?;
    std::fs::write(
        root.join("svc/main.go"),
        "package main\nfunc main() {}\n",
    )?;
    std::fs::write(
        root.join("svc/web/app.ts"),
        "export const ui = 1;\n",
    )?;

    let cfg = DagConfig::default();
    let registry = WorkspacePackageRegistry::discover(root, &[], &cfg);

    let go_pkg = registry.resolve_package_for_path("svc/main.go", None, &cfg);
    let ts_pkg = registry.resolve_package_for_path("svc/web/app.ts", None, &cfg);
    assert_eq!(go_pkg, "github.com/acme/go_backend");
    assert_eq!(ts_pkg, "web-frontend");

    Ok(())
}

#[test]
fn kernel_v2_unified_public_surface_allows_declared_package_public_and_blocks_private() -> TestResult
{
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["billing".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["contracts".to_owned()],
        packages: vec![PackageSurfaceSpec {
            name: "billing".to_owned(),
            public: vec!["facade".to_owned(), "facade/**".to_owned()],
        }],
        ..DagConfig::default()
    };

    let billing_facade = extract_facts(
        "crates/billing/src/facade.rs",
        BracesLang::Rust,
        "pub fn bill() -> i32 { 1 }\n",
        &cfg,
        None,
        None,
    );
    let billing_internal = extract_facts(
        "crates/billing/src/secret_impl.rs",
        BracesLang::Rust,
        "pub fn hidden() -> i32 { 2 }\n",
        &cfg,
        None,
        None,
    );
    let app_good = extract_facts(
        "crates/app/src/good.rs",
        BracesLang::Rust,
        "use billing::facade::bill;\npub fn run() -> i32 { bill() }\n",
        &cfg,
        None,
        None,
    );
    let app_bad = extract_facts(
        "crates/app/src/bad.rs",
        BracesLang::Rust,
        "use billing::secret_impl::hidden;\npub fn leak() -> i32 { hidden() }\n",
        &cfg,
        None,
        None,
    );

    let report = analyze_architecture_dag_with_extra_edges(
        &[billing_facade, billing_internal, app_good, app_bad],
        &cfg,
        &[],
    )?;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-private-seam-violation" && f.file_path.ends_with("good.rs")),
        "declared packages.<name>.public seam must be allowed: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-private-seam-violation" && f.file_path.ends_with("bad.rs")),
        "private file outside PublicSurface must fail dag-private-seam-violation: {:#?}",
        report.findings
    );

    Ok(())
}

#[test]
fn kernel_v2_rta_python_protocol_and_or_fallback_keep_live_methods_alive() -> TestResult {
    let py_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/main.py".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let py_src = r"
from typing import Protocol

class Pricer(Protocol):
    def quote(self) -> int: ...

class FastPricer:
    def quote(self) -> int:
        return 10

class SlowPricer:
    def quote(self) -> int:
        return 20

class UnusedPricer:
    def dead_method(self) -> int:
        return 99

def run_pricer(p: Pricer) -> int:
    return p.quote()

def main(flag: bool) -> int:
    primary = FastPricer() if flag else None
    chosen = primary or SlowPricer()
    return run_pricer(chosen)
";
    let mut py_index = WorkspaceTypeIndex::default();
    let py_ast = AstGrep::new(py_src, BracesLang::Python);
    py_index.extend_from_ast_with_module(
        module_stem_from_path("src/main.py").as_deref(),
        BracesLang::Python,
        &py_ast,
    );
    let py_facts = extract_facts(
        "src/main.py",
        BracesLang::Python,
        py_src,
        &py_cfg,
        None,
        Some(&py_index),
    );
    let py_report = analyze_architecture_dag_with_extra_edges(&[py_facts], &py_cfg, &[])?;
    assert!(
        !py_report
            .findings
            .iter()
            .any(|f| f.message.contains("FastPricer") && f.message.contains("quote")),
        "FastPricer.quote (Protocol + `or` fallback) must stay alive: {:#?}",
        py_report.findings
    );
    assert!(
        !py_report
            .findings
            .iter()
            .any(|f| f.message.contains("SlowPricer") && f.message.contains("quote")),
        "SlowPricer.quote (Protocol + `or` fallback) must stay alive: {:#?}",
        py_report.findings
    );
    Ok(())
}

#[test]
fn kernel_v2_rta_ts_interface_and_nullish_fallback_keep_live_methods_alive() -> TestResult {
    let ts_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/main.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_src = r"
export interface Runner {
    execute(): number;
}
export class AlphaRunner {
    execute(): number { return 1; }
}
export class BetaRunner {
    execute(): number { return 2; }
}
export function main(primary: AlphaRunner | null) {
    const chosen = primary ?? new BetaRunner();
    return chosen.execute();
}
";
    let mut ts_index = WorkspaceTypeIndex::default();
    let ts_ast = AstGrep::new(ts_src, BracesLang::TypeScript);
    ts_index.extend_from_ast_with_module(
        module_stem_from_path("src/main.ts").as_deref(),
        BracesLang::TypeScript,
        &ts_ast,
    );
    let ts_facts = extract_facts(
        "src/main.ts",
        BracesLang::TypeScript,
        ts_src,
        &ts_cfg,
        None,
        Some(&ts_index),
    );
    let ts_report = analyze_architecture_dag_with_extra_edges(&[ts_facts], &ts_cfg, &[])?;
    assert!(
        !ts_report
            .findings
            .iter()
            .any(|f| f.message.contains("BetaRunner") && f.message.contains("execute")),
        "BetaRunner.execute via `??` fallback union must stay alive: {:#?}",
        ts_report.findings
    );
    assert!(
        !ts_report
            .findings
            .iter()
            .any(|f| f.message.contains("AlphaRunner") && f.message.contains("execute")),
        "AlphaRunner.execute via `??` fallback union must stay alive: {:#?}",
        ts_report.findings
    );

    Ok(())
}

#[test]
fn kernel_v2_clickhouse_nullable_inversion_codec_ttl_and_sql_immutability_witness() {
    let dag = DagConfig::default();

    // ClickHouse DDL: non-Nullable columns default to NOT NULL; `Nullable(String)` is nullable.
    let ch_sql = r"
CREATE TABLE ticks (
    trade_id UInt64 CODEC(Delta, ZSTD),
    symbol LowCardinality(String),
    note Nullable(String)
) ENGINE = MergeTree()
ORDER BY trade_id
TTL trade_id + INTERVAL 30 DAY;
";
    let ch_facts = extract_facts("db/ticks.sql", BracesLang::Sql, ch_sql, &dag, None, None);
    let rust_matching = extract_facts(
        "src/ticks.rs",
        BracesLang::Rust,
        "pub struct Tick {\n    pub trade_id: u64,\n    pub symbol: String,\n    pub note: Option<String>,\n}\n",
        &dag,
        None,
        None,
    );

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Tick".to_owned(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::ClickHouse,
                    path: "db/ticks.sql".to_owned(),
                    symbol: "ticks".to_owned(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/ticks.rs".to_owned(),
                    symbol: "Tick".to_owned(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };

    let clean_report = verify_contract_bindings(&[ch_facts.clone(), rust_matching.clone()], &cfg);
    assert!(
        clean_report.findings.is_empty(),
        "matching ClickHouse + Rust contract with Nullable/CODEC/TTL must pass: {:#?}",
        clean_report.findings
    );

    // Inverted nullability violation: Rust `note: String` (non-null) vs ClickHouse `Nullable(String)`.
    let rust_null_drift = extract_facts(
        "src/ticks.rs",
        BracesLang::Rust,
        "pub struct Tick {\n    pub trade_id: u64,\n    pub symbol: String,\n    pub note: String,\n}\n",
        &dag,
        None,
        None,
    );
    let drift_report = verify_contract_bindings(&[ch_facts.clone(), rust_null_drift], &cfg);
    assert!(
        drift_report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-nullability-mismatch"
                || f.rule_id == "contract-type-mismatch"),
        "ClickHouse Nullable(String) vs Rust String must emit nullability mismatch: {:#?}",
        drift_report.findings
    );

    // Immutability Witness: another `.sql` file mutating bound table `ticks` via ALTER TABLE / DROP TABLE
    // MUST emit `contract-sql-evolution-requires-snapshot`!
    let alter_migration = extract_facts(
        "db/migrations/002_alter_ticks.sql",
        BracesLang::Sql,
        "ALTER TABLE ticks ADD COLUMN venue String;\n",
        &dag,
        None,
        None,
    );
    let witness_report = verify_contract_bindings(&[ch_facts, rust_matching, alter_migration], &cfg);
    assert!(
        witness_report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-sql-evolution-requires-snapshot"),
        "ALTER TABLE on bound table in another .sql file must trigger Immutability Witness: {:#?}",
        witness_report.findings
    );
}
