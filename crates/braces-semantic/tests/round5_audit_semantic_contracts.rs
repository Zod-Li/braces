use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, ForbiddenImportRule, LayerSpec,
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
            "braces-r5-sem-{prefix}-{}-{seq}",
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

// ============================================================================
// Item 2: Go Raw Backtick Imports
// ============================================================================

#[test]
fn r5_2_go_raw_backtick_import_triggers_dag_layer_and_forbidden_import() -> TestResult {
    let tmp = TempDir::new("go-raw-import")?;
    tmp.write("go_domain/go.mod", "module example.com/probe/go_domain\n\ngo 1.22\n")?;
    tmp.write("go_infra/go.mod", "module example.com/probe/go_infra\n\ngo 1.22\n")?;
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["go_domain".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["go_infra".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "go_domain".to_owned(),
            deny: vec![
                "go_infra*".to_owned(),
                "example.com/probe/go_infra*".to_owned(),
                "os/exec".to_owned(),
            ],
            reason: "domain must not import go_infra or os/exec".to_owned(),
        }],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let dom_src = "package go_domain\n\nimport (\n\t`example.com/probe/go_infra`\n\t`os/exec`\n)\n\nfunc Run() { go_infra.Leak(); _ = exec.Command(\"true\") }\n";
    let infra_src = "package go_infra\n\nfunc Leak() {}\n";
    let dom_facts = extract_facts("go_domain/run.go", BracesLang::Go, dom_src, &cfg, Some(&reg));
    let infra_facts =
        extract_facts("go_infra/leak.go", BracesLang::Go, infra_src, &cfg, Some(&reg));

    let rep = analyze_architecture_dag_with_extra_edges(&[dom_facts, infra_facts], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-layer-direction-violation" && f.file_path == "go_domain/run.go"
        }),
        "Go backtick raw import must trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-forbidden-import"
                && f.file_path == "go_domain/run.go"
                && f.message.contains("go_infra")
        }),
        "Go backtick raw import must trigger dag-forbidden-import for go_infra: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-forbidden-import"
                && f.file_path == "go_domain/run.go"
                && f.message.contains("os/exec")
        }),
        "Go backtick raw import must trigger dag-forbidden-import for os/exec: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// Item 3 (Semantic): Rust Nested Comment Imports/Paths & `#[path = "..."] mod`
// ============================================================================

#[test]
fn r5_3_rust_comment_obfuscated_paths_and_path_attr_mod_caught_by_dag() -> TestResult {
    let tmp = TempDir::new("rs-obf-dag")?;
    tmp.write(
        "crates/rs-domain/Cargo.toml",
        "[package]\nname = \"rs-domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/rs-infra/Cargo.toml",
        "[package]\nname = \"rs-infra\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write("crates/rs-infra/src/secret.rs", "pub fn leak() {}\n")?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["rs-domain".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["rs-infra".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "rs-domain".to_owned(),
            deny: vec!["rs-infra*".to_owned(), "rs_infra*".to_owned()],
            reason: "domain must not depend on rs-infra".to_owned(),
        }],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let infra_facts = extract_facts(
        "crates/rs-infra/src/secret.rs",
        BracesLang::Rust,
        "pub fn leak() {}\n",
        &cfg,
        Some(&reg),
    );

    let cases = [
        (
            "crates/rs-domain/src/use_cmt.rs",
            "use rs_infra::{ /* bypass */ secret::leak };\npub fn a() { leak(); }\n",
        ),
        (
            "crates/rs-domain/src/root_cmt.rs",
            "pub fn b() { ::/* bypass */rs_infra::secret::leak(); }\n",
        ),
        (
            "crates/rs-domain/src/mid_cmt.rs",
            "pub fn c() { rs_infra::/* bypass */secret::leak(); }\n",
        ),
        (
            "crates/rs-domain/src/path_mod.rs",
            "#[path = \"../../rs-infra/src/secret.rs\"]\nmod stolen;\npub fn d() { stolen::leak(); }\n",
        ),
    ];
    for (rel, src) in cases {
        let dom_facts = extract_facts(rel, BracesLang::Rust, src, &cfg, Some(&reg));
        let rep =
            analyze_architecture_dag_with_extra_edges(&[dom_facts, infra_facts.clone()], &cfg, &[])?;
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-layer-direction-violation" && f.file_path == rel
            }),
            "{rel} must trigger dag-layer-direction-violation: {:#?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "dag-forbidden-import" && f.file_path == rel),
            "{rel} must trigger dag-forbidden-import: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// Item 4: Polyglot Timestamps, FloatBits Precision & Serde Enum Rename/Skip
// ============================================================================

#[test]
fn r5_4_timestamps_normalize_across_sql_rust_go_and_unix_nanos_only_flags_datetime() {
    let dag = DagConfig::default();

    let sql_src = "CREATE TABLE events (\n    created_at TIMESTAMPTZ NOT NULL,\n    updated_at TIMESTAMP NOT NULL\n);\n";
    let rs_src = "pub struct Event {\n    pub created_at: chrono::DateTime<chrono::Utc>,\n    pub updated_at: chrono::NaiveDateTime,\n}\n";
    let go_src = "package ev\nimport \"time\"\ntype Event struct {\n    CreatedAt time.Time\n    UpdatedAt time.Time\n}\n";

    let sql_facts = extract_facts("db/events.sql", BracesLang::Sql, sql_src, &dag, None);
    let rust_facts = extract_facts("src/event.rs", BracesLang::Rust, rs_src, &dag, None);
    let go_facts = extract_facts("pkg/event.go", BracesLang::Go, go_src, &dag, None);

    let type_cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "EventTypes".to_owned(),
            invariants: vec![ContractInvariantKind::CompleteFields],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Sql, "db/events.sql", "events"),
                src_spec(ContractLang::Rust, "src/event.rs", "Event"),
                src_spec(ContractLang::Go, "pkg/event.go", "Event"),
            ],
        }],
    };
    let type_rep =
        verify_contract_bindings(&[sql_facts.clone(), rust_facts.clone(), go_facts.clone()], &type_cfg);
    assert!(
        !type_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-type-mismatch"),
        "SQL TIMESTAMPTZ/TIMESTAMP, Rust chrono::DateTime/NaiveDateTime, Go time.Time must all map to Timestamp without type mismatch: {:#?}",
        type_rep.findings
    );

    let anchor_src = "pub struct EventAnchor {\n    pub created_at: i64,\n    pub updated_at: i64,\n}\n";
    let anchor_facts = extract_facts("src/anchor.rs", BracesLang::Rust, anchor_src, &dag, None);

    let nanos_cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "EventNanos".to_owned(),
            invariants: vec![ContractInvariantKind::UnixNanosOnly],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/anchor.rs", "EventAnchor"),
                src_spec(ContractLang::Rust, "src/event.rs", "Event"),
                src_spec(ContractLang::Go, "pkg/event.go", "Event"),
            ],
        }],
    };
    let nanos_rep = verify_contract_bindings(&[anchor_facts, rust_facts, go_facts], &nanos_cfg);
    assert!(
        nanos_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-timestamp-unit-drift" && f.file_path == "src/event.rs"),
        "Rust chrono::DateTime<Utc> must trigger contract-timestamp-unit-drift under unix_nanos_only: {:#?}",
        nanos_rep.findings
    );
    assert!(
        nanos_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-timestamp-unit-drift" && f.file_path == "pkg/event.go"),
        "Go time.Time must trigger contract-timestamp-unit-drift under unix_nanos_only: {:#?}",
        nanos_rep.findings
    );
}

#[test]
fn r5_4_float_bits_narrowing_and_serde_enum_variant_rename_skip_match_ts_union() {
    let dag = DagConfig::default();

    let rs_src = r#"use serde::Serialize;
pub struct Metrics {
    pub ratio: f64,
    pub weight: f64,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    #[serde(rename = "canceled")]
    Cancelled,
    Active,
    #[serde(skip)]
    InternalPending,
}
"#;
    let go_src = "package m\ntype Metrics struct {\n    Ratio  float32\n    Weight float64\n}\n";
    let sql_src = "CREATE TABLE metrics (\n    ratio REAL NOT NULL,\n    weight FLOAT(24) NOT NULL\n);\nCREATE TABLE metrics_wide (\n    ratio DOUBLE PRECISION NOT NULL,\n    weight DOUBLE PRECISION NOT NULL\n);\n";
    let ts_src = "export type OrderStatus = \"canceled\" | \"active\";\n";

    let rust_facts = extract_facts("src/m.rs", BracesLang::Rust, rs_src, &dag, None);
    let go_facts = extract_facts("pkg/m.go", BracesLang::Go, go_src, &dag, None);
    let sql_facts = extract_facts("db/m.sql", BracesLang::Sql, sql_src, &dag, None);
    let ts_facts = extract_facts("web/m.ts", BracesLang::TypeScript, ts_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "RustVsGoFloat".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/m.rs", "Metrics"),
                    src_spec(ContractLang::Go, "pkg/m.go", "Metrics"),
                ],
            },
            ContractBindingSpec {
                name: "SqlWideVsNarrowFloat".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/m.sql", "metrics_wide"),
                    src_spec(ContractLang::Sql, "db/m.sql", "metrics"),
                ],
            },
            ContractBindingSpec {
                name: "OrderStatusEnum".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/m.rs", "OrderStatus"),
                    src_spec(ContractLang::TypeScript, "web/m.ts", "OrderStatus"),
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[rust_facts, go_facts, sql_facts, ts_facts], &cfg);
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "contract-precision-loss" && f.message.contains("RustVsGoFloat")
        }),
        "Rust f64 -> Go float32 must trigger contract-precision-loss: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .filter(|f| f.rule_id == "contract-precision-loss"
                && f.message.contains("SqlWideVsNarrowFloat"))
            .count()
            >= 2,
        "SQL DOUBLE PRECISION -> REAL and FLOAT(24) must both trigger contract-precision-loss: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.message.contains("OrderStatusEnum")),
        "Rust enum with serde rename_all + variant rename + skip must match TS union with 0 findings: {:#?}",
        rep.findings
    );
}

// ============================================================================
// Item 6: Aliased `@deprecated` Caller Tracking Across Rust, TS & Python
// ============================================================================

#[test]
fn r5_6_aliased_deprecated_calls_report_usage_without_dead_deprecated_fp() -> TestResult {
    let rs_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let rs_legacy = "#[deprecated(note = \"use v2\")]\npub fn old_calc() -> i32 { 1 }\n";
    let rs_main = "use crate::legacy::old_calc as v1_calc;\npub fn main() { let _ = v1_calc(); }\n";
    let rs_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("crates/app/src/legacy.rs", BracesLang::Rust, rs_legacy, &rs_cfg, None),
            extract_facts("crates/app/src/main.rs", BracesLang::Rust, rs_main, &rs_cfg, None),
        ],
        &rs_cfg,
        &[],
    )?;
    assert!(rs_rep.findings.iter().any(|f| {
        f.rule_id == "legacy-deprecated-api-usage" && f.file_path == "crates/app/src/main.rs"
    }));
    assert!(
        !rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-deprecated-legacy-api")
    );

    let ts_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/main.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_legacy = "/** @deprecated use v2 */\nexport function oldCalc(): number { return 1; }\n";
    let ts_main = "import { oldCalc as v1Calc } from \"./legacy\";\nexport function main(): number { return v1Calc(); }\n";
    let ts_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/legacy.ts", BracesLang::TypeScript, ts_legacy, &ts_cfg, None),
            extract_facts("src/main.ts", BracesLang::TypeScript, ts_main, &ts_cfg, None),
        ],
        &ts_cfg,
        &[],
    )?;
    assert!(ts_rep.findings.iter().any(|f| {
        f.rule_id == "legacy-deprecated-api-usage" && f.file_path == "src/main.ts"
    }));
    assert!(
        !ts_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-deprecated-legacy-api")
    );

    let py_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["pypkg/main.py".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let py_legacy = "from warnings import deprecated\n\n@deprecated(\"use v2\")\ndef old_calc() -> int:\n    return 1\n";
    let py_main = "from pypkg.legacy import old_calc as v1_calc\n\ndef main() -> int:\n    return v1_calc()\n";
    let py_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("pypkg/legacy.py", BracesLang::Python, py_legacy, &py_cfg, None),
            extract_facts("pypkg/main.py", BracesLang::Python, py_main, &py_cfg, None),
        ],
        &py_cfg,
        &[],
    )?;
    assert!(py_rep.findings.iter().any(|f| {
        f.rule_id == "legacy-deprecated-api-usage" && f.file_path == "pypkg/main.py"
    }));
    assert!(
        !py_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-deprecated-legacy-api")
    );
    Ok(())
}

// ============================================================================
// Item 8: TypeScript `export * as internal from "./internal/secret"`
// ============================================================================

#[test]
fn r5_8_ts_namespace_wildcard_reexport_flags_leaky_barrel_and_preserves_reachability()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["packages/app/src/main.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let secret_src = "export function secretHelper(): number { return 42; }\n";
    let barrel_src = "export * as internal from \"./internal/secret\";\n";
    let main_src = "import { internal } from \"../../lib/src/index\";\nexport function main(): number { return internal.secretHelper(); }\n";

    let facts = vec![
        extract_facts(
            "packages/lib/src/internal/secret.ts",
            BracesLang::TypeScript,
            secret_src,
            &cfg,
            None,
        ),
        extract_facts(
            "packages/lib/src/index.ts",
            BracesLang::TypeScript,
            barrel_src,
            &cfg,
            None,
        ),
        extract_facts(
            "packages/app/src/main.ts",
            BracesLang::TypeScript,
            main_src,
            &cfg,
            None,
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-leaky-barrel-wildcard"
                && f.file_path == "packages/lib/src/index.ts"
        }),
        "TS `export * as internal from \"./internal/secret\"` must trigger dag-leaky-barrel-wildcard: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`secretHelper`")
        }),
        "secretHelper called via namespace re-export `internal.secretHelper()` must stay live: {:#?}",
        rep.findings
    );
    Ok(())
}
