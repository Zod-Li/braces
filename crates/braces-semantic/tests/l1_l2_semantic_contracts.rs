use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, DagConfig, FileSemanticFacts, ForbiddenImportRule,
    LayerSpec, RefinementKind, Severity, SymbolKind, TimeUnit,
};
use braces_semantic::type_norm::normalize_type_rich;
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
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
            "braces-l1l2-sem-{prefix}-{}-{seq}",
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

#[test]
fn type_norm_narrows_seconds_suffix_to_time_stems_and_maps_sql_uuid() {
    for time_field in [
        "ts_s",
        "timestamp_s",
        "time_s",
        "epoch_s",
        "created_at_s",
        "ttl_s",
    ] {
        let norm = normalize_type_rich("rust", "i64", time_field);
        assert_eq!(
            norm.ty,
            AlgebraicType::Timestamp(TimeUnit::Seconds),
            "expected TimeUnit::Seconds for `{time_field}`, got: {norm:?}"
        );
    }

    for non_time_field in ["items_s", "count_s", "order_ids", "total_fees", "status"] {
        let norm = normalize_type_rich("rust", "i64", non_time_field);
        assert_eq!(
            norm.ty,
            AlgebraicType::Integer,
            "ordinary non-time field `{non_time_field}` must stay Integer, got: {norm:?}"
        );
    }

    // SQL UUID maps to AlgebraicType::Text + RefinementKind::PatternConstrained.
    let dag = DagConfig::default();
    let sql = extract_facts(
        "db/users.sql",
        BracesLang::Sql,
        "CREATE TABLE users (id UUID NOT NULL, email TEXT NOT NULL);\n",
        &dag,
    );
    let record = sql.declarations.iter().find_map(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == "users" => Some(fields),
        _ => None,
    });
    assert!(record.is_some(), "expected SQL users table declaration");
    if let Some(fields) = record {
        let id_field = fields.iter().find(|f| f.canonical_name == "id");
        assert!(id_field.is_some(), "expected id column");
        if let Some(id_f) = id_field {
            assert_eq!(id_f.ty, AlgebraicType::Text);
            assert_eq!(id_f.refinement, Some(RefinementKind::PatternConstrained));
        }
    }
}

#[test]
fn go_defined_newtype_and_kotlin_jvm_inline_value_class_extract_branded_newtype() {
    let dag = DagConfig::default();

    let go_src = r#"package orders

import "errors"

type RawOrderId int64

type OrderId struct {
    raw int64
}

func NewOrderId(v int64) (OrderId, error) {
    if v <= 0 {
        return OrderId{}, errors.New("non-positive")
    }
    return OrderId{raw: v}, nil
}

type Order struct {
    Id    OrderId
    RawId RawOrderId
    Qty   int64
}
"#;
    let go_facts = extract_facts("go/order.go", BracesLang::Go, go_src, &dag);
    let go_record = go_facts.declarations.iter().find_map(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == "Order" => Some(fields),
        _ => None,
    });
    assert!(
        go_record.is_some(),
        "expected Go Order struct extraction, got: {:#?}",
        go_facts.declarations
    );
    if let Some(fields) = go_record {
        let id_field = fields.iter().find(|f| f.canonical_name == "id");
        assert!(
            id_field.is_some_and(|f| f.refinement == Some(RefinementKind::BrandedNewtype)),
            "expected validated Go struct newtype `OrderId` field to carry BrandedNewtype, got: {fields:#?}"
        );
        let raw_id_field = fields.iter().find(|f| f.canonical_name == "raw_id");
        assert!(
            raw_id_field.is_some_and(|f| f.refinement.is_none()),
            "Go non-struct defined type `type RawOrderId int64` must NOT carry BrandedNewtype, got: {fields:#?}"
        );
    }

    let kt_src = r"@JvmInline
value class OrderId(val raw: Long) {
    init {
        require(raw > 0)
    }
}

@JvmInline
value class RawUncheckedId(val raw: Long)

data class Order(val id: OrderId, val badId: RawUncheckedId, val qty: Long)
";
    let kt_facts = extract_facts("kt/Order.kt", BracesLang::Kotlin, kt_src, &dag);
    let has_kt_branded = kt_facts.declarations.iter().any(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == "Order" => fields
            .iter()
            .any(|f| f.canonical_name == "id" && f.refinement == Some(RefinementKind::BrandedNewtype)),
        _ => false,
    });
    assert!(
        has_kt_branded,
        "expected validated Kotlin @JvmInline value class field to carry BrandedNewtype, got: {:#?}",
        kt_facts.declarations
    );
    let unvalidated_branded = kt_facts.declarations.iter().any(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == "Order" => fields.iter().any(
            |f| f.canonical_name == "bad_id" && f.refinement == Some(RefinementKind::BrandedNewtype),
        ),
        _ => false,
    });
    assert!(
        !unvalidated_branded,
        "unvalidated Kotlin @JvmInline value class without init require/private constructor must NOT carry BrandedNewtype, got: {:#?}",
        kt_facts.declarations
    );
}

#[test]
fn extract_manifest_dependency_edges_covers_cargo_package_json_pyproject_and_go_mod() -> TestResult {
    let tmp = TempDir::new("manifest-deps")?;
    tmp.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\n",
    )?;
    tmp.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )?;
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore = { path = \"../core\" }\ntokio = \"1.0\"\n",
    )?;
    tmp.write(
        "packages/web/package.json",
        r#"{
  "name": "@acme/web",
  "dependencies": {
    "@acme/ui": "1.0.0",
    "lodash": "4.17.21"
  }
}
"#,
    )?;
    tmp.write(
        "services/ml/pyproject.toml",
        r#"[project]
name = "ml-service"
dependencies = [
  "numpy>=1.26",
  "pydantic==2.7.0",
]
"#,
    )?;
    tmp.write(
        "services/gw/go.mod",
        r"module github.com/acme/gw

go 1.22

require (
	github.com/acme/shared v0.1.0
	golang.org/x/sync v0.7.0
)
",
    )?;

    let cfg = DagConfig::default();
    let registry = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let edges = registry.manifest_edges();
    let pairs: Vec<(&str, &str)> = edges
        .iter()
        .map(|e| (e.source_package.as_str(), e.target_package.as_str()))
        .collect();

    for expected in [
        ("app", "core"),
        ("app", "tokio"),
        ("core", "serde"),
        ("@acme/web", "@acme/ui"),
        ("@acme/web", "lodash"),
        ("ml-service", "numpy"),
        ("ml-service", "pydantic"),
        ("github.com/acme/gw", "github.com/acme/shared"),
        ("github.com/acme/gw", "golang.org/x/sync"),
    ] {
        assert!(
            pairs.contains(&expected),
            "missing manifest edge {expected:?} in extracted pairs: {pairs:#?}"
        );
    }

    Ok(())
}

#[test]
fn dag_wildcard_deny_imports_and_shortest_closed_cycle_chain() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_domain".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned()],
            },
            LayerSpec {
                name: "L1_svc".to_owned(),
                rank: 1,
                packages: vec![
                    "svc-a".to_owned(),
                    "svc-b".to_owned(),
                    "svc-c".to_owned(),
                    "spur".to_owned(),
                ],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "domain".to_owned(),
            deny: vec!["serde*".to_owned(), "@internal/*".to_owned()],
            reason: "domain must stay dependency-free".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned()],
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let rust_domain = extract_facts(
        "crates/domain/src/lib.rs",
        BracesLang::Rust,
        "use serde_json::Value;\nuse std::fmt;\npub fn ok() {}\n",
        &cfg,
    );
    let ts_domain = extract_facts(
        "packages/domain/src/index.ts",
        BracesLang::TypeScript,
        "import { secret } from '@internal/db';\nexport const x = secret;\n",
        &cfg,
    );
    // Graph with spur -> svc-a -> svc-b -> svc-c -> svc-a (cycle is length 3: svc-a -> svc-b -> svc-c -> svc-a).
    let spur = extract_facts(
        "crates/spur/src/lib.rs",
        BracesLang::Rust,
        "use svc_a::entry;\npub fn s() { entry(); }\n",
        &cfg,
    );
    let svc_a = extract_facts(
        "crates/svc-a/src/lib.rs",
        BracesLang::Rust,
        "use svc_b::b_fn;\npub fn entry() { b_fn(); }\n",
        &cfg,
    );
    let svc_b = extract_facts(
        "crates/svc-b/src/lib.rs",
        BracesLang::Rust,
        "use svc_c::c_fn;\npub fn b_fn() { c_fn(); }\n",
        &cfg,
    );
    let svc_c = extract_facts(
        "crates/svc-c/src/lib.rs",
        BracesLang::Rust,
        "use svc_a::entry;\npub fn c_fn() { entry(); }\n",
        &cfg,
    );

    assert_eq!(ts_domain.package, "domain", "ts_domain package mismatch");
    assert!(
        !ts_domain.imports.is_empty(),
        "expected TS import edge for @internal/db, got none"
    );
    let report = analyze_architecture_dag_with_extra_edges(
        &[rust_domain, ts_domain.clone(), spur, svc_a, svc_b, svc_c],
        &cfg,
        &[],
    )?;

    // Both wildcard deny_imports (`serde*` matching `serde_json`/`serde-json` and `@internal/*`) must trigger.
    let forbidden: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-forbidden-import")
        .collect();
    assert!(
        forbidden.len() >= 2,
        "expected wildcard deny_imports to catch serde_json and @internal/db (ts_imports={:?}), got: {forbidden:#?}",
        ts_domain.imports
    );

    // Cycle report must contain a closed 3-node cycle (`svc-a -> svc-b -> svc-c -> svc-a`) without `spur`.
    let cycle_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-cycle-detected")
        .collect();
    assert!(
        !cycle_findings.is_empty(),
        "expected dag-cycle-detected finding, got: {:#?}",
        report.findings
    );
    let msg = &cycle_findings[0].message;
    assert!(
        !msg.contains("spur"),
        "shortest cycle chain must not include non-cycle spur node: {msg}"
    );
    assert!(
        msg.contains("svc-a -> svc-b -> svc-c -> svc-a"),
        "expected exact shortest closed cycle chain `svc-a -> svc-b -> svc-c -> svc-a`, got: {msg}"
    );
    Ok(())
}

fn reachability_test_cfg() -> DagConfig {
    DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_core".to_owned(),
                rank: 0,
                packages: vec!["domain-core".to_owned()],
            },
            LayerSpec {
                name: "L1_app".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned()],
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        ..DagConfig::default()
    }
}

#[test]
fn dag_tracks_qualified_methods_and_non_deserialized_enum_variants() -> TestResult {
    let cfg = reachability_test_cfg();
    let core_src = r"use serde::Deserialize;

pub struct Engine;

impl Engine {
    pub fn used_method(&self) -> i64 { 1 }
    pub fn orphan_method(&self) -> i64 { 2 }
}

pub enum OrderState {
    Active,
    DeadVariant,
}

#[derive(Deserialize)]
pub enum WireMessage {
    Ping,
    UnreferencedWireVariant,
}
";
    let app_src = r"use domain_core::{Engine, OrderState};

pub fn main() {
    let e = Engine;
    let _ = e.used_method();
    let _s = OrderState::Active;
}
";

    let core_facts = extract_facts("crates/domain-core/src/lib.rs", BracesLang::Rust, core_src, &cfg);
    let app_facts = extract_facts("crates/app/src/main.rs", BracesLang::Rust, app_src, &cfg);

    assert!(
        core_facts
            .symbols
            .iter()
            .any(|s| s.name == "orphan_method" && s.kind == SymbolKind::Method)
    );
    assert!(
        core_facts
            .symbols
            .iter()
            .any(|s| s.name == "DeadVariant" && s.kind == SymbolKind::EnumVariant)
    );
    assert!(
        core_facts.symbols.iter().any(|s| {
            s.name == "UnreferencedWireVariant" && s.kind == SymbolKind::ExternalEnumVariant
        }),
        "expected Deserialize enum variant to be ExternalEnumVariant, got: {:#?}",
        core_facts.symbols
    );

    let report = analyze_architecture_dag_with_extra_edges(&[core_facts, app_facts], &cfg, &[])?;

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("orphan_method")),
        "expected dead method `orphan_method`, got: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("DeadVariant")),
        "expected dead enum variant `DeadVariant`, got: {:#?}",
        report.findings
    );

    for alive in ["used_method", "Active", "UnreferencedWireVariant"] {
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains(alive)),
            "live/deserialized symbol `{alive}` must not be flagged dead: {:#?}",
            report.findings
        );
    }
    Ok(())
}

#[test]
fn dag_distinguishes_dead_vs_still_referenced_deprecated_apis() -> TestResult {
    let cfg = reachability_test_cfg();
    let core_src = r#"#[deprecated(note = "use modern_api")]
pub fn dead_legacy_api() -> i64 { 0 }

#[deprecated(note = "migrate to modern_api")]
pub fn active_legacy_api() -> i64 { 1 }
"#;
    let app_src = r"use domain_core::active_legacy_api;

pub fn main() {
    let _ = active_legacy_api();
}
";
    let core_facts = extract_facts("crates/domain-core/src/lib.rs", BracesLang::Rust, core_src, &cfg);
    let app_facts = extract_facts("crates/app/src/main.rs", BracesLang::Rust, app_src, &cfg);

    let report = analyze_architecture_dag_with_extra_edges(&[core_facts, app_facts], &cfg, &[])?;

    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api"
                && f.severity == Severity::Error
                && f.message.contains("dead_legacy_api")
        }),
        "expected dead-deprecated-legacy-api (Error) for dead_legacy_api, got: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage"
                && f.severity == Severity::Warning
                && f.message.contains("active_legacy_api")
        }),
        "expected legacy-deprecated-api-usage (Warning) for active_legacy_api, got: {:#?}",
        report.findings
    );
    assert!(
        !report.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("active_legacy_api")
        }),
        "active_legacy_api has callers and must not trigger dead-deprecated-legacy-api"
    );
    Ok(())
}
