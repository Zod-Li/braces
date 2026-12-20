use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, FindingCategory, ForbiddenImportRule, LayerSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "braces-m1m5m7-sem-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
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

fn extract_with(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    index: Option<&WorkspaceTypeIndex>,
    registry: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build_with_index(lang, &root, index);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, registry)
}

#[test]
fn m1_nested_monorepo_manifests_jvm_and_tsconfig_extends_paths_resolution() -> TestResult {
    let tmp = TempDir::new("m1-monorepo")?;

    // 1. Two-level nested Rust crate `crates/domain/low-pkg/Cargo.toml` with forbidden `openssl` and reverse dep `high-app`.
    tmp.write(
        "crates/domain/low-pkg/Cargo.toml",
        r#"[package]
name = "low-pkg"
version = "0.1.0"

[dependencies]
openssl = "0.10"
high-app = { path = "../../apps/high-app" }
"#,
    )?;
    tmp.write("crates/domain/low-pkg/src/lib.rs", "pub fn low() {}\n")?;
    tmp.write(
        "crates/apps/high-app/Cargo.toml",
        "[package]\nname = \"high-app\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write("crates/apps/high-app/src/lib.rs", "pub fn high() {}\n")?;

    // 2. Sibling JS/TS packages `packages/billing` and `packages/orders` must NOT collapse to `"packages"`.
    tmp.write("packages/billing/package.json", r#"{"name": "billing"}"#)?;
    tmp.write("packages/orders/package.json", r#"{"name": "orders"}"#)?;
    tmp.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@orders/*": ["packages/orders/src/*"]
    }
  }
}"#,
    )?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "extends": "./tsconfig.base.json",
  "compilerOptions": {}
}"#,
    )?;
    let billing_ts = "import { place } from '@orders/api/order';\nexport const run = place;\n";
    let orders_ts = "export function place() { return 1; }\n";
    tmp.write("packages/billing/src/index.ts", billing_ts)?;
    tmp.write("packages/orders/src/api/order.ts", orders_ts)?;

    // 3. Maven `pom.xml` and Gradle `build.gradle.kts` dependency edges.
    tmp.write(
        "services/ledger-jvm/pom.xml",
        r"<project>
  <artifactId>ledger-jvm</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.acme</groupId>
      <artifactId>common-jvm</artifactId>
    </dependency>
  </dependencies>
</project>
",
    )?;
    tmp.write(
        "services/common-kt/build.gradle.kts",
        "plugins { kotlin(\"jvm\") }\n",
    )?;
    tmp.write(
        "services/gateway-kt/build.gradle.kts",
        r#"dependencies {
    implementation(project(":services:common-kt"))
    implementation("org.example:http-client:1.0.0")
}
"#,
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["low-pkg".to_owned(), "billing".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["high-app".to_owned(), "orders".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "low-pkg".to_owned(),
            deny: vec!["openssl".to_owned()],
            reason: "low-pkg must stay TLS-free".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned(), "lib".to_owned(), "index".to_owned()],
        ..DagConfig::default()
    };

    let registry = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    assert_eq!(
        registry.resolve_package_for_path("crates/domain/low-pkg/src/lib.rs", None, &cfg),
        "low-pkg"
    );
    assert_eq!(
        registry.resolve_package_for_path("packages/billing/src/index.ts", None, &cfg),
        "billing"
    );
    assert_eq!(
        registry.resolve_package_for_path("packages/orders/src/api/order.ts", None, &cfg),
        "orders"
    );

    let manifest_edges = registry.manifest_edges();
    assert!(
        manifest_edges
            .iter()
            .any(|e| e.source_package == "low-pkg" && e.target_package == "openssl"),
        "expected nested Cargo.toml edge low-pkg -> openssl, got: {manifest_edges:#?}"
    );
    assert!(
        manifest_edges
            .iter()
            .any(|e| e.source_package == "low-pkg" && e.target_package == "high-app"),
        "expected nested Cargo.toml edge low-pkg -> high-app, got: {manifest_edges:#?}"
    );
    assert!(
        manifest_edges
            .iter()
            .any(|e| e.source_package == "ledger-jvm" && e.target_package == "com.acme:common-jvm"),
        "expected Maven pom.xml edge ledger-jvm -> com.acme:common-jvm, got: {manifest_edges:#?}"
    );
    assert!(
        manifest_edges
            .iter()
            .any(|e| e.source_package == "gateway-kt" && e.target_package == "common-kt"),
        "expected Gradle build.gradle.kts edge gateway-kt -> common-kt, got: {manifest_edges:#?}"
    );

    // Single-pass TS extraction resolves inherited `"extends"` + `paths` alias `@orders/*`.
    let billing_facts = extract_with(
        "packages/billing/src/index.ts",
        BracesLang::TypeScript,
        billing_ts,
        &cfg,
        None,
        Some(&registry),
    );
    let orders_facts = extract_with(
        "packages/orders/src/api/order.ts",
        BracesLang::TypeScript,
        orders_ts,
        &cfg,
        None,
        Some(&registry),
    );
    assert_eq!(billing_facts.package, "billing");
    assert_eq!(orders_facts.package, "orders");
    assert!(
        billing_facts
            .imports
            .iter()
            .any(|e| e.source_package == "billing" && e.target_package == "orders"),
        "expected inherited tsconfig paths alias @orders/* to resolve billing -> orders: {:#?}",
        billing_facts.imports
    );

    let low_facts = extract_with(
        "crates/domain/low-pkg/src/lib.rs",
        BracesLang::Rust,
        "pub fn low() {}\n",
        &cfg,
        None,
        Some(&registry),
    );
    let high_facts = extract_with(
        "crates/apps/high-app/src/lib.rs",
        BracesLang::Rust,
        "pub fn high() {}\n",
        &cfg,
        None,
        Some(&registry),
    );

    let dag_rep = analyze_architecture_dag_with_extra_edges(
        &[low_facts, high_facts, billing_facts, orders_facts],
        &cfg,
        manifest_edges,
    )?;
    assert!(
        dag_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-forbidden-import" && f.message.contains("openssl")),
        "expected forbidden openssl violation in nested low-pkg: {:#?}",
        dag_rep.findings
    );
    assert!(
        dag_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation" && f.message.contains("low-pkg")),
        "expected reverse-layer violation low-pkg -> high-app: {:#?}",
        dag_rep.findings
    );
    assert!(
        dag_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation" && f.message.contains("billing")),
        "expected reverse-layer violation billing -> orders via tsconfig extends paths: {:#?}",
        dag_rep.findings
    );

    Ok(())
}

fn build_m5_seam_fixtures(cfg: &DagConfig) -> Vec<FileSemanticFacts> {
    vec![
        extract_with(
            "packages/low-pkg/src/index.ts",
            BracesLang::TypeScript,
            "export * from './internal';\nexport const PublicApi = 1;\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "packages/low-pkg/src/internal/secret.ts",
            BracesLang::TypeScript,
            "export const secret = 42;\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "packages/low-pkg/src/repository/pg.ts",
            BracesLang::TypeScript,
            "export const pgPool = {};\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "packages/app-ts/src/main.ts",
            BracesLang::TypeScript,
            "import { pgPool } from 'low-pkg/repository/pg';\nimport { PublicApi } from 'low-pkg';\nexport const x = [pgPool, PublicApi];\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "crates/low-pkg/src/lib.rs",
            BracesLang::Rust,
            "mod internal;\npub use internal::*;\npub struct PublicApi;\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "crates/low-pkg/src/internal.rs",
            BracesLang::Rust,
            "pub struct Secret;\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "crates/app-rs/src/main.rs",
            BracesLang::Rust,
            "use low_pkg::PublicApi;\nfn main() { let _ = PublicApi; }\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "services/billing-java/src/main/java/Invoice.java",
            BracesLang::Java,
            "package com.acme.billing;\npublic class Invoice {}\n",
            cfg,
            None,
            None,
        ),
        extract_with(
            "services/app-java/src/main/java/App.java",
            BracesLang::Java,
            "package com.acme.app;\nimport com.acme.billing.Invoice;\npublic class App { Invoice inv; }\n",
            cfg,
            None,
            None,
        ),
    ]
}

#[test]
fn m5_seam_module_tree_catches_deep_bypass_and_leaky_barrel_with_zero_fp_on_root_exports()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["low-pkg".to_owned(), "billing-java".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app-ts".to_owned(), "app-rs".to_owned(), "app-java".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned(), "lib".to_owned(), "index".to_owned()],
        ..DagConfig::default()
    };

    let fixtures = build_m5_seam_fixtures(&cfg);
    let rep = analyze_architecture_dag_with_extra_edges(&fixtures, &cfg, &[])?;

    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path.contains("app-ts")
        }),
        "TS deep non-seam import `low-pkg/repository/pg` must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-leaky-barrel-wildcard" && f.file_path.contains("packages/low-pkg/src/index.ts")
        }),
        "TS root barrel `export * from './internal'` must trigger dag-leaky-barrel-wildcard: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-leaky-barrel-wildcard" && f.file_path.contains("crates/low-pkg/src/lib.rs")
        }),
        "Rust root barrel `pub use internal::*` must trigger dag-leaky-barrel-wildcard: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation"
                && (f.file_path.contains("app-rs") || f.file_path.contains("app-java"))
        }),
        "root-barrel top-level Rust symbol and Java root-package class must NOT trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );

    Ok(())
}

fn build_m7_rta_facts(cfg: &DagConfig) -> Vec<FileSemanticFacts> {
    let legacy_src = "pub struct Config { pub legacy_flag: bool }\n";
    let store_src = r"
pub struct DeadStore;
impl DeadStore {
    pub fn get(&self, k: &str) -> Option<i32> { let _ = k; None }
}
pub struct LiveStore;
impl LiveStore {
    pub fn flush(&self) -> usize { 1 }
}
pub trait Formatter { fn format_item(&self) -> String; }
fn trait_private_helper() -> String { String::from('x') }
impl Formatter for LiveStore {
    fn format_item(&self) -> String { trait_private_helper() }
}
pub fn worker_target() -> i32 { 7 }
pub struct InnerThing;
";
    let lib_src = "pub mod legacy;\npub mod store;\npub use store::InnerThing as unused_alias;\n";
    let app_src = r#"
use std::collections::HashMap;
use std::sync::Arc;
use core_lib::store::{LiveStore, worker_target};
struct Config { pub local_only: u32 }
mod worker {
    use core_lib::store::worker_target;
    pub fn run_inline() -> i32 { worker_target() }
}
pub fn main() {
    let _c = Config { local_only: 1 };
    let map: HashMap<String, i32> = HashMap::new();
    let _ = map.get("k");
    let live: Arc<LiveStore> = Arc::new(LiveStore);
    let _ = live.flush();
    let _ = worker::run_inline();
}
"#;
    let sources = [
        ("crates/core-lib/src/legacy.rs", legacy_src),
        ("crates/core-lib/src/store.rs", store_src),
        ("crates/core-lib/src/lib.rs", lib_src),
        ("crates/app/src/main.rs", app_src),
    ];
    let mut idx = WorkspaceTypeIndex::default();
    for (p, s) in sources {
        let r = AstGrep::new(s, BracesLang::Rust);
        idx.extend_from_ast_with_module(module_stem_from_path(p).as_deref(), BracesLang::Rust, &r);
    }
    sources
        .into_iter()
        .map(|(p, s)| extract_with(p, BracesLang::Rust, s, cfg, Some(&idx), None))
        .collect()
}

#[test]
fn m7_c1_rta_symbol_reachability_precision_and_zero_fp_controls() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core-lib".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        deny_imports: Vec::new(),
        ..DagConfig::default()
    };
    let facts = build_m7_rta_facts(&cfg);
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    let dead_findings: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::DeadSymbol)
        .collect();

    // Positive 1: `app` private `struct Config` must NOT resurrect `core-lib/legacy.rs` `Config`.
    assert!(
        dead_findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.file_path.contains("legacy.rs")
                && f.message.contains("Config")
        }),
        "app private `struct Config` must not resurrect core-lib/legacy.rs `Config`: {dead_findings:#?}"
    );

    // Positive 2: `HashMap::get` stdlib short-circuit must NOT resurrect `DeadStore::get`.
    assert!(
        dead_findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("DeadStore")
                && f.message.contains("get")
        }),
        "HashMap::get positive stdlib short-circuit must not resurrect DeadStore::get: {dead_findings:#?}"
    );

    // Positive 3: Unused `pub use store::InnerThing as unused_alias;` must be caught as dead re-export.
    assert!(
        dead_findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("unused_alias")
        }),
        "unused `pub use ... as unused_alias` must be flagged dead: {dead_findings:#?}"
    );

    // C1 Negative 1: `Arc<LiveStore>::flush()` keeps `LiveStore::flush` alive.
    assert!(
        !dead_findings
            .iter()
            .any(|f| f.message.contains("LiveStore") || f.message.contains("flush")),
        "Arc<LiveStore>::flush() must keep LiveStore::flush alive (zero FP): {dead_findings:#?}"
    );

    // C1 Negative 2: inline `mod worker { ... }` keeps `worker_target` alive.
    assert!(
        !dead_findings
            .iter()
            .any(|f| f.message.contains("worker_target")),
        "inline `mod worker {{ ... }}` call must keep worker_target alive (zero FP): {dead_findings:#?}"
    );

    // C1 Negative 3: `impl Trait for Type` calling private helper keeps `trait_private_helper` alive.
    assert!(
        !dead_findings
            .iter()
            .any(|f| f.message.contains("trait_private_helper")),
        "private helper called inside `impl Formatter for LiveStore` must stay alive (zero FP): {dead_findings:#?}"
    );

    Ok(())
}

#[test]
fn m7_ts_dead_reexport_and_library_roots_seeding() -> TestResult {
    // 1. TS `export { deadX } from './inner'` dead re-export caught when unused from entrypoint.
    let ts_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["packages/web/src/main.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_inner = extract_with(
        "packages/web/src/inner.ts",
        BracesLang::TypeScript,
        "export const deadX = 1;\nexport const liveY = 2;\n",
        &ts_cfg,
        None,
        None,
    );
    let ts_barrel = extract_with(
        "packages/web/src/barrel.ts",
        BracesLang::TypeScript,
        "export { deadX } from './inner';\nexport { liveY } from './inner';\n",
        &ts_cfg,
        None,
        None,
    );
    let ts_main = extract_with(
        "packages/web/src/main.ts",
        BracesLang::TypeScript,
        "import { liveY } from './barrel';\nconsole.log(liveY);\n",
        &ts_cfg,
        None,
        None,
    );
    let ts_rep = analyze_architecture_dag_with_extra_edges(
        &[ts_inner, ts_barrel, ts_main],
        &ts_cfg,
        &[],
    )?;
    assert!(
        ts_rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.file_path.contains("barrel.ts")
                && f.message.contains("deadX")
        }),
        "unused TS `export {{ deadX }} from './inner'` must be flagged dead: {:#?}",
        ts_rep.findings
    );
    assert!(
        !ts_rep.findings.iter().any(|f| f.message.contains("liveY")),
        "used TS re-export `liveY` must stay alive: {:#?}",
        ts_rep.findings
    );

    // 2. `library_roots` seeds exported symbols and their transitive helpers as live.
    let lib_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: Vec::new(),
        library_roots: vec!["crates/sdk/src/lib.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let sdk_lib = extract_with(
        "crates/sdk/src/lib.rs",
        BracesLang::Rust,
        "mod helper;\npub fn sdk_entry() -> i32 { helper::used_helper() }\n",
        &lib_cfg,
        None,
        None,
    );
    let sdk_helper = extract_with(
        "crates/sdk/src/helper.rs",
        BracesLang::Rust,
        "pub fn used_helper() -> i32 { 1 }\npub fn dead_helper() -> i32 { 2 }\n",
        &lib_cfg,
        None,
        None,
    );
    let lib_rep = analyze_architecture_dag_with_extra_edges(&[sdk_lib, sdk_helper], &lib_cfg, &[])?;
    assert!(
        !lib_rep.findings.iter().any(|f| f.message.contains("sdk_entry") || f.message.contains("used_helper")),
        "library_roots exports and their transitive dependencies must stay alive: {:#?}",
        lib_rep.findings
    );
    assert!(
        lib_rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("dead_helper")
        }),
        "unreachable helper in library crate must still be flagged dead: {:#?}",
        lib_rep.findings
    );

    Ok(())
}

#[test]
fn m4_contracts_rejects_go_type_alias_and_resolves_cross_file_newtypes() {
    let dag_cfg = DagConfig::default();
    let rs_types = extract_with(
        "crates/domain/src/types.rs",
        BracesLang::Rust,
        "pub struct Price(Decimal);\n",
        &dag_cfg,
        None,
        None,
    );
    let rs_order = extract_with(
        "crates/domain/src/order.rs",
        BracesLang::Rust,
        "pub struct Order {\n    pub price: Price,\n}\n",
        &dag_cfg,
        None,
        None,
    );
    let go_order = extract_with(
        "services/order/order.go",
        BracesLang::Go,
        "package order\ntype Price = float64\ntype Order struct {\n    Price Price\n}\n",
        &dag_cfg,
        None,
        None,
    );
    let contracts_cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Order".to_owned(),
            invariants: vec![
                ContractInvariantKind::PreservedRefinements,
                ContractInvariantKind::LosslessNumericPrecision,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "crates/domain/src/order.rs".to_owned(),
                    symbol: "Order".to_owned(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Go,
                    path: "services/order/order.go".to_owned(),
                    symbol: "Order".to_owned(),
                },
            ],
            field_aliases: std::collections::BTreeMap::new(),
        }],
    };
    let report = verify_contract_bindings(&[rs_types, rs_order, go_order], &contracts_cfg);
    assert!(
        !report.findings.is_empty(),
        "Go transparent alias `type Price = float64` against Rust `Price(Decimal)` must trigger contract drift"
    );
}
