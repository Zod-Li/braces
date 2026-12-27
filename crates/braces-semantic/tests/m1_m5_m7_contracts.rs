use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, ForbiddenImportRule, LayerSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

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
    registry: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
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
        Some(&registry),
    );
    let orders_facts = extract_with(
        "packages/orders/src/api/order.ts",
        BracesLang::TypeScript,
        orders_ts,
        &cfg,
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
        Some(&registry),
    );
    let high_facts = extract_with(
        "crates/apps/high-app/src/lib.rs",
        BracesLang::Rust,
        "pub fn high() {}\n",
        &cfg,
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
        ),
        extract_with(
            "packages/low-pkg/src/internal/secret.ts",
            BracesLang::TypeScript,
            "export const secret = 42;\n",
            cfg,
            None,
        ),
        extract_with(
            "packages/low-pkg/src/repository/pg.ts",
            BracesLang::TypeScript,
            "export const pgPool = {};\n",
            cfg,
            None,
        ),
        extract_with(
            "packages/app-ts/src/main.ts",
            BracesLang::TypeScript,
            "import { pgPool } from 'low-pkg/repository/pg';\nimport { PublicApi } from 'low-pkg';\nexport const x = [pgPool, PublicApi];\n",
            cfg,
            None,
        ),
        extract_with(
            "crates/low-pkg/src/lib.rs",
            BracesLang::Rust,
            "mod internal;\npub use internal::*;\npub struct PublicApi;\n",
            cfg,
            None,
        ),
        extract_with(
            "crates/low-pkg/src/internal.rs",
            BracesLang::Rust,
            "pub struct Secret;\n",
            cfg,
            None,
        ),
        extract_with(
            "crates/app-rs/src/main.rs",
            BracesLang::Rust,
            "use low_pkg::PublicApi;\nfn main() { let _ = PublicApi; }\n",
            cfg,
            None,
        ),
        extract_with(
            "services/billing-java/src/main/java/Invoice.java",
            BracesLang::Java,
            "package com.acme.billing;\npublic class Invoice {}\n",
            cfg,
            None,
        ),
        extract_with(
            "services/app-java/src/main/java/App.java",
            BracesLang::Java,
            "package com.acme.app;\nimport com.acme.billing.Invoice;\npublic class App { Invoice inv; }\n",
            cfg,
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




