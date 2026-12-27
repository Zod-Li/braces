
use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, LayerSpec, PackageSurfaceSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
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
    );
    let billing_internal = extract_facts(
        "crates/billing/src/secret_impl.rs",
        BracesLang::Rust,
        "pub fn hidden() -> i32 { 2 }\n",
        &cfg,
        None,
    );
    let app_good = extract_facts(
        "crates/app/src/good.rs",
        BracesLang::Rust,
        "use billing::facade::bill;\npub fn run() -> i32 { bill() }\n",
        &cfg,
        None,
    );
    let app_bad = extract_facts(
        "crates/app/src/bad.rs",
        BracesLang::Rust,
        "use billing::secret_impl::hidden;\npub fn leak() -> i32 { hidden() }\n",
        &cfg,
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



