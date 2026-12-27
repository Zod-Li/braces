use std::fs;

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, FileSemanticFacts, LayerSpec};
use braces_semantic::{
    analyze_architecture_dag_with_extra_edges, discover_native_package_graph,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &std::path::Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

#[test]
fn e06_deep_cargo_and_pom_manifest_change_invalidates_pkg_graph_and_triggers_dag_violation()
-> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();

    // Depth >= 4 Cargo workspace members: services/team/sub/pkg_a & services/team/sub/pkg_b
    write_file(
        root,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"services/team/sub/pkg_a\", \"services/team/sub/pkg_b\"]\n",
    )?;
    write_file(
        root,
        "services/team/sub/pkg_a/Cargo.toml",
        "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "services/team/sub/pkg_a/src/lib.rs", "pub fn a() {}\n")?;
    write_file(
        root,
        "services/team/sub/pkg_b/Cargo.toml",
        "[package]\nname = \"pkg-b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(root, "services/team/sub/pkg_b/src/lib.rs", "pub fn b() {}\n")?;

    // Also place a depth-4 pom.xml to verify fingerprint tracks JVM manifests without panicking.
    write_file(
        root,
        "services/team/sub/jvm_svc/pom.xml",
        "<project><artifactId>jvm-svc</artifactId></project>\n",
    )?;

    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["pkg-a".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["pkg-b".to_owned()],
            },
        ],
        ..DagConfig::default()
    };

    // Initial scan: no edge from pkg-a (L0) to pkg-b (L1) -> clean, warms cache.
    let g1 = discover_native_package_graph(root, &[], &dag_cfg);
    let r1 = analyze_architecture_dag_with_extra_edges(&[], &dag_cfg, &g1.edges)?;
    assert_eq!(r1.findings, [], "expected clean DAG before dependency edit");

    // Mutate depth-4 Cargo.toml to add illegal upward dependency pkg-a (L0) -> pkg-b (L1).
    write_file(
        root,
        "services/team/sub/pkg_a/Cargo.toml",
        concat!(
            "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            "[dependencies]\npkg-b = { path = \"../pkg_b\" }\n",
        ),
    )?;
    // Touch depth-4 pom.xml as well.
    write_file(
        root,
        "services/team/sub/jvm_svc/pom.xml",
        "<project><artifactId>jvm-svc</artifactId><version>2.0</version></project>\n",
    )?;

    let g2 = discover_native_package_graph(root, &[], &dag_cfg);
    assert!(
        g2.edges
            .iter()
            .any(|e| e.source_package == "pkg-a" && e.target_package == "pkg-b"),
        "deep Cargo.toml mutation must invalidate cache and reveal pkg-a -> pkg-b edge: {:?}",
        g2.edges
    );
    let facts = vec![
        FileSemanticFacts {
            file_path: "services/team/sub/pkg_a/src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            package: "pkg-a".to_owned(),
            ..FileSemanticFacts::default()
        },
        FileSemanticFacts {
            file_path: "services/team/sub/pkg_b/src/lib.rs".to_owned(),
            language: "rust".to_owned(),
            package: "pkg-b".to_owned(),
            ..FileSemanticFacts::default()
        },
    ];
    let r2 = analyze_architecture_dag_with_extra_edges(&facts, &dag_cfg, &g2.edges)?;
    assert!(
        !r2.findings.is_empty(),
        "illegal upward edge from mutated depth-4 Cargo.toml must block DAG check"
    );
    Ok(())
}

#[test]
fn leaky_barrel_flags_private_underscore_wildcard_reexport() -> TestResult {
    let barrel_src = "pub use crate::_internal::*;\n";
    let internal_src = "pub fn hidden() {}\n";
    let dag_cfg = DagConfig {
        enabled: Some(true),
        ..DagConfig::default()
    };

    let b_root = AstGrep::new(barrel_src, BracesLang::Rust);
    let b_env = ScopedTypeEnv::build(BracesLang::Rust, &b_root);
    let i_root = AstGrep::new(internal_src, BracesLang::Rust);
    let i_env = ScopedTypeEnv::build(BracesLang::Rust, &i_root);

    let facts = vec![
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "crates/core/src/lib.rs",
                lang: BracesLang::Rust,
                source: barrel_src,
                root: &b_root,
                type_env: &b_env,
            },
            &dag_cfg,
            None,
        ),
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "crates/core/src/_internal.rs",
                lang: BracesLang::Rust,
                source: internal_src,
                root: &i_root,
                type_env: &i_env,
            },
            &dag_cfg,
            None,
        ),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &dag_cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| f.rule_id == "dag-leaky-barrel-wildcard"),
        "pub use crate::_internal::* must trigger dag-leaky-barrel-wildcard: {:?}",
        rep.findings
    );
    Ok(())
}

#[test]
fn leaky_barrel_polyglot_rust_self_ts_seam_and_python_relative_star() -> TestResult {
    let dag_cfg = DagConfig {
        enabled: Some(true),
        ..DagConfig::default()
    };
    let cases = [
        (
            "crates/core/src/lib.rs",
            BracesLang::Rust,
            "\n\npub use self::internal::*;\n",
            3u32,
        ),
        (
            "packages/web/src/api/index.ts",
            BracesLang::TypeScript,
            "\nexport * from './_secret';\n",
            2u32,
        ),
        (
            "services/py/pkg/__init__.py",
            BracesLang::Python,
            "\n\n\nfrom ._internal import *\n",
            4u32,
        ),
    ];
    for (rel, lang, src, expected_line) in cases {
        let root = AstGrep::new(src, lang);
        let env = ScopedTypeEnv::build(lang, &root);
        let facts = vec![extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: rel,
                lang,
                source: src,
                root: &root,
                type_env: &env,
            },
            &dag_cfg,
            None,
        )];
        let rep = analyze_architecture_dag_with_extra_edges(&facts, &dag_cfg, &[])?;
        let hit = rep
            .findings
            .iter()
            .find(|f| f.rule_id == "dag-leaky-barrel-wildcard")
            .ok_or_else(|| format!("expected dag-leaky-barrel-wildcard for {rel}, got {:?}", rep.findings))?;
        assert_eq!(
            hit.span.start_line, expected_line,
            "wrong line number for {rel}: got {}, expected {expected_line}",
            hit.span.start_line
        );
    }
    Ok(())
}

#[test]
fn seam_tree_preserves_internal_dir_and_explicit_pkg_public_matches_python() -> TestResult {
    // `crates/orders/src/internal/orders/helper.rs` keeps `internal` private segment.
    let helper_src = "pub fn secret_impl() {}\n";
    let caller_src = "use orders::internal::orders::helper::secret_impl;\npub fn run() { secret_impl(); }\n";
    let dag_cfg = DagConfig {
        enabled: Some(true),
        ..DagConfig::default()
    };
    let h_root = AstGrep::new(helper_src, BracesLang::Rust);
    let h_env = ScopedTypeEnv::build(BracesLang::Rust, &h_root);
    let c_root = AstGrep::new(caller_src, BracesLang::Rust);
    let c_env = ScopedTypeEnv::build(BracesLang::Rust, &c_root);
    let rust_facts = vec![
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "crates/orders/src/internal/orders/helper.rs",
                lang: BracesLang::Rust,
                source: helper_src,
                root: &h_root,
                type_env: &h_env,
            },
            &dag_cfg,
            None,
        ),
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "crates/app/src/main.rs",
                lang: BracesLang::Rust,
                source: caller_src,
                root: &c_root,
                type_env: &c_env,
            },
            &dag_cfg,
            None,
        ),
    ];
    let rust_rep = analyze_architecture_dag_with_extra_edges(&rust_facts, &dag_cfg, &[])?;
    assert!(
        !rust_rep.findings.is_empty(),
        "importing orders/src/internal/orders/helper.rs must violate seam boundary: {:?}",
        rust_rep.findings
    );

    // Python explicit_pkg_public matches both raw relative path and stripped-extension path.
    let py_api = "def greet():\n    return 'ok'\n";
    let py_caller = "from billing.public_mod import greet\n";
    let py_cfg = DagConfig {
        enabled: Some(true),
        packages: vec![braces_ir::PackageSurfaceSpec {
            name: "billing".to_owned(),
            public: vec!["services/billing/public_mod".to_owned()],
        }],
        ..DagConfig::default()
    };
    let py_api_root = AstGrep::new(py_api, BracesLang::Python);
    let py_api_env = ScopedTypeEnv::build(BracesLang::Python, &py_api_root);
    let py_caller_root = AstGrep::new(py_caller, BracesLang::Python);
    let py_caller_env = ScopedTypeEnv::build(BracesLang::Python, &py_caller_root);
    let py_facts = vec![
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "services/billing/public_mod.py",
                lang: BracesLang::Python,
                source: py_api,
                root: &py_api_root,
                type_env: &py_api_env,
            },
            &py_cfg,
            None,
        ),
        extract_file_semantic_facts_with_registry(
            &ParsedSourceUnit {
                rel_path: "services/app/main.py",
                lang: BracesLang::Python,
                source: py_caller,
                root: &py_caller_root,
                type_env: &py_caller_env,
            },
            &py_cfg,
            None,
        ),
    ];
    let py_rep = analyze_architecture_dag_with_extra_edges(&py_facts, &py_cfg, &[])?;
    assert_eq!(
        py_rep.findings,
        [],
        "explicit_pkg_public matching stripped-extension Python path must allow import"
    );
    Ok(())
}
