use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, LayerSpec,
};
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
            "braces-r3-sem-{prefix}-{}-{seq}",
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

// ============================================================================
// P0-1 & P1-7a: Local Function-Scoped Symbols Isolated from Module-Level Dead Code
// ============================================================================


// ============================================================================
// P0-2: Kotlin Caller Attribution, Member Calls & Dead Private Precision
// ============================================================================


// ============================================================================
// P0-3: Wildcard Re-Export Liveness Propagation (Rust, TS, Python, Chained Barrel)
// ============================================================================



// ============================================================================
// P0-4: PostgreSQL INT8/INT4/INT2 & *SERIAL* Normalization + Implicit NOT NULL
// ============================================================================


// ============================================================================
// P0-5: Single-Crate Layered Rust DAG Private Seam Violation
// ============================================================================

#[test]
fn p0_5_single_crate_layered_rust_dag_detects_private_seam_via_crate_inline_and_super()
-> TestResult {
    let tmp = TempDir::new("single-crate-seam")?;
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"monolith\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned()],
            },
            LayerSpec {
                name: "app".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let domain_priv = "pub struct SecretRepo;\n";
    let app_use = "use crate::domain::internal::SecretRepo;\npub fn a() -> SecretRepo { SecretRepo }\n";
    let app_inline = "pub fn b() { let _ = crate::domain::internal::SecretRepo; }\n";
    let app_super = "use super::domain::internal::SecretRepo;\npub fn c() -> SecretRepo { SecretRepo }\n";
    tmp.write("src/domain/internal.rs", domain_priv)?;
    tmp.write("src/app/use_bypass.rs", app_use)?;
    tmp.write("src/app/inline_bypass.rs", app_inline)?;
    tmp.write("src/app/mod.rs", app_super)?;

    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let f_dom = extract_facts(
        "src/domain/internal.rs",
        BracesLang::Rust,
        domain_priv,
        &dag_cfg,
        Some(&reg),
    );
    for (rel, src, label) in [
        ("src/app/use_bypass.rs", app_use, "use crate::"),
        ("src/app/inline_bypass.rs", app_inline, "inline crate::"),
        ("src/app/mod.rs", app_super, "super::"),
    ] {
        let f_app = extract_facts(rel, BracesLang::Rust, src, &dag_cfg, Some(&reg));
        let rep = analyze_architecture_dag_with_extra_edges(
            &[f_dom.clone(), f_app],
            &dag_cfg,
            reg.manifest_edges(),
        )?;
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-private-seam-violation" && f.file_path == rel
            }),
            "single-crate {label} bypassing public seam must trigger dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-6: Go Unexported Fields Skipped & TS Cross-File `extends` / Intersection
// ============================================================================


// ============================================================================
// P1-7b: Java & Kotlin Qualified `@Deprecated`
// ============================================================================

