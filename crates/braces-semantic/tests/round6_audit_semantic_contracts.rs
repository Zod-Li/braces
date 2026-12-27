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

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r6-sem-{prefix}-{}-{seq}",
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
// P0-5: JVM (Java & Kotlin) inline FQN calls without imports
// ============================================================================

#[test]
fn round6_audit_p0_5_jvm_inline_fqn_without_imports_triggers_dag_rules() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_domain".to_owned(),
                rank: 0,
                packages: vec!["com.acme.domain".to_owned()],
            },
            LayerSpec {
                name: "L1_app".to_owned(),
                rank: 1,
                packages: vec!["com.acme.app".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "com.acme.domain".to_owned(),
            deny: vec!["java.lang.Runtime*".to_owned()],
            reason: "domain must not spawn host runtime".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let java_dom = extract_facts(
        "src/main/java/com/acme/domain/OrderSvc.java",
        BracesLang::Java,
        concat!(
            "package com.acme.domain;\n\n",
            "public class OrderSvc {\n",
            "    public void run() {\n",
            "        java.lang.Runtime.getRuntime();\n",
            "        com.acme.app.internal.Secret.leak();\n",
            "    }\n",
            "}\n",
        ),
        &cfg,
        None,
    );
    let kt_dom = extract_facts(
        "src/main/kotlin/com/acme/domain/BillingSvc.kt",
        BracesLang::Kotlin,
        concat!(
            "package com.acme.domain\n\n",
            "class BillingSvc {\n",
            "    fun run() {\n",
            "        java.lang.Runtime.getRuntime()\n",
            "        com.acme.app.internal.Secret.leak()\n",
            "    }\n",
            "}\n",
        ),
        &cfg,
        None,
    );
    let app_secret = extract_facts(
        "src/main/java/com/acme/app/internal/Secret.java",
        BracesLang::Java,
        concat!(
            "package com.acme.app.internal;\n\n",
            "public class Secret {\n",
            "    public static void leak() {}\n",
            "}\n",
        ),
        &cfg,
        None,
    );

    let rep = analyze_architecture_dag_with_extra_edges(&[java_dom, kt_dom, app_secret], &cfg, &[])?;
    for file in [
        "src/main/java/com/acme/domain/OrderSvc.java",
        "src/main/kotlin/com/acme/domain/BillingSvc.kt",
    ] {
        for rule in [
            "dag-layer-direction-violation",
            "dag-private-seam-violation",
            "dag-forbidden-import",
        ] {
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.file_path == file && f.rule_id == rule),
                "{file} inline FQN without imports must trigger {rule}: {:#?}",
                rep.findings
            );
        }
    }
    Ok(())
}

// ============================================================================
// P0-6: Rust Cargo renamed dep & `#[cfg_attr(..., path = "...")] mod`
// ============================================================================

#[test]
fn round6_audit_p0_6_rust_cargo_renamed_dep_and_cfg_attr_path_mod_caught() -> TestResult {
    let tmp = TempDir::new("p0-6-rust-dag")?;
    tmp.write("crates/core/Cargo.toml", "[package]\nname = \"core-pkg\"\nversion = \"0.1.0\"\n")?;
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nmy_alias = { package = \"core-pkg\", path = \"../core\" }\n",
    )?;
    tmp.write("crates/core/src/internal.rs", "pub fn secret_impl() {}\n")?;
    tmp.write("crates/app/src/secret.rs", "pub fn leak() {}\n")?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core-pkg".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let alias_facts = [
        extract_facts(
            "crates/core/src/internal.rs",
            BracesLang::Rust,
            "pub fn secret_impl() {}\n",
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "crates/app/src/lib.rs",
            BracesLang::Rust,
            "use my_alias::internal::secret_impl;\npub fn run() { secret_impl(); }\n",
            &cfg,
            Some(&reg),
        ),
    ];
    let alias_rep = analyze_architecture_dag_with_extra_edges(&alias_facts, &cfg, &[])?;
    assert!(
        alias_rep.findings.iter().any(|f| {
            f.file_path == "crates/app/src/lib.rs" && f.rule_id == "dag-private-seam-violation"
        }),
        "Cargo renamed dependency `my_alias` -> `core-pkg` must trigger dag-private-seam-violation: {:#?}",
        alias_rep.findings
    );

    let path_files = [
        ("crates/app/src/secret.rs", "pub fn leak() {}\n"),
        (
            "crates/core/src/stolen.rs",
            "#[cfg_attr(all(), path = \"../../app/src/secret.rs\")]\nmod stolen;\npub fn a() { stolen::leak(); }\n",
        ),
        (
            "crates/core/src/stolen_raw.rs",
            "#[cfg_attr(all(), path = r#\"../../app/src/secret.rs\"#)]\nmod stolen_raw;\npub fn b() { stolen_raw::leak(); }\n",
        ),
        (
            "crates/core/src/test_only_ok.rs",
            "#[cfg_attr(test, path = \"../../app/src/secret.rs\")]\nmod test_only;\npub fn ok() {}\n",
        ),
    ];
    let path_facts: Vec<FileSemanticFacts> = path_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Rust, s, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&path_facts, &cfg, &[])?;

    for path in ["crates/core/src/stolen.rs", "crates/core/src/stolen_raw.rs"] {
        assert!(
            rep.findings.iter().any(|f| {
                f.file_path == path && f.rule_id == "dag-layer-direction-violation"
            }),
            "{path} #[cfg_attr(all(), path = ...)] must trigger dag-layer-direction-violation: {:#?}",
            rep.findings
        );
    }
    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "crates/core/src/test_only_ok.rs"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "#[cfg_attr(test, path = ...)] must NOT trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-1: TS object literal shorthand does not cause dead-code false positives
// ============================================================================


// ============================================================================
// P1-2: Rust extension trait for external type reachability & dead trait check
// ============================================================================


// ============================================================================
// P1-3: Python module alias & submodule `@deprecated` tracking
// ============================================================================


// ============================================================================
// P1-4 (Contracts): TS Omit/Pick/Partial/Required/Readonly `extends` contracts
// ============================================================================

