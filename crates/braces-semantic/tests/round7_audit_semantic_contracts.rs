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
            "braces-r7-sem-{prefix}-{}-{seq}",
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

fn two_layer_cfg(low: &str, high: &str, seams: &[&str]) -> DagConfig {
    DagConfig {
        enabled: Some(true),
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
        public_seam_names: seams.iter().map(|s| (*s).to_owned()).collect(),
        ..DagConfig::default()
    }
}

// ============================================================================
// P0-1: Cargo `[workspace.dependencies]` renamed dependency inheritance
// ============================================================================

#[test]
fn round7_audit_p0_1_cargo_workspace_dependencies_renamed_alias_resolves_to_canonical_pkg()
-> TestResult {
    let tmp = TempDir::new("p0-1-ws-dep")?;
    tmp.write(
        "Cargo.toml",
        concat!(
            "[workspace]\n",
            "members = [\"crates/domain\", \"crates/infra\"]\n\n",
            "[workspace.dependencies]\n",
            "secret_alias = { package = \"infra\", path = \"crates/infra\" }\n",
        ),
    )?;
    tmp.write(
        "crates/domain/Cargo.toml",
        concat!(
            "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n\n",
            "[dependencies]\n",
            "secret_alias = { workspace = true }\n",
        ),
    )?;
    tmp.write(
        "crates/infra/Cargo.toml",
        "[package]\nname = \"infra\"\nversion = \"0.1.0\"\n",
    )?;
    let dom_src = "pub fn run() {\n    secret_alias::connect();\n}\n";
    let infra_src = "pub fn connect() {}\n";
    tmp.write("crates/domain/src/lib.rs", dom_src)?;
    tmp.write("crates/infra/src/lib.rs", infra_src)?;

    let cfg = two_layer_cfg("domain", "infra", &[]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let dom_f = extract_facts(
        "crates/domain/src/lib.rs",
        BracesLang::Rust,
        dom_src,
        &cfg,
        Some(&reg),
    );
    let infra_f = extract_facts(
        "crates/infra/src/lib.rs",
        BracesLang::Rust,
        infra_src,
        &cfg,
        Some(&reg),
    );
    let rep = analyze_architecture_dag_with_extra_edges(&[dom_f, infra_f], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "crates/domain/src/lib.rs"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "workspace.dependencies renamed `secret_alias` -> `infra` must trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P0-2: Gradle/Maven module root JVM package alias & private seam protection
// ============================================================================

#[test]
fn round7_audit_p0_2_gradle_module_jvm_pkg_alias_and_private_seam_protection() -> TestResult {
    let tmp = TempDir::new("p0-2-gradle-jvm")?;
    tmp.write("settings.gradle", "include ':domain', ':infra'\n")?;
    tmp.write("domain/build.gradle", "plugins { id 'java' }\n")?;
    tmp.write("infra/build.gradle", "plugins { id 'java' }\n")?;

    let infra_pub = "package com.acme.infra;\npublic class PublicApi {}\n";
    let infra_secret =
        "package com.acme.infra.internal;\npublic class Secret { public static void leak() {} }\n";
    let dom_svc = concat!(
        "package com.acme.domain;\n",
        "import com.acme.infra.internal.Secret;\n",
        "public class Service {\n",
        "    public void run() { Secret.leak(); }\n",
        "}\n",
    );
    tmp.write("infra/src/main/java/com/acme/infra/PublicApi.java", infra_pub)?;
    tmp.write(
        "infra/src/main/java/com/acme/infra/internal/Secret.java",
        infra_secret,
    )?;
    tmp.write("domain/src/main/java/com/acme/domain/Service.java", dom_svc)?;

    let cfg = two_layer_cfg("domain", "infra", &["api"]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts = [
        extract_facts(
            "infra/src/main/java/com/acme/infra/PublicApi.java",
            BracesLang::Java,
            infra_pub,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "infra/src/main/java/com/acme/infra/internal/Secret.java",
            BracesLang::Java,
            infra_secret,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "domain/src/main/java/com/acme/domain/Service.java",
            BracesLang::Java,
            dom_svc,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "domain/src/main/java/com/acme/domain/Service.java"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "Gradle domain -> com.acme.infra.internal.Secret must trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "domain/src/main/java/com/acme/domain/Service.java"
                && f.rule_id == "dag-private-seam-violation"
        }),
        "Gradle domain -> com.acme.infra.internal.Secret must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-1: Rust `include!` macro cross-layer boundary detection
// ============================================================================

#[test]
fn round7_audit_p1_1_rust_include_macro_cross_layer_boundary_detected() -> TestResult {
    let tmp = TempDir::new("p1-1-rs-include")?;
    tmp.write(
        "crates/domain/Cargo.toml",
        "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/infra/Cargo.toml",
        "[package]\nname = \"infra\"\nversion = \"0.1.0\"\n",
    )?;
    let dom_src = "include!(\"../../infra/src/secret.rs\");\npub fn run() {}\n";
    let infra_src = "pub fn secret() {}\n";
    tmp.write("crates/domain/src/lib.rs", dom_src)?;
    tmp.write("crates/infra/src/secret.rs", infra_src)?;

    let cfg = two_layer_cfg("domain", "infra", &[]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let dom_f = extract_facts(
        "crates/domain/src/lib.rs",
        BracesLang::Rust,
        dom_src,
        &cfg,
        Some(&reg),
    );
    let infra_f = extract_facts(
        "crates/infra/src/secret.rs",
        BracesLang::Rust,
        infra_src,
        &cfg,
        Some(&reg),
    );
    let rep = analyze_architecture_dag_with_extra_edges(&[dom_f, infra_f], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "crates/domain/src/lib.rs"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "Rust include!(\"../../infra/src/secret.rs\") must trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-2: TS default export reachability & `@deprecated` default export governance
// ============================================================================


// ============================================================================
// P1-3: TS `Required<T>` preserves explicit `| null` & intersection expansion
// ============================================================================


// ============================================================================
// P1-6: Python dynamic imports & Kotlin `::class` / `::class.java` / `::helper`
// ============================================================================

#[test]
fn round7_audit_p1_6_python_dynamic_imports_and_kotlin_callable_class_fqn_references() -> TestResult
{
    let py_cfg = two_layer_cfg("domain", "infra", &[]);
    let py_infra = extract_facts(
        "infra/db.py",
        BracesLang::Python,
        "def query():\n    return []\n",
        &py_cfg,
        None,
    );
    let py_dyn1 = extract_facts(
        "domain/dyn1.py",
        BracesLang::Python,
        "import importlib\ndef load():\n    return importlib.import_module(\"infra.db\")\n",
        &py_cfg,
        None,
    );
    let py_dyn2 = extract_facts(
        "domain/dyn2.py",
        BracesLang::Python,
        "def load():\n    return __import__(\"infra.db\")\n",
        &py_cfg,
        None,
    );
    let py_rep =
        analyze_architecture_dag_with_extra_edges(&[py_infra, py_dyn1, py_dyn2], &py_cfg, &[])?;
    for path in ["domain/dyn1.py", "domain/dyn2.py"] {
        assert!(
            py_rep.findings.iter().any(|f| {
                f.file_path == path && f.rule_id == "dag-layer-direction-violation"
            }),
            "Python dynamic import in {path} must trigger dag-layer-direction-violation: {:#?}",
            py_rep.findings
        );
    }

    let kt_cfg = two_layer_cfg("com.acme.domain", "com.acme.infra", &[]);
    let kt_infra = extract_facts(
        "src/main/kotlin/com/acme/infra/KtDb.kt",
        BracesLang::Kotlin,
        "package com.acme.infra\nobject KtDb {\n    fun helper() {}\n}\n",
        &kt_cfg,
        None,
    );
    let kt_dom = extract_facts(
        "src/main/kotlin/com/acme/domain/Refs.kt",
        BracesLang::Kotlin,
        concat!(
            "package com.acme.domain\n",
            "fun refs() {\n",
            "    val a = com.acme.infra.KtDb::class\n",
            "    val b = com.acme.infra.KtDb::class.java\n",
            "    val c = com.acme.infra.KtDb::helper\n",
            "}\n",
        ),
        &kt_cfg,
        None,
    );
    let kt_rep = analyze_architecture_dag_with_extra_edges(&[kt_infra, kt_dom], &kt_cfg, &[])?;
    let kt_hits = kt_rep
        .findings
        .iter()
        .filter(|f| {
            f.file_path == "src/main/kotlin/com/acme/domain/Refs.kt"
                && f.rule_id == "dag-layer-direction-violation"
        })
        .count();
    assert_eq!(
        kt_hits, 3,
        "Kotlin ::class, ::class.java, and ::helper FQN refs must produce exactly 3 layer violations: {:#?}",
        kt_rep.findings
    );
    Ok(())
}
