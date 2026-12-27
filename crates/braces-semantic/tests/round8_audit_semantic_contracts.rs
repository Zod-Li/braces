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
            "braces-r8-sem-{prefix}-{}-{seq}",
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
// P0-1: TS `field?: T | null` norm & cross-file `Required<Child/Combined>`
// ============================================================================



// ============================================================================
// P1-3: Gradle rootless subpackage structure private seam protection
// ============================================================================

#[test]
fn round8_audit_p1_3_gradle_rootless_subpackages_private_seam_protection() -> TestResult {
    let tmp = TempDir::new("p1-3-gradle-rootless")?;
    tmp.write("settings.gradle", "include ':core', ':app'\n")?;
    tmp.write("core/build.gradle", "plugins { id 'java' }\n")?;
    tmp.write("app/build.gradle", "plugins { id 'java' }\n")?;

    let pub_api_src = "package com.acme.core.api;\npublic class PublicApi {}\n";
    let secret_src =
        "package com.acme.core.internal;\npublic class Secret { public static void leak() {} }\n";
    let app_src = concat!(
        "package com.acme.app;\n",
        "import com.acme.core.internal.Secret;\n",
        "public class AppMain {\n",
        "    public void run() { Secret.leak(); }\n",
        "}\n",
    );
    tmp.write(
        "core/src/main/java/com/acme/core/api/PublicApi.java",
        pub_api_src,
    )?;
    tmp.write(
        "core/src/main/java/com/acme/core/internal/Secret.java",
        secret_src,
    )?;
    tmp.write("app/src/main/java/com/acme/app/AppMain.java", app_src)?;

    let cfg = two_layer_cfg("core", "app", &["api"]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts = [
        extract_facts(
            "core/src/main/java/com/acme/core/api/PublicApi.java",
            BracesLang::Java,
            pub_api_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "core/src/main/java/com/acme/core/internal/Secret.java",
            BracesLang::Java,
            secret_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "app/src/main/java/com/acme/app/AppMain.java",
            BracesLang::Java,
            app_src,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "app/src/main/java/com/acme/app/AppMain.java"
                && f.rule_id == "dag-private-seam-violation"
        }),
        "Gradle rootless subpackages must still enforce dag-private-seam-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-4: TS ESM `.js` extension default import (deprecated vs dead default)
// ============================================================================


// ============================================================================
// P1-8: Rust `::std::include!` / `::core::concat!` & Python aliased dyn imports
// ============================================================================

#[test]
fn round8_audit_p1_8_rust_std_core_include_concat_and_python_aliased_dynamic_imports() -> TestResult
{
    let tmp = TempDir::new("p1-8-include-py")?;
    tmp.write(
        "crates/domain/Cargo.toml",
        "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/secret/Cargo.toml",
        "[package]\nname = \"secret\"\nversion = \"0.1.0\"\n",
    )?;
    let dom_src = concat!(
        "::std::include!(\"../../secret/src/internal.rs\");\n",
        "::core::include!(::core::concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../secret/src/internal.rs\"));\n",
        "pub fn run() {}\n",
    );
    let sec_src = "pub fn hidden() {}\n";
    tmp.write("crates/domain/src/lib.rs", dom_src)?;
    tmp.write("crates/secret/src/internal.rs", sec_src)?;

    let rs_cfg = two_layer_cfg("domain", "secret", &[]);
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &rs_cfg);
    let rs_facts = [
        extract_facts(
            "crates/domain/src/lib.rs",
            BracesLang::Rust,
            dom_src,
            &rs_cfg,
            Some(&reg),
        ),
        extract_facts(
            "crates/secret/src/internal.rs",
            BracesLang::Rust,
            sec_src,
            &rs_cfg,
            Some(&reg),
        ),
    ];
    let rs_rep = analyze_architecture_dag_with_extra_edges(&rs_facts, &rs_cfg, &[])?;
    let rs_hits = rs_rep
        .findings
        .iter()
        .filter(|f| {
            f.file_path == "crates/domain/src/lib.rs"
                && f.rule_id == "dag-layer-direction-violation"
        })
        .count();
    assert_eq!(
        rs_hits, 2,
        "both ::std::include! and ::core::include!(::core::concat!(...)) must trigger layer violations (exact 2): {:#?}",
        rs_rep.findings
    );

    let py_cfg = two_layer_cfg("domain", "infra", &[]);
    let py_files = [
        ("infra/db.py", "def query():\n    return []\n"),
        (
            "domain/a.py",
            "import importlib as il\ndef f(): return il.import_module(\"infra.db\")\n",
        ),
        (
            "domain/b.py",
            "from importlib import import_module as im\ndef f(): return im(\"infra.db\")\n",
        ),
        (
            "domain/c.py",
            "import builtins\ndef f(): return builtins.__import__(\"infra.db\")\n",
        ),
        (
            "domain/d.py",
            "import builtins as bi\ndef f(): return bi.__import__(\"infra.db\")\n",
        ),
        (
            "domain/e.py",
            "from builtins import __import__ as dyn_imp\ndef f(): return dyn_imp(\"infra.db\")\n",
        ),
    ];
    let py_facts: Vec<FileSemanticFacts> = py_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Python, s, &py_cfg, None))
        .collect();
    let py_rep = analyze_architecture_dag_with_extra_edges(&py_facts, &py_cfg, &[])?;
    let py_hits = py_rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-layer-direction-violation")
        .count();
    assert_eq!(
        py_hits, 5,
        "all 5 Python aliased dynamic import forms must trigger dag-layer-direction-violation (exact 5): {:#?}",
        py_rep.findings
    );
    Ok(())
}
