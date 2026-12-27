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



// ============================================================================
// Item 6: Aliased `@deprecated` Caller Tracking Across Rust, TS & Python
// ============================================================================


// ============================================================================
// Item 8: TypeScript `export * as internal from "./internal/secret"`
// ============================================================================

