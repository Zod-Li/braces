use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, FileSemanticFacts, LayerSpec};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-hard-sem-{prefix}-{}-{seq}",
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
fn dead_code_graph_catches_dead_private_fn_exempts_serde_default_and_checks_lib_mod_methods()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: Vec::new(),
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned(), "lib".to_owned(), "mod".to_owned()],
        entrypoints: vec!["src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let lib_src = r#"use serde::Deserialize;

fn dead_private_fn() -> u32 {
    99
}

fn default_fn() -> u32 {
    1
}

#[derive(Deserialize)]
pub struct Settings {
    #[serde(default = "default_fn")]
    pub retries: u32,
}

pub struct Runner;

impl Runner {
    pub fn run(&self) -> u32 {
        self.used_helper()
    }

    fn used_helper(&self) -> u32 {
        1
    }

    pub fn unused_method(&self) -> u32 {
        42
    }
}
"#;
    let sub_mod_src = r"pub struct SubWorker;

impl SubWorker {
    pub fn unused_sub_method(&self) -> u32 {
        7
    }
}
";
    let main_src = r"pub fn main() {
    let r = Runner;
    let _ = r.run();
    let _s: Option<Settings> = None;
}
";

    let lib_facts = extract_facts("src/lib.rs", BracesLang::Rust, lib_src, &cfg);
    let sub_facts = extract_facts("src/sub/mod.rs", BracesLang::Rust, sub_mod_src, &cfg);
    let main_facts = extract_facts("src/main.rs", BracesLang::Rust, main_src, &cfg);

    let report =
        analyze_architecture_dag_with_extra_edges(&[lib_facts, sub_facts, main_facts], &cfg, &[])?;

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("dead_private_fn")),
        "expected dead-private-symbol for dead_private_fn, got: {:#?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("default_fn")),
        "#[serde(default = \"default_fn\")] helper must not be flagged dead: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("unused_method")),
        "unused_method in src/lib.rs must no longer be exempted: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("unused_sub_method")
        }),
        "unused_sub_method in src/sub/mod.rs must no longer be exempted: {:#?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.message.contains("Runner::run") || f.message.contains("used_helper")),
        "live Runner::run and used_helper must not be flagged dead: {:#?}",
        report.findings
    );
    Ok(())
}

fn extract_facts_with_index(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    index: Option<&WorkspaceTypeIndex>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build_with_index(lang, &root, index);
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
fn receiver_type_aware_method_liveness_kills_uncalled_same_name_method_on_other_type() -> TestResult
{
    let cfg = DagConfig {
        enabled: Some(true),
        layers: Vec::new(),
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned()],
        entrypoints: vec!["src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let lib_src = r"pub struct Worker;
pub struct Other;

impl Worker {
    pub fn shared_op(&self) -> i32 {
        1
    }
}

impl Other {
    pub fn shared_op(&self) -> i32 {
        2
    }
}
";
    let main_src = r"pub fn main() {
    let o = Other;
    let _ = o.shared_op();
}
";

    let mut index = WorkspaceTypeIndex::default();
    let lib_root = AstGrep::new(lib_src, BracesLang::Rust);
    index.extend_from_ast_with_module(
        module_stem_from_path("src/lib.rs").as_deref(),
        BracesLang::Rust,
        &lib_root,
    );
    let main_root = AstGrep::new(main_src, BracesLang::Rust);
    index.extend_from_ast_with_module(
        module_stem_from_path("src/main.rs").as_deref(),
        BracesLang::Rust,
        &main_root,
    );

    let lib_facts =
        extract_facts_with_index("src/lib.rs", BracesLang::Rust, lib_src, &cfg, Some(&index));
    let main_facts =
        extract_facts_with_index("src/main.rs", BracesLang::Rust, main_src, &cfg, Some(&index));
    let report = analyze_architecture_dag_with_extra_edges(&[lib_facts, main_facts], &cfg, &[])?;

    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("Worker")
                && f.message.contains("shared_op")
        }),
        "Worker::shared_op must be flagged dead when only Other::shared_op is called, got: {:#?}",
        report.findings
    );
    assert!(
        !report.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("Other")
                && f.message.contains("shared_op")
        }),
        "Other::shared_op is called via typed receiver and must stay alive, got: {:#?}",
        report.findings
    );
    Ok(())
}

#[test]
fn tsconfig_paths_alias_resolves_cross_layer_and_private_seam_bypass() -> TestResult {
    let tmp = TempDir::new("tsconfig-paths")?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@billing/*": ["packages/billing/src/*"]
    }
  }
}
"#,
    )?;
    let shared_src = "import { db } from \"@billing/internal/db\";\nexport const leak = db;\n";
    let billing_db_src = "export const db = { conn: true };\n";
    tmp.write("packages/shared/src/index.ts", shared_src)?;
    tmp.write("packages/billing/src/internal/db.ts", billing_db_src)?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_shared".to_owned(),
                rank: 0,
                packages: vec!["shared".to_owned()],
            },
            LayerSpec {
                name: "L1_billing".to_owned(),
                rank: 1,
                packages: vec!["billing".to_owned()],
            },
        ],
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned(), "contracts".to_owned()],
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let registry = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let shared_root = AstGrep::new(shared_src, BracesLang::TypeScript);
    let shared_env = ScopedTypeEnv::build(BracesLang::TypeScript, &shared_root);
    let shared_unit = ParsedSourceUnit {
        rel_path: "packages/shared/src/index.ts",
        lang: BracesLang::TypeScript,
        source: shared_src,
        root: &shared_root,
        type_env: &shared_env,
    };
    let shared_facts =
        extract_file_semantic_facts_with_registry(&shared_unit, &cfg, Some(&registry));

    let billing_root = AstGrep::new(billing_db_src, BracesLang::TypeScript);
    let billing_env = ScopedTypeEnv::build(BracesLang::TypeScript, &billing_root);
    let billing_unit = ParsedSourceUnit {
        rel_path: "packages/billing/src/internal/db.ts",
        lang: BracesLang::TypeScript,
        source: billing_db_src,
        root: &billing_root,
        type_env: &billing_env,
    };
    let billing_facts =
        extract_file_semantic_facts_with_registry(&billing_unit, &cfg, Some(&registry));
    assert!(
        shared_facts
            .imports
            .iter()
            .any(|e| e.source_package == "shared" && e.target_package == "billing"),
        "expected single-pass tsconfig paths resolution edge shared -> billing, got: {:#?}",
        shared_facts.imports
    );

    let report =
        analyze_architecture_dag_with_extra_edges(&[shared_facts, billing_facts], &cfg, &[])?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "expected reverse layer violation from @billing/internal/db, got: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-private-seam-violation"),
        "expected private seam violation from @billing/internal/db, got: {:#?}",
        report.findings
    );

    // Scoped package `@acme/billing/internal/db` must also enforce layer & private seam boundaries.
    let scoped_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_shared".to_owned(),
                rank: 0,
                packages: vec!["@acme/shared".to_owned()],
            },
            LayerSpec {
                name: "L1_billing".to_owned(),
                rank: 1,
                packages: vec!["@acme/billing".to_owned()],
            },
        ],
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned()],
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };
    let scoped_src = "import { db } from \"@acme/billing/internal/db\";\nexport const leak = db;\n";
    let scoped_facts = extract_facts(
        "packages/@acme/shared/src/index.ts",
        BracesLang::TypeScript,
        scoped_src,
        &scoped_cfg,
    );
    let scoped_report =
        analyze_architecture_dag_with_extra_edges(&[scoped_facts], &scoped_cfg, &[])?;
    assert!(
        scoped_report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "expected @acme/billing/internal/db reverse layer violation, got: {:#?}",
        scoped_report.findings
    );
    assert!(
        scoped_report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-private-seam-violation"),
        "expected @acme/billing/internal/db private seam violation, got: {:#?}",
        scoped_report.findings
    );
    Ok(())
}
