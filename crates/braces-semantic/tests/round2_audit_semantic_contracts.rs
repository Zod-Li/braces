use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, ForbiddenImportRule,
    LayerSpec,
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
            "braces-r2-sem-{prefix}-{}-{seq}",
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
// P0-2: Exact Deprecated Recognition & RTA Dead-Code Convergence
// ============================================================================



// ============================================================================
// P0-3: `deny_imports` Multi-Delimiter Matching & Rust/TS DAG Bypass Prevention
// ============================================================================

#[test]
fn p0_3_deny_imports_matches_go_jvm_python_and_rust_stdlib_without_polluting_dag() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec![
                "github.com/gin-gonic/*".to_owned(),
                "os/exec".to_owned(),
                "java.sql.*".to_owned(),
                "org.springframework.*".to_owned(),
                "django.db.*".to_owned(),
                "tokio::*".to_owned(),
                "std::process".to_owned(),
                "std::fs".to_owned(),
            ],
            reason: "forbidden external/system import".to_owned(),
        }],
        ..DagConfig::default()
    };

    let go_src = "package api\nimport (\n    \"github.com/gin-gonic/gin\"\n    \"os/exec\"\n)\nfunc f() { _ = gin.New; _ = exec.Command }\n";
    let java_src = "import java.sql.Connection;\npublic class Repo {}\n";
    let kt_src = "import org.springframework.web.bind.annotation.GetMapping\nclass Ctrl\n";
    let py_src = "from django.db import connection\ndef q(): return connection\n";
    let rs_use_src = "use tokio::runtime::Runtime;\nuse std::fs;\npub fn r() { let _ = (Runtime::new, fs::read); }\n";
    let rs_inline_src = "pub fn run_ls() { let _ = std::process::Command::new(\"ls\"); }\n";

    let rs_std_only = "use std::fs;\nuse core::fmt;\nuse alloc::vec::Vec;\npub fn r() { let _ = (fs::read, fmt::format, Vec::<u8>::new); }\n";
    let f_rs_std = extract_facts("crates/core/src/std_only.rs", BracesLang::Rust, rs_std_only, &cfg, None);
    let std_rep = analyze_architecture_dag_with_extra_edges(&[f_rs_std], &cfg, &[])?;
    assert_eq!(
        std_rep.edges_count, 0,
        "Rust std/core/alloc must NOT pollute internal package DAG edges: {std_rep:#?}"
    );

    let facts = vec![
        extract_facts("pkg/api.go", BracesLang::Go, go_src, &cfg, None),
        extract_facts("src/Repo.java", BracesLang::Java, java_src, &cfg, None),
        extract_facts("src/Ctrl.kt", BracesLang::Kotlin, kt_src, &cfg, None),
        extract_facts("svc/repo.py", BracesLang::Python, py_src, &cfg, None),
        extract_facts("crates/core/src/io.rs", BracesLang::Rust, rs_use_src, &cfg, None),
        extract_facts(
            "crates/core/src/proc.rs",
            BracesLang::Rust,
            rs_inline_src,
            &cfg,
            None,
        ),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    for expected_file in [
        "pkg/api.go",
        "src/Repo.java",
        "src/Ctrl.kt",
        "svc/repo.py",
        "crates/core/src/io.rs",
        "crates/core/src/proc.rs",
    ] {
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "dag-forbidden-import" && f.file_path == expected_file),
            "expected dag-forbidden-import for {expected_file}, got: {:#?}",
            rep.findings
        );
    }
    assert!(
        rep.findings
            .iter()
            .filter(|f| f.rule_id == "dag-forbidden-import" && f.file_path == "pkg/api.go")
            .count()
            >= 2,
        "Go must hit both github.com/gin-gonic/* and os/exec: {:#?}",
        rep.findings
    );
    Ok(())
}

#[test]
fn p0_3_rust_extern_crate_alias_and_ts_import_equals_and_template_dynamic_import_blocked()
-> TestResult {
    let tmp = TempDir::new("dag-bypass")?;
    tmp.write(
        "crates/l0_domain/Cargo.toml",
        "[package]\nname = \"l0-domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/l2_app/Cargo.toml",
        "[package]\nname = \"l2-app\"\nversion = \"0.1.0\"\n",
    )?;
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["l0-domain".to_owned(), "domain".to_owned()],
            },
            LayerSpec {
                name: "L2".to_owned(),
                rank: 2,
                packages: vec!["l2-app".to_owned(), "infra".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec!["l2_app::*".to_owned(), "l2-app*".to_owned(), "infra/*".to_owned()],
            reason: "L0 must not import L2".to_owned(),
        }],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rs_bypass = "extern crate l2_app as stealth;\nuse stealth::secret;\npub fn sneak() { stealth::run(); let _ = secret; }\n";
    let f_rs = extract_facts(
        "crates/l0_domain/src/lib.rs",
        BracesLang::Rust,
        rs_bypass,
        &cfg,
        Some(&reg),
    );
    let rs_rep = analyze_architecture_dag_with_extra_edges(&[f_rs], &cfg, &[])?;
    assert!(
        rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "Rust `extern crate l2_app as stealth` must trigger layer violation: {:#?}",
        rs_rep.findings
    );
    assert!(
        rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-forbidden-import"),
        "Rust `extern crate l2_app as stealth` must trigger deny_imports: {:#?}",
        rs_rep.findings
    );

    let ts_req = "import s = require(\"../../infra/src/secret\");\nexport const x = s;\n";
    let ts_tpl = "export async function load() { return import(`../../infra/src/secret`); }\n";
    let f_ts_req = extract_facts(
        "packages/domain/src/req.ts",
        BracesLang::TypeScript,
        ts_req,
        &cfg,
        None,
    );
    let f_ts_tpl = extract_facts(
        "packages/domain/src/tpl.ts",
        BracesLang::TypeScript,
        ts_tpl,
        &cfg,
        None,
    );
    for (label, fact) in [("import-equals", f_ts_req), ("template-dynamic", f_ts_tpl)] {
        let rep = analyze_architecture_dag_with_extra_edges(&[fact], &cfg, &[])?;
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "dag-layer-direction-violation"),
            "TS {label} must trigger dag-layer-direction-violation: {:#?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "dag-forbidden-import"),
            "TS {label} must trigger dag-forbidden-import: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-3: Cross-Language Contract Precision, SQL PK/CHECK & TS Inheritance
// ============================================================================



