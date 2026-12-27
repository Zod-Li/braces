use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, ForbiddenImportRule, LayerSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    dag: &DagConfig,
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
    extract_file_semantic_facts_with_registry(&unit, dag, reg)
}

// ============================================================================
// P0-2 — Python bare relative import (`from .. import secret`) & backslash
//        continuation (`from secret.\ \n internal import SECRET_KEY`)
// ============================================================================

#[test]
fn round25_p0_2_python_bare_relative_and_backslash_continuation_dag_firewall() -> TestResult {
    let tmp = TempDir::new()?;

    let secret_init = "from .internal import SECRET_KEY\n";
    let secret_internal = "SECRET_KEY = 'top-secret'\n";
    let app_init = "";
    let bypass_rel = "from .. import secret\n\ndef read():\n    return secret.SECRET_KEY\n";
    let bypass_cont = "from secret.\\\n internal import SECRET_KEY\n\ndef leak():\n    return SECRET_KEY\n";

    write_file(tmp.path(), "packages/secret/pyproject.toml", "[project]\nname = \"secret\"\n")?;
    write_file(tmp.path(), "packages/secret/__init__.py", secret_init)?;
    write_file(tmp.path(), "packages/secret/internal.py", secret_internal)?;
    write_file(tmp.path(), "packages/app/pyproject.toml", "[project]\nname = \"app\"\n")?;
    write_file(tmp.path(), "packages/app/__init__.py", app_init)?;
    write_file(tmp.path(), "packages/app/bypass_rel.py", bypass_rel)?;
    write_file(tmp.path(), "packages/app/bypass_cont.py", bypass_cont)?;

    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "app".to_string(),
                rank: 0,
                packages: vec!["app".to_string()],
            },
            LayerSpec {
                name: "secret".to_string(),
                rank: 1,
                packages: vec!["secret".to_string()],
            },
        ],
        deny_imports: vec![
            ForbiddenImportRule {
                from: "app".to_string(),
                deny: vec!["secret".to_string(), "secret.internal".to_string()],
                reason: "app must not import secret".to_string(),
            },
        ],
        ..DagConfig::default()
    };

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let f_sec_init = extract_facts("packages/secret/__init__.py", BracesLang::Python, secret_init, &dag, Some(&registry));
    let f_internal = extract_facts("packages/secret/internal.py", BracesLang::Python, secret_internal, &dag, Some(&registry));
    let f_rel = extract_facts("packages/app/bypass_rel.py", BracesLang::Python, bypass_rel, &dag, Some(&registry));
    let f_cont = extract_facts("packages/app/bypass_cont.py", BracesLang::Python, bypass_cont, &dag, Some(&registry));

    // Verify exact ImportEdge normalization
    assert!(
        f_rel.imports.iter().any(|e| e.target_package == "secret"),
        "`from .. import secret` must produce ImportEdge to `secret`, got: {:?}",
        f_rel.imports
    );
    assert!(
        f_cont
            .imports
            .iter()
            .any(|e| e.target_package == "secret" && e.target_segments == vec!["internal".to_string()]),
        "`from secret.\\ \\n internal import ...` must normalize to `secret` + `[\"internal\"]`, got: {:?}",
        f_cont.imports
    );

    let report = analyze_architecture_dag_with_extra_edges(&[f_sec_init, f_internal, f_rel, f_cont], &dag, &[])?;

    // bypass_rel: layer direction violation + forbidden import
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_rel.py" && f.rule_id == "dag-layer-direction-violation"
        }),
        "bare relative import must trigger dag-layer-direction-violation, got: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_rel.py" && f.rule_id == "dag-forbidden-import"
        }),
        "bare relative import must trigger dag-forbidden-import, got: {:#?}",
        report.findings
    );

    // bypass_cont: private seam violation + exact deny_imports `secret.internal`
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_cont.py" && f.rule_id == "dag-private-seam-violation"
        }),
        "backslash-continued internal import must trigger dag-private-seam-violation, got: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.file_path == "packages/app/bypass_cont.py" && f.rule_id == "dag-forbidden-import"
        }),
        "backslash-continued internal import must trigger dag-forbidden-import for `secret.internal`, got: {:#?}",
        report.findings
    );
    Ok(())
}

// ============================================================================
// P1-2 — Polyglot Bytes contract alignment & Rust `&'a brand::Token` vs TS brand
// ============================================================================


// ============================================================================
// P2-1 — Rust `#[cfg_attr(all(), path = r#"a,b.rs"#)]` & CJS `.default` reachability
// ============================================================================

