use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, FileSemanticFacts, LayerSpec};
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
            "braces-r14-sem-{prefix}-{}-{seq}",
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
// P0-1 (Semantic): Non-Python `test_*` files are audited for dead public symbols
// ============================================================================


// ============================================================================
// P0-3: Pure `baseUrl` without `paths` in `tsconfig.json`
// ============================================================================

#[test]
fn round14_audit_p0_3_tsconfig_base_url_only_without_paths_resolves_dag_and_ignores_vendor()
-> TestResult {
    let tmp = TempDir::new("p0-3-baseurl-only")?;
    tmp.write(
        "tsconfig.json",
        "{\n  \"compilerOptions\": {\n    \"baseUrl\": \".\"\n  }\n}\n",
    )?;
    tmp.write(
        "packages/core/package.json",
        "{\"name\":\"core\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/app/package.json",
        "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
    )?;

    let files = [
        (
            "packages/core/src/internal/secret.ts",
            "export function secret(): number { return 1; }\n",
        ),
        (
            "packages/app/src/api/svc.ts",
            "export function svc(): number { return 2; }\n",
        ),
        (
            "packages/app/src/bypass.ts",
            "import { secret } from \"packages/core/src/internal/secret\";\nexport function run() { return secret(); }\n",
        ),
        (
            "packages/core/src/reverse.ts",
            "import { svc } from \"packages/app/src/api/svc\";\nexport function bad() { return svc(); }\n",
        ),
        (
            "packages/core/src/vendor.ts",
            "import { initializeApp } from \"firebase/app\";\nexport const ok = initializeApp;\n",
        ),
    ];
    for (rel, src) in files {
        tmp.write(rel, src)?;
    }

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core".to_owned()],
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
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|(rel, src)| extract_facts(rel, BracesLang::TypeScript, src, &cfg, Some(&reg)))
        .collect();

    let bypass_rep = analyze_architecture_dag_with_extra_edges(
        &[facts[0].clone(), facts[2].clone(), facts[4].clone()],
        &cfg,
        &[],
    )?;
    assert!(
        bypass_rep.findings.iter().any(|f| {
            f.file_path == "packages/app/src/bypass.ts"
                && f.rule_id == "dag-private-seam-violation"
        }),
        "baseUrl-only import `packages/core/src/internal/secret` must trigger dag-private-seam-violation: {:#?}",
        bypass_rep.findings
    );

    let reverse_rep = analyze_architecture_dag_with_extra_edges(
        &[facts[1].clone(), facts[3].clone(), facts[4].clone()],
        &cfg,
        &[],
    )?;
    assert!(
        reverse_rep.findings.iter().any(|f| {
            f.file_path == "packages/core/src/reverse.ts"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "baseUrl-only reverse import `packages/app/src/api/svc` must trigger dag-layer-direction-violation: {:#?}",
        reverse_rep.findings
    );
    assert!(
        !reverse_rep
            .findings
            .iter()
            .any(|f| f.file_path == "packages/core/src/vendor.ts"),
        "external third-party `firebase/app` must produce 0 DAG findings: {:#?}",
        reverse_rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-1A: RTA polymorphic interface dispatch (Java & Kotlin)
// ============================================================================



// ============================================================================
// P1-1B: RTA polymorphic interface dispatch (TypeScript DIP, Go, Python Protocol)
// ============================================================================



// ============================================================================
// P1-2 (Semantic): Unwired TS `export abstract class DeadBase` dead code check
// ============================================================================


// ============================================================================
// P1-4 & P1-5: `tsconfig.json` `paths` specificity sort + leaky barrel alias
// ============================================================================

#[test]
fn round14_audit_p1_4_p1_5_tsconfig_paths_specificity_shortcircuit_and_leaky_barrel() -> TestResult
{
    let tmp = TempDir::new("p1-4-p1-5-ts-specificity")?;
    // Less-specific `@core/*` deliberately placed BEFORE more-specific `@core/api/*`!
    tmp.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@core/*": ["packages/core/src/internal/*"],
      "@core/api/*": ["packages/core/src/api/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "packages/core/package.json",
        "{\"name\":\"core\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/app/package.json",
        "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
    )?;

    let files = [
        (
            "packages/core/src/api/pub.ts",
            "export const Pub = 1;\n",
        ),
        (
            "packages/core/src/internal/secret.ts",
            "export const Sec = 2;\n",
        ),
        (
            "packages/core/src/index.ts",
            concat!(
                "export * from \"@core/internal/secret\";\n",
                "export * from \"@core/api/pub\";\n",
            ),
        ),
        (
            "packages/app/src/ok.ts",
            "import { Pub } from \"@core/api/pub\";\nexport const a = Pub;\n",
        ),
        (
            "packages/app/src/bad.ts",
            "import { Sec } from \"@core/secret\";\nexport const b = Sec;\n",
        ),
    ];
    for (rel, src) in files {
        tmp.write(rel, src)?;
    }

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core".to_owned()],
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
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|(rel, src)| extract_facts(rel, BracesLang::TypeScript, src, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "packages/app/src/ok.ts" && f.rule_id == "dag-private-seam-violation"
        }),
        "more specific `@core/api/*` must short-circuit before `@core/*` (0 private seam FP): {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "packages/app/src/bad.ts" && f.rule_id == "dag-private-seam-violation"
        }),
        "`@core/secret` must still match `@core/*` -> internal and report dag-private-seam-violation: {:#?}",
        rep.findings
    );

    let barrel_leaks: Vec<&braces_ir::DiagnosticFinding> = rep
        .findings
        .iter()
        .filter(|f| {
            f.file_path == "packages/core/src/index.ts"
                && f.rule_id == "dag-leaky-barrel-wildcard"
        })
        .collect();
    assert_eq!(
        barrel_leaks.len(),
        1,
        "index.ts must flag ONLY `@core/internal/secret` and NOT `@core/api/pub` (exact 1): {:#?}",
        rep.findings
    );
    assert_eq!(
        barrel_leaks[0].span.start_line, 1,
        "leaky barrel finding must point to line 1 (`@core/internal/secret`): {barrel_leaks:#?}"
    );
    Ok(())
}
