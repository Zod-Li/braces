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

fn has_dead_symbol(findings: &[braces_ir::DiagnosticFinding], symbol: &str) -> bool {
    let quoted = format!("`{symbol}`");
    findings.iter().any(|f| {
        (f.rule_id == "dead-unwired-public-symbol" || f.rule_id == "dead-private-symbol")
            && f.message.contains(&quoted)
    })
}

// ============================================================================
// P0-1 (Semantic): Non-Python `test_*` files are audited for dead public symbols
// ============================================================================

#[test]
fn round14_audit_p0_1_non_python_test_prefix_files_checked_for_dead_public_symbols() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };
    let main_f = extract_facts("src/main.rs", BracesLang::Rust, "fn main() {}\n", &cfg, None);
    let runner_f = extract_facts(
        "src/test_runner.rs",
        BracesLang::Rust,
        "pub fn unused_runner() -> i32 { 1 }\n",
        &cfg,
        None,
    );
    let rep = analyze_architecture_dag_with_extra_edges(&[main_f, runner_f], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/test_runner.rs"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("`unused_runner`")
        }),
        "src/test_runner.rs must be treated as prod code and report dead public symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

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

#[test]
fn round14_audit_p1_1_rta_polymorphic_interface_dispatch_java_and_kotlin() -> TestResult {
    let java_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.java".to_owned()],
        ..DagConfig::default()
    };
    let java_files = [
        (
            "src/Repo.java",
            "public interface Repo {\n    String find(int id);\n}\n",
        ),
        (
            "src/SqlRepo.java",
            concat!(
                "public class SqlRepo implements Repo {\n",
                "    public String find(int id) { return fetchHelper(id); }\n",
                "    private String fetchHelper(int id) { return \"row\"; }\n",
                "}\n",
            ),
        ),
        (
            "src/UnusedRepo.java",
            concat!(
                "public class UnusedRepo implements Repo {\n",
                "    public String find(int id) { return \"unused\"; }\n",
                "}\n",
            ),
        ),
        (
            "src/Main.java",
            concat!(
                "public class Main {\n",
                "    public static void main(String[] args) {\n",
                "        Repo r = new SqlRepo();\n",
                "        r.find(1);\n",
                "    }\n",
                "}\n",
            ),
        ),
    ];
    let java_facts: Vec<FileSemanticFacts> = java_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Java, s, &java_cfg, None))
        .collect();
    let java_rep = analyze_architecture_dag_with_extra_edges(&java_facts, &java_cfg, &[])?;
    for live in ["Repo", "find", "SqlRepo", "fetchHelper"] {
        assert!(
            !java_rep.findings.iter().any(|f| {
                (f.file_path == "src/Repo.java" || f.file_path == "src/SqlRepo.java")
                    && (f.rule_id == "dead-unwired-public-symbol"
                        || f.rule_id == "dead-private-symbol")
                    && f.message.contains(&format!("`{live}`"))
            }),
            "Java live interface/impl/helper `{live}` must not report dead code: {:#?}",
            java_rep.findings
        );
    }
    assert!(
        java_rep.findings.iter().any(|f| {
            f.file_path == "src/UnusedRepo.java" && f.rule_id == "dead-unwired-public-symbol"
        }),
        "Java uninstantiated UnusedRepo must be reported dead: {:#?}",
        java_rep.findings
    );
    Ok(())
}

#[test]
fn round14_audit_p1_1_rta_polymorphic_interface_dispatch_kotlin() -> TestResult {
    let kt_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };
    let kt_files = [
        ("src/Repo.kt", "interface Repo {\n    fun find(id: Int): String\n}\n"),
        (
            "src/SqlRepo.kt",
            concat!(
                "class SqlRepo : Repo {\n",
                "    override fun find(id: Int): String = fetchHelper(id)\n",
                "    private fun fetchHelper(id: Int): String = \"row\"\n",
                "}\n",
            ),
        ),
        (
            "src/UnusedRepo.kt",
            "class UnusedRepo : Repo {\n    override fun find(id: Int): String = \"unused\"\n}\n",
        ),
        (
            "src/Main.kt",
            "fun main() {\n    val r: Repo = SqlRepo()\n    r.find(1)\n}\n",
        ),
    ];
    let kt_facts: Vec<FileSemanticFacts> = kt_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Kotlin, s, &kt_cfg, None))
        .collect();
    let kt_rep = analyze_architecture_dag_with_extra_edges(&kt_facts, &kt_cfg, &[])?;
    for live in ["Repo", "find", "SqlRepo", "fetchHelper"] {
        assert!(
            !kt_rep.findings.iter().any(|f| {
                (f.file_path == "src/Repo.kt" || f.file_path == "src/SqlRepo.kt")
                    && (f.rule_id == "dead-unwired-public-symbol"
                        || f.rule_id == "dead-private-symbol")
                    && f.message.contains(&format!("`{live}`"))
            }),
            "Kotlin live interface/impl/helper `{live}` must not report dead code: {:#?}",
            kt_rep.findings
        );
    }
    assert!(
        kt_rep.findings.iter().any(|f| {
            f.file_path == "src/UnusedRepo.kt" && f.rule_id == "dead-unwired-public-symbol"
        }),
        "Kotlin uninstantiated UnusedRepo must be reported dead: {:#?}",
        kt_rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-1B: RTA polymorphic interface dispatch (TypeScript DIP, Go, Python Protocol)
// ============================================================================

#[test]
fn round14_audit_p1_1_rta_polymorphic_interface_dispatch_ts_go_and_python() -> TestResult {
    // TypeScript DIP (L1 SqlRepo implements L0 Repo)
    let ts_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["packages/app/src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let ts_files = [
        (
            "packages/domain/src/repo.ts",
            "export interface Repo {\n  find(id: number): string;\n}\n",
        ),
        (
            "packages/infra/src/sql_repo.ts",
            concat!(
                "import type { Repo } from \"../../domain/src/repo\";\n",
                "export class SqlRepo implements Repo {\n",
                "  find(id: number): string { return this.fetchHelper(id); }\n",
                "  private fetchHelper(id: number): string { return String(id); }\n",
                "}\n",
                "export class UnusedRepo implements Repo {\n",
                "  find(id: number): string { return String(id); }\n",
                "}\n",
            ),
        ),
        (
            "packages/app/src/main.ts",
            concat!(
                "import type { Repo } from \"../../domain/src/repo\";\n",
                "import { SqlRepo } from \"../../infra/src/sql_repo\";\n",
                "export function boot(): string {\n",
                "  const r: Repo = new SqlRepo();\n",
                "  return r.find(1);\n",
                "}\n",
            ),
        ),
    ];
    let ts_facts: Vec<FileSemanticFacts> = ts_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::TypeScript, s, &ts_cfg, None))
        .collect();
    let ts_rep = analyze_architecture_dag_with_extra_edges(&ts_facts, &ts_cfg, &[])?;
    for live in ["Repo", "SqlRepo", "fetchHelper"] {
        assert!(
            !has_dead_symbol(&ts_rep.findings, live),
            "TS DIP live symbol `{live}` must not report dead code: {:#?}",
            ts_rep.findings
        );
    }
    assert!(
        has_dead_symbol(&ts_rep.findings, "UnusedRepo"),
        "TS uninstantiated UnusedRepo must be reported dead: {:#?}",
        ts_rep.findings
    );
    Ok(())
}

#[test]
fn round14_audit_p1_1_rta_polymorphic_interface_dispatch_go_and_python() -> TestResult {
    // Go structural interface dispatch (types in repo.go, entrypoint in main.go)
    let go_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/main.go".to_owned()],
        ..DagConfig::default()
    };
    let go_repo_src = concat!(
        "package main\n\n",
        "type Repo interface {\n\tFind(id int) string\n}\n\n",
        "type SqlRepo struct{}\n",
        "func (s SqlRepo) Find(id int) string { return s.fetchHelper(id) }\n",
        "func (s SqlRepo) fetchHelper(id int) string { return \"row\" }\n\n",
        "type UnusedRepo struct{}\n",
        "func (u UnusedRepo) Find(id int) string { return \"unused\" }\n",
    );
    let go_main_src = "package main\n\nfunc main() {\n\tvar r Repo = SqlRepo{}\n\t_ = r.Find(1)\n}\n";
    let go_repo_f = extract_facts("cmd/repo.go", BracesLang::Go, go_repo_src, &go_cfg, None);
    let go_main_f = extract_facts("cmd/main.go", BracesLang::Go, go_main_src, &go_cfg, None);
    let go_rep = analyze_architecture_dag_with_extra_edges(&[go_repo_f, go_main_f], &go_cfg, &[])?;
    for live in ["Repo", "SqlRepo", "fetchHelper"] {
        assert!(
            !has_dead_symbol(&go_rep.findings, live),
            "Go interface/impl/helper `{live}` must not report dead code: {:#?}",
            go_rep.findings
        );
    }
    assert!(
        has_dead_symbol(&go_rep.findings, "UnusedRepo"),
        "Go uninstantiated UnusedRepo must be reported dead: {:#?}",
        go_rep.findings
    );

    // Python Protocol dispatch
    let py_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["app/main.py".to_owned()],
        ..DagConfig::default()
    };
    let py_files = [
        (
            "app/repo.py",
            concat!(
                "from typing import Protocol\n\n",
                "class Repo(Protocol):\n",
                "    def find(self, id: int) -> str: ...\n\n",
                "class SqlRepo(Repo):\n",
                "    def find(self, id: int) -> str:\n",
                "        return self._fetch_helper(id)\n",
                "    def _fetch_helper(self, id: int) -> str:\n",
                "        return \"row\"\n\n",
                "class UnusedRepo(Repo):\n",
                "    def find(self, id: int) -> str:\n",
                "        return \"unused\"\n",
            ),
        ),
        (
            "app/main.py",
            concat!(
                "from app.repo import Repo, SqlRepo\n\n",
                "def main() -> str:\n",
                "    r: Repo = SqlRepo()\n",
                "    return r.find(1)\n",
            ),
        ),
    ];
    let py_facts: Vec<FileSemanticFacts> = py_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Python, s, &py_cfg, None))
        .collect();
    let py_rep = analyze_architecture_dag_with_extra_edges(&py_facts, &py_cfg, &[])?;
    for live in ["Repo", "SqlRepo", "_fetch_helper"] {
        assert!(
            !has_dead_symbol(&py_rep.findings, live),
            "Python Protocol live symbol `{live}` must not report dead code: {:#?}",
            py_rep.findings
        );
    }
    assert!(
        has_dead_symbol(&py_rep.findings, "UnusedRepo"),
        "Python uninstantiated UnusedRepo must be reported dead: {:#?}",
        py_rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-2 (Semantic): Unwired TS `export abstract class DeadBase` dead code check
// ============================================================================

#[test]
fn round14_audit_p1_2_ts_unwired_abstract_class_dead_code() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let main_f = extract_facts(
        "src/main.ts",
        BracesLang::TypeScript,
        "export function boot(): number { return 1; }\n",
        &cfg,
        None,
    );
    let dead_f = extract_facts(
        "src/dead_base.ts",
        BracesLang::TypeScript,
        "export abstract class DeadBase {\n  abstract run(): void;\n}\n",
        &cfg,
        None,
    );
    let rep = analyze_architecture_dag_with_extra_edges(&[main_f, dead_f], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/dead_base.ts"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("`DeadBase`")
        }),
        "unwired TS `export abstract class DeadBase` must be reported as dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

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
