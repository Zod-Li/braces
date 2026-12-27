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
            "braces-r4-sem-{prefix}-{}-{seq}",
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
// P0-1: Local Workspace Package Named `core`/`std`/`alloc` Not Filtered Out
// ============================================================================


// ============================================================================
// P0-3 & P2-1: JSONC Trailing Commas, UTF-8 Preservation & Monorepo Extends Rebase
// ============================================================================

#[test]
fn p0_3_tsconfig_jsonc_utf8_trailing_commas_and_monorepo_single_and_array_extends() -> TestResult {
    let tmp = TempDir::new("tsconfig-extends")?;
    tmp.write(
        "tsconfig.base.json",
        r#"{
  // 根目录基础配置：包含中文注释与尾随逗号
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@infra/*": ["packages/infra/src/*"],
    },
  },
}
"#,
    )?;
    tmp.write(
        "tsconfig.extra.json",
        r#"{
  /* 额外中文块注释 */
  "compilerOptions": {
    "paths": {
      "@extra/*": ["packages/infra/src/*"],
    },
  },
}
"#,
    )?;
    tmp.write(
        "packages/domain/tsconfig.json",
        r#"{
  // 单继承并重基准根目录路径
  "extends": "../../tsconfig.base.json",
  "compilerOptions": {
    "strict": true,
  },
}
"#,
    )?;
    tmp.write(
        "packages/domain_arr/tsconfig.json",
        r#"{
  // TS 5.0 数组继承
  "extends": ["../../tsconfig.base.json", "../../tsconfig.extra.json"],
}
"#,
    )?;
    tmp.write(
        "packages/infra/src/internal/db.ts",
        "export const db = 1;\n",
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned(), "domain_arr".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["infra".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let dom_src = "import { db } from \"@infra/internal/db\";\nexport const x = db;\n";
    let arr_src = "import { db } from \"@extra/internal/db\";\nexport const y = db;\n";
    let infra_src = "export const db = 1;\n";

    let f_infra = extract_facts(
        "packages/infra/src/internal/db.ts",
        BracesLang::TypeScript,
        infra_src,
        &cfg,
        Some(&reg),
    );
    for (rel, src, label) in [
        ("packages/domain/src/use_db.ts", dom_src, "single extends"),
        ("packages/domain_arr/src/use_db.ts", arr_src, "TS 5.0 array extends"),
    ] {
        let f_dom = extract_facts(rel, BracesLang::TypeScript, src, &cfg, Some(&reg));
        let rep = analyze_architecture_dag_with_extra_edges(&[f_dom, f_infra.clone()], &cfg, &[])?;
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-layer-direction-violation" && f.file_path == rel
            }),
            "{label} must rebase @infra/internal -> packages/infra/src/internal and trigger layer violation: {:#?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-private-seam-violation" && f.file_path == rel
            }),
            "{label} must trigger dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P0-7: Polyglot Algebraic Type Normalization & ArbitraryInt Precision Checks
// ============================================================================





// ============================================================================
// P1-1: Python `from <pkg> import <private_submod>` Seam & `deny_imports`
// ============================================================================

#[test]
fn p1_1_python_from_pkg_import_private_submod_triggers_seam_and_deny_imports() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["kernel".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec!["os.system".to_owned()],
            reason: "disallow os.system shell execution".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let kernel_init = "from .api import pub_fn\n__all__ = [\"pub_fn\"]\n";
    let kernel_api = "def pub_fn() -> int:\n    return 1\n";
    let kernel_internal = "def secret() -> int:\n    return 2\n";
    let app_bad_seam = "from kernel import internal\ndef run(): return internal.secret()\n";
    let app_good_export = "from kernel import pub_fn\nfrom kernel import api\ndef ok(): return pub_fn() + api.pub_fn()\n";
    let app_bad_os = "from os import system\ndef boom(): return system('ls')\n";

    let facts = vec![
        extract_facts("kernel/__init__.py", BracesLang::Python, kernel_init, &cfg, None),
        extract_facts("kernel/api.py", BracesLang::Python, kernel_api, &cfg, None),
        extract_facts(
            "kernel/internal.py",
            BracesLang::Python,
            kernel_internal,
            &cfg,
            None,
        ),
        extract_facts("app/bad_seam.py", BracesLang::Python, app_bad_seam, &cfg, None),
        extract_facts("app/good.py", BracesLang::Python, app_good_export, &cfg, None),
        extract_facts("app/bad_os.py", BracesLang::Python, app_bad_os, &cfg, None),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path == "app/bad_seam.py"
        }),
        "Python `from kernel import internal` must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path == "app/good.py"
        }),
        "Python `from kernel import pub_fn` and `from kernel import api` must NOT false-positive: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-forbidden-import" && f.file_path == "app/bad_os.py"
        }),
        "Python `from os import system` must match deny = [\"os.system\"]: {:#?}",
        rep.findings
    );
    Ok(())
}
