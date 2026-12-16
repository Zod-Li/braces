use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, FileSemanticFacts, LayerSpec};
use braces_semantic::tsconfig_paths::TsPathResolver;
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
            "braces-r12-sem-{prefix}-{}-{seq}",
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
// P0-1: `tsconfig` extends ancestor `loaded_files` & `manifest_digest_blake3`
// ============================================================================

#[test]
fn round12_audit_p0_1_tsconfig_extends_ancestor_loaded_files_and_manifest_digest() -> TestResult {
    let tmp = TempDir::new("p0-1-tsconfig-digest")?;
    tmp.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@target/*": ["packages/domain/src/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "extends": "./tsconfig.base.json"
}
"#,
    )?;

    let resolver =
        TsPathResolver::from_config_files(&tmp.path, &[tmp.path.join("tsconfig.json")]);
    let loaded = resolver.loaded_files();
    assert!(
        loaded.iter().any(|p| p.ends_with("tsconfig.json")),
        "loaded_files() must include tsconfig.json: {loaded:#?}"
    );
    assert!(
        loaded.iter().any(|p| p.ends_with("tsconfig.base.json")),
        "loaded_files() must include ancestor tsconfig.base.json: {loaded:#?}"
    );

    let cfg = DagConfig::default();
    let digest_before = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();

    // Modify ONLY `tsconfig.base.json` (neither `tsconfig.json` nor source files touched).
    tmp.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@target/*": ["packages/infra/src/*"]
    }
  }
}
"#,
    )?;
    let digest_after = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();
    assert_ne!(
        digest_before, digest_after,
        "editing ancestor tsconfig.base.json must change WorkspacePackageRegistry::manifest_digest_blake3()"
    );
    Ok(())
}

// ============================================================================
// P0-3: Cross-package relative & `/src/` private seam bypass + `matched_manifest_dir`
// ============================================================================

#[test]
fn round12_audit_p0_3_cross_pkg_relative_and_src_private_seam_and_matched_manifest_dir()
-> TestResult {
    let tmp = TempDir::new("p0-3-ts-private-seam")?;
    tmp.write(
        "packages/core/package.json",
        "{\"name\":\"@acme/core\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/app/package.json",
        "{\"name\":\"@acme/app\",\"version\":\"1.0.0\"}\n",
    )?;

    let files = [
        (
            "packages/core/src/index.ts",
            "export function pubApi(): number { return 1; }\n",
        ),
        (
            "packages/core/src/secret.ts",
            "export function hiddenSecret(): number { return 2; }\n",
        ),
        (
            "packages/app/src/bad_rel.ts",
            "import { hiddenSecret } from \"../../core/src/secret\";\nexport function a() { return hiddenSecret(); }\n",
        ),
        (
            "packages/app/src/bad_pkg.ts",
            "import { hiddenSecret } from \"@acme/core/src/secret\";\nexport function b() { return hiddenSecret(); }\n",
        ),
        (
            "packages/app/src/ok_pkg.ts",
            "import { pubApi } from \"@acme/core\";\nexport function c() { return pubApi(); }\n",
        ),
        (
            "packages/app/src/ok_idx.ts",
            "import { pubApi } from \"../../core/src/index\";\nexport function d() { return pubApi(); }\n",
        ),
    ];
    for (rel, content) in files {
        tmp.write(rel, content)?;
    }

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["@acme/core".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["@acme/app".to_owned()],
            },
        ],
        public_seam_names: vec!["index".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    assert_eq!(
        reg.matched_manifest_dir("packages/core/src/secret.ts"),
        Some("packages/core"),
        "matched_manifest_dir must return longest non-root manifest directory"
    );

    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|(rel, src)| extract_facts(rel, BracesLang::TypeScript, src, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    for bad in ["packages/app/src/bad_rel.ts", "packages/app/src/bad_pkg.ts"] {
        assert!(
            rep.findings
                .iter()
                .any(|f| f.file_path == bad && f.rule_id == "dag-private-seam-violation"),
            "{bad} must trigger dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    for ok in ["packages/app/src/ok_pkg.ts", "packages/app/src/ok_idx.ts"] {
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.file_path == ok && f.rule_id == "dag-private-seam-violation"),
            "{ok} must produce 0 dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-1: TS nested subdir `src/sub/index.ts` must NOT act as package root barrel
// ============================================================================

#[test]
fn round12_audit_p1_1_ts_nested_subdir_index_not_package_root_barrel() -> TestResult {
    let tmp = TempDir::new("p1-1-nested-idx")?;
    tmp.write(
        "packages/pkg-a/package.json",
        "{\"name\":\"@acme/pkg-a\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/app/package.json",
        "{\"name\":\"@acme/app\",\"version\":\"1.0.0\"}\n",
    )?;

    let root_idx = "export default function rootDefault(): number { return 1; }\n";
    let sub_idx = "export default function nestedDefault(): number { return 2; }\n";
    let app_main = concat!(
        "import rootFn from \"@acme/pkg-a\";\n",
        "export function run(): number {\n",
        "    return rootFn();\n",
        "}\n",
    );
    tmp.write("packages/pkg-a/src/index.ts", root_idx)?;
    tmp.write("packages/pkg-a/src/sub/index.ts", sub_idx)?;
    tmp.write("packages/app/src/main.ts", app_main)?;

    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["packages/app/src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts = [
        extract_facts(
            "packages/pkg-a/src/index.ts",
            BracesLang::TypeScript,
            root_idx,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "packages/pkg-a/src/sub/index.ts",
            BracesLang::TypeScript,
            sub_idx,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "packages/app/src/main.ts",
            BracesLang::TypeScript,
            app_main,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "packages/pkg-a/src/index.ts"
                && f.rule_id == "dead-unwired-public-symbol"
        }),
        "package root barrel packages/pkg-a/src/index.ts must stay alive: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "packages/pkg-a/src/sub/index.ts"
                && f.rule_id == "dead-unwired-public-symbol"
        }),
        "nested subdir packages/pkg-a/src/sub/index.ts must be flagged as dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}
