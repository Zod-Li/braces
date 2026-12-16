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
            "braces-r13-sem-{prefix}-{}-{seq}",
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
// P0-5A: Manifest-less JVM project DAG & private seam detection
// ============================================================================

#[test]
fn round13_audit_p0_5a_manifestless_jvm_dag_and_private_seam_detection() -> TestResult {
    let tmp = TempDir::new("p0-5a-manifestless-jvm")?;
    let bypass_src = concat!(
        "package com.acme.core;\n",
        "import com.acme.app.internal.Secret;\n",
        "public class Bypass {\n",
        "    public void run() { Secret.leak(); }\n",
        "}\n",
    );
    let secret_src = concat!(
        "package com.acme.app.internal;\n",
        "public class Secret { public static void leak() {} }\n",
    );
    tmp.write("core/src/main/java/com/acme/core/Bypass.java", bypass_src)?;
    tmp.write(
        "app/src/main/java/com/acme/app/internal/Secret.java",
        secret_src,
    )?;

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
    assert!(
        reg.is_declared_jvm_package("com.acme.app"),
        "manifest-less JVM workspace with dag layers should discover com.acme.app package root"
    );
    assert!(
        !reg.is_declared_jvm_package("com.unknown.thirdparty"),
        "undeclared third-party JVM package must return false"
    );

    let facts = [
        extract_facts(
            "core/src/main/java/com/acme/core/Bypass.java",
            BracesLang::Java,
            bypass_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "app/src/main/java/com/acme/app/internal/Secret.java",
            BracesLang::Java,
            secret_src,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    for rule in [
        "dag-layer-direction-violation",
        "dag-private-seam-violation",
    ] {
        assert!(
            rep.findings.iter().any(|f| {
                f.file_path == "core/src/main/java/com/acme/core/Bypass.java" && f.rule_id == rule
            }),
            "manifest-less JVM Bypass.java must trigger {rule}: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P0-5B: Public seam `api/mod.rs` & `api/index.ts` `../` wildcard leak vs safe `./types`
// ============================================================================

#[test]
fn round13_audit_p0_5b_public_seam_mod_rs_and_api_index_wildcard_leaks() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let rs_api_mod = "pub use crate::internal::*;\n";
    let ts_api_idx = "export * from \"../internal/secret\";\nexport * from \"./types\";\n";
    let ts_api_types = "export interface SafeType { id: string; }\n";

    let facts = [
        extract_facts(
            "crates/core/src/api/mod.rs",
            BracesLang::Rust,
            rs_api_mod,
            &cfg,
            None,
        ),
        extract_facts(
            "packages/ts-core/src/api/index.ts",
            BracesLang::TypeScript,
            ts_api_idx,
            &cfg,
            None,
        ),
        extract_facts(
            "packages/ts-core/src/api/types.ts",
            BracesLang::TypeScript,
            ts_api_types,
            &cfg,
            None,
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "crates/core/src/api/mod.rs" && f.rule_id == "dag-leaky-barrel-wildcard"
        }),
        "Rust crates/core/src/api/mod.rs `pub use crate::internal::*;` must trigger dag-leaky-barrel-wildcard: {:#?}",
        rep.findings
    );
    let ts_leaks: Vec<&braces_ir::DiagnosticFinding> = rep
        .findings
        .iter()
        .filter(|f| {
            f.file_path == "packages/ts-core/src/api/index.ts"
                && f.rule_id == "dag-leaky-barrel-wildcard"
        })
        .collect();
    assert_eq!(
        ts_leaks.len(),
        1,
        "TS api/index.ts must flag ONLY `../internal/secret` and NOT `./types` (exact 1): {:#?}",
        rep.findings
    );
    assert!(
        ts_leaks[0].span.start_line == 1,
        "TS leaky barrel must point to line 1 (`../internal/secret`), not line 2 (`./types`): {ts_leaks:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-1: Prefix-anchored imports, JVM local var disambiguation & Go mod resolver
// ============================================================================

#[test]
fn round13_audit_p1_1_prefix_anchored_imports_jvm_local_vars_and_go_mod_resolver() -> TestResult {
    let tmp = TempDir::new("p1-1-anchored-imports")?;
    tmp.write("billing/go.mod", "module example.com/acme/billing\n\ngo 1.22\n")?;
    tmp.write(
        "maven-app/pom.xml",
        "<project><artifactId>maven-app</artifactId><groupId>com.acme</groupId></project>\n",
    )?;
    tmp.write(
        "maven-app/src/main/java/com/acme/mavenapp/Main.java",
        "package com.acme.mavenapp;\npublic class Main {}\n",
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec![
                    "core".to_owned(),
                    "ts-core".to_owned(),
                    "py-core".to_owned(),
                    "go-core".to_owned(),
                ],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["billing".to_owned(), "app".to_owned(), "auth".to_owned()],
            },
        ],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    assert!(reg.has_go_modules(), "registry must detect billing/go.mod");
    assert!(
        reg.is_declared_jvm_package("com.acme.mavenapp"),
        "registry must recognize declared Maven JVM package root"
    );
    let internal_go = reg.resolve_go_import_target("example.com/acme/billing/internal/ledger", &cfg);
    assert_eq!(
        internal_go,
        Some((
            "billing".to_owned(),
            vec!["internal".to_owned(), "ledger".to_owned()]
        )),
        "resolve_go_import_target must resolve internal go.mod module + trailing segments"
    );
    assert_eq!(
        reg.resolve_go_import_target("github.com/vendor/sdk/auth", &cfg),
        None,
        "external vendor Go import must return None"
    );

    let java_local = concat!(
        "package com.acme.core;\n",
        "public class Svc {\n",
        "    public void run(Billing billing, Ctx ctx) {\n",
        "        billing.charge();\n",
        "        ctx.billing.charge();\n",
        "    }\n",
        "}\n",
    );
    let ts_ext = "import { initializeApp } from \"firebase/app\";\nexport const x = initializeApp;\n";
    let py_ext = "import django.contrib.auth\n";
    let go_ext = "package core\nimport \"github.com/vendor/sdk/auth\"\nfunc Run() { _ = auth.New }\n";

    let facts = [
        extract_facts(
            "core/src/main/java/com/acme/core/Svc.java",
            BracesLang::Java,
            java_local,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "ts-core/src/init.ts",
            BracesLang::TypeScript,
            ts_ext,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "py-core/auth_check.py",
            BracesLang::Python,
            py_ext,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "go-core/client.go",
            BracesLang::Go,
            go_ext,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.is_empty(),
        "Java local/field billing, TS firebase/app, Python django.contrib.auth, Go vendor/sdk/auth must produce 0 DAG false positives: {:#?}",
        rep.findings
    );
    Ok(())
}
