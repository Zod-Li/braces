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
            "braces-r9-sem-{prefix}-{}-{seq}",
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
// P1-2 & P1-3 (Contracts): Parenthesized & aliased nullable under `Required<T>`
// ============================================================================


// ============================================================================
// P1-4: Gradle multi-module shared org root prefix private seam protection
// ============================================================================

#[test]
fn round9_audit_p1_4_gradle_shared_org_prefix_private_seam_protection() -> TestResult {
    let tmp = TempDir::new("p1-4-gradle-shared-org")?;
    tmp.write("settings.gradle", "include ':mod-a', ':mod-b'\n")?;
    tmp.write("mod-a/build.gradle", "plugins { id 'java' }\n")?;
    tmp.write("mod-b/build.gradle", "plugins { id 'java' }\n")?;

    let pub_api_src = "package com.acme.api;\npublic class PublicApi {}\n";
    let secret_src =
        "package com.acme.internal;\npublic class SecretImpl { public static void leak() {} }\n";
    let consumer_src = concat!(
        "package com.acme.beta;\n",
        "import com.acme.internal.SecretImpl;\n",
        "public class Consumer {\n",
        "    public void run() { SecretImpl.leak(); }\n",
        "}\n",
    );
    tmp.write(
        "mod-a/src/main/java/com/acme/api/PublicApi.java",
        pub_api_src,
    )?;
    tmp.write(
        "mod-a/src/main/java/com/acme/internal/SecretImpl.java",
        secret_src,
    )?;
    tmp.write(
        "mod-b/src/main/java/com/acme/beta/Consumer.java",
        consumer_src,
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["mod-a".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["mod-b".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts = [
        extract_facts(
            "mod-a/src/main/java/com/acme/api/PublicApi.java",
            BracesLang::Java,
            pub_api_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "mod-a/src/main/java/com/acme/internal/SecretImpl.java",
            BracesLang::Java,
            secret_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "mod-b/src/main/java/com/acme/beta/Consumer.java",
            BracesLang::Java,
            consumer_src,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "mod-b/src/main/java/com/acme/beta/Consumer.java"
                && f.rule_id == "dag-private-seam-violation"
        }),
        "shared org prefix com.acme.internal.SecretImpl import must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-5: Renamed barrel & `pub use ... as ...` deprecated live vs dead tracking
// ============================================================================

