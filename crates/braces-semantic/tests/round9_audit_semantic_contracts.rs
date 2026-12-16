use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, LayerSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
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

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

// ============================================================================
// P1-2 & P1-3 (Contracts): Parenthesized & aliased nullable under `Required<T>`
// ============================================================================

#[test]
fn round9_audit_p1_2_p1_3_ts_paren_and_alias_nullable_required_contracts() {
    let dag = DagConfig::default();

    let rs_src = "pub struct BioDto {\n    pub bio: Option<String>,\n}\n";
    let ts_src = concat!(
        "export interface ParenBase {\n",
        "    bio?: (string | null);\n",
        "}\n",
        "export type ParenNullDto = Required<ParenBase>;\n\n",
        "export type NullableStr = string | null;\n",
        "export interface AliasBase {\n",
        "    bio?: NullableStr;\n",
        "}\n",
        "export type AliasNullReq = Required<AliasBase>;\n",
    );

    let rs_f = extract_facts("src/dto.rs", BracesLang::Rust, rs_src, &dag, None);
    let ts_f = extract_facts("web/dto.ts", BracesLang::TypeScript, ts_src, &dag, None);

    let invs = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::AlignedNullability,
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "ParenNullContract".to_owned(),
                invariants: invs.clone(),
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/dto.rs", "BioDto"),
                    src_spec(ContractLang::TypeScript, "web/dto.ts", "ParenNullDto"),
                ],
            },
            ContractBindingSpec {
                name: "AliasNullContract".to_owned(),
                invariants: invs,
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/dto.rs", "BioDto"),
                    src_spec(ContractLang::TypeScript, "web/dto.ts", "AliasNullReq"),
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[rs_f, ts_f], &cfg);
    assert!(
        rep.findings.is_empty(),
        "Required<ParenBase> and Required<AliasBase> must align cleanly with Rust Option<String>: {:#?}",
        rep.findings
    );
}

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

#[test]
fn round9_audit_p1_5_renamed_barrel_and_pub_use_deprecated_live_vs_dead() -> TestResult {
    // Part A: TypeScript renamed barrel re-exports
    let ts_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let ts_old = concat!(
        "/** @deprecated */\n",
        "export default function legacyDefault(): number { return 1; }\n",
        "/** @deprecated */\n",
        "export function legacyNamed(): number { return 2; }\n",
        "/** @deprecated */\n",
        "export function trulyDead(): number { return 3; }\n",
    );
    let ts_barrel = "export { default as legacyAlias, legacyNamed as legacyTsAlias, trulyDead as deadAlias } from \"./old\";\n";
    let ts_main = concat!(
        "import { legacyAlias, legacyTsAlias } from \"./barrel\";\n",
        "export function boot(): number {\n",
        "    return legacyAlias() + legacyTsAlias();\n",
        "}\n",
    );
    let ts_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/old.ts", BracesLang::TypeScript, ts_old, &ts_cfg, None),
            extract_facts("src/barrel.ts", BracesLang::TypeScript, ts_barrel, &ts_cfg, None),
            extract_facts("src/main.ts", BracesLang::TypeScript, ts_main, &ts_cfg, None),
        ],
        &ts_cfg,
        &[],
    )?;
    assert!(
        ts_rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("`trulyDead`")
        }),
        "uncalled trulyDead must report dead-deprecated-legacy-api: {:#?}",
        ts_rep.findings
    );
    for live in ["legacyDefault", "legacyNamed"] {
        assert!(
            !ts_rep.findings.iter().any(|f| {
                f.rule_id == "dead-deprecated-legacy-api" && f.message.contains(live)
            }),
            "called renamed barrel deprecated symbol `{live}` must NOT report dead-deprecated-legacy-api: {:#?}",
            ts_rep.findings
        );
        assert!(
            ts_rep.findings.iter().any(|f| {
                f.rule_id == "legacy-deprecated-api-usage" && f.message.contains(live)
            }),
            "called renamed barrel deprecated symbol `{live}` must report legacy-deprecated-api-usage: {:#?}",
            ts_rep.findings
        );
    }

    // Part B: Rust `pub use crate::old::legacy_fn as legacy_alias;`
    let rs_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };
    let rs_old = "#[deprecated]\npub fn legacy_fn() -> i32 { 1 }\n";
    let rs_reexp = "pub use crate::old::legacy_fn as legacy_alias;\n";
    let rs_main = "mod old;\nmod reexp;\nfn main() { let _ = reexp::legacy_alias(); }\n";
    let rs_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/old.rs", BracesLang::Rust, rs_old, &rs_cfg, None),
            extract_facts("src/reexp.rs", BracesLang::Rust, rs_reexp, &rs_cfg, None),
            extract_facts("src/main.rs", BracesLang::Rust, rs_main, &rs_cfg, None),
        ],
        &rs_cfg,
        &[],
    )?;
    assert!(
        !rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-deprecated-legacy-api"),
        "called Rust `pub use ... as legacy_alias` must report 0 dead-deprecated-legacy-api: {:#?}",
        rs_rep.findings
    );
    let rs_usage_count = rs_rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "legacy-deprecated-api-usage")
        .count();
    assert_eq!(
        rs_usage_count, 1,
        "called Rust `pub use ... as legacy_alias` must report exactly 1 legacy-deprecated-api-usage: {:#?}",
        rs_rep.findings
    );
    Ok(())
}
