use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts,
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
            "braces-r11-sem-{prefix}-{}-{seq}",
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
// P1-4: TS package-root default import barrel isolation
// ============================================================================

#[test]
fn round11_audit_p1_4_ts_pkg_root_default_import_barrel_isolation() -> TestResult {
    let tmp = TempDir::new("p1-4-pkg-root-default")?;
    let pkg_a_json = "{\"name\":\"pkg-a\",\"version\":\"1.0.0\",\"main\":\"src/index.ts\"}\n";
    let app_json = "{\"name\":\"app\",\"version\":\"1.0.0\"}\n";
    let idx_src = "export default function safeEntry(): number { return 1; }\n";
    let legacy_src =
        "/** @deprecated */\nexport default function deadOld(): number { return 2; }\n";
    let main_src = concat!(
        "import safeEntry from 'pkg-a';\n",
        "export function boot(): number {\n",
        "    return safeEntry();\n",
        "}\n",
    );

    tmp.write("packages/pkg-a/package.json", pkg_a_json)?;
    tmp.write("packages/pkg-a/src/index.ts", idx_src)?;
    tmp.write("packages/pkg-a/src/legacy.ts", legacy_src)?;
    tmp.write("packages/app/package.json", app_json)?;
    tmp.write("packages/app/src/main.ts", main_src)?;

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
            idx_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "packages/pkg-a/src/legacy.ts",
            BracesLang::TypeScript,
            legacy_src,
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "packages/app/src/main.ts",
            BracesLang::TypeScript,
            main_src,
            &cfg,
            Some(&reg),
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "packages/app/src/main.ts" && f.rule_id == "legacy-deprecated-api-usage"
        }),
        "importing safe default export from pkg-a barrel must NOT flag legacy-deprecated-api-usage on main.ts: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "packages/pkg-a/src/legacy.ts"
                && f.rule_id == "dead-deprecated-legacy-api"
        }),
        "unreferenced legacy.ts default export must report dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "packages/pkg-a/src/legacy.ts"
                && f.rule_id == "dead-unwired-public-symbol"
        }),
        "unreferenced legacy.ts default export must report dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P2-2: TS `Required<BaseDoc>` multi-hop mixed union (`MaybeNull | undefined`)
// ============================================================================

#[test]
fn round11_audit_p2_2_ts_required_multihop_mixed_union_null() {
    let dag = DagConfig::default();
    let aliases_src = concat!(
        "export type MaybeNull = string | null;\n",
        "export type NullOrUndef = MaybeNull | undefined;\n",
    );
    let doc_src = concat!(
        "import type { NullOrUndef } from \"./aliases\";\n",
        "interface BaseDoc {\n",
        "    note?: NullOrUndef;\n",
        "}\n",
        "export type StrictDoc = Required<BaseDoc>;\n",
    );
    let rs_src = "pub struct Doc {\n    pub note: String,\n}\n";

    let aliases_f = extract_facts(
        "web/aliases.ts",
        BracesLang::TypeScript,
        aliases_src,
        &dag,
        None,
    );
    let doc_f = extract_facts("web/doc.ts", BracesLang::TypeScript, doc_src, &dag, None);
    let rs_f = extract_facts("src/doc.rs", BracesLang::Rust, rs_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "DocContract".to_owned(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/doc.rs".to_owned(),
                    symbol: "Doc".to_owned(),
                },
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: "web/doc.ts".to_owned(),
                    symbol: "StrictDoc".to_owned(),
                },
            ],
        }],
    };
    let rep = verify_contract_bindings(&[rs_f, aliases_f, doc_f], &cfg);
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "contract-nullability-mismatch" && f.message.contains("note")
        }),
        "Required<BaseDoc> over multi-hop `MaybeNull | undefined` must preserve `null` and flag contract-nullability-mismatch: {:#?}",
        rep.findings
    );
}
