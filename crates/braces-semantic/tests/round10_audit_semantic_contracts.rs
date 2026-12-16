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
            "braces-r10-sem-{prefix}-{}-{seq}",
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

fn run_gradle_lcp_case(
    prefix: &str,
    low_mod: &str,
    high_mod: &str,
    low_pkg_base: &str,
    high_pkg: &str,
) -> Result<Vec<braces_ir::DiagnosticFinding>, Box<dyn std::error::Error>> {
    let tmp = TempDir::new(prefix)?;
    tmp.write(
        "settings.gradle",
        &format!("include ':{low_mod}', ':{high_mod}'\n"),
    )?;
    tmp.write(&format!("{low_mod}/build.gradle"), "plugins { id 'java' }\n")?;
    tmp.write(
        &format!("{high_mod}/build.gradle"),
        "plugins { id 'java' }\n",
    )?;

    let low_pkg_dir = low_pkg_base.replace('.', "/");
    let high_pkg_dir = high_pkg.replace('.', "/");
    let files = [
        (
            format!("{low_mod}/src/main/java/{low_pkg_dir}/api/PublicApi.java"),
            format!("package {low_pkg_base}.api;\npublic class PublicApi {{}}\n"),
        ),
        (
            format!("{low_mod}/src/main/java/{low_pkg_dir}/impl/EngineImpl.java"),
            format!("package {low_pkg_base}.impl;\npublic class EngineImpl {{}}\n"),
        ),
        (
            format!("{low_mod}/src/main/java/{low_pkg_dir}/crypto/VaultKey.java"),
            format!("package {low_pkg_base}.crypto;\npublic class VaultKey {{}}\n"),
        ),
        (
            format!("{high_mod}/src/main/java/{high_pkg_dir}/Consumer.java"),
            format!(
                concat!(
                    "package {high_pkg};\n",
                    "import {low_pkg_base}.api.PublicApi;\n",
                    "import {low_pkg_base}.impl.EngineImpl;\n",
                    "import {low_pkg_base}.crypto.VaultKey;\n",
                    "public class Consumer {{ PublicApi a; EngineImpl b; VaultKey c; }}\n",
                ),
                high_pkg = high_pkg,
                low_pkg_base = low_pkg_base,
            ),
        ),
    ];
    for (rel, content) in &files {
        tmp.write(rel, content)?;
    }

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec![low_mod.to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec![high_mod.to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|(rel, src)| extract_facts(rel, BracesLang::Java, src, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    Ok(rep.findings)
}

// ============================================================================
// P1-3: JVM LCP subpackage derivation preserves arbitrary seams (`impl`, `crypto`)
// ============================================================================

#[test]
fn round10_audit_p1_3_jvm_lcp_subpackage_seams() -> TestResult {
    let billing_findings = run_gradle_lcp_case(
        "p1-3-billing",
        "billing-service",
        "web-app",
        "com.acme.billing",
        "com.acme.web",
    )?;
    let billing_seams: Vec<&braces_ir::DiagnosticFinding> = billing_findings
        .iter()
        .filter(|f| f.rule_id == "dag-private-seam-violation")
        .collect();
    assert_eq!(
        billing_seams.len(),
        2,
        "billing-service must flag impl and crypto (exact 2) while exempting api: {billing_findings:#?}"
    );
    assert!(
        billing_seams.iter().any(|f| f.message.contains("impl"))
            && billing_seams.iter().any(|f| f.message.contains("crypto"))
            && !billing_seams
                .iter()
                .any(|f| f.message.contains("PublicApi")),
        "expected impl & crypto seam violations without api false positive: {billing_seams:#?}"
    );

    let shared_findings = run_gradle_lcp_case(
        "p1-3-shared",
        "alpha",
        "beta",
        "com.acme",
        "com.acme.beta",
    )?;
    let shared_seams: Vec<&braces_ir::DiagnosticFinding> = shared_findings
        .iter()
        .filter(|f| f.rule_id == "dag-private-seam-violation")
        .collect();
    assert_eq!(
        shared_seams.len(),
        2,
        "shared org prefix alpha must flag impl and crypto (exact 2) while exempting api: {shared_findings:#?}"
    );
    assert!(
        shared_seams.iter().any(|f| f.message.contains("impl"))
            && shared_seams.iter().any(|f| f.message.contains("crypto"))
            && !shared_seams
                .iter()
                .any(|f| f.message.contains("PublicApi")),
        "expected impl & crypto seam violations without api false positive: {shared_seams:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-4: TS `export { oldAsDefault as default }` deprecated usage hygiene
// ============================================================================

#[test]
fn round10_audit_p1_4_ts_default_reexport_deprecated_hygiene() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let legacy_src = "/** @deprecated */\nexport function oldAsDefault(): number { return 1; }\n";
    let barrel_src = "export { oldAsDefault as default } from './legacy';\n";
    let main_src = "import defFn from './barrel1';\nexport function run(): number { return defFn(); }\n";

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/legacy.ts", BracesLang::TypeScript, legacy_src, &cfg, None),
            extract_facts("src/barrel1.ts", BracesLang::TypeScript, barrel_src, &cfg, None),
            extract_facts("src/main.ts", BracesLang::TypeScript, main_src, &cfg, None),
        ],
        &cfg,
        &[],
    )?;

    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "dead-deprecated-legacy-api"),
        "called `export {{ oldAsDefault as default }}` must report 0 dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    let usage_hits: Vec<&braces_ir::DiagnosticFinding> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "legacy-deprecated-api-usage")
        .collect();
    assert_eq!(
        usage_hits.len(),
        1,
        "must report exact 1 legacy-deprecated-api-usage: {:#?}",
        rep.findings
    );
    assert_eq!(
        usage_hits[0].file_path, "src/main.ts",
        "legacy-deprecated-api-usage must point to src/main.ts: {usage_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-5: Contracts `NewtypeLookup` ecosystem family isolation
// ============================================================================

#[test]
fn round10_audit_p1_5_contracts_ecosystem_newtype_isolation() {
    let dag = DagConfig::default();
    let rs_src = concat!(
        "pub struct Price(pub rust_decimal::Decimal);\n",
        "pub struct Order {\n",
        "    pub total: Price,\n",
        "}\n",
    );
    let ts_src = concat!(
        "export interface Price {\n",
        "    raw: number;\n",
        "    currency: string;\n",
        "}\n",
        "export interface Order {\n",
        "    total: Price;\n",
        "}\n",
    );

    let rs_f = extract_facts("src/order.rs", BracesLang::Rust, rs_src, &dag, None);
    let ts_f = extract_facts("web/order.ts", BracesLang::TypeScript, ts_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "OrderContract".to_owned(),
            invariants: vec![ContractInvariantKind::CompleteFields],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/order.rs", "Order"),
                src_spec(ContractLang::TypeScript, "web/order.ts", "Order"),
            ],
        }],
    };
    let rep = verify_contract_bindings(&[rs_f, ts_f], &cfg);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "contract-type-mismatch" && f.message.contains("total")),
        "Rust Price(Decimal) vs TS interface Price must report contract-type-mismatch without cross-ecosystem newtype leakage: {:#?}",
        rep.findings
    );
}

// ============================================================================
// P2-1: TS `Required<BaseModel>` explicit `undefined` & cross-file aliases
// ============================================================================

#[test]
fn round10_audit_p2_1_ts_required_explicit_undefined_and_cross_file_aliases() {
    let dag = DagConfig::default();
    let aliases_src = concat!(
        "export type CrossOptStr = string | undefined;\n",
        "export type CrossNullStr = string | null;\n",
    );
    let model_src = concat!(
        "import type { CrossOptStr, CrossNullStr } from \"./aliases\";\n",
        "type OptStr = string | undefined;\n",
        "export interface BaseModel {\n",
        "    tag?: OptStr;\n",
        "    maybe_undef: string | undefined;\n",
        "    cross_tag?: CrossOptStr;\n",
        "    req_cross: CrossOptStr;\n",
        "    null_cross?: CrossNullStr;\n",
        "}\n",
        "export type StrictModel = Required<BaseModel>;\n",
    );
    let rs_src = concat!(
        "pub struct StrictModel {\n",
        "    pub tag: String,\n",
        "    pub maybe_undef: Option<String>,\n",
        "    pub cross_tag: String,\n",
        "    pub req_cross: Option<String>,\n",
        "    pub null_cross: Option<String>,\n",
        "}\n",
    );

    let aliases_f = extract_facts(
        "web/aliases.ts",
        BracesLang::TypeScript,
        aliases_src,
        &dag,
        None,
    );
    let model_f = extract_facts("web/model.ts", BracesLang::TypeScript, model_src, &dag, None);
    let rs_f = extract_facts("src/model.rs", BracesLang::Rust, rs_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "StrictModelContract".to_owned(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/model.rs", "StrictModel"),
                src_spec(ContractLang::TypeScript, "web/model.ts", "StrictModel"),
            ],
        }],
    };
    let rep = verify_contract_bindings(&[rs_f, aliases_f, model_f], &cfg);
    assert!(
        rep.findings.is_empty(),
        "Required<BaseModel> across all 5 optional/explicit-undefined/cross-file-alias combinations must align with Rust with 0 findings: {:#?}",
        rep.findings
    );
}
