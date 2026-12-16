use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, ForbiddenImportRule, LayerSpec,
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
            "braces-r6-sem-{prefix}-{}-{seq}",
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

fn binding_spec(
    name: &str,
    invariants: Vec<ContractInvariantKind>,
    sources: Vec<ContractSourceSpec>,
) -> ContractBindingSpec {
    ContractBindingSpec {
        name: name.to_owned(),
        invariants,
        field_aliases: BTreeMap::new(),
        sources,
    }
}

// ============================================================================
// P0-5: JVM (Java & Kotlin) inline FQN calls without imports
// ============================================================================

#[test]
fn round6_audit_p0_5_jvm_inline_fqn_without_imports_triggers_dag_rules() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_domain".to_owned(),
                rank: 0,
                packages: vec!["com.acme.domain".to_owned()],
            },
            LayerSpec {
                name: "L1_app".to_owned(),
                rank: 1,
                packages: vec!["com.acme.app".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "com.acme.domain".to_owned(),
            deny: vec!["java.lang.Runtime*".to_owned()],
            reason: "domain must not spawn host runtime".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let java_dom = extract_facts(
        "src/main/java/com/acme/domain/OrderSvc.java",
        BracesLang::Java,
        concat!(
            "package com.acme.domain;\n\n",
            "public class OrderSvc {\n",
            "    public void run() {\n",
            "        java.lang.Runtime.getRuntime();\n",
            "        com.acme.app.internal.Secret.leak();\n",
            "    }\n",
            "}\n",
        ),
        &cfg,
        None,
    );
    let kt_dom = extract_facts(
        "src/main/kotlin/com/acme/domain/BillingSvc.kt",
        BracesLang::Kotlin,
        concat!(
            "package com.acme.domain\n\n",
            "class BillingSvc {\n",
            "    fun run() {\n",
            "        java.lang.Runtime.getRuntime()\n",
            "        com.acme.app.internal.Secret.leak()\n",
            "    }\n",
            "}\n",
        ),
        &cfg,
        None,
    );
    let app_secret = extract_facts(
        "src/main/java/com/acme/app/internal/Secret.java",
        BracesLang::Java,
        concat!(
            "package com.acme.app.internal;\n\n",
            "public class Secret {\n",
            "    public static void leak() {}\n",
            "}\n",
        ),
        &cfg,
        None,
    );

    let rep = analyze_architecture_dag_with_extra_edges(&[java_dom, kt_dom, app_secret], &cfg, &[])?;
    for file in [
        "src/main/java/com/acme/domain/OrderSvc.java",
        "src/main/kotlin/com/acme/domain/BillingSvc.kt",
    ] {
        for rule in [
            "dag-layer-direction-violation",
            "dag-private-seam-violation",
            "dag-forbidden-import",
        ] {
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.file_path == file && f.rule_id == rule),
                "{file} inline FQN without imports must trigger {rule}: {:#?}",
                rep.findings
            );
        }
    }
    Ok(())
}

// ============================================================================
// P0-6: Rust Cargo renamed dep & `#[cfg_attr(..., path = "...")] mod`
// ============================================================================

#[test]
fn round6_audit_p0_6_rust_cargo_renamed_dep_and_cfg_attr_path_mod_caught() -> TestResult {
    let tmp = TempDir::new("p0-6-rust-dag")?;
    tmp.write("crates/core/Cargo.toml", "[package]\nname = \"core-pkg\"\nversion = \"0.1.0\"\n")?;
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nmy_alias = { package = \"core-pkg\", path = \"../core\" }\n",
    )?;
    tmp.write("crates/core/src/internal.rs", "pub fn secret_impl() {}\n")?;
    tmp.write("crates/app/src/secret.rs", "pub fn leak() {}\n")?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core-pkg".to_owned()],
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
    let alias_facts = [
        extract_facts(
            "crates/core/src/internal.rs",
            BracesLang::Rust,
            "pub fn secret_impl() {}\n",
            &cfg,
            Some(&reg),
        ),
        extract_facts(
            "crates/app/src/lib.rs",
            BracesLang::Rust,
            "use my_alias::internal::secret_impl;\npub fn run() { secret_impl(); }\n",
            &cfg,
            Some(&reg),
        ),
    ];
    let alias_rep = analyze_architecture_dag_with_extra_edges(&alias_facts, &cfg, &[])?;
    assert!(
        alias_rep.findings.iter().any(|f| {
            f.file_path == "crates/app/src/lib.rs" && f.rule_id == "dag-private-seam-violation"
        }),
        "Cargo renamed dependency `my_alias` -> `core-pkg` must trigger dag-private-seam-violation: {:#?}",
        alias_rep.findings
    );

    let path_files = [
        ("crates/app/src/secret.rs", "pub fn leak() {}\n"),
        (
            "crates/core/src/stolen.rs",
            "#[cfg_attr(all(), path = \"../../app/src/secret.rs\")]\nmod stolen;\npub fn a() { stolen::leak(); }\n",
        ),
        (
            "crates/core/src/stolen_raw.rs",
            "#[cfg_attr(all(), path = r#\"../../app/src/secret.rs\"#)]\nmod stolen_raw;\npub fn b() { stolen_raw::leak(); }\n",
        ),
        (
            "crates/core/src/test_only_ok.rs",
            "#[cfg_attr(test, path = \"../../app/src/secret.rs\")]\nmod test_only;\npub fn ok() {}\n",
        ),
    ];
    let path_facts: Vec<FileSemanticFacts> = path_files
        .iter()
        .map(|(p, s)| extract_facts(p, BracesLang::Rust, s, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&path_facts, &cfg, &[])?;

    for path in ["crates/core/src/stolen.rs", "crates/core/src/stolen_raw.rs"] {
        assert!(
            rep.findings.iter().any(|f| {
                f.file_path == path && f.rule_id == "dag-layer-direction-violation"
            }),
            "{path} #[cfg_attr(all(), path = ...)] must trigger dag-layer-direction-violation: {:#?}",
            rep.findings
        );
    }
    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "crates/core/src/test_only_ok.rs"
                && f.rule_id == "dag-layer-direction-violation"
        }),
        "#[cfg_attr(test, path = ...)] must NOT trigger dag-layer-direction-violation: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-1: TS object literal shorthand does not cause dead-code false positives
// ============================================================================

#[test]
fn round6_audit_p1_1_ts_object_literal_shorthand_prevents_dead_code_false_positives() -> TestResult
{
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        library_roots: vec!["src/index.ts".to_owned()],
        ..DagConfig::default()
    };

    let ts_src = concat!(
        "export function calcTax(v: number): number { return v * 0.1; }\n",
        "function localHelper(v: number): number { return v + 1; }\n",
        "function trulyDead(): number { return 0; }\n",
        "export const handlers = { calcTax, localHelper };\n",
    );
    let idx = extract_facts("src/index.ts", BracesLang::TypeScript, ts_src, &cfg, None);
    let rep = analyze_architecture_dag_with_extra_edges(&[idx], &cfg, &[])?;

    assert!(
        !rep.findings.iter().any(|f| {
            (f.rule_id == "dead-unwired-public-symbol" || f.rule_id == "dead-private-symbol")
                && (f.message.contains("`calcTax`") || f.message.contains("`localHelper`"))
        }),
        "TS object shorthand {{ calcTax, localHelper }} must keep both symbols alive: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("`trulyDead`")),
        "unreferenced private function trulyDead must still be reported: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-2: Rust extension trait for external type reachability & dead trait check
// ============================================================================

#[test]
fn round6_audit_p1_2_rust_extension_trait_for_external_type_reachability_and_dead_trait()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };

    let ext_src = concat!(
        "pub trait FormatExt {\n",
        "    fn fmt_nice(&self) -> String;\n",
        "}\n\n",
        "impl FormatExt for String {\n",
        "    fn fmt_nice(&self) -> String {\n",
        "        pub_helper();\n",
        "        secret_helper()\n",
        "    }\n",
        "}\n\n",
        "pub fn pub_helper() {}\n",
        "fn secret_helper() -> String { String::new() }\n\n",
        "pub trait DeadTrait {\n",
        "    fn dead_method(&self);\n",
        "}\n\n",
        "impl DeadTrait for String {\n",
        "    fn dead_method(&self) {}\n",
        "}\n",
    );
    let main_src = concat!(
        "mod ext;\n",
        "use ext::FormatExt;\n\n",
        "fn main() {\n",
        "    let _ = String::new().fmt_nice();\n",
        "}\n",
    );

    let ext_facts = extract_facts("src/ext.rs", BracesLang::Rust, ext_src, &cfg, None);
    let main_facts = extract_facts("src/main.rs", BracesLang::Rust, main_src, &cfg, None);
    let rep = analyze_architecture_dag_with_extra_edges(&[ext_facts, main_facts], &cfg, &[])?;

    for live in ["`FormatExt`", "`pub_helper`", "`secret_helper`"] {
        assert!(
            !rep.findings.iter().any(|f| {
                (f.rule_id == "dead-unwired-public-symbol" || f.rule_id == "dead-private-symbol")
                    && f.message.contains(live)
            }),
            "imported extension trait & helpers ({live}) must stay live: {:#?}",
            rep.findings
        );
    }
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`DeadTrait`")
        }),
        "unimported DeadTrait must still be reported as dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-3: Python module alias & submodule `@deprecated` tracking
// ============================================================================

#[test]
fn round6_audit_p1_3_python_module_alias_and_submodule_deprecated_tracking() -> TestResult {
    let tmp = TempDir::new("p1-3-py-alias")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["main.py".to_owned(), "pkg/app.py".to_owned()],
        ..DagConfig::default()
    };

    let helper_src = concat!(
        "def compute_value(x: int) -> int:\n",
        "    return x + 1\n\n",
        "def unused_helper() -> int:\n",
        "    return 0\n",
    );
    let legacy_src = concat!(
        "from warnings import deprecated\n\n",
        "@deprecated(\"use new_api\")\n",
        "def old_api(x: int) -> int:\n",
        "    return x\n",
    );
    let root_main_src = concat!(
        "import helper as h\n\n",
        "def main() -> int:\n",
        "    return h.compute_value(41)\n",
    );
    let pkg_app_src = concat!(
        "from pkg import legacy\n\n",
        "def run() -> int:\n",
        "    return legacy.old_api(1)\n",
    );
    tmp.write("helper.py", helper_src)?;
    tmp.write("main.py", root_main_src)?;
    tmp.write("pkg/legacy.py", legacy_src)?;
    tmp.write("pkg/app.py", pkg_app_src)?;
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let helper_f = extract_facts("helper.py", BracesLang::Python, helper_src, &cfg, Some(&reg));
    let root_main_f = extract_facts("main.py", BracesLang::Python, root_main_src, &cfg, Some(&reg));
    let legacy_f = extract_facts("pkg/legacy.py", BracesLang::Python, legacy_src, &cfg, Some(&reg));
    let pkg_app_f = extract_facts("pkg/app.py", BracesLang::Python, pkg_app_src, &cfg, Some(&reg));

    let rep = analyze_architecture_dag_with_extra_edges(
        &[helper_f, root_main_f, legacy_f, pkg_app_f],
        &cfg,
        &[],
    )?;

    assert!(
        !rep.findings.iter().any(|f| {
            (f.rule_id == "dead-unwired-public-symbol" || f.rule_id == "dead-private-symbol")
                && f.message.contains("`compute_value`")
        }),
        "`import helper as h; h.compute_value(41)` must keep compute_value alive: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            (f.rule_id == "dead-deprecated-legacy-api" || f.rule_id == "dead-unwired-public-symbol")
                && f.message.contains("`old_api`")
        }),
        "`from pkg import legacy; legacy.old_api(1)` must not flag old_api as dead: {:#?}",
        rep.findings
    );
    let usage_hits = rep
        .findings
        .iter()
        .filter(|f| {
            f.rule_id == "legacy-deprecated-api-usage"
                && f.file_path == "pkg/app.py"
                && f.message.contains("old_api")
        })
        .count();
    assert_eq!(
        usage_hits, 1,
        "calling legacy.old_api(1) must report exactly 1 legacy-deprecated-api-usage: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`unused_helper`")
        }),
        "unused_helper in helper.py must still be reported as dead: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-4 (Contracts): TS Omit/Pick/Partial/Required/Readonly `extends` contracts
// ============================================================================

#[test]
fn round6_audit_p1_4_ts_utility_type_extends_contracts_same_and_cross_file() {
    let dag = DagConfig::default();
    let rs_src = "pub struct CreateUserReq {\n    pub email: String,\n}\n";
    let user_src = "export interface User {\n    id: string;\n    email: string;\n}\nexport interface OptUser {\n    email?: string;\n}\n";
    let same_src = "export interface User {\n    id: string;\n    email: string;\n}\nexport interface CreateUserReqSame extends Omit<User, \"id\"> {}\n";
    let cross_src = concat!(
        "import type { User, OptUser } from \"./user\";\n",
        "export interface CreateUserReqCross extends Omit<User, \"id\"> {}\n",
        "export interface CreateUserPicked extends Readonly<Pick<User, \"email\">> {}\n",
        "export interface UnfilteredReq extends User {}\n",
        "export interface PartialReq extends Partial<Pick<User, \"email\">> {}\n",
        "export interface RequiredDirect extends Required<OptUser> {}\n",
        "export interface RequiredNested extends Required<PartialReq> {}\n",
    );

    let all = [
        extract_facts("src/user.rs", BracesLang::Rust, rs_src, &dag, None),
        extract_facts("web/user.ts", BracesLang::TypeScript, user_src, &dag, None),
        extract_facts("web/same.ts", BracesLang::TypeScript, same_src, &dag, None),
        extract_facts("web/req.ts", BracesLang::TypeScript, cross_src, &dag, None),
    ];

    let full = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::AlignedNullability,
    ];
    let anchor = || src_spec(ContractLang::Rust, "src/user.rs", "CreateUserReq");
    let ok_cfg = ContractsConfig {
        bindings: vec![
            binding_spec(
                "SameFileOmit",
                full.clone(),
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/same.ts", "CreateUserReqSame")],
            ),
            binding_spec(
                "CrossFileOmit",
                full.clone(),
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "CreateUserReqCross")],
            ),
            binding_spec(
                "CrossFilePickReadonly",
                full.clone(),
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "CreateUserPicked")],
            ),
            binding_spec(
                "RequiredDirectRestoresNonNull",
                full.clone(),
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "RequiredDirect")],
            ),
            binding_spec(
                "RequiredNestedRestoresNonNull",
                full,
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "RequiredNested")],
            ),
        ],
    };
    let ok_rep = verify_contract_bindings(&all, &ok_cfg);
    assert!(
        ok_rep.findings.is_empty(),
        "same/cross-file Omit, Readonly<Pick>, Required<Partial> must align cleanly: {:#?}",
        ok_rep.findings
    );

    let drift_cfg = ContractsConfig {
        bindings: vec![
            binding_spec(
                "UnfilteredExtraField",
                vec![ContractInvariantKind::CompleteFields],
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "UnfilteredReq")],
            ),
            binding_spec(
                "PartialNullDrift",
                vec![ContractInvariantKind::AlignedNullability],
                vec![anchor(), src_spec(ContractLang::TypeScript, "web/req.ts", "PartialReq")],
            ),
        ],
    };
    let drift_rep = verify_contract_bindings(&all, &drift_cfg);
    assert!(
        drift_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-extra-field" && f.message.contains("id")),
        "unfiltered extends User must still report extra field `id`: {:#?}",
        drift_rep.findings
    );
    assert!(
        drift_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-nullability-mismatch" && f.message.contains("email")),
        "Partial<Pick<User, \"email\">> must report nullability mismatch against non-null Rust String: {:#?}",
        drift_rep.findings
    );
}
