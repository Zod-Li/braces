use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, ForbiddenImportRule,
    LayerSpec, RefinementKind,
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
            "braces-r2-sem-{prefix}-{}-{seq}",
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
// P0-2: Exact Deprecated Recognition & RTA Dead-Code Convergence
// ============================================================================

#[test]
fn p0_2_rust_allow_deprecated_is_not_deprecated_and_same_file_vs_self_recursive_callers()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let src = r#"#[allow(deprecated)]
pub fn adapter() -> i32 {
    used_legacy()
}

#[deprecated(note = "use v2")]
pub fn used_legacy() -> i32 {
    1
}

#[core::deprecated]
pub fn core_dep_self_rec(n: i32) -> i32 {
    if n <= 0 { 0 } else { core_dep_self_rec(n - 1) }
}

#[std::deprecated]
pub fn std_dep_unused() -> i32 {
    2
}

pub fn main() {
    let _ = adapter();
}
"#;
    let facts = extract_facts("crates/app/src/main.rs", BracesLang::Rust, src, &cfg, None);
    let adapter_sym = facts
        .symbols
        .iter()
        .find(|s| s.name == "adapter")
        .ok_or("missing adapter symbol")?;
    assert!(
        adapter_sym.deprecated_note.is_none(),
        "#[allow(deprecated)] must NOT mark adapter as deprecated: {adapter_sym:?}"
    );
    for dep_name in ["used_legacy", "core_dep_self_rec", "std_dep_unused"] {
        assert!(
            facts
                .symbols
                .iter()
                .any(|s| s.name == dep_name && s.deprecated_note.is_some()),
            "exact deprecated attribute must mark `{dep_name}`: {:?}",
            facts.symbols
        );
    }

    let rep = analyze_architecture_dag_with_extra_edges(&[facts], &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage" && f.message.contains("used_legacy")
        }),
        "same-file non-self caller of used_legacy must emit legacy-deprecated-api-usage: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("used_legacy")
        }),
        "used_legacy called by adapter must NOT emit dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("core_dep_self_rec")
        }),
        "self-recursive deprecated fn with no external callers must emit dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("std_dep_unused")
        }),
        "unused #[std::deprecated] fn must emit dead-deprecated-legacy-api: {:#?}",
        rep.findings
    );
    Ok(())
}

#[test]
fn p0_2_ts_top_level_exported_arrow_and_fn_expr_keep_callees_alive_and_rta_catches_dead_privates()
-> TestResult {
    let ts_cfg = DagConfig {
        enabled: Some(true),
        library_roots: vec!["src/index.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_index = r"import { helperOne, helperTwo } from './helpers';
export const liveArrow = () => helperOne();
export const liveExpr = function () { return helperTwo(); };
";
    let ts_helpers = r"export function helperOne(): number { return 1; }
export function helperTwo(): number { return 2; }
export function deadHelper(): number { return 3; }
";
    let f_idx = extract_facts("src/index.ts", BracesLang::TypeScript, ts_index, &ts_cfg, None);
    let f_hlp = extract_facts(
        "src/helpers.ts",
        BracesLang::TypeScript,
        ts_helpers,
        &ts_cfg,
        None,
    );
    let ts_rep = analyze_architecture_dag_with_extra_edges(&[f_idx, f_hlp], &ts_cfg, &[])?;
    assert!(
        !ts_rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && (f.message.contains("helperOne") || f.message.contains("helperTwo"))
        }),
        "TS top-level exported arrow/function_expression must keep callees alive: {:#?}",
        ts_rep.findings
    );
    assert!(
        ts_rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("deadHelper")
        }),
        "uncalled deadHelper must still be reported dead: {:#?}",
        ts_rep.findings
    );

    let rs_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let rs_main = r"fn live_priv() -> i32 { 1 }
fn dead_a() -> i32 { dead_b() }
fn dead_b() -> i32 { dead_a() }
pub fn main() { let _ = live_priv(); }
";
    let rs_orphan = r"fn dead_pub_only_priv() -> i32 { 2 }
pub fn dead_pub() -> i32 { dead_pub_only_priv() }
";
    let f_rs = extract_facts("crates/app/src/main.rs", BracesLang::Rust, rs_main, &rs_cfg, None);
    let f_orphan = extract_facts(
        "crates/app/src/orphan.rs",
        BracesLang::Rust,
        rs_orphan,
        &rs_cfg,
        None,
    );
    let rs_rep = analyze_architecture_dag_with_extra_edges(&[f_rs, f_orphan], &rs_cfg, &[])?;
    for dead_priv in ["dead_a", "dead_b", "dead_pub_only_priv"] {
        assert!(
            rs_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains(dead_priv)),
            "RTA must flag unreachable private `{dead_priv}` as dead-private-symbol: {:#?}",
            rs_rep.findings
        );
    }
    assert!(
        !rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("live_priv")),
        "reachable private `live_priv` must remain alive: {:#?}",
        rs_rep.findings
    );
    Ok(())
}

// ============================================================================
// P0-3: `deny_imports` Multi-Delimiter Matching & Rust/TS DAG Bypass Prevention
// ============================================================================

#[test]
fn p0_3_deny_imports_matches_go_jvm_python_and_rust_stdlib_without_polluting_dag() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec![
                "github.com/gin-gonic/*".to_owned(),
                "os/exec".to_owned(),
                "java.sql.*".to_owned(),
                "org.springframework.*".to_owned(),
                "django.db.*".to_owned(),
                "tokio::*".to_owned(),
                "std::process".to_owned(),
                "std::fs".to_owned(),
            ],
            reason: "forbidden external/system import".to_owned(),
        }],
        ..DagConfig::default()
    };

    let go_src = "package api\nimport (\n    \"github.com/gin-gonic/gin\"\n    \"os/exec\"\n)\nfunc f() { _ = gin.New; _ = exec.Command }\n";
    let java_src = "import java.sql.Connection;\npublic class Repo {}\n";
    let kt_src = "import org.springframework.web.bind.annotation.GetMapping\nclass Ctrl\n";
    let py_src = "from django.db import connection\ndef q(): return connection\n";
    let rs_use_src = "use tokio::runtime::Runtime;\nuse std::fs;\npub fn r() { let _ = (Runtime::new, fs::read); }\n";
    let rs_inline_src = "pub fn run_ls() { let _ = std::process::Command::new(\"ls\"); }\n";

    let rs_std_only = "use std::fs;\nuse core::fmt;\nuse alloc::vec::Vec;\npub fn r() { let _ = (fs::read, fmt::format, Vec::<u8>::new); }\n";
    let f_rs_std = extract_facts("crates/core/src/std_only.rs", BracesLang::Rust, rs_std_only, &cfg, None);
    let std_rep = analyze_architecture_dag_with_extra_edges(&[f_rs_std], &cfg, &[])?;
    assert_eq!(
        std_rep.edges_count, 0,
        "Rust std/core/alloc must NOT pollute internal package DAG edges: {std_rep:#?}"
    );

    let facts = vec![
        extract_facts("pkg/api.go", BracesLang::Go, go_src, &cfg, None),
        extract_facts("src/Repo.java", BracesLang::Java, java_src, &cfg, None),
        extract_facts("src/Ctrl.kt", BracesLang::Kotlin, kt_src, &cfg, None),
        extract_facts("svc/repo.py", BracesLang::Python, py_src, &cfg, None),
        extract_facts("crates/core/src/io.rs", BracesLang::Rust, rs_use_src, &cfg, None),
        extract_facts(
            "crates/core/src/proc.rs",
            BracesLang::Rust,
            rs_inline_src,
            &cfg,
            None,
        ),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    for expected_file in [
        "pkg/api.go",
        "src/Repo.java",
        "src/Ctrl.kt",
        "svc/repo.py",
        "crates/core/src/io.rs",
        "crates/core/src/proc.rs",
    ] {
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "dag-forbidden-import" && f.file_path == expected_file),
            "expected dag-forbidden-import for {expected_file}, got: {:#?}",
            rep.findings
        );
    }
    assert!(
        rep.findings
            .iter()
            .filter(|f| f.rule_id == "dag-forbidden-import" && f.file_path == "pkg/api.go")
            .count()
            >= 2,
        "Go must hit both github.com/gin-gonic/* and os/exec: {:#?}",
        rep.findings
    );
    Ok(())
}

#[test]
fn p0_3_rust_extern_crate_alias_and_ts_import_equals_and_template_dynamic_import_blocked()
-> TestResult {
    let tmp = TempDir::new("dag-bypass")?;
    tmp.write(
        "crates/l0_domain/Cargo.toml",
        "[package]\nname = \"l0-domain\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/l2_app/Cargo.toml",
        "[package]\nname = \"l2-app\"\nversion = \"0.1.0\"\n",
    )?;
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["l0-domain".to_owned(), "domain".to_owned()],
            },
            LayerSpec {
                name: "L2".to_owned(),
                rank: 2,
                packages: vec!["l2-app".to_owned(), "infra".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec!["l2_app::*".to_owned(), "l2-app*".to_owned(), "infra/*".to_owned()],
            reason: "L0 must not import L2".to_owned(),
        }],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rs_bypass = "extern crate l2_app as stealth;\nuse stealth::secret;\npub fn sneak() { stealth::run(); let _ = secret; }\n";
    let f_rs = extract_facts(
        "crates/l0_domain/src/lib.rs",
        BracesLang::Rust,
        rs_bypass,
        &cfg,
        Some(&reg),
    );
    let rs_rep = analyze_architecture_dag_with_extra_edges(&[f_rs], &cfg, &[])?;
    assert!(
        rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "Rust `extern crate l2_app as stealth` must trigger layer violation: {:#?}",
        rs_rep.findings
    );
    assert!(
        rs_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-forbidden-import"),
        "Rust `extern crate l2_app as stealth` must trigger deny_imports: {:#?}",
        rs_rep.findings
    );

    let ts_req = "import s = require(\"../../infra/src/secret\");\nexport const x = s;\n";
    let ts_tpl = "export async function load() { return import(`../../infra/src/secret`); }\n";
    let f_ts_req = extract_facts(
        "packages/domain/src/req.ts",
        BracesLang::TypeScript,
        ts_req,
        &cfg,
        None,
    );
    let f_ts_tpl = extract_facts(
        "packages/domain/src/tpl.ts",
        BracesLang::TypeScript,
        ts_tpl,
        &cfg,
        None,
    );
    for (label, fact) in [("import-equals", f_ts_req), ("template-dynamic", f_ts_tpl)] {
        let rep = analyze_architecture_dag_with_extra_edges(&[fact], &cfg, &[])?;
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "dag-layer-direction-violation"),
            "TS {label} must trigger dag-layer-direction-violation: {:#?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "dag-forbidden-import"),
            "TS {label} must trigger dag-forbidden-import: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-3: Cross-Language Contract Precision, SQL PK/CHECK & TS Inheritance
// ============================================================================

#[test]
fn p1_3_integer_sign_to_wider_unsigned_triggers_precision_loss_but_unsigned_to_wider_signed_passes()
{
    let dag = DagConfig::default();

    let rs_signed = "pub struct Signed { pub count: i32 }\npub struct Unsigned { pub count: u32 }\n";
    let rs_wide = "pub struct WideUnsigned { pub count: u64 }\npub struct WideSigned { pub count: i64 }\n";
    let f_a = extract_facts("src/a.rs", BracesLang::Rust, rs_signed, &dag, None);
    let f_b = extract_facts("src/b.rs", BracesLang::Rust, rs_wide, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "LossySignToUnsigned".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/a.rs".to_owned(),
                        symbol: "Signed".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/b.rs".to_owned(),
                        symbol: "WideUnsigned".to_owned(),
                    },
                ],
            },
            ContractBindingSpec {
                name: "LosslessUnsignedToWiderSigned".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/a.rs".to_owned(),
                        symbol: "Unsigned".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/b.rs".to_owned(),
                        symbol: "WideSigned".to_owned(),
                    },
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[f_a, f_b], &cfg);
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "contract-precision-loss" && f.message.contains("LossySignToUnsigned")
        }),
        "i32 -> u64 must trigger contract-precision-loss: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.message.contains("LosslessUnsignedToWiderSigned")),
        "u32 -> i64 must be allowed losslessly: {:#?}",
        rep.findings
    );
}

#[test]
fn p1_3_sql_table_primary_key_and_scoped_check_refinements() {
    let dag = DagConfig::default();
    let sql_src = r"CREATE TABLE ledger (
    order_id BIGINT,
    fee_amount NUMERIC(18, 2) NOT NULL,
    amount NUMERIC(18, 2) NOT NULL,
    PRIMARY KEY (order_id),
    CHECK (fee_amount > 0)
);

CREATE TABLE ledger_both (
    order_id BIGINT,
    fee_amount NUMERIC(18, 2) NOT NULL,
    amount NUMERIC(18, 2) NOT NULL,
    PRIMARY KEY (order_id),
    CHECK (fee_amount > 0 AND amount >= 0)
);
";
    let sql_facts = extract_facts("db/ledger.sql", BracesLang::Sql, sql_src, &dag, None);
    let get_fields = |tbl: &str| {
        sql_facts.declarations.iter().find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == tbl => Some(fields),
            _ => None,
        })
    };
    let ledger = get_fields("ledger");
    assert!(ledger.is_some());
    if let Some(fields) = ledger {
        assert!(
            fields
                .iter()
                .any(|f| f.canonical_name == "order_id" && !matches!(f.ty, AlgebraicType::Option(_))),
            "SQL table-level PRIMARY KEY (order_id) must be non-null: {fields:#?}"
        );
        assert!(
            fields
                .iter()
                .any(|f| f.canonical_name == "fee_amount" && f.refinement == Some(RefinementKind::Positive)),
            "CHECK (fee_amount > 0) must assign Positive to fee_amount: {fields:#?}"
        );
        assert!(
            fields
                .iter()
                .any(|f| f.canonical_name == "amount" && f.refinement.is_none()),
            "CHECK (fee_amount > 0) must NOT pollute `amount` column: {fields:#?}"
        );
    }

    let both = get_fields("ledger_both");
    assert!(both.is_some());
    if let Some(fields) = both {
        assert!(
            fields
                .iter()
                .any(|f| f.canonical_name == "fee_amount" && f.refinement == Some(RefinementKind::Positive))
        );
        assert!(
            fields
                .iter()
                .any(|f| f.canonical_name == "amount" && f.refinement == Some(RefinementKind::NonNegative)),
            "CHECK (fee_amount > 0 AND amount >= 0) must assign NonNegative to amount: {fields:#?}"
        );
    }
}

#[test]
fn p1_3_ts_interface_extends_and_intersection_expand_fields_in_contract_verification() {
    let dag = DagConfig::default();
    let rs_src = "pub struct Order {\n    pub order_id: i64,\n    pub extra: String,\n}\n";
    let ts_src = r"export interface BaseOrder {
    orderId: bigint;
}

export interface ExtendedOrder extends BaseOrder {
    extra: string;
}

export type IntersectedOrder = BaseOrder & {
    extra: string;
};
";
    let rust_facts = extract_facts("src/order.rs", BracesLang::Rust, rs_src, &dag, None);
    let ts_facts = extract_facts("src/order.ts", BracesLang::TypeScript, ts_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderViaExtends".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/order.rs".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::TypeScript,
                        path: "src/order.ts".to_owned(),
                        symbol: "ExtendedOrder".to_owned(),
                    },
                ],
            },
            ContractBindingSpec {
                name: "OrderViaIntersection".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/order.rs".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::TypeScript,
                        path: "src/order.ts".to_owned(),
                        symbol: "IntersectedOrder".to_owned(),
                    },
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[rust_facts, ts_facts], &cfg);
    assert!(
        rep.findings.is_empty(),
        "TS interface extends and type intersection must expand inherited fields cleanly: {:#?}",
        rep.findings
    );
}
