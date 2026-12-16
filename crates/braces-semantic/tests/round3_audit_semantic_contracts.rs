use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, LayerSpec,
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
            "braces-r3-sem-{prefix}-{}-{seq}",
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
// P0-1 & P1-7a: Local Function-Scoped Symbols Isolated from Module-Level Dead Code
// ============================================================================

#[test]
fn p0_1_js_ts_and_python_local_nested_functions_are_not_extracted_while_top_level_remains_checked()
-> TestResult {
    let ts_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/main.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_main = r"export function main(nums: number[]): number[] {
    const doubleLocal = (x: number) => x * 2;
    const addOneLocal = function (x: number) { return x + 1; };
    return nums.map(doubleLocal).map(addOneLocal);
}
const deadTopArrow = () => 42;
export const deadTopExport = () => 99;
";
    let f_ts = extract_facts("src/main.ts", BracesLang::TypeScript, ts_main, &ts_cfg, None);
    assert!(
        !f_ts
            .symbols
            .iter()
            .any(|s| s.name == "doubleLocal" || s.name == "addOneLocal"),
        "TS function-local arrow/expr must NOT be extracted as module symbols: {:?}",
        f_ts.symbols
    );
    assert!(f_ts.symbols.iter().any(|s| s.name == "deadTopArrow"));
    assert!(f_ts.symbols.iter().any(|s| s.name == "deadTopExport"));
    let ts_rep = analyze_architecture_dag_with_extra_edges(&[f_ts], &ts_cfg, &[])?;
    assert!(
        !ts_rep
            .findings
            .iter()
            .any(|f| f.message.contains("doubleLocal") || f.message.contains("addOneLocal")),
        "local TS closures must never trigger dead code: {:#?}",
        ts_rep.findings
    );
    assert!(
        ts_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("deadTopArrow")),
        "top-level private deadTopArrow must still be caught: {:#?}",
        ts_rep.findings
    );

    let py_cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["svc/main.py".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let py_main = r"def main(n: int) -> int:
    def inner(v: int) -> int:
        return v + 1
    return inner(n)

def _dead_private_top() -> int:
    return 0
";
    let f_py = extract_facts("svc/main.py", BracesLang::Python, py_main, &py_cfg, None);
    assert!(
        !f_py.symbols.iter().any(|s| s.name == "inner"),
        "Python nested `def inner` must NOT be extracted as module symbol: {:?}",
        f_py.symbols
    );
    let py_rep = analyze_architecture_dag_with_extra_edges(&[f_py], &py_cfg, &[])?;
    assert!(
        !py_rep.findings.iter().any(|f| f.message.contains("inner")),
        "Python nested `def inner` must never trigger dead code: {:#?}",
        py_rep.findings
    );
    assert!(
        py_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("_dead_private_top")),
        "Python top-level private dead fn must still be caught: {:#?}",
        py_rep.findings
    );
    Ok(())
}

// ============================================================================
// P0-2: Kotlin Caller Attribution, Member Calls & Dead Private Precision
// ============================================================================

#[test]
fn p0_2_kotlin_member_and_bare_calls_stay_live_while_dead_private_in_main_is_caught()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/Main.kt".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let svc_src = r"object Registry {
    fun lookup(): Int = 1
}

class BillingService {
    fun usedMethod(): Int {
        return helperMethod() + Registry.lookup()
    }

    private fun helperMethod(): Int = 7

    fun orphanMethod(): Int = 99
}
";
    let main_src = r"fun main() {
    val svc = BillingService()
    svc.usedMethod()
}

private fun deadPrivateInMain(): Int = 0
";
    let f_svc = extract_facts("src/BillingService.kt", BracesLang::Kotlin, svc_src, &cfg, None);
    let f_main = extract_facts("src/Main.kt", BracesLang::Kotlin, main_src, &cfg, None);
    let rep = analyze_architecture_dag_with_extra_edges(&[f_svc, f_main], &cfg, &[])?;

    for live in ["usedMethod", "helperMethod", "lookup"] {
        assert!(
            !rep.findings.iter().any(|f| f.message.contains(live)),
            "Kotlin live callee `{live}` must not be reported dead: {:#?}",
            rep.findings
        );
    }
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-private-symbol" && f.message.contains("deadPrivateInMain")
        }),
        "Kotlin uncalled private fun in entrypoint must trigger dead-private-symbol: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("orphanMethod")
        }),
        "Kotlin uncalled public method must trigger dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P0-3: Wildcard Re-Export Liveness Propagation (Rust, TS, Python, Chained Barrel)
// ============================================================================

#[test]
fn p0_3_rust_wildcard_reexport_propagates_liveness_without_masking_dead_privates_or_unexported()
-> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        library_roots: vec!["crates/sdk/src/lib.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let lib_src = "pub mod api;\nmod internal;\npub use api::*;\n";
    let api_mod_src = "pub mod billing;\npub use crate::api::billing::*;\n";
    let billing_src = "pub fn exported_charge() -> i64 { 10 }\nfn dead_billing_helper() -> i64 { 0 }\n";
    let internal_src = "pub fn unexported_orphan() -> i64 { 5 }\n";

    let facts = vec![
        extract_facts("crates/sdk/src/lib.rs", BracesLang::Rust, lib_src, &cfg, None),
        extract_facts("crates/sdk/src/api/mod.rs", BracesLang::Rust, api_mod_src, &cfg, None),
        extract_facts(
            "crates/sdk/src/api/billing.rs",
            BracesLang::Rust,
            billing_src,
            &cfg,
            None,
        ),
        extract_facts(
            "crates/sdk/src/internal.rs",
            BracesLang::Rust,
            internal_src,
            &cfg,
            None,
        ),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        !rep.findings.iter().any(|f| f.message.contains("exported_charge")),
        "chained Rust `pub use api::*` -> `pub use crate::api::billing::*` must keep exported_charge live: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-private-symbol" && f.message.contains("dead_billing_helper")
        }),
        "wildcard re-export must NOT mask unreferenced private helper: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("unexported_orphan")
        }),
        "wildcard re-export must NOT mask unexported internal public symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

#[test]
fn p0_3_ts_and_python_wildcard_reexports_propagate_liveness_cleanly() -> TestResult {
    let ts_cfg = DagConfig {
        enabled: Some(true),
        library_roots: vec!["lib/index.ts".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let ts_index = "export * from \"./api/billing\";\n";
    let ts_billing = "export function chargeCard(): number { return 1; }\nfunction deadLocal(): number { return 0; }\n";
    let ts_internal = "export function secretOrphan(): number { return 2; }\n";
    let ts_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("lib/index.ts", BracesLang::TypeScript, ts_index, &ts_cfg, None),
            extract_facts(
                "lib/api/billing.ts",
                BracesLang::TypeScript,
                ts_billing,
                &ts_cfg,
                None,
            ),
            extract_facts(
                "lib/internal.ts",
                BracesLang::TypeScript,
                ts_internal,
                &ts_cfg,
                None,
            ),
        ],
        &ts_cfg,
        &[],
    )?;
    assert!(!ts_rep.findings.iter().any(|f| f.message.contains("chargeCard")));
    assert!(ts_rep.findings.iter().any(|f| {
        f.rule_id == "dead-private-symbol" && f.message.contains("deadLocal")
    }));
    assert!(ts_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol" && f.message.contains("secretOrphan")
    }));

    let py_cfg = DagConfig {
        enabled: Some(true),
        library_roots: vec!["pkg/__init__.py".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let py_init = "from .api import *\n";
    let py_api = "def exported_py() -> int:\n    return 1\n\ndef _dead_priv_py() -> int:\n    return 0\n";
    let py_internal = "def orphan_internal_py() -> int:\n    return 2\n";
    let py_init_facts = extract_facts("pkg/__init__.py", BracesLang::Python, py_init, &py_cfg, None);
    let py_api_facts = extract_facts("pkg/api.py", BracesLang::Python, py_api, &py_cfg, None);
    let py_orphan_facts =
        extract_facts("pkg/internal.py", BracesLang::Python, py_internal, &py_cfg, None);
    let py_rep = analyze_architecture_dag_with_extra_edges(
        &[py_init_facts, py_api_facts, py_orphan_facts],
        &py_cfg,
        &[],
    )?;
    assert!(
        !py_rep.findings.iter().any(|f| f.message.contains("`exported_py`")),
        "Python `from .api import *` in __init__.py must keep exported_py live: {:#?}",
        py_rep.findings
    );
    assert!(py_rep.findings.iter().any(|f| {
        f.rule_id == "dead-private-symbol" && f.message.contains("`_dead_priv_py`")
    }));
    assert!(py_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`orphan_internal_py`")
    }));
    Ok(())
}

// ============================================================================
// P0-4: PostgreSQL INT8/INT4/INT2 & *SERIAL* Normalization + Implicit NOT NULL
// ============================================================================

#[test]
fn p0_4_postgres_int_aliases_and_serial_types_align_width_and_not_null_with_rust() {
    let dag = DagConfig::default();
    let sql_src = r"CREATE TABLE pg_types (
    a INT8 NOT NULL,
    b BIGINT NOT NULL,
    c BIGSERIAL,
    d SERIAL8,
    e INT4 NOT NULL,
    f SERIAL,
    g SERIAL4,
    h INT2 NOT NULL,
    i SMALLSERIAL,
    j SERIAL2
);
";
    let rs_src = r"pub struct PgTypes {
    pub a: i64,
    pub b: i64,
    pub c: i64,
    pub d: i64,
    pub e: i32,
    pub f: i32,
    pub g: i32,
    pub h: i16,
    pub i: i16,
    pub j: i16,
}
";
    let sql_facts = extract_facts("db/pg_types.sql", BracesLang::Sql, sql_src, &dag, None);
    let rs_facts = extract_facts("src/pg_types.rs", BracesLang::Rust, rs_src, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "PgTypes".to_owned(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Sql,
                    path: "db/pg_types.sql".to_owned(),
                    symbol: "pg_types".to_owned(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/pg_types.rs".to_owned(),
                    symbol: "PgTypes".to_owned(),
                },
            ],
        }],
    };
    let rep = verify_contract_bindings(&[sql_facts.clone(), rs_facts], &cfg);
    assert!(
        rep.findings.is_empty(),
        "PostgreSQL INT8/INT4/INT2 and *SERIAL* must align losslessly and NOT NULL with Rust i64/i32/i16: {:#?}",
        rep.findings
    );

    let fields = sql_facts.declarations.iter().find_map(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == "pg_types" => Some(fields),
        _ => None,
    });
    assert!(fields.is_some());
    if let Some(cols) = fields {
        for serial_col in ["c", "d", "f", "g", "i", "j"] {
            assert!(
                cols.iter()
                    .any(|f| f.canonical_name == serial_col && !matches!(f.ty, AlgebraicType::Option(_))),
                "SERIAL column `{serial_col}` must be implicitly NOT NULL: {cols:#?}"
            );
        }
    }
}

// ============================================================================
// P0-5: Single-Crate Layered Rust DAG Private Seam Violation
// ============================================================================

#[test]
fn p0_5_single_crate_layered_rust_dag_detects_private_seam_via_crate_inline_and_super()
-> TestResult {
    let tmp = TempDir::new("single-crate-seam")?;
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"monolith\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned()],
            },
            LayerSpec {
                name: "app".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let domain_priv = "pub struct SecretRepo;\n";
    let app_use = "use crate::domain::internal::SecretRepo;\npub fn a() -> SecretRepo { SecretRepo }\n";
    let app_inline = "pub fn b() { let _ = crate::domain::internal::SecretRepo; }\n";
    let app_super = "use super::domain::internal::SecretRepo;\npub fn c() -> SecretRepo { SecretRepo }\n";
    tmp.write("src/domain/internal.rs", domain_priv)?;
    tmp.write("src/app/use_bypass.rs", app_use)?;
    tmp.write("src/app/inline_bypass.rs", app_inline)?;
    tmp.write("src/app/mod.rs", app_super)?;

    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let f_dom = extract_facts(
        "src/domain/internal.rs",
        BracesLang::Rust,
        domain_priv,
        &dag_cfg,
        Some(&reg),
    );
    for (rel, src, label) in [
        ("src/app/use_bypass.rs", app_use, "use crate::"),
        ("src/app/inline_bypass.rs", app_inline, "inline crate::"),
        ("src/app/mod.rs", app_super, "super::"),
    ] {
        let f_app = extract_facts(rel, BracesLang::Rust, src, &dag_cfg, Some(&reg));
        let rep = analyze_architecture_dag_with_extra_edges(
            &[f_dom.clone(), f_app],
            &dag_cfg,
            reg.manifest_edges(),
        )?;
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-private-seam-violation" && f.file_path == rel
            }),
            "single-crate {label} bypassing public seam must trigger dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-6: Go Unexported Fields Skipped & TS Cross-File `extends` / Intersection
// ============================================================================

#[test]
fn p1_6_go_unexported_fields_skipped_and_ts_cross_file_inheritance_expands_cleanly() {
    let dag = DagConfig::default();

    let rs_src = r"pub struct Order {
    pub id: i64,
    pub tenant: String,
    pub total: i64,
}
";
    let go_src = r#"package orders
import "sync"
type Order struct {
    mu     sync.Mutex
    cache  map[string]int
    Id     int64
    Tenant string
    Total  int64
}
"#;
    let ts_base = r"export interface RootEntity {
    id: bigint;
}
export interface BaseEntity extends RootEntity {
    tenant: string;
}
";
    let ts_order = r"import { BaseEntity } from './base';
export interface Order extends BaseEntity {
    total: bigint;
}
export type OrderAlias = BaseEntity & {
    total: bigint;
};
";

    let rust_facts = extract_facts("src/order.rs", BracesLang::Rust, rs_src, &dag, None);
    let go_facts = extract_facts("pkg/order.go", BracesLang::Go, go_src, &dag, None);
    let ts_base_facts = extract_facts("web/base.ts", BracesLang::TypeScript, ts_base, &dag, None);
    let ts_order_facts = extract_facts("web/order.ts", BracesLang::TypeScript, ts_order, &dag, None);

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderExtends".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/order.rs".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Go,
                        path: "pkg/order.go".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::TypeScript,
                        path: "web/order.ts".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                ],
            },
            ContractBindingSpec {
                name: "OrderIntersection".to_owned(),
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
                        path: "web/order.ts".to_owned(),
                        symbol: "OrderAlias".to_owned(),
                    },
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[rust_facts, go_facts, ts_base_facts, ts_order_facts], &cfg);
    assert!(
        rep.findings.is_empty(),
        "Go unexported fields must be ignored and TS cross-file extends/intersection must expand cleanly with zero marker leaks: {:#?}",
        rep.findings
    );
}

// ============================================================================
// P1-7b: Java & Kotlin Qualified `@Deprecated`
// ============================================================================

#[test]
fn p1_7b_java_and_kotlin_qualified_deprecated_annotations_trigger_governance() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        entrypoints: vec!["src/Main.java".to_owned(), "src/Main.kt".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let java_src = r"public class LegacyJava {
    @java.lang.Deprecated
    public static int oldJavaApi() { return 1; }

    @java.lang.Deprecated
    public static int deadJavaApi() { return 2; }
}
";
    let java_main = "public class Main {\n    public static void main(String[] args) { LegacyJava.oldJavaApi(); }\n}\n";
    let java_lib_facts = extract_facts("src/LegacyJava.java", BracesLang::Java, java_src, &cfg, None);
    let java_main_facts = extract_facts("src/Main.java", BracesLang::Java, java_main, &cfg, None);
    let j_rep =
        analyze_architecture_dag_with_extra_edges(&[java_lib_facts, java_main_facts], &cfg, &[])?;
    assert!(
        j_rep.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage" && f.message.contains("oldJavaApi")
        }),
        "@java.lang.Deprecated called from main must trigger legacy-deprecated-api-usage: {:#?}",
        j_rep.findings
    );
    assert!(
        j_rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("deadJavaApi")
        }),
        "unused @java.lang.Deprecated must trigger dead-deprecated-legacy-api: {:#?}",
        j_rep.findings
    );

    let kt_src = r#"@kotlin.Deprecated("old")
fun oldKtApi(): Int = 1

@kotlin.Deprecated("old")
fun deadKtApi(): Int = 2
"#;
    let kt_main = "fun main() {\n    oldKtApi()\n}\n";
    let kt_lib_facts = extract_facts("src/LegacyKt.kt", BracesLang::Kotlin, kt_src, &cfg, None);
    let kt_main_facts = extract_facts("src/Main.kt", BracesLang::Kotlin, kt_main, &cfg, None);
    let k_rep =
        analyze_architecture_dag_with_extra_edges(&[kt_lib_facts, kt_main_facts], &cfg, &[])?;
    assert!(
        k_rep.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage" && f.message.contains("oldKtApi")
        }),
        "@kotlin.Deprecated called from main must trigger legacy-deprecated-api-usage: {:#?}",
        k_rep.findings
    );
    assert!(
        k_rep.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("deadKtApi")
        }),
        "unused @kotlin.Deprecated must trigger dead-deprecated-legacy-api: {:#?}",
        k_rep.findings
    );
    Ok(())
}
