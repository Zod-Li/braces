use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, LayerSpec, RefinementKind,
};
use braces_semantic::{
    ImportExtractTarget, WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, extract_imports_and_reexports_with_registry,
    verify_contract_bindings,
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
            "braces-l1l2-audit-sem-{prefix}-{}-{seq}",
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

fn record_field_names(facts: &FileSemanticFacts, record_name: &str) -> Vec<String> {
    facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == record_name => {
                Some(fields.iter().map(|f| f.canonical_name.clone()).collect())
            }
            _ => None,
        })
        .unwrap_or_default()
}

fn field_refinement(
    facts: &FileSemanticFacts,
    record_name: &str,
    field_canonical: &str,
) -> Option<RefinementKind> {
    facts.declarations.iter().find_map(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == record_name => fields
            .iter()
            .find(|f| f.canonical_name == field_canonical)
            .and_then(|f| f.refinement.clone()),
        _ => None,
    })
}

const RUST_NEWTYPE_ORDER_SRC: &str = r#"pub struct BadFromPrice(i64);
impl From<i64> for BadFromPrice {
    fn from(v: i64) -> Self { Self(v) }
}

pub struct BadNewPrice(i64);
impl BadNewPrice {
    pub fn new(v: i64) -> Self { Self(v) }
}

pub struct GoodPrice(i64);
impl GoodPrice {
    pub fn try_new(v: i64) -> Result<Self, &'static str> {
        if v < 0 { return Err("neg"); }
        Ok(Self(v))
    }
}

pub struct RustOrderBad {
    pub price_from: BadFromPrice,
    pub price_new: BadNewPrice,
}

pub struct RustOrderGood {
    pub price: GoodPrice,
}
"#;

// ============================================================================
// 1. Unvalidated Constructors Must Not Be Granted BrandedNewtype in PreservedRefinements
// ============================================================================

#[test]
fn preserved_refinements_denies_branded_newtype_for_rust_and_go_unvalidated_constructors() {
    let dag = DagConfig::default();

    let rs_facts = extract_facts(
        "src/order.rs",
        BracesLang::Rust,
        RUST_NEWTYPE_ORDER_SRC,
        &dag,
        None,
    );
    assert_eq!(field_refinement(&rs_facts, "RustOrderBad", "price_from"), None);
    assert_eq!(field_refinement(&rs_facts, "RustOrderBad", "price_new"), None);
    assert_eq!(
        field_refinement(&rs_facts, "RustOrderGood", "price"),
        Some(RefinementKind::BrandedNewtype)
    );

    let go_src = r"package orders

type BadPrice struct { v int64 }
func NewBadPrice(v int64) BadPrice { return BadPrice{v: v} }

type GoodPrice struct { v int64 }
func NewGoodPrice(v int64) (GoodPrice, error) { return GoodPrice{v: v}, nil }

type GoOrder struct {
    Bad  BadPrice
    Good GoodPrice
}
";
    let go_facts = extract_facts("pkg/order.go", BracesLang::Go, go_src, &dag, None);
    assert_eq!(field_refinement(&go_facts, "GoOrder", "bad"), None);
    assert_eq!(
        field_refinement(&go_facts, "GoOrder", "good"),
        Some(RefinementKind::BrandedNewtype)
    );
}

#[test]
fn contract_binding_preserved_refinements_flags_unvalidated_rust_against_validated_go_anchor() {
    let dag = DagConfig::default();
    let rs_facts = extract_facts(
        "src/order.rs",
        BracesLang::Rust,
        RUST_NEWTYPE_ORDER_SRC,
        &dag,
        None,
    );
    let go_anchor_src = r"package orders

type GoodPrice struct { v int64 }
func NewGoodPrice(v int64) (GoodPrice, error) { return GoodPrice{v: v}, nil }

type GoOrderBad struct {
    PriceFrom GoodPrice
    PriceNew  GoodPrice
}

type GoOrderGood struct {
    Price GoodPrice
}
";
    let go_anchor_facts = extract_facts(
        "pkg/anchor_order.go",
        BracesLang::Go,
        go_anchor_src,
        &dag,
        None,
    );
    let contracts_cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderBad".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: std::collections::BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Go,
                        path: "pkg/anchor_order.go".to_owned(),
                        symbol: "GoOrderBad".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/order.rs".to_owned(),
                        symbol: "RustOrderBad".to_owned(),
                    },
                ],
            },
            ContractBindingSpec {
                name: "OrderGood".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: std::collections::BTreeMap::new(),
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Go,
                        path: "pkg/anchor_order.go".to_owned(),
                        symbol: "GoOrderGood".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "src/order.rs".to_owned(),
                        symbol: "RustOrderGood".to_owned(),
                    },
                ],
            },
        ],
    };
    let report = verify_contract_bindings(&[go_anchor_facts, rs_facts], &contracts_cfg);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-erased" && f.message.contains("OrderBad")),
        "unvalidated Rust newtype must fail PreservedRefinements against validated Go anchor: {:#?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.message.contains("OrderGood")),
        "validated Rust try_new newtype must pass PreservedRefinements: {:#?}",
        report.findings
    );
}

#[test]
fn preserved_refinements_java_record_compact_constructor_newtype() {
    let dag = DagConfig::default();

    let java_top_src = r"public record BadPrice(long cents) {}
public record GoodPrice(long cents) {
    public GoodPrice {
        if (cents < 0) throw new IllegalArgumentException();
    }
}
public record JavaOrder(BadPrice bad, GoodPrice good) {}
";
    let java_facts = extract_facts("src/Orders.java", BracesLang::Java, java_top_src, &dag, None);
    assert_eq!(
        field_refinement(&java_facts, "JavaOrder", "bad"),
        None,
        "Java record without compact validation must NOT grant BrandedNewtype: {:?}",
        java_facts.declarations
    );
    assert_eq!(
        field_refinement(&java_facts, "JavaOrder", "good"),
        Some(RefinementKind::BrandedNewtype),
        "Java record with validating compact constructor must grant BrandedNewtype: {:?}",
        java_facts.declarations
    );
}

#[test]
fn preserved_refinements_kotlin_value_class_var_field_newtypes() {
    let dag = DagConfig::default();
    let kt_src = r"@JvmInline
value class RawPrice(val cents: Long)

@JvmInline
value class MutableVarPrice(var cents: Long) {
    init {
        require(cents >= 0)
    }
}

@JvmInline
value class ValidPrice(val cents: Long) {
    init {
        require(cents >= 0)
    }
}

data class KotlinOrder(val raw: RawPrice, val mutableVar: MutableVarPrice, val valid: ValidPrice)
";
    let kt_facts = extract_facts("src/Orders.kt", BracesLang::Kotlin, kt_src, &dag, None);
    assert_eq!(field_refinement(&kt_facts, "KotlinOrder", "raw"), None);
    assert_eq!(field_refinement(&kt_facts, "KotlinOrder", "mutable_var"), None);
    assert_eq!(
        field_refinement(&kt_facts, "KotlinOrder", "valid"),
        Some(RefinementKind::BrandedNewtype)
    );
}

// ============================================================================
// 7. Single-Package Repo Architecture DAG & Manifest Dependency Precision
// ============================================================================

fn single_pkg_layers_cfg() -> DagConfig {
    DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned()],
            },
            LayerSpec {
                name: "infra".to_owned(),
                rank: 1,
                packages: vec!["infra".to_owned()],
            },
        ],
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned()],
        entrypoints: Vec::new(),
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        ..DagConfig::default()
    }
}

#[test]
fn single_package_cargo_repo_enforces_submodule_dag_layers_with_crate_and_super_imports()
-> TestResult {
    let tmp = TempDir::new("single-pkg-dag")?;
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"monolith\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let domain_crate_src = "use crate::infra::store::save;\n\npub fn create_order() { save(); }\n";
    let domain_super_mod_src = "use super::infra::store::save;\n\npub fn mod_order() { save(); }\n";
    let infra_src = "pub fn save() {}\n";
    tmp.write("src/domain/order.rs", domain_crate_src)?;
    tmp.write("src/domain/mod.rs", domain_super_mod_src)?;
    tmp.write("src/infra/store.rs", infra_src)?;

    let dag_cfg = single_pkg_layers_cfg();
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let f_domain_crate = extract_facts(
        "src/domain/order.rs",
        BracesLang::Rust,
        domain_crate_src,
        &dag_cfg,
        Some(&reg),
    );
    let f_domain_super_mod = extract_facts(
        "src/domain/mod.rs",
        BracesLang::Rust,
        domain_super_mod_src,
        &dag_cfg,
        Some(&reg),
    );
    let f_infra = extract_facts(
        "src/infra/store.rs",
        BracesLang::Rust,
        infra_src,
        &dag_cfg,
        Some(&reg),
    );

    let report_crate = analyze_architecture_dag_with_extra_edges(
        &[f_domain_crate, f_infra.clone()],
        &dag_cfg,
        reg.manifest_edges(),
    )?;
    assert!(
        report_crate.findings.iter().any(|f| {
            f.rule_id == "dag-layer-direction-violation" && f.file_path == "src/domain/order.rs"
        }),
        "crate:: import must detect domain -> infra layer violation: {:#?}",
        report_crate.findings
    );

    let report_super_mod = analyze_architecture_dag_with_extra_edges(
        &[f_domain_super_mod, f_infra],
        &dag_cfg,
        reg.manifest_edges(),
    )?;
    assert!(
        report_super_mod.findings.iter().any(|f| {
            f.rule_id == "dag-layer-direction-violation" && f.file_path == "src/domain/mod.rs"
        }),
        "super:: import from domain/mod.rs must detect domain -> infra layer violation: {:#?}",
        report_super_mod.findings
    );

    let clean_domain = extract_facts(
        "src/domain/order.rs",
        BracesLang::Rust,
        "pub fn create_order() {}\n",
        &dag_cfg,
        Some(&reg),
    );
    let clean_infra = extract_facts(
        "src/infra/store.rs",
        BracesLang::Rust,
        "use crate::domain::order::create_order;\n\npub fn save() { let _ = create_order; }\n",
        &dag_cfg,
        Some(&reg),
    );
    let clean_report = analyze_architecture_dag_with_extra_edges(
        &[clean_domain, clean_infra],
        &dag_cfg,
        reg.manifest_edges(),
    )?;
    assert!(
        !clean_report
            .findings
            .iter()
            .any(|f| f.rule_id == "dag-layer-direction-violation"),
        "valid infra -> domain direction must have zero layer violations: {:#?}",
        clean_report.findings
    );
    Ok(())
}

#[test]
fn single_package_cargo_repo_enforces_chained_super_super_layer_violation() -> TestResult {
    let tmp = TempDir::new("single-pkg-super-super")?;
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"monolith\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    let domain_nested_src =
        "use super::super::infra::store::save;\n\npub fn audit_order() { save(); }\n";
    let infra_src = "pub fn save() {}\n";
    tmp.write("src/domain/audit.rs", domain_nested_src)?;
    tmp.write("src/infra/store.rs", infra_src)?;

    let dag_cfg = single_pkg_layers_cfg();
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let f_domain_nested = extract_facts(
        "src/domain/audit.rs",
        BracesLang::Rust,
        domain_nested_src,
        &dag_cfg,
        Some(&reg),
    );
    let f_infra = extract_facts(
        "src/infra/store.rs",
        BracesLang::Rust,
        infra_src,
        &dag_cfg,
        Some(&reg),
    );

    let report = analyze_architecture_dag_with_extra_edges(
        &[f_domain_nested, f_infra],
        &dag_cfg,
        reg.manifest_edges(),
    )?;
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dag-layer-direction-violation" && f.file_path == "src/domain/audit.rs"
        }),
        "super::super:: import from domain/audit.rs must detect domain -> infra layer violation: {:#?}",
        report.findings
    );
    Ok(())
}

#[test]
fn manifest_deps_ignore_npm_dev_deps_and_extract_cargo_renamed_and_target_deps() -> TestResult {
    let tmp = TempDir::new("manifest-deps-audit")?;
    tmp.write(
        "packages/ui/package.json",
        "{\"name\":\"@acme/ui\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/test-kit/package.json",
        "{\"name\":\"@acme/test-kit\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/web/package.json",
        r#"{
  "name": "@acme/web",
  "version": "1.0.0",
  "dependencies": { "@acme/ui": "workspace:*" },
  "devDependencies": { "@acme/test-kit": "workspace:*" }
}
"#,
    )?;

    tmp.write(
        "crates/real-core/Cargo.toml",
        "[package]\nname = \"real-core\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/unix-io/Cargo.toml",
        "[package]\nname = \"unix-io\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
alias_dep = { package = "real-core", path = "../real-core" }

[target.'cfg(unix)'.dependencies]
unix-io = { path = "../unix-io" }
"#,
    )?;

    let dag_cfg = DagConfig::default();
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let edges = reg.manifest_edges();

    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "@acme/web" && e.target_package == "@acme/ui"),
        "package.json production dependencies must emit DAG edge: {edges:#?}"
    );
    assert!(
        !edges
            .iter()
            .any(|e| e.source_package == "@acme/web" && e.target_package == "@acme/test-kit"),
        "package.json devDependencies must NOT emit production DAG edge: {edges:#?}"
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "app" && e.target_package == "real-core"),
        "Cargo.toml renamed dependency must emit edge to real-core: {edges:#?}"
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "app" && e.target_package == "unix-io"),
        "Cargo.toml [target.*.dependencies] must emit edge to unix-io: {edges:#?}"
    );
    Ok(())
}

// ============================================================================
// 8. Multi-Language Contract Wire Attributes
// ============================================================================

#[test]
fn contract_wire_attributes_rust_serde_and_go_tags_and_multi_ident() {
    let dag = DagConfig::default();

    let rs_src = r#"use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderWire {
    #[serde(skip)]
    pub internal_cache: i64,
    #[serde(rename = "unit_price")]
    pub raw_price: i64,
    pub order_qty: i64,
}
"#;
    let rs_facts = extract_facts("src/wire.rs", BracesLang::Rust, rs_src, &dag, None);
    let rs_fields = record_field_names(&rs_facts, "OrderWire");
    assert!(!rs_fields.iter().any(|f| f == "internal_cache"));
    assert!(rs_fields.iter().any(|f| f == "unit_price"));
    assert!(rs_fields.iter().any(|f| f == "order_qty"));

    let go_src = r#"package wire

type GoWire struct {
    Alpha, Beta int64
    Secret      string `json:"-"`
    RawCost     int64  `json:"unit_price,omitempty"`
}
"#;
    let go_facts = extract_facts("pkg/wire.go", BracesLang::Go, go_src, &dag, None);
    let go_fields = record_field_names(&go_facts, "GoWire");
    assert!(go_fields.iter().any(|f| f == "alpha") && go_fields.iter().any(|f| f == "beta"));
    assert!(!go_fields.iter().any(|f| f == "secret"));
    assert!(go_fields.iter().any(|f| f == "unit_price"));
}

#[test]
fn contract_wire_attributes_java_kotlin_and_python_excludes_and_aliases() {
    let dag = DagConfig::default();

    let java_src = r#"public class JavaWire {
    public static int VERSION = 1;
    private transient String scratch;
    @JsonIgnore
    private String ignored;
    @Transient
    private String ephemeral;
    @JsonProperty("unit_price")
    private long rawPrice;
    private long qty;
}
"#;
    let java_facts = extract_facts("src/JavaWire.java", BracesLang::Java, java_src, &dag, None);
    let java_fields = record_field_names(&java_facts, "JavaWire");
    for excluded in ["version", "scratch", "ignored", "ephemeral"] {
        assert!(!java_fields.iter().any(|f| f == excluded));
    }
    assert!(java_fields.iter().any(|f| f == "unit_price") && java_fields.iter().any(|f| f == "qty"));

    let kt_src = r#"data class KotlinWire(
    @JsonIgnore val hidden: String,
    @Transient val temp: Int,
    @SerialName("unit_price") val rawPrice: Long,
    val qty: Long
)
"#;
    let kt_facts = extract_facts("src/KotlinWire.kt", BracesLang::Kotlin, kt_src, &dag, None);
    let kt_fields = record_field_names(&kt_facts, "KotlinWire");
    assert!(!kt_fields.iter().any(|f| f == "hidden" || f == "temp"));
    assert!(kt_fields.iter().any(|f| f == "unit_price") && kt_fields.iter().any(|f| f == "qty"));

    let py_src = r#"from typing import ClassVar
from pydantic import BaseModel, Field

class PyWire(BaseModel):
    schema_tag: ClassVar[str] = "v1"
    secret: str = Field(exclude=True)
    raw_price: int = Field(alias="unitPrice")
    qty: int
"#;
    let py_facts = extract_facts("src/wire.py", BracesLang::Python, py_src, &dag, None);
    let py_fields = record_field_names(&py_facts, "PyWire");
    assert!(!py_fields.iter().any(|f| f == "schema_tag" || f == "secret"));
    assert!(py_fields.iter().any(|f| f == "unit_price") && py_fields.iter().any(|f| f == "qty"));
}

// ============================================================================
// 9. RTA, Glob Entrypoints, Decorators, Deprecated Markers, Re-exports & Exact Line Numbers
// ============================================================================

#[test]
fn rta_glob_entrypoints_and_exact_deprecated_api_call_line() -> TestResult {
    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: Vec::new(),
        deny_imports: Vec::new(),
        public_seam_names: vec!["api".to_owned()],
        entrypoints: vec!["crates/*/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        library_roots: Vec::new(),
        ..DagConfig::default()
    };

    let lib_src = r#"#[deprecated(note = "use modern_fn")]
pub fn legacy_fn() -> i64 {
    1
}

pub fn live_fn() -> i64 {
    2
}

pub fn dead_fn() -> i64 {
    3
}
"#;
    let main_src = r"use billing::legacy_fn;
use billing::live_fn;

pub fn main() {
    let a = live_fn();
    let b = a + 1;
    let c = b + 2;
    let _ = legacy_fn() + c;
}
";
    let f_lib = extract_facts(
        "crates/billing/src/lib.rs",
        BracesLang::Rust,
        lib_src,
        &dag_cfg,
        None,
    );
    let f_main = extract_facts(
        "crates/app/src/main.rs",
        BracesLang::Rust,
        main_src,
        &dag_cfg,
        None,
    );
    assert!(f_main.symbols.iter().any(|s| s.name == "main" && s.is_entrypoint));
    assert_eq!(f_main.ref_lines.get("legacy_fn").copied(), Some(8));

    let dag_rep = analyze_architecture_dag_with_extra_edges(&[f_lib, f_main], &dag_cfg, &[])?;
    let dep_finding = dag_rep
        .findings
        .iter()
        .find(|f| f.rule_id == "legacy-deprecated-api-usage");
    assert!(
        dep_finding.is_some_and(|f| f.span.start_line == 8),
        "legacy-deprecated-api-usage must report exact call line 8: {:#?}",
        dag_rep.findings
    );
    assert!(
        dag_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("dead_fn"))
    );
    assert!(
        !dag_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("live_fn"))
    );
    Ok(())
}

#[test]
fn rta_python_and_java_decorator_entrypoints_stay_live() -> TestResult {
    let ep_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let py_ep_src = r#"@app.get("/orders")
def list_orders():
    return helper_live()

@router.post("/orders")
def create_order():
    return 1

def helper_live():
    return 2

def orphan_py():
    return 3
"#;
    let py_ep_facts = extract_facts(
        "services/api/routes.py",
        BracesLang::Python,
        py_ep_src,
        &ep_cfg,
        None,
    );
    assert!(
        py_ep_facts
            .symbols
            .iter()
            .any(|s| s.name == "list_orders" && s.is_entrypoint)
    );
    assert!(
        py_ep_facts
            .symbols
            .iter()
            .any(|s| s.name == "create_order" && s.is_entrypoint)
    );
    let py_rep = analyze_architecture_dag_with_extra_edges(&[py_ep_facts], &ep_cfg, &[])?;
    assert!(
        !py_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol"
                && (f.message.contains("list_orders")
                    || f.message.contains("create_order")
                    || f.message.contains("helper_live")))
    );

    let java_ep_src = r#"public class OrderController {
    @GetMapping("/orders")
    public int getOrders() { return 1; }

    @Scheduled(fixedRate = 1000)
    public void sweep() {}
}
"#;
    let java_ep_facts = extract_facts(
        "src/OrderController.java",
        BracesLang::Java,
        java_ep_src,
        &ep_cfg,
        None,
    );
    assert!(
        java_ep_facts
            .symbols
            .iter()
            .any(|s| s.name == "getOrders" && s.is_entrypoint)
    );
    assert!(
        java_ep_facts
            .symbols
            .iter()
            .any(|s| s.name == "sweep" && s.is_entrypoint)
    );
    Ok(())
}

#[test]
fn rta_go_and_ts_deprecated_markers_and_ts_bottom_exports() {
    let ep_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };

    let go_dep_src = r"package legacy

// Deprecated: use NewHelper instead.
func OldHelper() int {
    return 1
}
";
    let go_dep_facts = extract_facts("pkg/legacy.go", BracesLang::Go, go_dep_src, &ep_cfg, None);
    assert!(
        go_dep_facts
            .symbols
            .iter()
            .any(|s| s.name == "OldHelper" && s.deprecated_note.is_some())
    );

    let ts_export_src = r"/** @deprecated use newToken */
export const oldToken = 'v1';

function bottomExported(): number {
    return 7;
}

export { bottomExported };
";
    let ts_export_facts = extract_facts(
        "src/tokens.ts",
        BracesLang::TypeScript,
        ts_export_src,
        &ep_cfg,
        None,
    );
    assert!(
        ts_export_facts
            .symbols
            .iter()
            .any(|s| s.name == "oldToken" && s.deprecated_note.is_some())
    );
    assert!(
        ts_export_facts
            .symbols
            .iter()
            .any(|s| s.name == "bottomExported" && s.is_public)
    );
}

#[test]
fn rta_python_and_ts_reexport_resolution_disambiguates_target_modules() -> TestResult {
    let py_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        library_roots: vec!["pkg/__init__.py".to_owned()],
        ..DagConfig::default()
    };
    let py_init_src = r#"from .sub_a import shared_fn
from .sub_a import hidden_fn

__all__ = ["shared_fn"]
"#;
    let py_sub_a = "def shared_fn():\n    return 1\n\ndef hidden_fn():\n    return 2\n";
    let py_sub_b = "def shared_fn():\n    return 3\n";

    let f_init = extract_facts("pkg/__init__.py", BracesLang::Python, py_init_src, &py_cfg, None);
    let f_sub_a = extract_facts("pkg/sub_a.py", BracesLang::Python, py_sub_a, &py_cfg, None);
    let f_sub_b = extract_facts("pkg/sub_b.py", BracesLang::Python, py_sub_b, &py_cfg, None);
    assert!(
        f_init.reexports.iter().any(|r| r == "shared_fn")
            && !f_init.reexports.iter().any(|r| r == "hidden_fn")
    );
    let py_reexp_rep =
        analyze_architecture_dag_with_extra_edges(&[f_init, f_sub_a, f_sub_b], &py_cfg, &[])?;
    assert!(!py_reexp_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol"
            && f.file_path == "pkg/sub_a.py"
            && f.message.contains("shared_fn")
    }));
    assert!(py_reexp_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol"
            && f.file_path == "pkg/sub_b.py"
            && f.message.contains("shared_fn")
    }));

    let ts_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        library_roots: vec!["lib/index.ts".to_owned()],
        ..DagConfig::default()
    };
    let ts_barrel = "export { compute } from './mod_a';\n";
    let ts_mod_a = "export function compute(): number { return 1; }\n";
    let ts_mod_b = "export function compute(): number { return 2; }\n";
    let f_ts_barrel =
        extract_facts("lib/index.ts", BracesLang::TypeScript, ts_barrel, &ts_cfg, None);
    let f_ts_a = extract_facts("lib/mod_a.ts", BracesLang::TypeScript, ts_mod_a, &ts_cfg, None);
    let f_ts_b = extract_facts("lib/mod_b.ts", BracesLang::TypeScript, ts_mod_b, &ts_cfg, None);

    let ts_reexp_rep =
        analyze_architecture_dag_with_extra_edges(&[f_ts_barrel, f_ts_a, f_ts_b], &ts_cfg, &[])?;
    assert!(!ts_reexp_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol"
            && f.file_path == "lib/mod_a.ts"
            && f.message.contains("compute")
    }));
    assert!(ts_reexp_rep.findings.iter().any(|f| {
        f.rule_id == "dead-unwired-public-symbol"
            && f.file_path == "lib/mod_b.ts"
            && f.message.contains("compute")
    }));

    let ts_imp_root = AstGrep::new(ts_barrel, BracesLang::TypeScript);
    let extracted = extract_imports_and_reexports_with_registry(
        ImportExtractTarget {
            rel_path: "lib/index.ts",
            src_pkg: "lib",
        },
        BracesLang::TypeScript,
        &ts_imp_root,
        &ts_cfg,
        None,
    );
    assert!(extracted.reexports.iter().any(|r| r == "compute"));
    Ok(())
}
