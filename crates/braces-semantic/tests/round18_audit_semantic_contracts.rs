use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, DiagnosticFinding, FileSemanticFacts,
    RefinementKind,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r18-sem-{prefix}-{}-{seq}",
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

fn extract_facts_indexed(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    index: Option<&WorkspaceTypeIndex>,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build_with_index(lang, &root, index);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, reg)
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    extract_facts_indexed(rel_path, lang, source, cfg, None, reg)
}

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn has_dead_symbol(findings: &[DiagnosticFinding], symbol: &str) -> bool {
    let quoted = format!("`{symbol}`");
    findings.iter().any(|f| {
        (f.rule_id == "dead-unwired-public-symbol"
            || f.rule_id == "dead-private-symbol"
            || f.rule_id == "dead-unused-private-symbol")
            && f.message.contains(&quoted)
    })
}

// ============================================================================
// 2. Java `@interface` (`annotation_type_declaration`) RTA caller attribution
// ============================================================================

#[test]
fn round18_audit_java_annotation_type_rta() -> TestResult {
    let tmp = TempDir::new("java-anno-rta")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.java".to_owned()],
        ..DagConfig::default()
    };

    let helper_enum = "public enum HelperEnum {\n    FAST,\n    SAFE\n}\n";
    let unused_enum = "public enum UnusedEnum {\n    ORPHAN\n}\n";
    let my_anno = concat!(
        "public @interface MyAnno {\n",
        "    HelperEnum value() default HelperEnum.FAST;\n",
        "}\n",
    );
    let main_java = concat!(
        "@MyAnno\n",
        "public class Main {\n",
        "    public static void main(String[] args) {}\n",
        "}\n",
    );

    tmp.write("src/HelperEnum.java", helper_enum)?;
    tmp.write("src/UnusedEnum.java", unused_enum)?;
    tmp.write("src/MyAnno.java", my_anno)?;
    tmp.write("src/Main.java", main_java)?;
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/HelperEnum.java", BracesLang::Java, helper_enum, &cfg, Some(&reg)),
            extract_facts("src/UnusedEnum.java", BracesLang::Java, unused_enum, &cfg, Some(&reg)),
            extract_facts("src/MyAnno.java", BracesLang::Java, my_anno, &cfg, Some(&reg)),
            extract_facts("src/Main.java", BracesLang::Java, main_java, &cfg, Some(&reg)),
        ],
        &cfg,
        &[],
    )?;

    assert!(
        !has_dead_symbol(&rep.findings, "HelperEnum") && !has_dead_symbol(&rep.findings, "MyAnno"),
        "HelperEnum referenced by live @MyAnno must NOT be flagged dead: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "UnusedEnum"),
        "isolated UnusedEnum must still be flagged dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// 3c. Kotlin unannotated local constructor RTA precision across files
// ============================================================================

#[test]
fn round18_audit_kotlin_inferred_local_rta_precision() -> TestResult {
    let tmp = TempDir::new("kt-inferred-rta")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };

    let live_a = concat!(
        "package svc\n",
        "class LiveA {\n",
        "    fun run(): Int = 1\n",
        "}\n",
    );
    let live_b = concat!(
        "package svc\n",
        "class LiveB {\n",
        "    fun run(): Int = 2\n",
        "    fun usedB(): Int = 3\n",
        "}\n",
    );
    let main_kt = concat!(
        "package app\n",
        "import svc.LiveA\n",
        "import svc.LiveB\n",
        "fun main() {\n",
        "    val a = LiveA()\n",
        "    a.run()\n",
        "    val b = LiveB()\n",
        "    b.usedB()\n",
        "}\n",
    );

    let files = [
        ("src/LiveA.kt", live_a),
        ("src/LiveB.kt", live_b),
        ("src/Main.kt", main_kt),
    ];
    for (rel, content) in files {
        tmp.write(rel, content)?;
    }
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let mut idx = WorkspaceTypeIndex::default();
    for (rel, content) in files {
        let root = AstGrep::new(content, BracesLang::Kotlin);
        idx.extend_from_ast_with_module(
            module_stem_from_path(rel).as_deref(),
            BracesLang::Kotlin,
            &root,
        );
    }

    let facts: Vec<FileSemanticFacts> = files
        .into_iter()
        .map(|(rel, content)| {
            extract_facts_indexed(rel, BracesLang::Kotlin, content, &cfg, Some(&idx), Some(&reg))
        })
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    assert!(
        !has_dead_symbol(&rep.findings, "LiveA.run")
            && !has_dead_symbol(&rep.findings, "LiveB.usedB"),
        "LiveA.run and LiveB.usedB must stay reachable: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "LiveB.run"),
        "uncalled LiveB.run must be accurately flagged dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// 4. SQL `CHECK` single-column refinement extraction, priority & disjunction/NOT
// ============================================================================

#[test]
fn round18_audit_sql_check_in_conjunction_disjunction_negation() -> TestResult {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE orders (\n",
        "    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),\n",
        "    price BIGINT NOT NULL CHECK (price IS NOT NULL AND price > 0),\n",
        "    discount BIGINT NOT NULL,\n",
        "    is_free BOOLEAN NOT NULL,\n",
        "    x BIGINT NOT NULL CHECK (x < -5 OR x > 0),\n",
        "    y BIGINT NOT NULL CHECK (NOT (y > 0)),\n",
        "    CHECK (discount > 0 OR is_free = true)\n",
        ");\n",
    );
    let sql_facts = extract_facts("db/orders.sql", BracesLang::Sql, sql_src, &dag, None);

    let fields = sql_facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == "orders" => Some(fields),
            _ => None,
        })
        .ok_or("expected orders table record declaration")?;

    let find_ref = |col: &str| -> Option<&RefinementKind> {
        fields
            .iter()
            .find(|f| f.canonical_name == col || f.original_name == col)
            .and_then(|f| f.refinement.as_ref())
    };

    assert_eq!(
        find_ref("status"),
        Some(&RefinementKind::SqlCheck(
            "$_ IN ('open', 'closed')".to_owned()
        )),
        "CHECK (status IN ...) must extract alpha-normalized SqlCheck refinement: {fields:#?}"
    );
    assert_eq!(
        find_ref("price"),
        Some(&RefinementKind::Positive),
        "CHECK (price IS NOT NULL AND price > 0) must prioritize Positive over SqlCheck: {fields:#?}"
    );
    for col in ["discount", "is_free", "x", "y"] {
        assert_ne!(
            find_ref(col),
            Some(&RefinementKind::Positive),
            "disjunction/negation column `{col}` must NOT be misclassified as Positive: {fields:#?}"
        );
    }

    // Contract verification against Rust peer:
    // - bare `status: String` -> `contract-refinement-erased`
    // - signed `price: NonZeroI64` -> `contract-refinement-weakened`
    // - bare `discount: i64`, `is_free: bool` -> 0 false positives
    let rs_src = concat!(
        "use std::num::NonZeroI64;\n",
        "pub struct Order {\n",
        "    pub status: String,\n",
        "    pub price: NonZeroI64,\n",
        "    pub discount: i64,\n",
        "    pub is_free: bool,\n",
        "    pub x: i64,\n",
        "    pub y: i64,\n",
        "}\n",
    );
    let rs_facts = extract_facts("src/order.rs", BracesLang::Rust, rs_src, &dag, None);
    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "OrderChecks".to_owned(),
            invariants: vec![ContractInvariantKind::PreservedRefinements],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Sql, "db/orders.sql", "orders"),
                src_spec(ContractLang::Rust, "src/order.rs", "Order"),
            ],
        }],
    };
    let rep = verify_contract_bindings(&[sql_facts, rs_facts], &cfg);
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "contract-refinement-erased" && f.message.contains("`status`")
        }),
        "bare String for CHECK IN status must emit contract-refinement-erased: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "contract-refinement-weakened" && f.message.contains("`price`")
        }),
        "NonZeroI64 for Positive price must emit contract-refinement-weakened: {rep:#?}"
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.message.contains("`discount`") || f.message.contains("`is_free`")),
        "multi-column disjunction columns must NOT trigger false refinement findings: {rep:#?}"
    );
    Ok(())
}

// ============================================================================
// 7. Go `/v2` unaliased module import binding in RTA (live + deprecated)
// ============================================================================

#[test]
fn round18_audit_go_v2_unaliased_module_import_rta() -> TestResult {
    let tmp = TempDir::new("go-v2-rta")?;
    tmp.write("pkg/billing/go.mod", "module example.com/billing/v2\n\ngo 1.22\n")?;
    tmp.write(
        "cmd/app/go.mod",
        "module example.com/app\n\ngo 1.22\n\nrequire example.com/billing/v2 v2.0.0\n\nreplace example.com/billing/v2 => ../../pkg/billing\n",
    )?;

    let billing_go = concat!(
        "package billing\n\n",
        "func Charge(cents int) int { return cents }\n\n",
        "// Deprecated: use Charge instead.\n",
        "func LegacyCharge(cents int) int { return cents }\n",
    );
    let main_go = concat!(
        "package main\n\n",
        "import \"example.com/billing/v2\"\n\n",
        "func main() {\n",
        "\t_ = billing.Charge(100)\n",
        "\t_ = billing.LegacyCharge(50)\n",
        "}\n",
    );
    tmp.write("pkg/billing/charge.go", billing_go)?;
    tmp.write("cmd/app/main.go", main_go)?;

    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/app/main.go".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts(
                "pkg/billing/charge.go",
                BracesLang::Go,
                billing_go,
                &cfg,
                Some(&reg),
            ),
            extract_facts("cmd/app/main.go", BracesLang::Go, main_go, &cfg, Some(&reg)),
        ],
        &cfg,
        &[],
    )?;

    let dead_pub: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dead-unwired-public-symbol")
        .collect();
    assert!(
        dead_pub.is_empty(),
        "unaliased Go /v2 import must keep Charge & LegacyCharge alive (0 dead-unwired-public-symbol): {:#?}",
        rep.findings
    );
    let dep_usages: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "legacy-deprecated-api-usage")
        .collect();
    assert_eq!(
        dep_usages.len(),
        1,
        "calling billing.LegacyCharge via unaliased /v2 import must report exactly 1 legacy-deprecated-api-usage: {:#?}",
        rep.findings
    );
    Ok(())
}
