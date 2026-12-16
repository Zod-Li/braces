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
            "braces-r19-sem-{prefix}-{}-{seq}",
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
// 1d. Go RTA `/v1`, same-module `api/v2` (`package v2`), and `billing/v2` (`package billing`)
// ============================================================================

#[test]
fn round19_audit_go_rta_v1_v2_package_header_sniffing() -> TestResult {
    let tmp = TempDir::new("go-rta-v1-v2")?;
    tmp.write("go.mod", "module example.com/acme\n\ngo 1.22\n")?;
    tmp.write(
        "billing/go.mod",
        "module example.com/billing/v2\n\ngo 1.22\n",
    )?;

    let api_v1 = "package v1\n\nfunc Handle() int { return 1 }\nfunc DeadV1() int { return 0 }\n";
    let api_v2 = "package v2\n\nfunc Handle() int { return 2 }\nfunc DeadV2() int { return 0 }\n";
    let billing_v2 =
        "package billing\n\nfunc Charge() int { return 3 }\nfunc DeadCharge() int { return 0 }\n";
    let main_go = concat!(
        "package main\n\n",
        "import (\n",
        "\t\"example.com/acme/api/v1\"\n",
        "\t\"example.com/acme/api/v2\"\n",
        "\t\"example.com/billing/v2\"\n",
        ")\n\n",
        "func main() {\n",
        "\t_ = v1.Handle()\n",
        "\t_ = v2.Handle()\n",
        "\t_ = billing.Charge()\n",
        "}\n",
    );

    let files = [
        ("api/v1/handler.go", api_v1),
        ("api/v2/handler.go", api_v2),
        ("billing/charge.go", billing_v2),
        ("cmd/main.go", main_go),
    ];
    for (rel, content) in files {
        tmp.write(rel, content)?;
    }

    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/main.go".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let facts: Vec<FileSemanticFacts> = files
        .into_iter()
        .map(|(rel, content)| extract_facts(rel, BracesLang::Go, content, &cfg, Some(&reg)))
        .collect();
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;

    for live in ["Handle", "Charge"] {
        assert!(
            !has_dead_symbol(&rep.findings, live),
            "Go package-header-bound `{live}` must stay reachable: {:#?}",
            rep.findings
        );
    }
    for dead in ["DeadV1", "DeadV2", "DeadCharge"] {
        assert!(
            has_dead_symbol(&rep.findings, dead),
            "uncalled Go `{dead}` must still be caught: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// 3b. Go generic receiver & embedded struct RTA + Python generic base class RTA
// ============================================================================

#[test]
fn round19_audit_go_and_python_generic_receiver_rta() -> TestResult {
    // Go generic receiver `func (b *Box[T]) Value() T` & generic embedded struct `Wrapper[T]`.
    let go_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/main.go".to_owned()],
        ..DagConfig::default()
    };
    let go_box = concat!(
        "package main\n\n",
        "type Box[T any] struct { val T }\n",
        "func (b *Box[T]) Value() T { return b.val }\n",
        "func (b *Box[T]) DeadMethod() T { return b.val }\n\n",
        "type Wrapper[T any] struct { Box[T] }\n",
        "type DeadGeneric[T any] struct { val T }\n",
    );
    let go_main = concat!(
        "package main\n\n",
        "func main() {\n",
        "\tw := &Wrapper[int]{Box: Box[int]{val: 7}}\n",
        "\t_ = w.Value()\n",
        "}\n",
    );
    let go_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("cmd/box.go", BracesLang::Go, go_box, &go_cfg, None),
            extract_facts("cmd/main.go", BracesLang::Go, go_main, &go_cfg, None),
        ],
        &go_cfg,
        &[],
    )?;
    assert!(
        !has_dead_symbol(&go_rep.findings, "Box")
            && !has_dead_symbol(&go_rep.findings, "Box.Value")
            && !has_dead_symbol(&go_rep.findings, "Wrapper"),
        "Go generic Box[T], Box.Value, and embedded Wrapper[T] must stay reachable: {:#?}",
        go_rep.findings
    );
    assert!(
        has_dead_symbol(&go_rep.findings, "Box.DeadMethod")
            && has_dead_symbol(&go_rep.findings, "DeadGeneric"),
        "uncalled Go generic Box.DeadMethod and DeadGeneric must be flagged: {:#?}",
        go_rep.findings
    );

    // Python generic base class & method receiver.
    let py_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["app/main.py".to_owned()],
        ..DagConfig::default()
    };
    let py_repo = concat!(
        "from typing import Generic, TypeVar\n",
        "T = TypeVar(\"T\")\n\n",
        "class BaseRepo(Generic[T]):\n",
        "    def fetch(self) -> int:\n",
        "        return 1\n",
        "    def unused_method(self) -> int:\n",
        "        return 0\n\n",
        "class UserRepo(BaseRepo[str]):\n",
        "    pass\n",
    );
    let py_main = concat!(
        "from app.repo import UserRepo\n\n",
        "def main() -> int:\n",
        "    repo = UserRepo()\n",
        "    return repo.fetch()\n",
    );
    let py_files = [("app/repo.py", py_repo), ("app/main.py", py_main)];
    let mut py_idx = WorkspaceTypeIndex::default();
    for (rel, content) in py_files {
        let r = AstGrep::new(content, BracesLang::Python);
        py_idx.extend_from_ast_with_module(
            module_stem_from_path(rel).as_deref(),
            BracesLang::Python,
            &r,
        );
    }
    let py_facts: Vec<FileSemanticFacts> = py_files
        .into_iter()
        .map(|(rel, content)| {
            extract_facts_indexed(rel, BracesLang::Python, content, &py_cfg, Some(&py_idx), None)
        })
        .collect();
    let py_rep = analyze_architecture_dag_with_extra_edges(&py_facts, &py_cfg, &[])?;
    assert!(
        !has_dead_symbol(&py_rep.findings, "BaseRepo.fetch")
            && !has_dead_symbol(&py_rep.findings, "UserRepo"),
        "Python generic BaseRepo.fetch called via UserRepo must stay reachable: {:#?}",
        py_rep.findings
    );
    assert!(
        has_dead_symbol(&py_rep.findings, "BaseRepo.unused_method"),
        "uncalled Python BaseRepo.unused_method must be flagged: {:#?}",
        py_rep.findings
    );
    Ok(())
}

// ============================================================================
// 4. Rust path-qualified `impl crate::model::Order` RTA tracking
// ============================================================================

#[test]
fn round19_audit_rust_path_qualified_impl_rta() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };
    let model_rs = "pub struct Order;\n";
    let ops_rs = concat!(
        "fn internal_helper() -> i32 { 42 }\n",
        "fn dead_helper() -> i32 { 0 }\n",
        "impl crate::model::Order {\n",
        "    pub fn process(&self) -> i32 { internal_helper() }\n",
        "}\n",
    );
    let main_rs = concat!(
        "mod model;\n",
        "mod ops;\n",
        "fn main() {\n",
        "    let order = model::Order;\n",
        "    let _ = order.process();\n",
        "}\n",
    );
    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/model.rs", BracesLang::Rust, model_rs, &cfg, None),
            extract_facts("src/ops.rs", BracesLang::Rust, ops_rs, &cfg, None),
            extract_facts("src/main.rs", BracesLang::Rust, main_rs, &cfg, None),
        ],
        &cfg,
        &[],
    )?;
    assert!(
        !has_dead_symbol(&rep.findings, "Order::process")
            && !has_dead_symbol(&rep.findings, "internal_helper"),
        "path-qualified impl Order::process and internal_helper must remain reachable: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "dead_helper"),
        "unused private dead_helper must still be caught: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// 5. SQL `CHECK` AST classification, `SqlCheck` lattice & `IS NOT NULL`
// ============================================================================

#[test]
fn round19_audit_sql_check_ast_lattice_and_non_empty_text() -> TestResult {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE rules (\n",
        "    neg_amount BIGINT NOT NULL CHECK (-neg_amount > 0),\n",
        "    abs_amount BIGINT NOT NULL CHECK (abs(abs_amount) > 0),\n",
        "    shifted_amount BIGINT NOT NULL CHECK (shifted_amount + 100 > 0),\n",
        "    promo_code TEXT NOT NULL CHECK (length(promo_code) > 5),\n",
        "    code TEXT NOT NULL CHECK (char_length(code) >= 1),\n",
        "    tag TEXT NOT NULL CHECK (trim(tag) <> ''),\n",
        "    plain_id BIGINT CHECK (plain_id IS NOT NULL)\n",
        ");\n",
    );
    let sql_facts = extract_facts("db/rules.sql", BracesLang::Sql, sql_src, &dag, None);
    let fields = sql_facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == "rules" => Some(fields),
            _ => None,
        })
        .ok_or("expected rules table record")?;

    let find_ref = |col: &str| -> Option<&RefinementKind> {
        fields
            .iter()
            .find(|f| f.canonical_name == col || f.original_name == col)
            .and_then(|f| f.refinement.as_ref())
    };
    for col in ["neg_amount", "abs_amount", "shifted_amount", "plain_id"] {
        assert_ne!(
            find_ref(col),
            Some(&RefinementKind::Positive),
            "SQL `{col}` must NOT be misclassified as Positive: {fields:#?}"
        );
    }
    for col in ["promo_code", "code", "tag"] {
        assert_eq!(
            find_ref(col),
            Some(&RefinementKind::NonEmptyText),
            "SQL `{col}` length/trim CHECK must be classified as NonEmptyText: {fields:#?}"
        );
    }

    // Rust anchor with NonZeroU64 (Positive) vs SQL `SqlCheck`: SqlCheck must NOT satisfy Positive!
    // Rust plain `i64` vs SQL `plain_id BIGINT CHECK (plain_id IS NOT NULL)`: 0 findings!
    let rs_anchor = concat!(
        "use std::num::NonZeroU64;\n",
        "pub struct RuleAnchor {\n",
        "    pub neg_amount: NonZeroU64,\n",
        "    pub abs_amount: NonZeroU64,\n",
        "    pub shifted_amount: NonZeroU64,\n",
        "    pub plain_id: i64,\n",
        "}\n",
    );
    let rs_facts = extract_facts("src/anchor.rs", BracesLang::Rust, rs_anchor, &dag, None);
    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "RulesLattice".to_owned(),
            invariants: vec![
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::PreservedRefinements,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/anchor.rs", "RuleAnchor"),
                src_spec(ContractLang::Sql, "db/rules.sql", "rules"),
            ],
        }],
    };
    let rep = verify_contract_bindings(&[rs_facts, sql_facts], &cfg);
    for col in ["neg_amount", "abs_amount", "shifted_amount"] {
        let quoted = format!("`{col}`");
        assert!(
            rep.findings.iter().any(|f| f.message.contains(&quoted)),
            "SQL SqlCheck for `{col}` must NOT silently satisfy Rust Positive: {rep:#?}"
        );
    }
    assert!(
        !rep.findings.iter().any(|f| f.message.contains("`plain_id`")),
        "SQL `CHECK (plain_id IS NOT NULL)` must set not_null=true and align with Rust i64 with 0 findings: {rep:#?}"
    );
    Ok(())
}

// ============================================================================
// 9 (Semantic). Kotlin `@Deprecated("Use internal helper")` stays public in RTA
// ============================================================================

#[test]
fn round19_audit_jvm_annotation_string_literal_visibility_rta() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };
    let api_kt = concat!(
        "package svc\n",
        "@Deprecated(\"Use internal helper\")\n",
        "fun unusedApi(): Int = 1\n",
    );
    let main_kt = "package app\nfun main() {}\n";
    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/Api.kt", BracesLang::Kotlin, api_kt, &cfg, None),
            extract_facts("src/Main.kt", BracesLang::Kotlin, main_kt, &cfg, None),
        ],
        &cfg,
        &[],
    )?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`unusedApi`")
        }),
        "Kotlin @Deprecated(\"Use internal helper\") fun must stay public and report dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "dead-private-symbol" && f.message.contains("`unusedApi`")),
        "Kotlin @Deprecated(\"Use internal helper\") must NOT be misclassified as private: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// 10a. Python Pydantic / `Annotated` refinements + negative boundaries
// ============================================================================

#[test]
fn round19_audit_python_pydantic_annotated_refinements() {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE items (\n",
        "    qty_ge BIGINT NOT NULL CHECK (qty_ge >= 1),\n",
        "    qty_ann BIGINT NOT NULL CHECK (qty_ann >= 1),\n",
        "    qty_gt BIGINT NOT NULL CHECK (qty_gt > 0),\n",
        "    cnt BIGINT NOT NULL CHECK (cnt >= 0),\n",
        "    note TEXT NOT NULL CHECK (length(note) > 0)\n",
        ");\n",
    );
    let py_ok = concat!(
        "from typing import Annotated\n",
        "from annotated_types import Ge\n",
        "from pydantic import BaseModel, Field\n",
        "class ItemOk(BaseModel):\n",
        "    qty_ge: int = Field(ge=1)\n",
        "    qty_ann: Annotated[int, Ge(1)]\n",
        "    qty_gt: int = Field(gt=0)\n",
        "    cnt: int = Field(ge=0)\n",
        "    note: str = Field(min_length=1)\n",
    );
    let py_bad = concat!(
        "from typing import Annotated\n",
        "from annotated_types import MinLen\n",
        "from pydantic import BaseModel, Field\n",
        "class ItemBad(BaseModel):\n",
        "    qty_ge: int = Field(description=\"gt=0\")\n",
        "    qty_ann: int = Field(ge=1)\n",
        "    qty_gt: int = Field(gt=0)\n",
        "    cnt: int = Field(ge=0)\n",
        "    note: str = Field(min_length=0)\n",
        "class ItemBadAnn(BaseModel):\n",
        "    qty_ge: int = Field(ge=1)\n",
        "    qty_ann: int = Field(ge=1)\n",
        "    qty_gt: int = Field(gt=0)\n",
        "    cnt: int = Field(ge=0)\n",
        "    note: Annotated[str, MinLen(0)]\n",
    );
    let facts = [
        extract_facts("db/items.sql", BracesLang::Sql, sql_src, &dag, None),
        extract_facts("src/ok.py", BracesLang::Python, py_ok, &dag, None),
        extract_facts("src/bad.py", BracesLang::Python, py_bad, &dag, None),
    ];
    let make_binding = |name: &str, path: &str, sym: &str| ContractBindingSpec {
        name: name.to_owned(),
        invariants: vec![ContractInvariantKind::PreservedRefinements],
        field_aliases: BTreeMap::new(),
        sources: vec![
            src_spec(ContractLang::Sql, "db/items.sql", "items"),
            src_spec(ContractLang::Python, path, sym),
        ],
    };
    let cfg = ContractsConfig {
        bindings: vec![
            make_binding("ItemAligned", "src/ok.py", "ItemOk"),
            make_binding("ItemBadField", "src/bad.py", "ItemBad"),
            make_binding("ItemBadAnn", "src/bad.py", "ItemBadAnn"),
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings.iter().any(|f| f.file_path == "src/ok.py"),
        "aligned Python Field/Annotated refinements must produce 0 findings: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.message.contains("ItemBadField")
                && f.message.contains("`qty_ge`")
                && f.rule_id == "contract-refinement-erased"
        }),
        "Field(description=\"gt=0\") must NOT be misclassified as Positive: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.message.contains("ItemBadField")
                && f.message.contains("`note`")
                && f.rule_id == "contract-refinement-erased"
        }),
        "Field(min_length=0) must NOT satisfy NonEmptyText: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.message.contains("ItemBadAnn")
                && f.message.contains("`note`")
                && f.rule_id == "contract-refinement-erased"
        }),
        "Annotated[str, MinLen(0)] must NOT satisfy NonEmptyText: {rep:#?}"
    );
}

// ============================================================================
// 10b. JVM Bean Validation (`@Min`, `@DecimalMin`, `@Size`) refinements
// ============================================================================

#[test]
fn round19_audit_jvm_bean_validation_refinements() {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE quotes (\n",
        "    a BIGINT NOT NULL CHECK (a > 0),\n",
        "    b BIGINT NOT NULL CHECK (b > 0),\n",
        "    c BIGINT NOT NULL CHECK (c >= 0),\n",
        "    d BIGINT NOT NULL CHECK (d >= 0),\n",
        "    e TEXT NOT NULL CHECK (length(e) > 0)\n",
        ");\n",
    );
    let java_ok = concat!(
        "public record QuoteOk(\n",
        "    @Min(1) long a,\n",
        "    @DecimalMin(\"1\") long b,\n",
        "    @Min(0) long c,\n",
        "    @DecimalMin(\"0\") long d,\n",
        "    @Size(min = 1) String e\n",
        ") {}\n",
    );
    let java_bad = concat!(
        "public record QuoteBad(\n",
        "    @Min(1) long a,\n",
        "    @DecimalMin(\"1\") long b,\n",
        "    @Min(0) long c,\n",
        "    @DecimalMin(\"0\") long d,\n",
        "    @Size(min = 0) String e\n",
        ") {}\n",
    );
    let facts = [
        extract_facts("db/quotes.sql", BracesLang::Sql, sql_src, &dag, None),
        extract_facts("src/QuoteOk.java", BracesLang::Java, java_ok, &dag, None),
        extract_facts("src/QuoteBad.java", BracesLang::Java, java_bad, &dag, None),
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "QuoteAligned".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/quotes.sql", "quotes"),
                    src_spec(ContractLang::Java, "src/QuoteOk.java", "QuoteOk"),
                ],
            },
            ContractBindingSpec {
                name: "QuoteSizeZero".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/quotes.sql", "quotes"),
                    src_spec(ContractLang::Java, "src/QuoteBad.java", "QuoteBad"),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/QuoteOk.java"),
        "JVM @Min/@DecimalMin/@Size(min=1) aligned with SQL must produce 0 findings: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/QuoteBad.java"
                && f.message.contains("`e`")
                && f.rule_id == "contract-refinement-erased"
        }),
        "JVM @Size(min=0) must NOT satisfy NonEmptyText: {rep:#?}"
    );
}
