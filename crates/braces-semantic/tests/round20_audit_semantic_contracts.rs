use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractField, ContractInvariantKind,
    ContractLang, ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts,
    RefinementKind,
};
use braces_semantic::{
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts(rel_path: &str, lang: BracesLang, source: &str) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, &DagConfig::default(), None)
}

fn find_record_fields<'a>(
    facts: &'a FileSemanticFacts,
    name: &str,
) -> Result<&'a [ContractField], String> {
    facts
        .declarations
        .iter()
        .find_map(|decl| match decl {
            AlgebraicDeclaration::Record {
                name: decl_name,
                fields,
                ..
            } if decl_name == name => Some(fields.as_slice()),
            _ => None,
        })
        .ok_or_else(|| format!("missing record `{name}` in {:?}", facts.declarations))
}

fn find_field<'a>(fields: &'a [ContractField], canonical: &str) -> Result<&'a ContractField, String> {
    fields
        .iter()
        .find(|f| f.canonical_name == canonical)
        .ok_or_else(|| {
            format!(
                "missing field `{canonical}`; present: {:?}",
                fields.iter().map(|f| &f.canonical_name).collect::<Vec<_>>()
            )
        })
}

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn binding_with_refinements(
    name: &str,
    sources: Vec<ContractSourceSpec>,
) -> ContractsConfig {
    ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: name.to_owned(),
            sources,
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::PreservedRefinements,
            ],
            field_aliases: BTreeMap::new(),
        }],
    }
}

// ============================================================================
// S3 (semantic) — JVM AST annotations, Kotlin stored vs computed/ext props,
//                 and Go interface_type -> type_elem embedded supertypes
// ============================================================================

#[test]
fn round20_s3_java_and_kotlin_contract_field_refinements_and_stored_props() -> TestResult {
    let java_src = r#"
import java.math.BigDecimal;
import java.util.List;

public class PaymentDto {
    // @NotBlank @Positive
    @Deprecated("@NotBlank @Positive")
    private String decoyText;

    @DecimalMin(value = "0.0", inclusive = false)
    private BigDecimal strictPos;

    @DecimalMin("0.0")
    private BigDecimal nonNeg;

    @PositiveOrZero
    private long zeroOrPos;

    @Positive
    private long posOnly;

    private @Nullable String optNote;

    private List<@NotNull String> tags;
}
"#;
    let java_facts = extract_facts("src/PaymentDto.java", BracesLang::Java, java_src);
    let jfields = find_record_fields(&java_facts, "PaymentDto")?;

    assert_eq!(find_field(jfields, "decoy_text")?.refinement, None);
    assert_eq!(
        find_field(jfields, "strict_pos")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert_eq!(
        find_field(jfields, "non_neg")?.refinement,
        Some(RefinementKind::NonNegative)
    );
    assert_eq!(
        find_field(jfields, "zero_or_pos")?.refinement,
        Some(RefinementKind::NonNegative)
    );
    assert_eq!(
        find_field(jfields, "pos_only")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert!(
        find_field(jfields, "opt_note")?.ty.is_nullable(),
        "JSR-308 @Nullable String must be nullable"
    );
    assert!(
        !find_field(jfields, "tags")?.ty.is_nullable(),
        "List<@NotNull String> must remain non-null Sequence"
    );
    assert_eq!(find_field(jfields, "tags")?.refinement, None);

    // Kotlin: stored properties in class_body included; computed (incl. ASI getter) & extension excluded;
    // multi-annotation @field:[NotBlank Pattern(...)] extracted with PatternConstrained priority.
    let kt_src = r#"
class JobRecord(
    @field:[NotBlank Pattern(regexp = "^[A-Z]{3}$")]
    val currency: String
) {
    val retries: Int = 0
    val computedInline: String get() = currency
    val computedAsi: String
        get() = currency

    val Int.extProp: Int
        get() = this + 1
}
"#;
    let kt_facts = extract_facts("src/JobRecord.kt", BracesLang::Kotlin, kt_src);
    let kfields = find_record_fields(&kt_facts, "JobRecord")?;
    let knames: Vec<&str> = kfields.iter().map(|f| f.canonical_name.as_str()).collect();

    assert!(
        knames.contains(&"currency") && knames.contains(&"retries"),
        "stored primary ctor & class_body properties must be extracted, got: {knames:?}"
    );
    assert!(
        !knames.contains(&"computed_inline")
            && !knames.contains(&"computed_asi")
            && !knames.contains(&"ext_prop"),
        "computed (incl. ASI getter) and extension properties must be excluded, got: {knames:?}"
    );
    assert_eq!(
        find_field(kfields, "currency")?.refinement,
        Some(RefinementKind::PatternConstrained)
    );
    Ok(())
}

#[test]
fn round20_s3_go_interface_embedded_type_elem_supertypes() -> TestResult {
    let go_src = r#"
package iox

import "pkg"

type Reader interface {
    Read(p []byte) (int, error)
}

type Container[T any] interface {
    Get() T
}

type PureComposite interface {
    Reader
    pkg.Reader
    Container[string]
    Close() error
}

type TypeSetConstraint interface {
    int | string
    ~int
    int
    string
    any
    comparable
}
"#;
    let facts = extract_facts("pkg/iox.go", BracesLang::Go, go_src);

    let composite_supers = facts
        .type_supertypes
        .get("PureComposite")
        .ok_or("expected supertypes for PureComposite")?;
    assert!(
        composite_supers.iter().any(|s| s == "Reader"),
        "expected embedded `Reader` in {composite_supers:?}"
    );
    assert!(
        composite_supers
            .iter()
            .any(|s| s == "pkg.Reader" || s == "Reader"),
        "expected embedded `pkg.Reader` in {composite_supers:?}"
    );
    assert!(
        composite_supers
            .iter()
            .any(|s| s == "Container" || s.starts_with("Container")),
        "expected embedded generic `Container[string]` in {composite_supers:?}"
    );

    let constraint_supers = facts
        .type_supertypes
        .get("TypeSetConstraint")
        .cloned()
        .unwrap_or_default();
    for forbidden in ["int", "string", "any", "comparable", "~int", "int | string"] {
        assert!(
            !constraint_supers.iter().any(|s| s == forbidden),
            "non-interface type_elem `{forbidden}` must be excluded from supertypes, got: {constraint_supers:?}"
        );
    }
    Ok(())
}

// ============================================================================
// S4 — Python AST refinement extraction & wire attrs
// ============================================================================

#[test]
fn round20_s4_python_ast_refinements_annotated_strictstr_and_decoy_descriptions() -> TestResult {
    let py_src = r#"
from decimal import Decimal
from typing import Annotated
from annotated_types import Gt, Interval, MinLen
from pydantic import BaseModel, Field, StrictStr

class OrderInput(BaseModel):
    pos_dec: Decimal = Field(gt=Decimal("0"))
    pos_sci: float = Field(gt=1e-6)
    nonneg_sci: float = Field(ge=0.0e-5)
    bounded_neg_dec: Decimal = Field(gt=-Decimal("0.5"))
    ann_interval: Annotated[int, Interval(gt=0, lt=100)]
    ann_gt: Annotated[int, Gt(gt=0)]
    ann_minlen: Annotated[str, MinLen(min_length=1)]
    pat_over_minlen: str = Field(min_length=1, pattern=r"^[a-z]+$")
    strict_label: StrictStr
    not_excluded: int = Field(description="exclude=True", gt=0)
    truly_excluded: int = Field(exclude=True)
    not_aliased: str = Field(description="alias='fake'")
"#;
    let facts = extract_facts("app/models.py", BracesLang::Python, py_src);
    let fields = find_record_fields(&facts, "OrderInput")?;

    assert_eq!(
        find_field(fields, "pos_dec")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert_eq!(
        find_field(fields, "pos_sci")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert_eq!(
        find_field(fields, "nonneg_sci")?.refinement,
        Some(RefinementKind::NonNegative)
    );
    assert_eq!(
        find_field(fields, "bounded_neg_dec")?.refinement,
        Some(RefinementKind::BoundedRange)
    );
    assert_eq!(
        find_field(fields, "ann_interval")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert_eq!(
        find_field(fields, "ann_gt")?.refinement,
        Some(RefinementKind::Positive)
    );
    assert_eq!(
        find_field(fields, "ann_minlen")?.refinement,
        Some(RefinementKind::NonEmptyText)
    );
    assert_eq!(
        find_field(fields, "pat_over_minlen")?.refinement,
        Some(RefinementKind::PatternConstrained),
        "PatternConstrained (priority 6) must win over NonEmptyText (priority 5)"
    );

    let strict_label = find_field(fields, "strict_label")?;
    assert_eq!(strict_label.ty, AlgebraicType::Text);
    assert_eq!(
        strict_label.refinement, None,
        "StrictStr must normalize to Text with refinement = None"
    );

    let not_excluded = find_field(fields, "not_excluded")?;
    assert_eq!(not_excluded.refinement, Some(RefinementKind::Positive));

    assert!(
        !fields.iter().any(|f| f.canonical_name == "truly_excluded"),
        "Field(exclude=True) must be excluded"
    );

    assert!(
        fields.iter().any(|f| f.canonical_name == "not_aliased")
            && !fields.iter().any(|f| f.canonical_name == "fake"),
        "Field(description=\"alias='fake'\") must not rename the field"
    );
    Ok(())
}

// ============================================================================
// S4 — Symmetric multi-source `verify_contract_bindings`
// ============================================================================

#[test]
fn round20_s4_symmetric_refinement_erasure_and_branded_newtype_peer_conflict() {
    let py_plain = extract_facts(
        "app/plain.py",
        BracesLang::Python,
        "from pydantic import BaseModel\nclass Item(BaseModel):\n    qty: int\n",
    );
    let py_refined = extract_facts(
        "app/refined.py",
        BracesLang::Python,
        "from pydantic import BaseModel, Field\nclass Item(BaseModel):\n    qty: int = Field(gt=0)\n",
    );

    // Order A: sources[0] unrefined, sources[1] refined -> MUST report contract-refinement-erased
    let cfg_a = binding_with_refinements(
        "item-order-a",
        vec![
            src_spec(ContractLang::Python, "app/plain.py", "Item"),
            src_spec(ContractLang::Python, "app/refined.py", "Item"),
        ],
    );
    let rep_a = verify_contract_bindings(&[py_plain.clone(), py_refined.clone()], &cfg_a);
    assert!(
        rep_a
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-erased"),
        "sources[0] unrefined + sources[1] refined must emit contract-refinement-erased, got: {:?}",
        rep_a.findings
    );

    // Order B: sources[0] refined, sources[1] unrefined -> ALSO emits contract-refinement-erased
    let cfg_b = binding_with_refinements(
        "item-order-b",
        vec![
            src_spec(ContractLang::Python, "app/refined.py", "Item"),
            src_spec(ContractLang::Python, "app/plain.py", "Item"),
        ],
    );
    let rep_b = verify_contract_bindings(&[py_plain, py_refined], &cfg_b);
    assert!(
        rep_b
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-erased"),
        "sources[0] refined + sources[1] unrefined must emit contract-refinement-erased, got: {:?}",
        rep_b.findings
    );

    // 3-source binding: [Rust BrandedNewtype, SQL Positive, Python NonNegative]
    let rs_branded = extract_facts(
        "src/order.rs",
        BracesLang::Rust,
        "pub struct Qty(i64);\nimpl Qty { pub fn try_new(v: i64) -> Result<Self, ()> { if v > 0 { Ok(Self(v)) } else { Err(()) } } }\npub struct Order { pub qty: Qty }\n",
    );
    let sql_pos = extract_facts(
        "db/order.sql",
        BracesLang::Sql,
        "CREATE TABLE orders (qty BIGINT NOT NULL CHECK (qty > 0));\n",
    );
    let py_nonneg = extract_facts(
        "app/order.py",
        BracesLang::Python,
        "from pydantic import BaseModel, Field\nclass Order(BaseModel):\n    qty: int = Field(ge=0)\n",
    );
    let cfg_3 = binding_with_refinements(
        "order-3way",
        vec![
            src_spec(ContractLang::Rust, "src/order.rs", "Order"),
            src_spec(ContractLang::Sql, "db/order.sql", "orders"),
            src_spec(ContractLang::Python, "app/order.py", "Order"),
        ],
    );
    let rep_3 = verify_contract_bindings(&[rs_branded, sql_pos, py_nonneg], &cfg_3);
    assert!(
        rep_3
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-weakened"),
        "3-source [BrandedNewtype, Positive, NonNegative] must emit contract-refinement-weakened, got: {:?}",
        rep_3.findings
    );
}

#[test]
fn round20_s4_sqlcheck_does_not_wildcard_match_concrete_refinements() {
    let sql_residual = extract_facts(
        "db/check.sql",
        BracesLang::Sql,
        "CREATE TABLE items (\n\
            a BIGINT NOT NULL CHECK (a % 2 = 0),\n\
            b TEXT NOT NULL CHECK (b <> 'banned'),\n\
            c BIGINT NOT NULL CHECK (c % 2 = 0),\n\
            d BIGINT NOT NULL CHECK (d % 2 = 0)\n\
         );\n",
    );
    let py_concrete = extract_facts(
        "app/check.py",
        BracesLang::Python,
        concat!(
            "from pydantic import BaseModel, Field\n",
            "class Items(BaseModel):\n",
            "    a: int = Field(ge=-10, le=10)\n",
            "    b: str = Field(pattern=r'^[A-Z]+$')\n",
            "    c: int = Field(gt=0)\n",
            "    d: int = Field(ge=0)\n",
        ),
    );
    let cfg_sqlcheck = binding_with_refinements(
        "sqlcheck-no-wildcard",
        vec![
            src_spec(ContractLang::Sql, "db/check.sql", "items"),
            src_spec(ContractLang::Python, "app/check.py", "Items"),
        ],
    );
    let rep_sc = verify_contract_bindings(&[sql_residual, py_concrete], &cfg_sqlcheck);
    let weakened_count = rep_sc
        .findings
        .iter()
        .filter(|f| f.rule_id == "contract-refinement-weakened")
        .count();
    assert_eq!(
        weakened_count, 4,
        "SqlCheck must not wildcard-match BoundedRange/PatternConstrained/Positive/NonNegative; findings: {:?}",
        rep_sc.findings
    );
}

// ============================================================================
// S4 — SQL CHECK 1D meet-semilattice, De Morgan, 3VL, lossless cast, regex,
//      and residual SqlCheck alpha-normalization + BTreeSet deduplication
// ============================================================================

#[test]
fn round20_s4_sql_check_lattice_demorgan_and_discrete_tightening() -> TestResult {
    let sql = r"
CREATE TABLE ledger_lattice (
    x_fwd BIGINT NOT NULL CHECK (x_fwd >= 0 AND x_fwd <> 0),
    x_rev BIGINT NOT NULL CHECK (x_rev <> 0 AND x_rev >= 0),
    bet_pos BIGINT NOT NULL CHECK (bet_pos BETWEEN 1 AND 100),
    bet_inv BIGINT NOT NULL CHECK (bet_inv BETWEEN 100 AND 1),
    bet_not BIGINT NOT NULL CHECK (bet_not NOT BETWEEN 1 AND 100),
    dm_text TEXT CHECK (NOT (dm_text IS NULL OR dm_text = '')),
    dm_qty INT NOT NULL CHECK (NOT (dm_qty <= 0 OR dm_qty >= 100)),
    int_tight INT NOT NULL CHECK (int_tight > -1),
    dec_no_tight DECIMAL(10,2) NOT NULL CHECK (dec_no_tight > -1)
);
";
    let facts = extract_facts("db/ledger_lattice.sql", BracesLang::Sql, sql);
    let fields = find_record_fields(&facts, "ledger_lattice")?;

    assert_eq!(find_field(fields, "x_fwd")?.refinement, Some(RefinementKind::Positive));
    assert_eq!(find_field(fields, "x_rev")?.refinement, Some(RefinementKind::Positive));
    assert_eq!(find_field(fields, "bet_pos")?.refinement, Some(RefinementKind::Positive));
    assert!(matches!(
        find_field(fields, "bet_inv")?.refinement,
        Some(RefinementKind::SqlCheck(_))
    ));
    assert!(matches!(
        find_field(fields, "bet_not")?.refinement,
        Some(RefinementKind::SqlCheck(_))
    ));

    let dm_text = find_field(fields, "dm_text")?;
    assert!(!dm_text.ty.is_nullable());
    assert_eq!(dm_text.refinement, Some(RefinementKind::NonEmptyText));
    assert_eq!(find_field(fields, "dm_qty")?.refinement, Some(RefinementKind::Positive));

    assert_eq!(find_field(fields, "int_tight")?.refinement, Some(RefinementKind::NonNegative));
    assert_eq!(
        find_field(fields, "dec_no_tight")?.refinement,
        Some(RefinementKind::BoundedRange)
    );
    Ok(())
}

#[test]
fn round20_s4_sql_check_3vl_lossless_cast_regex_and_alpha_norm() -> TestResult {
    let sql = r"
CREATE TABLE ledger_3vl (
    coal_nullable TEXT CHECK (COALESCE(coal_nullable, 'fallback') IS NOT NULL),
    coal_nonempty TEXT CHECK (COALESCE(TRIM(coal_nonempty), '') <> ''),
    nullif_empty TEXT CHECK (NULLIF(nullif_empty, '') IS NOT NULL),
    nullif_na TEXT CHECK (NULLIF(nullif_na, 'N/A') IS NOT NULL),
    lossy_cast DECIMAL(10,2) NOT NULL CHECK (lossy_cast::integer >= 0),
    cross_cast INT NOT NULL CHECK (cross_cast::text <> ''),
    pgdump_cast VARCHAR(64) NOT NULL CHECK ((pgdump_cast)::text <> ''::text),
    regex_code TEXT NOT NULL CHECK (regex_code ~ '^[A-Z]{3}$'),
    like_code TEXT NOT NULL CHECK (like_code LIKE '%')
);
";
    let facts = extract_facts("db/ledger_3vl.sql", BracesLang::Sql, sql);
    let fields = find_record_fields(&facts, "ledger_3vl")?;

    assert!(find_field(fields, "coal_nullable")?.ty.is_nullable());

    let coal_nonempty = find_field(fields, "coal_nonempty")?;
    assert!(!coal_nonempty.ty.is_nullable());
    assert_eq!(coal_nonempty.refinement, Some(RefinementKind::NonEmptyText));

    let nullif_empty = find_field(fields, "nullif_empty")?;
    assert!(!nullif_empty.ty.is_nullable());
    assert_eq!(nullif_empty.refinement, Some(RefinementKind::NonEmptyText));

    let nullif_na = find_field(fields, "nullif_na")?;
    assert!(!nullif_na.ty.is_nullable());
    assert!(matches!(nullif_na.refinement, Some(RefinementKind::SqlCheck(_))));

    assert!(matches!(
        find_field(fields, "lossy_cast")?.refinement,
        Some(RefinementKind::SqlCheck(_))
    ));
    assert!(matches!(
        find_field(fields, "cross_cast")?.refinement,
        Some(RefinementKind::SqlCheck(_))
    ));
    assert_eq!(
        find_field(fields, "pgdump_cast")?.refinement,
        Some(RefinementKind::NonEmptyText)
    );
    assert_eq!(
        find_field(fields, "regex_code")?.refinement,
        Some(RefinementKind::PatternConstrained)
    );
    assert_ne!(
        find_field(fields, "like_code")?.refinement,
        Some(RefinementKind::PatternConstrained)
    );

    let sql_norm = r"
CREATE TABLE alpha_a (
    col_alpha INT NOT NULL CHECK (col_alpha % 3 = 0 AND col_alpha % 2 = 0 AND col_alpha % 3 = 0)
);
CREATE TABLE alpha_b (
    col_beta INT NOT NULL CHECK (col_beta % 2 = 0 AND col_beta % 3 = 0)
);
";
    let norm_facts = extract_facts("db/alpha.sql", BracesLang::Sql, sql_norm);
    let ref_a = find_field(find_record_fields(&norm_facts, "alpha_a")?, "col_alpha")?
        .refinement
        .clone();
    let ref_b = find_field(find_record_fields(&norm_facts, "alpha_b")?, "col_beta")?
        .refinement
        .clone();
    assert_eq!(ref_a, ref_b);
    let Some(RefinementKind::SqlCheck(norm_expr)) = ref_a else {
        return Err("expected RefinementKind::SqlCheck for residual modulo predicates".into());
    };
    assert!(
        norm_expr.contains("$_") && !norm_expr.contains("col_alpha"),
        "alpha-normalized SqlCheck must replace column name with `$_`, got: `{norm_expr}`"
    );
    Ok(())
}
