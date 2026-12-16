use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractField, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, RefinementKind,
};
use braces_semantic::{extract_file_semantic_facts_with_registry, verify_contract_bindings};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_sql_facts(rel_path: &str, source: &str) -> FileSemanticFacts {
    let root = AstGrep::new(source, BracesLang::Sql);
    let type_env = ScopedTypeEnv::build(BracesLang::Sql, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang: BracesLang::Sql,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, &DagConfig::default(), None)
}

fn find_field<'a>(
    facts: &'a FileSemanticFacts,
    table: &str,
    col: &str,
) -> Result<&'a ContractField, String> {
    let fields = facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == table => {
                Some(fields.as_slice())
            }
            _ => None,
        })
        .ok_or_else(|| format!("missing SQL table `{table}`"))?;
    fields
        .iter()
        .find(|f| f.canonical_name == col)
        .ok_or_else(|| format!("missing column `{col}` in `{table}`"))
}

fn precision_binding(
    name: &str,
    path_a: &str,
    sym_a: &str,
    path_b: &str,
    sym_b: &str,
) -> ContractsConfig {
    ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: name.to_owned(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Sql,
                    path: path_a.to_owned(),
                    symbol: sym_a.to_owned(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Sql,
                    path: path_b.to_owned(),
                    symbol: sym_b.to_owned(),
                },
            ],
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::LosslessNumericPrecision,
            ],
            field_aliases: BTreeMap::new(),
        }],
    }
}

// ============================================================================
// P1-5 — Decimal integer-digit precision loss in LosslessNumericPrecision
//        and SQL CHECK lossless numeric cast guard
// ============================================================================

#[test]
fn round21_p1_5_decimal_integer_digit_precision_loss_in_contract_bindings() {
    let base = extract_sql_facts(
        "db/base.sql",
        "CREATE TABLE ledger (amount NUMERIC(10, 2) NOT NULL);\n",
    );
    let narrow_same_p = extract_sql_facts(
        "db/narrow_same_p.sql",
        "CREATE TABLE ledger_a (amount NUMERIC(10, 8) NOT NULL);\n",
    );
    let narrow_higher_p = extract_sql_facts(
        "db/narrow_higher_p.sql",
        "CREATE TABLE ledger_b (amount NUMERIC(12, 6) NOT NULL);\n",
    );
    let wide_safe = extract_sql_facts(
        "db/wide_safe.sql",
        "CREATE TABLE ledger_c (amount NUMERIC(18, 4) NOT NULL);\n",
    );

    // NUMERIC(10, 2) (8 int digits) vs NUMERIC(10, 8) (2 int digits) -> contract-precision-loss
    let rep_a = verify_contract_bindings(
        &[base.clone(), narrow_same_p],
        &precision_binding("p10s2-vs-p10s8", "db/base.sql", "ledger", "db/narrow_same_p.sql", "ledger_a"),
    );
    assert!(
        rep_a
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss"),
        "NUMERIC(10,2) vs NUMERIC(10,8) narrows integer digits 8->2 and must emit contract-precision-loss, got: {:?}",
        rep_a.findings
    );

    // NUMERIC(10, 2) (8 int digits) vs NUMERIC(12, 6) (6 int digits) -> contract-precision-loss
    let rep_b = verify_contract_bindings(
        &[base.clone(), narrow_higher_p],
        &precision_binding("p10s2-vs-p12s6", "db/base.sql", "ledger", "db/narrow_higher_p.sql", "ledger_b"),
    );
    assert!(
        rep_b
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss"),
        "NUMERIC(10,2) vs NUMERIC(12,6) narrows integer digits 8->6 and must emit contract-precision-loss, got: {:?}",
        rep_b.findings
    );

    // NUMERIC(10, 2) (8 int, 2 frac) vs NUMERIC(18, 4) (14 int >= 8, 4 frac >= 2) -> NO precision loss
    let rep_c = verify_contract_bindings(
        &[base, wide_safe],
        &precision_binding("p10s2-vs-p18s4", "db/base.sql", "ledger", "db/wide_safe.sql", "ledger_c"),
    );
    assert!(
        !rep_c
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss"),
        "NUMERIC(10,2) vs NUMERIC(18,4) widens both integer and fractional digits and must not report precision loss, got: {:?}",
        rep_c.findings
    );
}

#[test]
fn round21_p1_5_sql_check_numeric_cast_integer_digit_lossless_guard() -> TestResult {
    let sql = r"
CREATE TABLE amounts (
    lossy_int_narrow NUMERIC(10, 8) NOT NULL CHECK (CAST(lossy_int_narrow AS NUMERIC(10, 9)) > 0),
    lossless_widen NUMERIC(10, 2) NOT NULL CHECK (CAST(lossless_widen AS NUMERIC(18, 4)) > 0),
    lossless_unbounded NUMERIC(10, 2) NOT NULL CHECK (CAST(lossless_unbounded AS NUMERIC) > 0)
);
";
    let facts = extract_sql_facts("db/amounts.sql", sql);

    let lossy = find_field(&facts, "amounts", "lossy_int_narrow")?;
    assert!(
        matches!(lossy.refinement, Some(RefinementKind::SqlCheck(_))),
        "CAST(NUMERIC(10,8) AS NUMERIC(10,9)) narrows integer digits 2->1 and must fall back to SqlCheck, got: {:?}",
        lossy.refinement
    );

    let widen = find_field(&facts, "amounts", "lossless_widen")?;
    assert_eq!(
        widen.refinement,
        Some(RefinementKind::Positive),
        "CAST(NUMERIC(10,2) AS NUMERIC(18,4)) > 0 is lossless and must reduce to Positive"
    );

    let unbounded = find_field(&facts, "amounts", "lossless_unbounded")?;
    assert_eq!(
        unbounded.refinement,
        Some(RefinementKind::Positive),
        "CAST(NUMERIC(10,2) AS NUMERIC) > 0 is lossless and must reduce to Positive"
    );
    Ok(())
}
