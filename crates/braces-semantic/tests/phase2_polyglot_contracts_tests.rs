use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts,
};
use braces_semantic::{extract_file_semantic_facts_with_registry, verify_contract_bindings};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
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
    extract_file_semantic_facts_with_registry(&unit, cfg, None)
}

fn src(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn schedule_binding() -> ContractsConfig {
    ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Schedule".to_owned(),
            invariants: vec![
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::CompleteFields,
            ],
            sources: vec![
                src(ContractLang::Sql, "db/schedules.sql", "schedules"),
                src(ContractLang::Rust, "rust/schedule.rs", "Schedule"),
                src(ContractLang::Python, "py/schedule.py", "Schedule"),
            ],
            field_aliases: BTreeMap::new(),
        }],
    }
}

#[test]
fn rust_naive_date_and_python_datetime_date_match_sql_date_and_catch_nullability_drift() {
    let dag = DagConfig::default();
    let sql_src = "CREATE TABLE schedules (\n  trade_date DATE NOT NULL,\n  settle_date DATE\n);\n";
    let rust_ok =
        "pub struct Schedule {\n  pub trade_date: NaiveDate,\n  pub settle_date: Option<NaiveDate>,\n}\n";
    let py_ok = "import datetime\nfrom pydantic import BaseModel\nclass Schedule(BaseModel):\n    trade_date: datetime.date\n    settle_date: datetime.date | None\n";

    let cfg = schedule_binding();
    let ok_facts = vec![
        extract_facts("db/schedules.sql", BracesLang::Sql, sql_src, &dag),
        extract_facts("rust/schedule.rs", BracesLang::Rust, rust_ok, &dag),
        extract_facts("py/schedule.py", BracesLang::Python, py_ok, &dag),
    ];
    let ok_report = verify_contract_bindings(&ok_facts, &cfg);
    assert_eq!(ok_report.findings.len(), 0, "got: {:#?}", ok_report.findings);

    let rust_drift =
        "pub struct Schedule {\n  pub trade_date: Option<NaiveDate>,\n  pub settle_date: Option<NaiveDate>,\n}\n";
    let drift_facts = vec![
        extract_facts("db/schedules.sql", BracesLang::Sql, sql_src, &dag),
        extract_facts("rust/schedule.rs", BracesLang::Rust, rust_drift, &dag),
        extract_facts("py/schedule.py", BracesLang::Python, py_ok, &dag),
    ];
    assert_ne!(verify_contract_bindings(&drift_facts, &cfg).findings.len(), 0);
}
