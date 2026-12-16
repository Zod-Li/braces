use std::collections::BTreeSet;

use braces_ir::{AlgebraicDeclaration, ContractField, to_canonical_snake_case};
use sqlparser::ast::{
    ColumnOption, Expr, Statement, TableConstraint, UserDefinedTypeRepresentation,
};
use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::sql_check::{
    collect_expr_column_names, extract_column_check_refinement, has_col_not_null_check,
};
use crate::type_norm::normalize_sql_type_rich;

/// Extracts SQL table and enum declarations fail-closed, returning parse errors instead of silently ignoring them.
#[must_use]
pub fn extract_sql_declarations_with_errors(
    rel_path: &str,
    source: &str,
) -> (Vec<AlgebraicDeclaration>, Vec<String>) {
    let pg = PostgreSqlDialect {};
    let parsed = Parser::parse_sql(&pg, source).or_else(|pg_err| {
        let generic = GenericDialect {};
        Parser::parse_sql(&generic, source).map_err(|_| pg_err)
    });
    let stmts = match parsed {
        Ok(s) => s,
        Err(err) => {
            return (
                Vec::new(),
                vec![format!("SQL parse error in `{rel_path}`: {err}")],
            );
        }
    };

    let mut out = Vec::new();
    for stmt in stmts {
        if let Some(decl) = convert_sql_statement(rel_path, source, stmt) {
            out.push(decl);
        }
    }
    (out, Vec::new())
}

fn convert_sql_statement(
    rel_path: &str,
    source: &str,
    stmt: Statement,
) -> Option<AlgebraicDeclaration> {
    match stmt {
        Statement::CreateTable(ct) => {
            let table_name = ct
                .name
                .0
                .last()
                .map_or_else(|| ct.name.to_string(), ToString::to_string)
                .trim_matches(['"', '`'])
                .to_string();
            let line = find_sql_decl_line(source, "TABLE", &table_name);
            let pk_cols = extract_table_pk_columns(&ct.constraints);
            let table_checks = extract_table_check_exprs(&ct.constraints);
            let fields = ct
                .columns
                .iter()
                .map(|col| build_sql_field(col, &pk_cols, &table_checks))
                .collect();
            Some(AlgebraicDeclaration::Record {
                name: table_name,
                lang: "sql".to_string(),
                file_path: rel_path.to_string(),
                line,
                fields,
            })
        }
        Statement::CreateType {
            name,
            representation: Some(UserDefinedTypeRepresentation::Enum { labels }),
        } => {
            let enum_name = name
                .0
                .last()
                .map_or_else(|| name.to_string(), ToString::to_string)
                .trim_matches(['"', '`'])
                .to_string();
            let line = find_sql_decl_line(source, "TYPE", &enum_name);
            let variants = labels.into_iter().map(|l| l.value).collect();
            Some(AlgebraicDeclaration::Enum {
                name: enum_name,
                lang: "sql".to_string(),
                file_path: rel_path.to_string(),
                line,
                variants,
            })
        }
        _ => None,
    }
}

fn build_sql_field(
    col: &sqlparser::ast::ColumnDef,
    pk_cols: &BTreeSet<String>,
    table_checks: &[&Expr],
) -> ContractField {
    let orig = col.name.value.clone();
    let lower_orig = orig.to_ascii_lowercase();
    let not_null = pk_cols.contains(&lower_orig)
        || is_sql_serial_type(&col.data_type)
        || has_col_not_null_check(col, &lower_orig, table_checks)
        || col.options.iter().any(|opt| {
            matches!(
                opt.option,
                ColumnOption::NotNull | ColumnOption::PrimaryKey(_)
            )
        });
    let mut norm = normalize_sql_type_rich(&col.data_type, not_null, &orig);
    norm.refinement =
        extract_column_check_refinement(col, &lower_orig, table_checks).or(norm.refinement);
    ContractField {
        canonical_name: to_canonical_snake_case(&orig),
        ty: norm.ty,
        original_name: orig,
        numeric_meta: norm.numeric_meta,
        refinement: norm.refinement,
    }
}

fn is_sql_serial_type(data_type: &sqlparser::ast::DataType) -> bool {
    matches!(
        data_type.to_string().trim().to_ascii_lowercase().as_str(),
        "serial" | "bigserial" | "smallserial" | "serial2" | "serial4" | "serial8"
    )
}

fn extract_table_pk_columns(constraints: &[TableConstraint]) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    for c in constraints {
        if let TableConstraint::PrimaryKey(pk) = c {
            for idx_col in &pk.columns {
                collect_expr_column_names(&idx_col.column.expr, &mut cols);
            }
        }
    }
    cols
}

fn extract_table_check_exprs(constraints: &[TableConstraint]) -> Vec<&Expr> {
    constraints
        .iter()
        .filter_map(|c| match c {
            TableConstraint::Check(chk) => Some(chk.expr.as_ref()),
            _ => None,
        })
        .collect()
}

fn find_sql_decl_line(source: &str, keyword: &str, name: &str) -> u32 {
    let lower_kw = keyword.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    for (idx, line) in source.lines().enumerate() {
        let low = line.to_ascii_lowercase();
        if low.contains("create") && low.contains(&lower_kw) && low.contains(&lower_name) {
            return u32::try_from(idx + 1).unwrap_or(1);
        }
    }
    1
}
