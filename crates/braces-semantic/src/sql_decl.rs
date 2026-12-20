use std::collections::BTreeSet;

use braces_ir::{AlgebraicDeclaration, ContractField, to_canonical_snake_case};
use sqlparser::ast::{
    ColumnOption, DataType, Expr, Statement, TableConstraint, UserDefinedTypeRepresentation,
};
use sqlparser::dialect::{ClickHouseDialect, GenericDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::sql_check::{
    collect_expr_column_names, extract_column_check_refinement, has_col_not_null_check,
};
use crate::type_norm::normalize_sql_type_rich;

/// Extracts SQL table and enum declarations fail-closed across Postgres and `ClickHouse` dialects.
#[must_use]
pub fn extract_sql_declarations_with_errors(
    rel_path: &str,
    source: &str,
) -> (Vec<AlgebraicDeclaration>, Vec<String>) {
    let is_ch = is_clickhouse_ddl(source);
    let parsed = if is_ch {
        let ch = ClickHouseDialect {};
        let cleaned = strip_clickhouse_table_clauses(source);
        Parser::parse_sql(&ch, &cleaned)
            .or_else(|_| Parser::parse_sql(&ch, source))
            .or_else(|ch_err| Parser::parse_sql(&GenericDialect {}, &cleaned).map_err(|_| ch_err))
    } else {
        let pg = PostgreSqlDialect {};
        Parser::parse_sql(&pg, source)
            .or_else(|pg_err| Parser::parse_sql(&GenericDialect {}, source).map_err(|_| pg_err))
    };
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
        if let Some(decl) = convert_sql_statement(rel_path, source, stmt, is_ch) {
            out.push(decl);
        }
    }
    (out, Vec::new())
}

/// `< 2ms` lexical Immutability Witness scanner: extracts lowercased table names mutated via
/// `ALTER TABLE`, `DROP TABLE`, `RENAME TABLE`, or procedural `DO $$ ... $$` DDL blocks.
#[must_use]
pub fn scan_sql_mutated_targets(source: &str) -> Vec<String> {
    let mut targets = BTreeSet::new();
    let tokens = tokenize_sql_words(source);
    let mut i = 0;
    while i < tokens.len() {
        let low = tokens[i].to_ascii_lowercase();
        if matches!(low.as_str(), "alter" | "drop" | "rename")
            && tokens
                .get(i + 1)
                .is_some_and(|w| w.eq_ignore_ascii_case("table"))
            && let Some(tbl) = extract_table_name_after(&tokens, i + 2)
        {
            targets.insert(tbl);
        }
        i += 1;
    }
    targets.into_iter().collect()
}

fn tokenize_sql_words(source: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_line_comment = false;
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            flush_word(&mut cur, &mut words);
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'"' | b'`') {
            cur.push(b as char);
        } else {
            flush_word(&mut cur, &mut words);
        }
        i += 1;
    }
    flush_word(&mut cur, &mut words);
    words
}

fn flush_word(cur: &mut String, words: &mut Vec<String>) {
    if !cur.is_empty() {
        words.push(std::mem::take(cur));
    }
}

fn extract_table_name_after(tokens: &[String], mut idx: usize) -> Option<String> {
    while let Some(tok) = tokens.get(idx) {
        let low = tok.to_ascii_lowercase();
        if matches!(low.as_str(), "if" | "exists" | "only") {
            idx += 1;
            continue;
        }
        let cleaned = tok
            .rsplit('.')
            .next()
            .unwrap_or(tok)
            .trim_matches(['"', '`'])
            .to_ascii_lowercase();
        return (!cleaned.is_empty()).then_some(cleaned);
    }
    None
}

fn is_clickhouse_ddl(source: &str) -> bool {
    let upper = source.to_ascii_uppercase();
    upper.contains("MERGETREE")
        || upper.contains("LOWCARDINALITY(")
        || upper.contains("NULLABLE(")
        || upper.contains("DATETIME64(")
        || (upper.contains("ENGINE") && upper.contains("ORDER BY"))
}

fn strip_clickhouse_table_clauses(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("TTL ") || upper.starts_with("SETTINGS ") {
            continue;
        }
        out.push_str(&strip_inline_codec(line));
        out.push('\n');
    }
    out
}

fn strip_inline_codec(line: &str) -> String {
    let upper = line.to_ascii_uppercase();
    let Some(pos) = upper.find("CODEC(") else {
        return line.to_string();
    };
    let tail = &line[pos + 6..];
    let mut depth = 1usize;
    let mut end_offset = tail.len();
    for (idx, ch) in tail.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end_offset = idx + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    format!("{}{}", line[..pos].trim_end(), &tail[end_offset..])
}

fn convert_sql_statement(
    rel_path: &str,
    source: &str,
    stmt: Statement,
    is_ch: bool,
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
                .map(|col| build_sql_field(col, &pk_cols, &table_checks, is_ch))
                .collect();
            Some(AlgebraicDeclaration::Record {
                name: table_name,
                lang: if is_ch { "clickhouse" } else { "sql" }.to_string(),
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
    is_ch: bool,
) -> ContractField {
    let orig = col.name.value.clone();
    let lower_orig = orig.to_ascii_lowercase();
    let (effective_dt, ch_nullable) = if is_ch {
        unwrap_clickhouse_wrapper(&col.data_type)
    } else {
        (col.data_type.clone(), false)
    };
    let explicit_null = col
        .options
        .iter()
        .any(|opt| matches!(opt.option, ColumnOption::Null));
    let explicit_not_null = pk_cols.contains(&lower_orig)
        || is_sql_serial_type(&effective_dt)
        || has_col_not_null_check(col, &lower_orig, table_checks)
        || col.options.iter().any(|opt| {
            matches!(
                opt.option,
                ColumnOption::NotNull | ColumnOption::PrimaryKey(_)
            )
        });
    let not_null = if is_ch {
        !ch_nullable && !explicit_null
    } else {
        explicit_not_null
    };
    let mut norm = normalize_sql_type_rich(&effective_dt, not_null, &orig);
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

fn unwrap_clickhouse_wrapper(dt: &DataType) -> (DataType, bool) {
    let raw = dt.to_string();
    let trimmed = raw.trim();
    if let Some(inner) = strip_wrapper_call(trimmed, "LowCardinality") {
        if let Some(null_inner) = strip_wrapper_call(inner, "Nullable") {
            return (reparse_ch_type(null_inner, dt), true);
        }
        return (reparse_ch_type(inner, dt), false);
    }
    if let Some(inner) = strip_wrapper_call(trimmed, "Nullable") {
        return (reparse_ch_type(inner, dt), true);
    }
    (dt.clone(), false)
}

fn strip_wrapper_call<'a>(raw: &'a str, wrapper: &str) -> Option<&'a str> {
    let prefix = format!("{wrapper}(");
    if raw.len() > prefix.len() + 1
        && raw[..prefix.len()].eq_ignore_ascii_case(&prefix)
        && raw.ends_with(')')
    {
        Some(raw[prefix.len()..raw.len() - 1].trim())
    } else {
        None
    }
}

fn reparse_ch_type(inner: &str, fallback: &DataType) -> DataType {
    let probe = format!("CREATE TABLE _t (c {inner})");
    if let Ok(stmts) = Parser::parse_sql(&ClickHouseDialect {}, &probe)
        && let Some(Statement::CreateTable(ct)) = stmts.into_iter().next()
        && let Some(col) = ct.columns.into_iter().next()
    {
        return col.data_type;
    }
    fallback.clone()
}

fn is_sql_serial_type(data_type: &DataType) -> bool {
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
