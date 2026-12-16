use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::to_canonical_snake_case;
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::py_decl::extract_py_plain_string_raw;

pub(crate) fn rust_field_is_serde_skipped(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let attrs = collect_preceding_rust_attrs(node);
    let mut skip_ser = false;
    let mut skip_de = false;
    for raw in &attrs {
        if !raw.contains("serde(") {
            continue;
        }
        if serde_attr_has_bare_flag(raw, "skip") {
            return true;
        }
        if serde_attr_has_bare_flag(raw, "skip_serializing") {
            skip_ser = true;
        }
        if serde_attr_has_bare_flag(raw, "skip_deserializing") {
            skip_de = true;
        }
    }
    skip_ser && skip_de
}

fn serde_attr_has_bare_flag(raw: &str, flag: &str) -> bool {
    let Some((_, inside)) = raw.split_once("serde(") else {
        return false;
    };
    let body = inside.rsplit_once(')').map_or(inside, |(b, _)| b);
    body.split(',').any(|part| part.trim() == flag)
}

pub(crate) fn extract_rust_serde_attr_value(
    node: &Node<'_, StrDoc<BracesLang>>,
    key: &str,
) -> Option<String> {
    for raw in collect_preceding_rust_attrs(node) {
        if !raw.contains("serde(") {
            continue;
        }
        if let Some(val) = extract_quoted_kv(&raw, key) {
            return Some(val);
        }
    }
    None
}

fn collect_preceding_rust_attrs(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut out = Vec::new();
    for child in node.children().filter(|c| c.kind() == "attribute_item") {
        out.push(braces_syntax::strip_rust_comments(&child.text()));
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            out.push(braces_syntax::strip_rust_comments(&sib.text()));
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    out
}

pub(crate) fn apply_serde_rename_all(ident: &str, rule: Option<&str>) -> String {
    let Some(mode) = rule else {
        return ident.to_string();
    };
    let snake = to_canonical_snake_case(ident);
    match mode {
        "camelCase" => snake_to_camel(&snake, false),
        "PascalCase" => snake_to_camel(&snake, true),
        "SCREAMING_SNAKE_CASE" => snake.to_ascii_uppercase(),
        "kebab-case" => snake.replace('_', "-"),
        "SCREAMING-KEBAB-CASE" => snake.replace('_', "-").to_ascii_uppercase(),
        "lowercase" => snake.replace('_', ""),
        "UPPERCASE" => snake.replace('_', "").to_ascii_uppercase(),
        "snake_case" => snake,
        _ => ident.to_string(),
    }
}

fn snake_to_camel(snake: &str, upper_first: bool) -> String {
    let mut out = String::with_capacity(snake.len());
    for (idx, part) in snake.split('_').filter(|s| !s.is_empty()).enumerate() {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            if idx == 0 && !upper_first {
                out.push(first.to_ascii_lowercase());
            } else {
                out.push(first.to_ascii_uppercase());
            }
            out.push_str(chars.as_str());
        }
    }
    out
}

pub(crate) fn is_python_field_excluded(assign: &Node<'_, StrDoc<BracesLang>>) -> bool {
    for node in assign.dfs() {
        if node.kind() != "call" {
            continue;
        }
        let (Some(func), Some(args)) = (node.field("function"), node.field("arguments")) else {
            continue;
        };
        if func.text().trim().rsplit('.').next() != Some("Field") {
            continue;
        }
        for kw in args.children().filter(|c| c.kind() == "keyword_argument") {
            if kw.field("name").is_some_and(|n| n.text().trim() == "exclude")
                && kw.field("value").is_some_and(is_py_true_node)
            {
                return true;
            }
        }
    }
    false
}

fn is_py_true_node(mut node: Node<'_, StrDoc<BracesLang>>) -> bool {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.children().find(is_non_comment_named) else {
            break;
        };
        node = inner;
    }
    node.kind() == "true"
}

pub(crate) fn extract_python_field_alias(assign: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let mut ser_alias = None;
    let mut alias = None;
    let mut val_alias = None;
    for node in assign.dfs() {
        if node.kind() != "call" {
            continue;
        }
        let (Some(func), Some(args)) = (node.field("function"), node.field("arguments")) else {
            continue;
        };
        if func.text().trim().rsplit('.').next() != Some("Field") {
            continue;
        }
        collect_py_field_aliases(&args, &mut ser_alias, &mut alias, &mut val_alias);
    }
    ser_alias.or(alias).or(val_alias)
}

fn collect_py_field_aliases(
    args: &Node<'_, StrDoc<BracesLang>>,
    ser_alias: &mut Option<String>,
    alias: &mut Option<String>,
    val_alias: &mut Option<String>,
) {
    for kw in args.children().filter(|c| c.kind() == "keyword_argument") {
        let (Some(name_n), Some(val_n)) = (kw.field("name"), kw.field("value")) else {
            continue;
        };
        let Some(clean) = extract_py_plain_string_raw(&val_n)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        match name_n.text().trim() {
            "serialization_alias" if ser_alias.is_none() => *ser_alias = Some(clean),
            "alias" if alias.is_none() => *alias = Some(clean),
            "validation_alias" if val_alias.is_none() => *val_alias = Some(clean),
            _ => {}
        }
    }
}

pub(crate) fn go_json_or_field_name(
    decl: &Node<'_, StrDoc<BracesLang>>,
    fallback: &str,
) -> Option<String> {
    if let Some(tag) = decl.field("tag") {
        let raw = tag.text();
        if let Some((_, after)) = raw.split_once("json:\"")
            && let Some((tag_val, _)) = after.split_once('"')
        {
            if tag_val.trim() == "-" {
                return None;
            }
            let name = tag_val.split(',').next().unwrap_or_default().trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    Some(fallback.trim().to_string())
}

pub(crate) fn extract_quoted_kv(raw: &str, key: &str) -> Option<String> {
    let mut search = raw;
    while let Some(pos) = search.find(key) {
        let prev_ok = pos == 0
            || !search[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let rest = &search[pos + key.len()..];
        if prev_ok
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
            && let Some(val) = extract_leading_quoted(after_eq.trim_start())
        {
            return Some(val);
        }
        search = rest;
    }
    None
}

fn extract_leading_quoted(s: &str) -> Option<String> {
    let quote = s.chars().next().filter(|&c| c == '"' || c == '\'')?;
    let rest = &s[quote.len_utf8()..];
    let (body, _) = rest.split_once(quote)?;
    let clean = body.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}
