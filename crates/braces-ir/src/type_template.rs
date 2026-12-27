use crate::NewtypeFacts;
use crate::type_lex::{skip_type_literal_quote, split_top_level_args};
use crate::type_utils::{is_rust_lifetime_arg, split_outer_generic, strip_outer_parens};

/// Rewrites standalone type-parameter identifiers in `body` into positional `$0`/`$1` template
/// placeholders while skipping quoted string/char literals and `.member` accesses.
#[must_use]
pub fn templatize_type_params(body: &str, param_names: &[String]) -> String {
    if param_names.is_empty() {
        return body.to_string();
    }
    let pairs: Vec<(String, Option<String>)> =
        param_names.iter().map(|n| (n.clone(), None)).collect();
    templatize_type_params_with_defaults(body, &pairs)
}

/// Rewrites standalone type-parameter identifiers in `body` into positional `$idx` or
/// `${idx=default}` template placeholders while skipping quoted literals and `.member`/`'lifetime`.
#[must_use]
pub fn templatize_type_params_with_defaults(
    body: &str,
    params: &[(String, Option<String>)],
) -> String {
    if params.is_empty() {
        return body.to_string();
    }
    let placeholders = build_param_placeholders(params);
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, i) {
            if let Some(seg) = body.get(i..next) {
                out.push_str(seg);
            }
            i = next;
        } else if is_ident_start(bytes[i]) {
            i = push_templatized_ident(body, i, params, &placeholders, &mut out);
        } else {
            let ch = body.get(i..).and_then(|s| s.chars().next()).unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn build_param_placeholders(params: &[(String, Option<String>)]) -> Vec<String> {
    let mut out = Vec::with_capacity(params.len());
    for (idx, (_, def_opt)) in params.iter().enumerate() {
        match def_opt {
            Some(def) if !def.trim().is_empty() => {
                let def_templ = templatize_type_params_with_defaults(def.trim(), &params[..idx]);
                out.push(format!("${{{idx}={def_templ}}}"));
            }
            _ => out.push(format!("${idx}")),
        }
    }
    out
}

fn push_templatized_ident(
    body: &str,
    start: usize,
    params: &[(String, Option<String>)],
    placeholders: &[String],
    out: &mut String,
) -> usize {
    let bytes = body.as_bytes();
    let mut end = start + 1;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    let ident = body.get(start..end).unwrap_or("");
    let preceded_by_sigil = start > 0 && matches!(bytes[start - 1], b'.' | b'\'' | b'$' | b':');
    if !preceded_by_sigil
        && let Some(idx) = params.iter().position(|(p, _)| p == ident)
    {
        out.push_str(&placeholders[idx]);
    } else {
        out.push_str(ident);
    }
    end
}

/// Substitutes positional `$0`/`${0=default}` generic parameter placeholders inside `template`
/// against the concrete outer generic arguments of `applied_type` (e.g. `MaybeNull<number>`,
/// `Maybe[float]`, or `SneakyDefault` using its embedded default).
///
/// Returns `Some(template.to_string())` unchanged when `template` contains no unquoted
/// placeholders, or `None` (Fail-Closed) when a required placeholder cannot be instantiated.
#[must_use]
pub fn substitute_type_template(template: &str, applied_type: &str) -> Option<String> {
    if !template_has_positional_placeholder(template) {
        return Some(template.to_string());
    }
    let args: Vec<&str> = split_outer_generic(strip_outer_parens(applied_type.trim()))
        .map(|(_, inner)| {
            split_top_level_args(inner, b',')
                .into_iter()
                .filter(|a| !is_rust_lifetime_arg(a))
                .collect()
        })
        .unwrap_or_default();
    expand_template_with_args(template, &args, 0)
}

/// Instantiates positional `$0`/`${0=default}` generic carrier placeholders in [`NewtypeFacts`]
/// against the concrete outer generic arguments of `applied_type` (e.g. `WithTag<"USD", number>`).
///
/// Returns `None` if `facts.inner_type` contains an uninstantiated required `$idx` placeholder and
/// `applied_type` lacks a matching concrete generic argument.
#[must_use]
pub fn instantiate_newtype_facts(facts: &NewtypeFacts, applied_type: &str) -> Option<NewtypeFacts> {
    let inner_type = substitute_type_template(&facts.inner_type, applied_type)?;
    Some(NewtypeFacts {
        inner_type,
        ..facts.clone()
    })
}

fn template_has_positional_placeholder(template: &str) -> bool {
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'$' && is_placeholder_start(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_placeholder_start(bytes: &[u8], i: usize) -> bool {
    bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
        || (bytes.get(i + 1) == Some(&b'{') && bytes.get(i + 2).is_some_and(u8::is_ascii_digit))
}

fn expand_template_with_args(template: &str, args: &[&str], depth: u8) -> Option<String> {
    if depth > 6 {
        return None;
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, i) {
            if let Some(seg) = template.get(i..next) {
                out.push_str(seg);
            }
            i = next;
            continue;
        }
        if bytes[i] == b'$' && is_placeholder_start(bytes, i) {
            i = expand_single_placeholder(template, i, args, depth, &mut out)?;
            continue;
        }
        let ch = template
            .get(i..)
            .and_then(|s| s.chars().next())
            .unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn expand_single_placeholder(
    template: &str,
    i: usize,
    args: &[&str],
    depth: u8,
    out: &mut String,
) -> Option<usize> {
    let bytes = template.as_bytes();
    if bytes.get(i + 1) == Some(&b'{') {
        return expand_defaulted_placeholder(template, i, args, depth, out);
    }
    let mut end = i + 1;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let idx = template.get(i + 1..end)?.parse::<usize>().ok()?;
    out.push_str(args.get(idx)?);
    Some(end)
}

fn expand_defaulted_placeholder(
    template: &str,
    i: usize,
    args: &[&str],
    depth: u8,
    out: &mut String,
) -> Option<usize> {
    let bytes = template.as_bytes();
    let mut eq = i + 2;
    while eq < bytes.len() && bytes[eq].is_ascii_digit() {
        eq += 1;
    }
    if bytes.get(eq) != Some(&b'=') {
        return None;
    }
    let idx = template.get(i + 2..eq)?.parse::<usize>().ok()?;
    let close = find_matching_brace(bytes, eq + 1)?;
    if let Some(arg) = args.get(idx) {
        out.push_str(arg);
    } else {
        let inner = template.get(eq + 1..close)?;
        let def_expanded = expand_template_with_args(inner, args, depth + 1)?;
        out.push_str(&def_expanded);
    }
    Some(close + 1)
}

fn find_matching_brace(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let mut brace_depth = 1usize;
    while pos < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, pos) {
            pos = next;
            continue;
        }
        if bytes[pos] == b'{' {
            brace_depth += 1;
        } else if bytes[pos] == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                return Some(pos);
            }
        }
        pos += 1;
    }
    None
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
