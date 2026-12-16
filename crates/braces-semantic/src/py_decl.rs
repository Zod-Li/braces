use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::RefinementKind;
use braces_syntax::{BracesLang, is_non_comment_named};

/// Priority ranking of refinements so stronger constraints always dominate weaker ones.
#[must_use]
pub(crate) fn refinement_priority(kind: &RefinementKind) -> u8 {
    match kind {
        RefinementKind::PatternConstrained => 6,
        RefinementKind::NonEmptyText | RefinementKind::Positive => 5,
        RefinementKind::NonNegative | RefinementKind::NonZero => 4,
        RefinementKind::BoundedRange => 3,
        RefinementKind::SqlCheck(_) => 2,
        RefinementKind::BrandedNewtype => 1,
    }
}

/// Merges two optional refinements by choosing the higher-priority (more specific) constraint.
#[must_use]
pub(crate) fn merge_refinement_priority(
    a: Option<RefinementKind>,
    b: Option<RefinementKind>,
) -> Option<RefinementKind> {
    match (a, b) {
        (Some(ra), Some(rb)) => Some(if refinement_priority(&rb) > refinement_priority(&ra) {
            rb
        } else {
            ra
        }),
        (Some(r), None) | (None, Some(r)) => Some(r),
        (None, None) => None,
    }
}

/// Extracts Pydantic / `annotated-types` refinement constraints from Python type annotations and RHS calls.
#[must_use]
pub(crate) fn detect_python_ast_refinement(
    ty: &Node<'_, StrDoc<BracesLang>>,
    rhs: Option<&Node<'_, StrDoc<BracesLang>>>,
) -> Option<RefinementKind> {
    let mut best: Option<(u8, RefinementKind)> = None;
    scan_py_refinement_subtree(ty, &mut best);
    if let Some(val) = rhs {
        scan_py_refinement_subtree(val, &mut best);
    }
    best.map(|(_, kind)| kind)
}

fn scan_py_refinement_subtree(
    root: &Node<'_, StrDoc<BracesLang>>,
    best: &mut Option<(u8, RefinementKind)>,
) {
    for node in root.dfs() {
        if node.kind() != "call" {
            continue;
        }
        let (Some(func), Some(args)) = (node.field("function"), node.field("arguments")) else {
            continue;
        };
        let fn_txt = func.text();
        let callee = fn_txt.trim().rsplit('.').next().unwrap_or("");
        match callee {
            "Field" | "conint" | "confloat" | "condecimal" | "constr" | "StringConstraints"
            | "Interval" => inspect_py_kwarg_refinements(&args, best),
            "Len" => inspect_py_len_call(&args, best),
            "Gt" | "Ge" | "Lt" | "Le" | "MinLen" | "MaxLen" | "MultipleOf" => {
                inspect_py_single_constraint_call(callee, &args, best);
            }
            _ => {}
        }
    }
}

fn inspect_py_kwarg_refinements(
    args: &Node<'_, StrDoc<BracesLang>>,
    best: &mut Option<(u8, RefinementKind)>,
) {
    for kw in args.children().filter(|c| c.kind() == "keyword_argument") {
        let (Some(name_n), Some(val_n)) = (kw.field("name"), kw.field("value")) else {
            continue;
        };
        if is_py_none_node(&val_n) {
            continue;
        }
        let cand = classify_py_kwarg(name_n.text().trim(), &val_n);
        update_best_refinement(best, cand);
    }
}

fn classify_py_kwarg(
    key: &str,
    val_n: &Node<'_, StrDoc<BracesLang>>,
) -> Option<(u8, RefinementKind)> {
    match key {
        "gt" => classify_py_gt_node(val_n),
        "ge" => classify_py_ge_node(val_n),
        "lt" | "le" | "multiple_of" | "max_length" => Some((3, RefinementKind::BoundedRange)),
        "min_length" => {
            (eval_py_num_sign(val_n) == Some(1)).then_some((5, RefinementKind::NonEmptyText))
        }
        "pattern" | "regex" => {
            (!is_empty_py_string_node(val_n)).then_some((6, RefinementKind::PatternConstrained))
        }
        _ => None,
    }
}

fn inspect_py_len_call(
    args: &Node<'_, StrDoc<BracesLang>>,
    best: &mut Option<(u8, RefinementKind)>,
) {
    inspect_py_kwarg_refinements(args, best);
    let pos: Vec<_> = positional_call_args(args);
    if let Some(first) = pos.first()
        && !is_py_none_node(first)
        && eval_py_num_sign(first) == Some(1)
    {
        update_best_refinement(best, Some((5, RefinementKind::NonEmptyText)));
    }
    if let Some(second) = pos.get(1)
        && !is_py_none_node(second)
    {
        update_best_refinement(best, Some((3, RefinementKind::BoundedRange)));
    }
}

fn inspect_py_single_constraint_call(
    callee: &str,
    args: &Node<'_, StrDoc<BracesLang>>,
    best: &mut Option<(u8, RefinementKind)>,
) {
    let expected_kw = match callee {
        "Gt" => "gt",
        "Ge" => "ge",
        "Lt" => "lt",
        "Le" => "le",
        "MinLen" => "min_length",
        "MaxLen" => "max_length",
        "MultipleOf" => "multiple_of",
        _ => return,
    };
    let target = positional_call_args(args).into_iter().next().or_else(|| {
        args.children()
            .filter(|c| c.kind() == "keyword_argument")
            .find(|kw| kw.field("name").is_some_and(|n| n.text().trim() == expected_kw))
            .and_then(|kw| kw.field("value"))
    });
    let Some(val_n) = target else {
        return;
    };
    if is_py_none_node(&val_n) {
        return;
    }
    update_best_refinement(best, classify_py_kwarg(expected_kw, &val_n));
}

fn positional_call_args<'a>(args: &Node<'a, StrDoc<BracesLang>>) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    args.children()
        .filter(|c| is_non_comment_named(c) && c.kind() != "keyword_argument")
        .collect()
}

fn is_py_none_node(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_expression" {
        let Some(inner) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = inner;
    }
    cur.kind() == "none"
}

fn is_empty_py_string_node(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    extract_py_plain_string_raw(node).is_some_and(|s| s.is_empty())
}

fn classify_py_gt_node(val_n: &Node<'_, StrDoc<BracesLang>>) -> Option<(u8, RefinementKind)> {
    match eval_py_num_sign(val_n)? {
        1 | 0 => Some((5, RefinementKind::Positive)),
        _ => Some((3, RefinementKind::BoundedRange)),
    }
}

fn classify_py_ge_node(val_n: &Node<'_, StrDoc<BracesLang>>) -> Option<(u8, RefinementKind)> {
    match eval_py_num_sign(val_n)? {
        1 => Some((5, RefinementKind::Positive)),
        0 => Some((4, RefinementKind::NonNegative)),
        _ => Some((3, RefinementKind::BoundedRange)),
    }
}

/// Evaluates the sign (`-1`, `0`, `+1`) of a Python numeric AST expression including scientific
/// notation, hex/oct/bin literals, unary operators, parenthesized expressions, string numeric
/// literals, and `Decimal(...)` / `int(...)` / `float(...)` / `Fraction(...)` constructor calls.
pub(crate) fn eval_py_num_sign(node: &Node<'_, StrDoc<BracesLang>>) -> Option<i8> {
    match node.kind().as_ref() {
        "parenthesized_expression" => node
            .children()
            .find(is_non_comment_named)
            .and_then(|inner| eval_py_num_sign(&inner)),
        "unary_operator" => eval_py_unary_num_sign(node),
        "integer" | "float" => parse_signed_py_num_str(node.text().trim()),
        "string" => extract_py_plain_string_raw(node)
            .and_then(|raw| parse_signed_py_num_str(raw.trim())),
        "call" => eval_py_num_ctor_sign(node),
        _ => None,
    }
}

fn eval_py_unary_num_sign(node: &Node<'_, StrDoc<BracesLang>>) -> Option<i8> {
    let op_txt = node.field("operator").map(|n| n.text().trim().to_string())?;
    let arg = node.field("argument")?;
    let inner = eval_py_num_sign(&arg)?;
    match op_txt.as_str() {
        "+" => Some(inner),
        "-" => Some(-inner),
        _ => None,
    }
}

fn eval_py_num_ctor_sign(node: &Node<'_, StrDoc<BracesLang>>) -> Option<i8> {
    let func = node.field("function")?;
    let args = node.field("arguments")?;
    let fn_txt = func.text();
    let callee = fn_txt.trim().rsplit('.').next().unwrap_or("");
    if !matches!(callee, "Decimal" | "int" | "float" | "Fraction") {
        return None;
    }
    let pos = positional_call_args(&args);
    if callee == "Fraction" && pos.len() == 2 {
        let num = eval_py_num_sign(&pos[0])?;
        let den = eval_py_num_sign(&pos[1])?;
        return (den != 0).then_some(num * den);
    }
    if pos.len() == 1 {
        return eval_py_num_sign(&pos[0]);
    }
    None
}

/// Parses a signed Python numeric string (decimal, scientific notation, hex/oct/bin, underscores)
/// into its sign (`-1`, `0`, `+1`).
pub(crate) fn parse_signed_py_num_str(raw: &str) -> Option<i8> {
    let mut s = raw.trim();
    let mut neg = false;
    while let Some(rest) = s.strip_prefix('-').or_else(|| s.strip_prefix('+')) {
        if s.starts_with('-') {
            neg = !neg;
        }
        s = rest.trim();
    }
    if s.is_empty() {
        return None;
    }
    let has_nonzero = parse_unsigned_py_magnitude(s)?;
    Some(if !has_nonzero {
        0
    } else if neg {
        -1
    } else {
        1
    })
}

fn parse_unsigned_py_magnitude(s: &str) -> Option<bool> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return validate_radix_digits(hex, 16);
    }
    if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        return validate_radix_digits(oct, 8);
    }
    if let Some(bin) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        return validate_radix_digits(bin, 2);
    }
    parse_decimal_or_sci_magnitude(s)
}

fn validate_radix_digits(body: &str, radix: u32) -> Option<bool> {
    let mut saw_digit = false;
    let mut nonzero = false;
    for ch in body.chars() {
        if ch == '_' {
            continue;
        }
        let d = ch.to_digit(radix)?;
        saw_digit = true;
        if d > 0 {
            nonzero = true;
        }
    }
    saw_digit.then_some(nonzero)
}

fn parse_decimal_or_sci_magnitude(s: &str) -> Option<bool> {
    let (mantissa, exp_part) = match s.find(['e', 'E']) {
        Some(idx) => (&s[..idx], Some(&s[idx + 1..])),
        None => (s, None),
    };
    if let Some(exp) = exp_part
        && !is_valid_sci_exponent(exp)
    {
        return None;
    }
    parse_mantissa_nonzero(mantissa)
}

fn is_valid_sci_exponent(exp: &str) -> bool {
    let digits = exp
        .strip_prefix('+')
        .or_else(|| exp.strip_prefix('-'))
        .unwrap_or(exp);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        && digits.bytes().any(|b| b.is_ascii_digit())
}

fn parse_mantissa_nonzero(mantissa: &str) -> Option<bool> {
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut nonzero = false;
    for b in mantissa.bytes() {
        match b {
            b'0' => saw_digit = true,
            b'1'..=b'9' => {
                saw_digit = true;
                nonzero = true;
            }
            b'.' if !saw_dot => saw_dot = true,
            b'_' => {}
            _ => return None,
        }
    }
    saw_digit.then_some(nonzero)
}

/// Extracts the unquoted text of a non-interpolated Python `string` literal (may be empty).
pub(crate) fn extract_py_plain_string_raw(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if node.kind() != "string" || node.children().any(|c| c.kind() == "interpolation") {
        return None;
    }
    let raw = node.text();
    let trimmed = raw.trim();
    let prefix_end = trimmed
        .find(['"', '\''])
        .unwrap_or(trimmed.len());
    let prefix = &trimmed[..prefix_end];
    if prefix
        .bytes()
        .any(|b| matches!(b, b'f' | b'F' | b'b' | b'B'))
        || !prefix
            .bytes()
            .all(|b| matches!(b, b'u' | b'U' | b'r' | b'R'))
    {
        return None;
    }
    let body = &trimmed[prefix_end..];
    let inner = body
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| body.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")))
        .or_else(|| body.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| body.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
    Some(inner.to_string())
}

fn update_best_refinement(
    best: &mut Option<(u8, RefinementKind)>,
    cand: Option<(u8, RefinementKind)>,
) {
    if let Some((prio, kind)) = cand
        && best.as_ref().is_none_or(|(cur, _)| prio > *cur)
    {
        *best = Some((prio, kind));
    }
}
