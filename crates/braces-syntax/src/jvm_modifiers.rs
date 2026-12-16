use std::collections::BTreeMap;

use ast_grep_core::{Doc, Node};

use crate::ast_utils::is_non_comment_named;

/// Compile-time constant value extracted from a Java or Kotlin annotation argument AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JvmAnnValue {
    Str(String),
    Bool(bool),
    /// Signed numeric constant sign: `-1` (negative), `0` (zero), `+1` (strictly positive).
    NumSign(i8),
    Array(Vec<JvmAnnValue>),
    Opaque,
}

impl JvmAnnValue {
    /// Returns the string payload if this value is a compile-time string constant.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the boolean payload if this value is a compile-time boolean literal.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the signed numeric constant sign (`-1`, `0`, `+1`) if numeric or numeric string.
    #[must_use]
    pub fn as_num_sign(&self) -> Option<i8> {
        match self {
            Self::NumSign(s) => Some(*s),
            Self::Str(raw) => parse_numeric_str_sign(raw),
            _ => None,
        }
    }
}

/// Structured AST representation of a single Java annotation or one entry of a Kotlin
/// single/multi-annotation (`@Min(1)`, `@get:Nullable`, `@get:[Min(1) Max(10)]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJvmAnnotation {
    pub use_site_target: Option<String>,
    pub full_name: String,
    pub short_name: String,
    pub positional: Vec<JvmAnnValue>,
    pub named: BTreeMap<String, JvmAnnValue>,
}

impl ParsedJvmAnnotation {
    /// Returns `named.get(key)`, falling back to `positional.first()` ONLY when `key == "value"`.
    #[must_use]
    pub fn value_or_named(&self, key: &str) -> Option<&JvmAnnValue> {
        self.named
            .get(key)
            .or_else(|| (key == "value").then(|| self.positional.first()).flatten())
    }
}

/// Returns `true` when `owner` carries any Java/Kotlin modifier keyword in `keywords`,
/// inspecting only AST modifier/keyword nodes and skipping annotation subtrees so string
/// literals inside annotations (e.g. `@Deprecated("internal override")`) never corrupt checks.
#[must_use]
pub fn has_jvm_modifier_any<D: Doc>(owner: &Node<'_, D>, keywords: &[&str]) -> bool {
    let direct = owner.children().any(|child| {
        let kind = child.kind();
        if matches!(
            kind.as_ref(),
            "annotation" | "marker_annotation" | "file_annotation"
        ) {
            return false;
        }
        if matches!(kind.as_ref(), "modifiers" | "parameter_modifiers") {
            return has_jvm_modifier_any(&child, keywords);
        }
        (!child.is_named() || kind.ends_with("_modifier"))
            && keywords.contains(&child.text().trim())
    });
    direct
        || preceding_kotlin_param_modifiers(owner)
            .is_some_and(|pm| has_jvm_modifier_any(&pm, keywords))
}

fn preceding_kotlin_param_modifiers<'a, D: Doc>(owner: &Node<'a, D>) -> Option<Node<'a, D>> {
    if owner.kind() != "parameter" {
        return None;
    }
    let mut prev = owner.prev();
    while let Some(sib) = prev {
        let k = sib.kind();
        if k == "parameter_modifiers" {
            return Some(sib);
        }
        if !k.contains("comment") {
            return None;
        }
        prev = sib.prev();
    }
    None
}

/// Returns `true` when `owner` carries any Java/Kotlin annotation whose short name is in `short_names`.
#[must_use]
pub fn has_jvm_annotation_any<D: Doc>(owner: &Node<'_, D>, short_names: &[&str]) -> bool {
    extract_jvm_annotations(owner)
        .iter()
        .any(|ann| short_names.contains(&ann.short_name.as_str()))
}

/// Parses a single Java/Kotlin CST annotation node (`marker_annotation`, `annotation`, or
/// `file_annotation`) directly into structured [`ParsedJvmAnnotation`] entries.
#[must_use]
pub fn parse_jvm_annotation_node<D: Doc>(ann: &Node<'_, D>) -> Vec<ParsedJvmAnnotation> {
    let mut out = Vec::new();
    match ann.kind().as_ref() {
        "marker_annotation" => {
            if let Some(parsed) = parse_java_marker_annotation(ann) {
                out.push(parsed);
            }
        }
        "annotation" | "file_annotation" => parse_annotation_node(ann, &mut out),
        _ => {}
    }
    out
}

/// Extracts all structured annotations attached to `owner` (`modifiers`, `parameter_modifiers`,
/// `type_modifiers`, or direct `annotation`/`marker_annotation`/`file_annotation`), expanding
/// Kotlin `@target:[A B]` multi-annotations.
#[must_use]
pub fn extract_jvm_annotations<D: Doc>(owner: &Node<'_, D>) -> Vec<ParsedJvmAnnotation> {
    let mut out = Vec::new();
    collect_owner_annotations(owner, &mut out);
    out
}

/// Extracts member-level + top-level type-use annotations for a Java/Kotlin field, record
/// component, or property WITHOUT leaking inner generic type-argument annotations (`List<@Nullable T>`).
#[must_use]
pub fn extract_jvm_field_annotations<D: Doc>(
    member: &Node<'_, D>,
    type_node: Option<&Node<'_, D>>,
) -> Vec<ParsedJvmAnnotation> {
    let mut out = extract_jvm_annotations(member);
    if let Some(vd) = member
        .children()
        .find(|c| c.kind() == "variable_declaration")
    {
        collect_owner_annotations(&vd, &mut out);
    }
    if let Some(getter) = find_kotlin_associated_getter(member) {
        collect_owner_annotations(&getter, &mut out);
    }
    if let Some(ty) = type_node {
        collect_top_level_type_use_annotations(ty, &mut out);
    }
    for decl in member
        .children()
        .filter(|c| c.kind() == "variable_declarator")
    {
        if let Some(dims) = decl.field("dimensions") {
            collect_owner_annotations(&dims, &mut out);
        }
    }
    out
}

/// Reconstructs clean type text from a Java/Kotlin AST type node while stripping annotation
/// subtrees, preserving inner `@Nullable` on generic type arguments as `?` (`List<@Nullable String>` -> `"List<String?>"`).
#[must_use]
pub fn clean_jvm_type_text<D: Doc>(type_node: &Node<'_, D>) -> String {
    let mut out = String::new();
    render_clean_jvm_type(type_node, false, &mut out);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collect_owner_annotations<D: Doc>(owner: &Node<'_, D>, out: &mut Vec<ParsedJvmAnnotation>) {
    if let Some(pm) = preceding_kotlin_param_modifiers(owner) {
        collect_owner_annotations(&pm, out);
    }
    for child in owner.children() {
        match child.kind().as_ref() {
            "modifiers" | "parameter_modifiers" | "type_modifiers" => {
                collect_owner_annotations(&child, out);
            }
            "marker_annotation" => {
                if let Some(ann) = parse_java_marker_annotation(&child) {
                    out.push(ann);
                }
            }
            "annotation" | "file_annotation" => parse_annotation_node(&child, out),
            _ => {}
        }
    }
}

fn collect_top_level_type_use_annotations<D: Doc>(
    ty: &Node<'_, D>,
    out: &mut Vec<ParsedJvmAnnotation>,
) {
    match ty.kind().as_ref() {
        "annotated_type" | "scoped_type_identifier" | "user_type" | "nullable_type" => {
            collect_owner_annotations(ty, out);
        }
        "array_type" => {
            if let Some(dims) = ty.field("dimensions") {
                collect_owner_annotations(&dims, out);
            }
        }
        _ => {}
    }
}

fn find_kotlin_associated_getter<'a, D: Doc>(node: &Node<'a, D>) -> Option<Node<'a, D>> {
    crate::kotlin_ast::find_kotlin_property_accessor(node, "getter")
}

fn parse_java_marker_annotation<D: Doc>(ann: &Node<'_, D>) -> Option<ParsedJvmAnnotation> {
    let name = ann.field("name")?;
    let (full_name, short_name) = extract_java_ann_names(&name)?;
    Some(ParsedJvmAnnotation {
        use_site_target: None,
        full_name,
        short_name,
        positional: Vec::new(),
        named: BTreeMap::new(),
    })
}

fn parse_annotation_node<D: Doc>(ann: &Node<'_, D>, out: &mut Vec<ParsedJvmAnnotation>) {
    if let Some(name) = ann.field("name") {
        if let Some(parsed) = parse_java_annotation_node(ann, &name) {
            out.push(parsed);
        }
        return;
    }
    let use_site_target = extract_kt_use_site_target(ann);
    for child in ann.children() {
        if let Some(parsed) = parse_kt_annotation_child(&child, use_site_target.as_deref()) {
            out.push(parsed);
        }
    }
}

fn parse_java_annotation_node<D: Doc>(
    ann: &Node<'_, D>,
    name: &Node<'_, D>,
) -> Option<ParsedJvmAnnotation> {
    let (full_name, short_name) = extract_java_ann_names(name)?;
    let (positional, named) = ann
        .field("arguments")
        .map_or_else(Default::default, |args| parse_java_ann_args(&args));
    Some(ParsedJvmAnnotation {
        use_site_target: None,
        full_name,
        short_name,
        positional,
        named,
    })
}

fn extract_java_ann_names<D: Doc>(name: &Node<'_, D>) -> Option<(String, String)> {
    let txt = name.text();
    let segs: Vec<&str> = txt
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let short_name = (*segs.last()?).to_string();
    let full_name = segs.join(".");
    (!short_name.is_empty()).then_some((full_name, short_name))
}

fn extract_kt_use_site_target<D: Doc>(ann: &Node<'_, D>) -> Option<String> {
    if ann.kind() == "file_annotation" {
        return Some("file".to_string());
    }
    ann.children()
        .find(|c| c.kind() == "use_site_target")
        .map(|u| u.text().trim().trim_end_matches(':').trim().to_string())
}

fn parse_kt_annotation_child<D: Doc>(
    child: &Node<'_, D>,
    use_site_target: Option<&str>,
) -> Option<ParsedJvmAnnotation> {
    match child.kind().as_ref() {
        "user_type" => {
            let (full_name, short_name) = extract_kt_user_type_names(child)?;
            Some(ParsedJvmAnnotation {
                use_site_target: use_site_target.map(ToString::to_string),
                full_name,
                short_name,
                positional: Vec::new(),
                named: BTreeMap::new(),
            })
        }
        "constructor_invocation" => {
            let ut = child.children().find(|c| c.kind() == "user_type")?;
            let (full_name, short_name) = extract_kt_user_type_names(&ut)?;
            let (positional, named) = child
                .children()
                .find(|c| c.kind() == "value_arguments")
                .map_or_else(Default::default, |args| parse_kt_ann_args(&args));
            Some(ParsedJvmAnnotation {
                use_site_target: use_site_target.map(ToString::to_string),
                full_name,
                short_name,
                positional,
                named,
            })
        }
        _ => None,
    }
}

fn extract_kt_user_type_names<D: Doc>(ut: &Node<'_, D>) -> Option<(String, String)> {
    let mut segs: Vec<String> = Vec::new();
    for desc in ut.dfs() {
        if desc.kind() == "type_identifier" {
            let clean = desc.text().trim().trim_matches('`').trim().to_string();
            if !clean.is_empty() {
                segs.push(clean);
            }
        }
    }
    if segs.is_empty() {
        let raw = ut.text();
        let head = raw.split('<').next().unwrap_or(&raw);
        for part in head.split('.') {
            let clean = part.trim().trim_matches('`').trim();
            if !clean.is_empty() {
                segs.push(clean.to_string());
            }
        }
    }
    let short_name = segs.last()?.clone();
    Some((segs.join("."), short_name))
}

fn parse_java_ann_args<D: Doc>(
    args: &Node<'_, D>,
) -> (Vec<JvmAnnValue>, BTreeMap<String, JvmAnnValue>) {
    let mut positional = Vec::new();
    let mut named = BTreeMap::new();
    for child in args.children().filter(is_non_comment_named) {
        if child.kind() == "element_value_pair" {
            if let (Some(k), Some(v)) = (child.field("key"), child.field("value")) {
                named.insert(k.text().trim().to_string(), eval_jvm_ann_value(&v));
            }
        } else {
            positional.push(eval_jvm_ann_value(&child));
        }
    }
    (positional, named)
}

fn parse_kt_ann_args<D: Doc>(
    args: &Node<'_, D>,
) -> (Vec<JvmAnnValue>, BTreeMap<String, JvmAnnValue>) {
    let mut positional = Vec::new();
    let mut named = BTreeMap::new();
    for arg in args.children().filter(|c| c.kind() == "value_argument") {
        if let Some((k, v)) = parse_kt_named_arg(&arg) {
            named.insert(k, v);
        } else if let Some(expr) = arg.children().find(|c| {
            is_non_comment_named(c) && c.kind() != "annotation"
        }) {
            positional.push(eval_jvm_ann_value(&expr));
        }
    }
    (positional, named)
}

fn parse_kt_named_arg<D: Doc>(arg: &Node<'_, D>) -> Option<(String, JvmAnnValue)> {
    let eq_node = arg
        .children()
        .find(|c| !c.is_named() && c.text().trim() == "=")?;
    let eq_r = eq_node.range();
    let key = arg
        .children()
        .find(|c| c.kind() == "simple_identifier" && c.range().end <= eq_r.start)
        .map(|n| n.text().trim().to_string())?;
    let val = arg.children().find(|c| {
        is_non_comment_named(c) && c.range().start >= eq_r.end
    })?;
    Some((key, eval_jvm_ann_value(&val)))
}

const JVM_NUM_LITERAL_KINDS: &[&str] = &[
    "decimal_integer_literal",
    "decimal_floating_point_literal",
    "hex_integer_literal",
    "octal_integer_literal",
    "binary_integer_literal",
    "integer_literal",
    "long_literal",
    "unsigned_literal",
    "hex_literal",
    "bin_literal",
    "real_literal",
];

fn eval_jvm_ann_value<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    let kind = node.kind();
    if JVM_NUM_LITERAL_KINDS.contains(&kind.as_ref()) {
        return parse_numeric_str_sign(&node.text())
            .map_or(JvmAnnValue::Opaque, JvmAnnValue::NumSign);
    }
    match kind.as_ref() {
        "parenthesized_expression" => eval_jvm_paren(node),
        "true" | "false" | "boolean_literal" => eval_jvm_bool_literal(node),
        "unary_expression" | "prefix_expression" => eval_jvm_unary(node),
        "binary_expression" | "additive_expression" => eval_jvm_str_concat(node),
        "string_literal" => {
            eval_jvm_string_literal(node).map_or(JvmAnnValue::Opaque, JvmAnnValue::Str)
        }
        "element_value_array_initializer" | "collection_literal" => eval_jvm_collection(node),
        _ => JvmAnnValue::Opaque,
    }
}

fn eval_jvm_paren<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    node.children()
        .find(is_non_comment_named)
        .map_or(JvmAnnValue::Opaque, |c| eval_jvm_ann_value(&c))
}

fn eval_jvm_collection<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    JvmAnnValue::Array(
        node.children()
            .filter(is_non_comment_named)
            .map(|c| eval_jvm_ann_value(&c))
            .collect(),
    )
}

fn eval_jvm_bool_literal<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    match node.text().trim() {
        "true" => JvmAnnValue::Bool(true),
        "false" => JvmAnnValue::Bool(false),
        _ => JvmAnnValue::Opaque,
    }
}

fn eval_jvm_unary<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    let op = node
        .field("operator")
        .or_else(|| node.children().find(|c| !c.is_named() && matches!(c.text().trim(), "-" | "+")));
    let operand = node
        .field("operand")
        .or_else(|| node.children().find(is_non_comment_named));
    let (Some(op_n), Some(val_n)) = (op, operand) else {
        return JvmAnnValue::Opaque;
    };
    let JvmAnnValue::NumSign(sign) = eval_jvm_ann_value(&val_n) else {
        return JvmAnnValue::Opaque;
    };
    match op_n.text().trim() {
        "-" => JvmAnnValue::NumSign(-sign),
        "+" => JvmAnnValue::NumSign(sign),
        _ => JvmAnnValue::Opaque,
    }
}

fn eval_jvm_str_concat<D: Doc>(node: &Node<'_, D>) -> JvmAnnValue {
    let has_plus = node
        .field("operator")
        .is_some_and(|o| o.text().trim() == "+")
        || node
            .children()
            .any(|c| !c.is_named() && c.text().trim() == "+");
    if !has_plus {
        return JvmAnnValue::Opaque;
    }
    let named: Vec<_> = node
        .children()
        .filter(is_non_comment_named)
        .collect();
    if named.len() != 2 {
        return JvmAnnValue::Opaque;
    }
    match (eval_jvm_ann_value(&named[0]), eval_jvm_ann_value(&named[1])) {
        (JvmAnnValue::Str(a), JvmAnnValue::Str(b)) => JvmAnnValue::Str(format!("{a}{b}")),
        _ => JvmAnnValue::Opaque,
    }
}

fn eval_jvm_string_literal<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    if node.children().any(|c| {
        matches!(
            c.kind().as_ref(),
            "interpolated_expression" | "interpolated_identifier" | "string_interpolation"
        )
    }) {
        return None;
    }
    let raw = node.text();
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))?;
    Some(inner.to_string())
}

/// Parses the sign (`-1`, `0`, `+1`) of a numeric literal supporting type suffixes (`L`/`f`/`d`/`uL`),
/// underscores, hex/bin prefixes, and scientific notation (`1e-6`, `0.0e-5`, `-1e2`).
#[must_use]
pub fn parse_numeric_str_sign(raw: &str) -> Option<i8> {
    let (s, neg) = strip_leading_sign(raw.trim().trim_matches(['"', '\'']).trim());
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return parse_radix_sign(hex, 16, neg);
    }
    if let Some(bin) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        return parse_radix_sign(bin, 2, neg);
    }
    parse_decimal_str_sign(s, neg)
}

fn strip_leading_sign(mut s: &str) -> (&str, bool) {
    let mut neg = false;
    while let Some(rest) = s.strip_prefix('-').or_else(|| s.strip_prefix('+')) {
        if s.starts_with('-') {
            neg = !neg;
        }
        s = rest.trim();
    }
    (s, neg)
}

fn parse_decimal_str_sign(s: &str, neg: bool) -> Option<i8> {
    let clean = strip_jvm_num_suffix(s);
    if clean.is_empty() {
        return None;
    }
    let (mantissa, exp_opt) = match clean.find(['e', 'E']) {
        Some(idx) => (&clean[..idx], Some(&clean[idx + 1..])),
        None => (clean, None),
    };
    if let Some(exp) = exp_opt
        && !is_valid_exponent(exp)
    {
        return None;
    }
    if !is_valid_decimal_mantissa(mantissa) {
        return None;
    }
    let nonzero = mantissa.bytes().any(|b| matches!(b, b'1'..=b'9'));
    Some(if !nonzero { 0 } else if neg { -1 } else { 1 })
}

fn parse_radix_sign(digits_raw: &str, radix: u32, neg: bool) -> Option<i8> {
    let clean = strip_jvm_num_suffix(digits_raw);
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c == '_' || c.is_digit(radix))
    {
        return None;
    }
    let nonzero = clean
        .chars()
        .any(|c| c != '_' && c != '0' && c.is_digit(radix));
    Some(if !nonzero { 0 } else if neg { -1 } else { 1 })
}

fn strip_jvm_num_suffix(s: &str) -> &str {
    s.trim_end_matches(['l', 'L', 'f', 'F', 'd', 'D', 'u', 'U'])
}

fn is_valid_exponent(exp: &str) -> bool {
    let rest = exp.strip_prefix(['+', '-']).unwrap_or(exp);
    let mut has_digit = false;
    for b in rest.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b != b'_' {
            return false;
        }
    }
    has_digit
}

fn is_valid_decimal_mantissa(m: &str) -> bool {
    let mut dots = 0usize;
    let mut has_digit = false;
    for b in m.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if b != b'_' {
            return false;
        }
    }
    has_digit
}

fn render_clean_jvm_type<D: Doc>(node: &Node<'_, D>, in_type_arg: bool, out: &mut String) {
    let kind = node.kind();
    if is_skipped_jvm_type_node(&kind) {
        return;
    }
    let has_nullable = in_type_arg && has_jvm_annotation_any(node, &["Nullable"]);
    let children: Vec<_> = node.children().collect();
    if children.is_empty() {
        push_clean_jvm_leaf(&node.text(), out);
        return;
    }
    let next_in_arg =
        in_type_arg || matches!(kind.as_ref(), "type_arguments" | "type_projection");
    for child in children {
        render_clean_jvm_type(&child, next_in_arg, out);
    }
    if has_nullable && !out.trim_end().ends_with('?') {
        out.push('?');
    }
}

fn is_skipped_jvm_type_node(kind: &str) -> bool {
    kind.contains("comment")
        || matches!(
            kind,
            "annotation" | "marker_annotation" | "file_annotation" | "type_modifiers"
        )
}

fn push_clean_jvm_leaf(tok: &str, out: &mut String) {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return;
    }
    if needs_jvm_token_space(out, trimmed) {
        out.push(' ');
    }
    out.push_str(trimmed);
}

fn needs_jvm_token_space(out: &str, next_tok: &str) -> bool {
    if out.ends_with(char::is_whitespace) {
        return false;
    }
    let Some(prev) = out.as_bytes().last().copied() else {
        return false;
    };
    let Some(next) = next_tok.as_bytes().first().copied() else {
        return false;
    };
    is_jvm_word_byte(next) && (is_jvm_word_byte(prev) || prev == b'?')
}

const fn is_jvm_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'`')
}
