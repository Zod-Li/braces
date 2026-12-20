use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint};

use crate::BracesLang;
use crate::normalize::normalized_subtree_blake3;

pub(crate) use super::visibility::collect_ts_file_exported_names;
pub(super) use super::visibility::{
    has_partial_default_marker, is_public_callable_node, is_public_type_record,
};

pub(super) const RAW_PRIMITIVE_TYPES: &[&str] = &[
    "string", "String", "&str", "&'static str", "str",
    "i8", "i16", "i32", "i64", "i128", "isize",
    "u8", "u16", "u32", "u64", "u128", "usize",
    "int", "int8", "int16", "int32", "int64",
    "uint", "uint8", "uint16", "uint32", "uint64",
    "short", "long", "Byte", "Short", "Int", "Integer", "Long",
    "UByte", "UShort", "UInt", "ULong", "bigint",
    "f32", "f64", "float", "double", "Float", "Double", "float32", "float64", "number",
    "bool", "boolean", "Boolean",
];

pub(crate) fn peel_non_tuple_parens(raw: &str) -> &str {
    braces_ir::strip_outer_parens(raw.trim())
}

pub(super) fn unwrap_nullable_type(raw: &str) -> String {
    let mut cur = peel_non_tuple_parens(raw).to_string();
    for _ in 0..4 {
        let Some(next) = braces_ir::unwrap_strict_nullable_type(&cur, true) else {
            break;
        };
        let next_clean = peel_non_tuple_parens(&next).to_string();
        if next_clean == cur {
            break;
        }
        cur = next_clean;
    }
    cur
}

/// Normalizes Rust borrowed strings (`&'a str`, `&mut str`) and qualified stdlib primitive names (`java.lang.String`).
pub(super) fn normalize_primitive_type(raw: &str) -> String {
    let unnull_owned = unwrap_nullable_type(raw);
    let unnull = unnull_owned.trim();
    if is_borrowed_rust_str(unnull) {
        return "&str".to_string();
    }
    for prefix in [
        "java.lang.",
        "kotlin.",
        "std::string::",
        "alloc::string::",
        "core::primitive::",
    ] {
        if let Some(stripped) = unnull.strip_prefix(prefix) {
            return stripped.trim().to_string();
        }
    }
    unnull.to_string()
}

fn is_borrowed_rust_str(raw: &str) -> bool {
    raw.trim().starts_with('&') && braces_ir::peel_type_modifiers(raw) == "str"
}

pub(crate) fn is_bool_type(raw: &str) -> bool {
    matches!(
        normalize_primitive_type(raw).as_str(),
        "bool" | "boolean" | "Boolean"
    )
}

pub(super) fn is_raw_string_type(raw: &str) -> bool {
    matches!(
        normalize_primitive_type(raw).as_str(),
        "String" | "&str" | "str" | "string" | "&'static str"
    )
}

#[derive(Clone, Copy)]
pub(super) struct ShapeRuleMeta<'a> {
    pub rule_id: &'a str,
    pub severity: Severity,
}

pub(super) fn is_nullable_type(raw: &str) -> bool {
    braces_ir::unwrap_strict_nullable_type(raw, true).is_some()
}

pub(super) fn is_raw_float_type(raw: &str) -> bool {
    matches!(
        normalize_primitive_type(raw).as_str(),
        "f32" | "f64" | "float" | "double" | "Float" | "Double" | "float32" | "float64" | "number"
    )
}

pub(super) fn is_raw_signed_int_type(raw: &str) -> bool {
    matches!(
        normalize_primitive_type(raw).as_str(),
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "short"
            | "long"
            | "Byte"
            | "Short"
            | "Int"
            | "Integer"
            | "Long"
    )
}

pub(super) fn is_any_raw_primitive_type(raw: &str) -> bool {
    let norm = normalize_primitive_type(raw);
    RAW_PRIMITIVE_TYPES.contains(&norm.as_str())
}

pub(crate) fn is_seam_path(rel_path: &str, segments: &[String]) -> bool {
    let norm = rel_path.replace('\\', "/");
    let stem = std::path::Path::new(&norm)
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    segments.iter().any(|raw_seg| {
        let seg = raw_seg.trim().trim_matches('/');
        !seg.is_empty()
            && (stem == seg
                || norm.split('/').any(|part| part == seg)
                || norm.contains(&format!("/{seg}."))
                || norm.starts_with(&format!("{seg}.")))
    })
}

pub(super) fn matches_configured_field(low_name: &str, targets: &[String]) -> bool {
    targets
        .iter()
        .any(|t| low_name == braces_ir::to_canonical_snake_case(t.trim()))
}

pub(super) struct ShapeFindingDetails {
    pub message: String,
    pub shape_metric: Option<u32>,
}

pub(super) fn make_shape_finding(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    qualname: &str,
    rule_meta: ShapeRuleMeta<'_>,
    message: String,
) -> DiagnosticFinding {
    make_shape_finding_with_metric(
        rel_path,
        node,
        qualname,
        rule_meta,
        ShapeFindingDetails {
            message,
            shape_metric: Some(1),
        },
    )
}

pub(super) fn make_shape_finding_with_metric(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    qualname: &str,
    rule_meta: ShapeRuleMeta<'_>,
    details: ShapeFindingDetails,
) -> DiagnosticFinding {
    // Type-level shape findings anchor on logical `(rule_id, qualname)` + monotonic `shape_metric`
    // rather than hashing the entire class body (which caused false regressions on private method edits).
    let ast_hash = if is_type_ceiling_shape_rule(rule_meta.rule_id) {
        blake3::hash(format!("shape-type:{}:{qualname}", rule_meta.rule_id).as_bytes())
            .to_hex()
            .to_string()
    } else {
        normalized_subtree_blake3(node)
    };
    let fingerprint =
        StableFingerprint::compute("braces-shape", rule_meta.rule_id, qualname, &ast_hash);
    let start = node.start_pos();
    let end = node.end_pos();
    DiagnosticFinding {
        tool: "braces-shape".to_string(),
        rule_id: rule_meta.rule_id.to_string(),
        category: FindingCategory::ShapeViolation,
        severity: rule_meta.severity,
        message: details.message,
        file_path: rel_path.to_string(),
        span: SourceSpan {
            start_line: u32::try_from(start.line() + 1).unwrap_or(u32::MAX),
            start_col: u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(end.line() + 1).unwrap_or(u32::MAX),
            end_col: u32::try_from(end.column(node) + 1).unwrap_or(u32::MAX),
        },
        fingerprint,
        suppression_reason: None,
        description: None,
        proof_class: Some(braces_ir::ProofClass::SemanticSound),
        shape_metric: details.shape_metric,
    }
}

fn is_type_ceiling_shape_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "shape-boolean-state-explosion"
            | "shape-nullable-product-explosion"
            | "shape-sparse-tag-payload"
            | "shape-leaky-mutable-state"
            | "shape-parallel-option-result"
            | "shape-stringly-typed-discriminant"
    )
}
