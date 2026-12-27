//! L0 single-source polyglot container, map, optional/result, tuple, and Go channel unwrapping.

use crate::type_lex::{
    skip_type_literal_quote, split_top_level_args, step_nesting_depth,
};
use crate::type_utils::{
    peel_transparent_type, split_outer_generic, strip_outer_parens, strip_type_wrappers_to_leaf,
    strip_variance_and_wildcard_mods,
};

const SEQ_GENERIC_LEAVES: &[&str] = &[
    "vec", "vecdeque", "linkedlist", "binaryheap", "btreeset", "hashset", "indexset", "fxhashset",
    "slice", "list", "mutablelist", "arraylist", "set", "mutableset", "frozenset", "readonlyset",
    "linkedhashset", "treeset", "sortedset", "navigableset", "collection", "mutablecollection",
    "iterable", "mutableiterable", "sequence", "mutablesequence", "queue", "deque", "arraydeque",
    "array", "readonlyarray", "stream", "iterator", "generator", "abstractset", "keysview",
    "valuesview", "closedrange", "closedfloatingpointrange", "openendrange",
];

const MAP_GENERIC_LEAVES: &[&str] = &[
    "hashmap", "btreemap", "indexmap", "fxhashmap", "record", "map", "readonlymap", "mutablemap",
    "linkedhashmap", "treemap", "concurrenthashmap", "dict", "defaultdict", "mapping",
    "mutablemapping",
];

/// Splits a top-level (depth-0, quote-aware, arrow-aware) comma-separated type argument list.
#[must_use]
pub fn split_top_level_type_args(raw: &str) -> Vec<&str> {
    split_top_level_args(raw, b',')
}

/// Splits a top-level (depth-0, quote-aware) union type expression on `|`.
#[must_use]
pub fn split_top_level_type_union(raw: &str) -> Vec<&str> {
    split_top_level_args(raw, b'|')
}

/// Splits a top-level (depth-0, quote-aware) intersection type expression on `&`.
#[must_use]
pub fn split_top_level_type_intersection(raw: &str) -> Vec<&str> {
    split_top_level_args(raw, b'&')
}

/// Returns `true` when `raw` is wrapped in one balanced outer `(...)` pair (quote- and arrow-aware).
#[must_use]
pub fn has_balanced_outer_parens(raw: &str) -> bool {
    strip_balanced_pair(raw.trim(), b'(', b')').is_some()
}

/// Unwraps one strict nullable layer (`T?`, `*T` when `ptr_is_nullable`, `T | None/null/undefined`,
/// `Option<T>`, `Optional<T>`, `Nullable<T>`, `Union[T, None]`, or Java `OptionalInt`/`OptionalLong`/`OptionalDouble`),
/// strictly excluding `Result<T, E>` and non-nullable containers with nested nullable generics.
#[must_use]
pub fn unwrap_strict_nullable_type(raw: &str, ptr_is_nullable: bool) -> Option<String> {
    let clean = strip_outer_parens(raw.trim());
    if let Some(inner) = clean.strip_suffix('?') {
        return clean_elem_output(inner);
    }
    if ptr_is_nullable && let Some(inner) = clean.strip_prefix('*') {
        return clean_elem_output(inner);
    }
    if let Some(unwrapped) = unwrap_nullable_pipe_union(clean) {
        return Some(unwrapped);
    }
    if split_outer_generic(clean).is_none() {
        let bare = strip_type_wrappers_to_leaf(clean);
        if let Some(&(_, prim)) = JAVA_PRIMITIVE_OPTIONALS.iter().find(|&&(k, _)| k == bare) {
            return Some(prim.to_string());
        }
    }
    unwrap_strict_nullable_generic(clean)
}

fn unwrap_strict_nullable_generic(clean: &str) -> Option<String> {
    let (head, inner) = split_outer_generic(clean)?;
    match strip_type_wrappers_to_leaf(head) {
        "Option" | "Optional" | "Nullable" => clean_elem_output(inner),
        "Union" => unwrap_nullable_arms(&split_top_level_args(inner, b',')),
        _ => None,
    }
}

fn unwrap_nullable_pipe_union(clean: &str) -> Option<String> {
    if !clean.contains('|') {
        return None;
    }
    let arms = split_top_level_args(clean, b'|');
    if arms.len() < 2 {
        return None;
    }
    unwrap_nullable_arms(&arms)
}

fn unwrap_nullable_arms(arms: &[&str]) -> Option<String> {
    let non_null: Vec<&str> = arms
        .iter()
        .copied()
        .map(strip_outer_parens)
        .filter(|a| !matches!(*a, "None" | "null" | "undefined"))
        .collect();
    if non_null.is_empty() || non_null.len() == arms.len() {
        return None;
    }
    if non_null.len() == 1 {
        clean_elem_output(non_null[0])
    } else {
        Some(non_null.join(" | "))
    }
}

/// Returns `true` when `raw` denotes an algebraic byte-buffer type across Rust, Go, Java,
/// Kotlin, TypeScript, Python, or SQL (handling transparent wrappers, path qualifiers, and
/// generic whitespace such as `&'a [u8]`, `std::vec::Vec<u8>`, and `kotlin.ByteArray`).
#[must_use]
pub fn is_algebraic_bytes_type(raw: &str) -> bool {
    let clean = peel_transparent_type(raw);
    if is_slice_or_array_bytes_type(clean) {
        return true;
    }
    if let Some((head, inner)) = split_outer_generic(clean) {
        return is_generic_vec_bytes_type(head, inner);
    }
    !clean.starts_with('[')
        && !clean.ends_with("[]")
        && matches!(
            strip_type_wrappers_to_leaf(clean),
            "ByteArray" | "Uint8Array" | "bytes" | "bytearray" | "bytea" | "Bytes" | "StrictBytes"
        )
}

fn is_slice_or_array_bytes_type(clean: &str) -> bool {
    if let Some(inner) = strip_balanced_pair(clean, b'[', b']') {
        return find_top_level_byte(inner, b',').is_none()
            && find_top_level_byte(inner, b';').is_none()
            && strip_type_wrappers_to_leaf(inner) == "u8";
    }
    if let Some(rest) = clean.strip_prefix("[]") {
        return matches!(strip_type_wrappers_to_leaf(rest), "byte" | "uint8");
    }
    clean
        .strip_suffix("[]")
        .is_some_and(|rest| rest.trim() == "byte")
}

fn is_generic_vec_bytes_type(head: &str, inner: &str) -> bool {
    if strip_type_wrappers_to_leaf(head) != "Vec" {
        return false;
    }
    split_top_level_args(inner, b',')
        .first()
        .is_some_and(|arg| strip_type_wrappers_to_leaf(arg) == "u8")
}

/// Unwraps the element type of a polyglot sequence, slice, array, set, stream, iterator,
/// homogeneous tuple, Kotlin primitive array/range, or JS `TypedArray`.
#[must_use]
pub fn unwrap_sequence_elem_type(raw: &str) -> Option<String> {
    let clean = peel_transparent_type(raw);
    if let Some(inner) = clean.strip_prefix("[]").or_else(|| clean.strip_suffix("[]")) {
        return clean_elem_output(inner);
    }
    if clean.starts_with('[') {
        return unwrap_bracket_sequence(clean);
    }
    if let Some(builtin) = builtin_sequence_leaf_elem(clean) {
        return Some(builtin.to_string());
    }
    unwrap_generic_sequence(clean)
}

/// Unwraps `(key, value)` types from a Go `map[K]V` or generic Map/Dict/Record/Mapping type.
#[must_use]
pub fn unwrap_map_kv_types(raw: &str) -> Option<(String, String)> {
    let clean = peel_transparent_type(raw);
    if let Some((k, v)) = split_go_map_kv(clean) {
        return Some((k, v));
    }
    let (head, inner) = split_outer_generic(clean)?;
    let leaf = strip_type_wrappers_to_leaf(head).to_ascii_lowercase();
    if !MAP_GENERIC_LEAVES.contains(&leaf.as_str()) {
        return None;
    }
    let args = split_top_level_args(inner, b',');
    let k = clean_elem_output(args.first()?)?;
    let v = clean_elem_output(args.get(1)?)?;
    Some((k, v))
}

const JAVA_PRIMITIVE_OPTIONALS: &[(&str, &str)] = &[
    ("OptionalDouble", "double"),
    ("OptionalInt", "int"),
    ("OptionalLong", "long"),
];

/// Extracts top-level tuple element types from `(A, B)`, TS `[A, B]`, or Python `tuple[A, B]`.
#[must_use]
pub fn extract_tuple_element_types(raw: &str) -> Option<Vec<String>> {
    let clean = peel_transparent_type(raw);
    if !is_callable_arrow_expr(clean)
        && let Some(inner) = strip_balanced_pair(clean, b'(', b')')
    {
        return parse_tuple_slots(inner, false);
    }
    if let Some(inner) = strip_balanced_pair(clean, b'[', b']') {
        if find_top_level_byte(inner, b';').is_some() {
            return None;
        }
        return parse_tuple_slots(inner, true);
    }
    let (head, inner) = split_outer_generic(clean)?;
    let leaf = strip_type_wrappers_to_leaf(head);
    if matches!(leaf, "tuple" | "Tuple") {
        let slots = split_top_level_args(inner, b',');
        if slots.len() == 2 && slots[1] == "..." {
            return None;
        }
        return parse_tuple_slots(inner, false);
    }
    None
}

fn unwrap_bracket_sequence(clean: &str) -> Option<String> {
    let end = find_matching_close(clean, b'[', b']')?;
    if end + 1 < clean.len() {
        return clean_elem_output(clean.get(end + 1..)?);
    }
    let inner = clean.get(1..end)?.trim();
    if let Some(semi) = find_top_level_byte(inner, b';') {
        return clean_elem_output(inner.get(..semi)?);
    }
    if find_top_level_byte(inner, b',').is_some() {
        let slots = parse_tuple_slots(inner, true)?;
        return homogeneous_slot_type(&slots);
    }
    clean_elem_output(inner)
}

fn unwrap_generic_sequence(clean: &str) -> Option<String> {
    let (head, inner) = split_outer_generic(clean)?;
    let leaf = strip_type_wrappers_to_leaf(head);
    if matches!(leaf, "Iterator" | "IntoIterator")
        && let Some(item_ty) = extract_rust_item_assoc(inner)
    {
        return clean_elem_output(item_ty);
    }
    if matches!(leaf, "tuple" | "Tuple") {
        return unwrap_python_tuple_seq(inner);
    }
    if matches!(leaf, "SmallVec" | "TinyVec") {
        let args = split_top_level_args(inner, b',');
        return unwrap_sequence_elem_type(args.first()?);
    }
    let lower = leaf.to_ascii_lowercase();
    if !SEQ_GENERIC_LEAVES.contains(&lower.as_str()) {
        return None;
    }
    let first = split_top_level_args(inner, b',')
        .into_iter()
        .find(|arg| !arg.starts_with('\''))?;
    clean_elem_output(first)
}

fn extract_rust_item_assoc(inner: &str) -> Option<&str> {
    let eq = find_top_level_byte(inner, b'=')?;
    let lhs = inner.get(..eq)?.trim();
    (lhs == "Item").then(|| inner.get(eq + 1..).map(str::trim)).flatten()
}

fn unwrap_python_tuple_seq(inner: &str) -> Option<String> {
    let args = split_top_level_args(inner, b',');
    if args.len() == 2 && args[1] == "..." {
        return clean_elem_output(args[0]);
    }
    let slots: Vec<String> = args
        .into_iter()
        .filter_map(clean_elem_output)
        .collect();
    homogeneous_slot_type(&slots)
}

const BUILTIN_SEQ_LEAF_ELEMS: &[(&str, &str)] = &[
    ("DoubleArray", "Double"),
    ("FloatArray", "Float"),
    ("LongArray", "Long"),
    ("LongRange", "Long"),
    ("LongProgression", "Long"),
    ("IntArray", "Int"),
    ("IntRange", "Int"),
    ("IntProgression", "Int"),
    ("ShortArray", "Short"),
    ("ByteArray", "Byte"),
    ("CharArray", "Char"),
    ("CharRange", "Char"),
    ("CharProgression", "Char"),
    ("BooleanArray", "Boolean"),
    ("UIntArray", "UInt"),
    ("UIntRange", "UInt"),
    ("UIntProgression", "UInt"),
    ("ULongArray", "ULong"),
    ("ULongRange", "ULong"),
    ("ULongProgression", "ULong"),
    ("UShortArray", "UShort"),
    ("UByteArray", "UByte"),
    ("Float64Array", "number"),
    ("Float32Array", "number"),
    ("Int8Array", "number"),
    ("Uint8Array", "number"),
    ("Uint8ClampedArray", "number"),
    ("Int16Array", "number"),
    ("Uint16Array", "number"),
    ("Int32Array", "number"),
    ("Uint32Array", "number"),
    ("BigInt64Array", "bigint"),
    ("BigUint64Array", "bigint"),
];

fn builtin_sequence_leaf_elem(clean: &str) -> Option<&'static str> {
    if clean.contains(['<', '[']) {
        return None;
    }
    let leaf = strip_type_wrappers_to_leaf(clean);
    BUILTIN_SEQ_LEAF_ELEMS
        .iter()
        .find_map(|&(k, v)| (k == leaf).then_some(v))
}

fn split_go_map_kv(clean: &str) -> Option<(String, String)> {
    let rest = clean.strip_prefix("map[")?;
    let end = find_matching_close(clean.get(3..)?, b'[', b']')?;
    let key = clean_elem_output(rest.get(..end.checked_sub(1)?)?)?;
    let val = clean_elem_output(rest.get(end..)?)?;
    Some((key, val))
}

fn parse_tuple_slots(inner: &str, strip_ts_labels: bool) -> Option<Vec<String>> {
    let raw_parts = split_top_level_args(inner, b',');
    if raw_parts.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity(raw_parts.len());
    for part in raw_parts {
        let slot = if strip_ts_labels {
            strip_ts_tuple_slot_label(part)
        } else {
            part
        };
        let cleaned = clean_elem_output(slot)?;
        out.push(cleaned);
    }
    (out.len() >= 2).then_some(out)
}

fn strip_ts_tuple_slot_label(raw: &str) -> &str {
    let trimmed = raw.trim().trim_start_matches("...").trim();
    if let Some(colon) = find_top_level_single_colon(trimmed) {
        let lhs = trimmed.get(..colon).map_or("", str::trim).trim_end_matches('?').trim();
        if !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        {
            return trimmed.get(colon + 1..).map_or(trimmed, str::trim);
        }
    }
    trimmed.trim_end_matches('?').trim()
}

fn find_top_level_single_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b':' && depth == 0 {
            if bytes.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            return Some(i);
        }
        depth = step_nesting_depth(bytes, i, depth);
        i += 1;
    }
    None
}

fn homogeneous_slot_type(slots: &[String]) -> Option<String> {
    let first = slots.first()?;
    slots.iter().all(|s| s == first).then(|| first.clone())
}

fn clean_elem_output(raw: &str) -> Option<String> {
    let clean = strip_variance_and_wildcard_mods(strip_outer_parens(raw.trim()));
    (!clean.is_empty()).then(|| clean.to_string())
}

fn strip_balanced_pair(s: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(open) || bytes.last().copied() != Some(close) {
        return None;
    }
    let end = find_matching_close(s, open, close)?;
    (end + 1 == bytes.len())
        .then(|| s.get(1..end).map(str::trim))
        .flatten()
}

fn find_matching_close(s: &str, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if step_pair_close_reached(bytes, idx, open, close, &mut depth) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn step_pair_close_reached(
    bytes: &[u8],
    idx: usize,
    open: u8,
    close: u8,
    depth: &mut usize,
) -> bool {
    if is_arrow_gt_at(bytes, idx) {
        return false;
    }
    if bytes[idx] == open {
        *depth += 1;
    } else if bytes[idx] == close {
        *depth = depth.saturating_sub(1);
        return *depth == 0;
    }
    false
}

fn is_arrow_gt_at(bytes: &[u8], idx: usize) -> bool {
    bytes[idx] == b'>' && idx > 0 && matches!(bytes[idx - 1], b'-' | b'=')
}

fn find_top_level_byte(s: &str, needle: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if bytes[idx] == needle && depth == 0 {
            return Some(idx);
        }
        depth = step_nesting_depth(bytes, idx, depth);
        idx += 1;
    }
    None
}

fn is_callable_arrow_expr(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if is_arrow_gt_at(bytes, idx) && depth == 0 {
            return true;
        }
        depth = step_nesting_depth(bytes, idx, depth);
        idx += 1;
    }
    false
}
