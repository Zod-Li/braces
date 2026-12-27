use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::RefinementDomainKind;
use crate::type_lex::{skip_type_literal_quote, split_top_level_args, step_nesting_depth};

const SMART_POINTER_WRAPPERS: &[&str] = &[
    "Arc", "Box", "Rc", "MutexGuard", "RwLockReadGuard", "RwLockWriteGuard", "Ref", "RefMut",
    "Cow", "Pin",
];

const KNOWN_EXTERNAL_STDLIB_TYPES: &[&str] = &[
    "HashMap", "BTreeMap", "HashSet", "BTreeSet", "Vec", "VecDeque", "LinkedList", "BinaryHeap",
    "String", "str", "OsString", "OsStr", "CString", "CStr", "Option", "Result", "Duration",
    "Instant", "SystemTime", "Path", "PathBuf", "Map", "Set", "List", "ArrayList",
    "LinkedHashMap", "LinkedHashSet", "TreeMap", "TreeSet", "Dict", "dict", "list", "set",
    "frozenset", "tuple", "Tuple", "bytes", "bytearray", "Optional", "Any", "Promise", "Array",
    "ReadonlyArray", "Record", "Date", "RegExp", "Error", "Buffer", "Uint8Array", "Float64Array",
    "Float32Array", "Int8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array", "Int32Array",
    "Uint32Array", "BigInt64Array", "BigUint64Array", "DoubleArray", "FloatArray", "LongArray",
    "IntArray", "ShortArray", "ByteArray", "CharArray", "BooleanArray", "UIntArray", "ULongArray",
    "UShortArray", "UByteArray", "IntRange", "LongRange", "CharRange", "UByte", "UShort", "Mutex",
    "RwLock", "RefCell", "Cell", "OnceLock", "OnceCell", "bool", "boolean", "Boolean", "char",
    "Character", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128",
    "isize", "f32", "f64", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16",
    "uint32", "uint64", "uintptr", "byte", "rune", "float", "float32", "float64", "double",
    "short", "long", "Integer", "Long", "Short", "Byte", "Float", "Double", "Int", "UInt",
    "ULong", "number", "bigint", "string", "symbol", "void", "never", "unknown", "null",
    "undefined", "None", "Unit", "Object",
];

const NON_NEGATIVE_REFINED_TYPES: &[&str] = &[
    "Decimal", "BigDecimal", "NonZeroU8", "NonZeroU16", "NonZeroU32", "NonZeroU64",
    "NonZeroU128", "NonZeroUsize",
];

const SIGNED_REFINED_TYPES: &[&str] = &[
    "NonZeroI8", "NonZeroI16", "NonZeroI32", "NonZeroI64", "NonZeroI128", "NonZeroIsize",
];

const DOMAIN_NEWTYPE_STDLIB_TYPES: &[&str] = &["Uuid", "UUID", "Instant", "DateTime"];

/// Recursively strips reference, pointer, and smart-pointer wrappers from `raw`.
///
/// Returns `Some(inner)` if at least one wrapper layer (`&`, `&mut`, `*`, `Arc<T>`, `Box<T>`,
/// `Rc<T>`, `MutexGuard<T>`, `RwLockReadGuard<T>`, `RwLockWriteGuard<T>`, `Ref<T>`, `RefMut<T>`,
/// `Cow<'_, T>`/`Cow<T>`, `Pin<T>`) was peeled; returns `None` when `raw` has no such wrapper.
#[must_use]
pub fn unwrap_smart_pointer_or_ref(raw: &str) -> Option<String> {
    let mut cur = raw.trim();
    let mut stripped = false;
    while let Some(next) = strip_single_wrapper(cur) {
        cur = next;
        stripped = true;
    }
    stripped.then(|| cur.to_string())
}

/// Normalized short type identifier guaranteed non-empty and free of wrappers, generics, or path qualifiers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ShortTypeName(String);

impl ShortTypeName {
    /// Extracts a normalized [`ShortTypeName`] from an arbitrary polyglot type expression.
    #[must_use]
    pub fn from_type_expr(raw: &str) -> Option<Self> {
        let leaf = strip_type_wrappers_to_leaf(raw);
        if leaf.is_empty()
            || is_callable_type_expr(leaf)
            || leaf.starts_with('(')
            || leaf.starts_with('<')
        {
            return None;
        }
        Some(Self(leaf.to_string()))
    }

    /// Returns the underlying normalized short type name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Zero-copy parsed type reference retaining an optional explicit module/package qualifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualifiedTypeRef<'a> {
    pub qualifier: Option<&'a str>,
    pub short: &'a str,
    pub forced_local: bool,
}

/// Peels reference, smart-pointer, non-tuple parenthesized, `dyn`/`impl`, nullable `?`,
/// top-level `+` trait-bound, and trailing balanced `<...>`/`[...]` generic wrappers while
/// preserving module/package path qualifiers (e.g. `Arc<pkg::Order<T>>` -> `"pkg::Order"`).
#[must_use]
pub fn strip_type_wrappers_keep_path(raw: &str) -> &str {
    let mut cur = raw.trim();
    loop {
        let prev = cur;
        cur = strip_outer_parens(cur.trim());
        if let Some(next) = cur.strip_suffix('?') {
            cur = next.trim();
        }
        if let Some(inner) = strip_single_wrapper(cur) {
            cur = inner;
        } else if let Some(rest) = strip_keyword_mod(cur, "dyn")
            .or_else(|| strip_keyword_mod(cur, "impl"))
        {
            cur = rest;
        } else {
            cur = strip_variance_and_wildcard_mods(cur);
        }
        if cur == prev {
            break;
        }
    }
    let no_bounds = strip_top_level_plus_bounds(cur);
    if is_callable_type_expr(no_bounds) {
        return no_bounds;
    }
    strip_trailing_generic_args(no_bounds)
}

/// Splits a balanced outer `<...>` or `[...]` generic suffix from `raw`, returning `(head, inner)`.
///
/// Arrow operators (`->`, `=>`), function types, `map[...]`, empty array suffixes `T[]`, and
/// leading UFCS `<T as Trait>` expressions are never split.
#[must_use]
pub fn split_outer_generic(raw: &str) -> Option<(&str, &str)> {
    let s = raw.trim();
    if s.len() < 3 || is_callable_type_expr(s) {
        return None;
    }
    let bytes = s.as_bytes();
    let last = *bytes.last()?;
    let (open, close) = match last {
        b'>' if !is_arrow_gt(bytes, bytes.len() - 1) => (b'<', b'>'),
        b']' if !s.starts_with("map[") => (b'[', b']'),
        _ => return None,
    };
    let open_idx = find_matching_open_for_last_close(bytes, open, close)?;
    if open_idx == 0 {
        return None;
    }
    let inner = s.get(open_idx + 1..s.len() - 1)?.trim();
    if open == b'[' && inner.is_empty() {
        return None;
    }
    let head = s.get(..open_idx)?.trim_end().trim_end_matches("::").trim_end();
    is_valid_generic_head(head).then_some((head, inner))
}

fn is_valid_generic_head(head: &str) -> bool {
    !head.is_empty()
        && split_top_level_args(head, b'|').len() <= 1
        && split_top_level_args(head, b'&').len() <= 1
}

const TS_BRAND_GENERIC_HEADS: &[&str] = &[
    "Brand", "Opaque", "Tagged", "Flavor", "BRAND", "Nominal",
];

const TS_BRAND_OBJECT_MARKERS: &[&str] = &[
    "__brand", "_brand", "brand", "Brand", "unique symbol", "Opaque",
    "Tagged", "Flavor", "__tag", "_tag", "__nominal", "Nominal",
];

const TS_BRAND_DIRECT_MARKERS: &[&str] = &[
    "__brand", "_brand", "__tag", "_tag", "__nominal", "unique symbol",
    "Brand<", "BRAND<", "Flavor<", "Opaque<", "Tagged<", "Nominal<",
];

/// Unwraps TypeScript generic brand/nominal wrappers (`Brand<T, Tag>`, `Opaque<T, Tag>`, etc.) to carrier `T`.
#[must_use]
pub fn unwrap_ts_brand_generic(raw: &str) -> Option<&str> {
    let (head, inner) = split_outer_generic(strip_outer_parens(raw.trim()))?;
    let short_head = head.rsplit('.').next().unwrap_or(head).trim();
    if !TS_BRAND_GENERIC_HEADS.contains(&short_head) {
        return None;
    }
    let first = split_top_level_args(inner, b',').into_iter().next()?.trim();
    (!first.is_empty()).then_some(first)
}

fn is_ts_brand_marker_arm(arm: &str) -> bool {
    let c = strip_outer_parens(arm.trim());
    (c.starts_with('{') && TS_BRAND_OBJECT_MARKERS.iter().any(|m| c.contains(m)))
        || TS_BRAND_DIRECT_MARKERS.iter().any(|m| c.contains(m))
}

/// Unwraps a TypeScript intersection-branded type (`string & { readonly __tag: "Id" }`) to carrier `"string"`.
#[must_use]
pub fn unwrap_ts_brand_intersection(raw: &str) -> Option<&str> {
    let inner = strip_outer_parens(raw.trim());
    let arms = split_top_level_args(inner, b'&');
    if arms.len() < 2 || !arms.iter().any(|a| is_ts_brand_marker_arm(a)) {
        return None;
    }
    arms.into_iter()
        .map(|a| strip_outer_parens(a.trim()))
        .find(|c| !c.is_empty() && !c.starts_with('{') && !is_ts_brand_marker_arm(c))
}

/// Unwraps either a generic (`Brand<T, Tag>`) or intersection (`T & { __tag: Tag }`) TypeScript brand to carrier `T`.
#[must_use]
pub fn unwrap_ts_brand_type(raw: &str) -> Option<&str> {
    unwrap_ts_brand_generic(raw).or_else(|| unwrap_ts_brand_intersection(raw))
}

/// Peels one layer of a wrapper that preserves inner nullability (`&T`, Rust smart pointers,
/// TS `Readonly<T>`, Python `Annotated[T, ...]`/`Final[T]`/`Required[T]`/`NotRequired[T]`/`ReadOnly[T]`),
/// strictly excluding Go `*T` pointers and TS `NonNullable<T>`.
#[must_use]
pub fn unwrap_nullability_preserving_wrapper(raw: &str) -> Option<&str> {
    let trimmed = strip_outer_parens(raw.trim());
    if trimmed.starts_with('&') {
        return strip_ref_or_ptr_prefix(trimmed);
    }
    if let Some(inner) = strip_smart_pointer_generic(trimmed) {
        return Some(inner);
    }
    let (head, inner) = split_outer_generic(trimmed)?;
    let segs = split_depth0_path_segments(head);
    let leaf = segs.last().copied().unwrap_or(head).trim();
    if matches!(
        leaf,
        "Readonly" | "Annotated" | "Final" | "Required" | "NotRequired" | "ReadOnly"
    ) {
        return first_non_lifetime_type_arg(inner).map(strip_outer_parens);
    }
    None
}

fn strip_trailing_generic_args(s: &str) -> &str {
    let mut cur = s.trim();
    while let Some((head, _)) = split_outer_generic(cur) {
        cur = head;
    }
    cur
}

/// Peels wrappers, trailing generics, and depth-0 path qualifiers (`::`/`.`) to return the leaf type slice.
#[must_use]
pub fn strip_type_wrappers_to_leaf(raw: &str) -> &str {
    let base = strip_type_wrappers_keep_path(raw);
    if is_callable_type_expr(base) {
        return base;
    }
    let segs = split_depth0_path_segments(base);
    let last = segs.last().copied().unwrap_or(base).trim();
    strip_trailing_generic_args(last)
}

/// Peels smart-pointer/reference wrappers, generic parameters, and depth-0 path prefixes (`::`/`.`).
///
/// For example, `Arc<crate::store::LiveStore<T>>` yields `"LiveStore"`.
#[must_use]
pub fn peel_receiver_base_type(raw: &str) -> String {
    strip_type_wrappers_to_leaf(raw).to_string()
}

/// Parses a type expression into an optional module/package qualifier, leaf short name, and local-root flag.
#[must_use]
pub fn parse_qualified_type_ref(raw: &str) -> Option<QualifiedTypeRef<'_>> {
    let clean = strip_type_wrappers_keep_path(raw)
        .trim()
        .trim_start_matches("::")
        .trim();
    if clean.is_empty() || is_callable_type_expr(clean) {
        return None;
    }
    let segs = split_depth0_path_segments(clean);
    let mut start = 0usize;
    let mut forced_local = false;
    while start < segs.len() && matches!(segs[start], "crate" | "self" | "super") {
        forced_local = true;
        start += 1;
    }
    let rest = &segs[start..];
    let last_raw = *rest.last()?;
    let short = strip_trailing_generic_args(last_raw);
    if short.is_empty() {
        return None;
    }
    let qualifier = (rest.len() >= 2)
        .then(|| strip_trailing_generic_args(rest[rest.len() - 2]))
        .filter(|q| {
            !q.is_empty()
                && !q.starts_with('<')
                && !matches!(*q, "crate" | "self" | "super" | "this")
        });
    Some(QualifiedTypeRef {
        qualifier,
        short,
        forced_local,
    })
}

/// Returns `true` when `seg` is a valid Go Modules major-version path suffix (`v2`, `v3`, ..., no leading zero).
///
/// Per Go Modules spec, `/v0` and `/v1` are never major-version suffixes (e.g. `k8s.io/api/core/v1` binds `v1`).
#[must_use]
pub fn is_go_major_version_token(seg: &str) -> bool {
    let Some(digits) = seg.strip_prefix('v') else {
        return false;
    };
    !digits.is_empty()
        && !digits.starts_with('0')
        && digits.chars().all(|c| c.is_ascii_digit())
        && digits != "1"
}

/// Resolves the canonical default local package identifier bound by a Go import path, stripping
/// Go Modules major-version path segments (`/v2+`, never `/v0` or `/v1`) and `.vN` suffixes (`yaml.v3`).
#[must_use]
pub fn go_default_package_name(import_path: &str) -> &str {
    let clean = import_path.trim().trim_matches(['"', '`']);
    let mut rev = clean.rsplit('/').filter(|s| !s.is_empty());
    let Some(last) = rev.next() else {
        return "";
    };
    let base = match rev.next() {
        Some(prev) if is_go_major_version_token(last) => prev,
        _ => last,
    };
    if let Some((head, tail)) = base.rsplit_once('.')
        && !head.is_empty()
        && is_go_dot_version_token(tail)
    {
        return head;
    }
    base
}

fn is_go_dot_version_token(seg: &str) -> bool {
    seg.strip_prefix('v')
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Returns `true` when `short_name` is a known external standard-library or primitive type.
#[must_use]
pub fn is_known_external_stdlib_type(short_name: &str) -> bool {
    KNOWN_EXTERNAL_STDLIB_TYPES.contains(&short_name.trim())
}

/// Returns `true` when `short_name` is a whitelisted standard refined type for `domain`.
#[must_use]
pub fn is_refined_stdlib_whitelist_type(short_name: &str, domain: RefinementDomainKind) -> bool {
    let name = short_name.trim();
    match domain {
        RefinementDomainKind::NonNegativeMonetary | RefinementDomainKind::NonNegativeQuantity => {
            NON_NEGATIVE_REFINED_TYPES.contains(&name)
        }
        RefinementDomainKind::SignedMonetary => {
            NON_NEGATIVE_REFINED_TYPES.contains(&name) || SIGNED_REFINED_TYPES.contains(&name)
        }
        RefinementDomainKind::DomainNewtype => {
            NON_NEGATIVE_REFINED_TYPES.contains(&name)
                || SIGNED_REFINED_TYPES.contains(&name)
                || DOMAIN_NEWTYPE_STDLIB_TYPES.contains(&name)
        }
    }
}

fn strip_single_wrapper(raw: &str) -> Option<&str> {
    let trimmed = strip_outer_parens(raw.trim());
    if let Some(inner) = strip_ref_or_ptr_prefix(trimmed) {
        return Some(inner);
    }
    strip_smart_pointer_generic(trimmed)
}

fn strip_ref_or_ptr_prefix(s: &str) -> Option<&str> {
    let rest = if let Some(after_amp) = s.strip_prefix('&') {
        let after_lt = strip_leading_lifetime(after_amp.trim_start());
        strip_mut_or_const(after_lt)
    } else {
        let after_star = s.strip_prefix('*')?;
        strip_mut_or_const(after_star.trim_start())
    };
    let cleaned = strip_outer_parens(rest.trim());
    (!cleaned.is_empty()).then_some(cleaned)
}

fn strip_leading_lifetime(s: &str) -> &str {
    let Some(rest) = s.strip_prefix('\'') else {
        return s;
    };
    let len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if len == 0 || rest.as_bytes().get(len) == Some(&b'\'') {
        return s;
    }
    rest.get(len..).map_or(s, str::trim_start)
}

/// Zero-copy fixed-point peeler removing non-tuple outer parens, `&`/`*` references & lifetimes,
/// `mut`/`const`/`readonly`/`dyn`/`impl`/`out`/`in`/`? extends`/`? super` modifiers, and top-level `+` bounds.
#[must_use]
pub fn peel_type_modifiers(raw: &str) -> &str {
    let mut cur = raw.trim();
    for _ in 0..16 {
        let prev = cur;
        cur = strip_outer_parens(cur.trim());
        cur = strip_one_type_modifier(cur);
        cur = strip_top_level_plus_bounds(cur);
        if cur == prev {
            break;
        }
    }
    cur
}

/// Zero-copy fixed-point peeler extending [`peel_type_modifiers`] to transparently unwrap smart
/// pointers (`Arc`/`Box`/`Rc`/`Cow`/`Pin`/lock guards), TS `Readonly`/`NonNullable`, and Python
/// `Annotated`/`Final`/`Required`/`NotRequired`/`ReadOnly`.
#[must_use]
pub fn peel_transparent_type(raw: &str) -> &str {
    let mut cur = raw.trim();
    for _ in 0..16 {
        let prev = cur;
        cur = peel_type_modifiers(cur);
        if let Some(inner) = strip_transparent_generic(cur) {
            cur = inner;
        }
        if cur == prev {
            break;
        }
    }
    cur
}

pub(crate) fn strip_variance_and_wildcard_mods(mut s: &str) -> &str {
    loop {
        let next = strip_one_variance_mod(s.trim());
        if next == s.trim() {
            return next;
        }
        s = next;
    }
}

fn strip_one_variance_mod(s: &str) -> &str {
    if let Some(after_q) = s.strip_prefix('?') {
        let rest = after_q.trim_start();
        if let Some(next) =
            strip_keyword_mod(rest, "extends").or_else(|| strip_keyword_mod(rest, "super"))
        {
            return next;
        }
    }
    for kw in ["readonly", "out", "in"] {
        if let Some(next) = strip_keyword_mod(s, kw) {
            return next;
        }
    }
    s
}

fn strip_one_type_modifier(s: &str) -> &str {
    if let Some(after_amp) = s.strip_prefix('&') {
        let after_lt = strip_leading_lifetime(after_amp.trim_start());
        return strip_mut_or_const(after_lt);
    }
    if let Some(after_star) = s.strip_prefix('*') {
        return strip_mut_or_const(after_star.trim_start());
    }
    if let Some(after_q) = s.strip_prefix('?') {
        let trimmed = after_q.trim_start();
        if let Some(rest) = strip_keyword_mod(trimmed, "extends")
            .or_else(|| strip_keyword_mod(trimmed, "super"))
        {
            return rest;
        }
    }
    for kw in ["mut", "readonly", "dyn", "impl", "out", "in"] {
        if let Some(rest) = strip_keyword_mod(s, kw) {
            return rest;
        }
    }
    s
}

pub(crate) fn strip_keyword_mod<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        None => Some(""),
        Some(b) if !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'$') => {
            Some(rest.trim_start())
        }
        Some(_) => None,
    }
}

fn strip_transparent_generic(s: &str) -> Option<&str> {
    if let Some(inner) = strip_smart_pointer_generic(s) {
        return Some(inner);
    }
    let (head, inner) = split_outer_generic(s)?;
    let segs = split_depth0_path_segments(head);
    let leaf = segs.last().copied().unwrap_or(head).trim();
    if matches!(
        leaf,
        "Readonly" | "NonNullable" | "Annotated" | "Final" | "Required" | "NotRequired" | "ReadOnly"
    ) {
        return first_non_lifetime_type_arg(inner).map(strip_outer_parens);
    }
    None
}

fn strip_mut_or_const(s: &str) -> &str {
    strip_keyword_mod(s, "mut")
        .or_else(|| strip_keyword_mod(s, "const"))
        .unwrap_or(s)
}

fn strip_smart_pointer_generic(s: &str) -> Option<&str> {
    if !s.ends_with('>') {
        return None;
    }
    let (head, inner) = split_outer_generic(s)?;
    let segs = split_depth0_path_segments(head);
    let short_outer = segs.last().copied().unwrap_or(head).trim();
    if !SMART_POINTER_WRAPPERS.contains(&short_outer) {
        return None;
    }
    first_non_lifetime_type_arg(inner).map(strip_outer_parens)
}

fn first_non_lifetime_type_arg(args: &str) -> Option<&str> {
    split_top_level_args(args, b',')
        .into_iter()
        .find(|seg| !is_rust_lifetime_arg(seg))
}

pub(crate) fn is_rust_lifetime_arg(seg: &str) -> bool {
    seg.strip_prefix('\'').is_some_and(|rest| !rest.contains('\''))
}

/// Strips top-level `+ TraitBound` suffixes while ignoring `+` inside nested generics/parens, string literals, and `->`/`=>`.
#[must_use]
pub fn strip_top_level_plus_bounds(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if bytes[idx] == b'+' && depth == 0 {
            return s.get(..idx).map_or(s, str::trim);
        }
        depth = step_nesting_depth(bytes, idx, depth);
        idx += 1;
    }
    s.trim()
}

/// Peels balanced non-tuple outer parentheses while preserving arrow function types (`->`, `=>`).
#[must_use]
pub fn strip_outer_parens(mut s: &str) -> &str {
    while s.starts_with('(') && s.ends_with(')') && is_non_tuple_outer_parens(s) {
        let Some(inner) = s.get(1..s.len() - 1) else {
            break;
        };
        s = inner.trim();
    }
    s
}

fn is_non_tuple_outer_parens(s: &str) -> bool {
    if s.get(1..s.len() - 1).is_none_or(|inner| inner.trim().is_empty()) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if bytes[idx] == b',' && depth == 1 {
            return false;
        }
        depth = step_nesting_depth(bytes, idx, depth);
        if depth == 0 && idx + 1 < bytes.len() {
            return false;
        }
        idx += 1;
    }
    depth == 0
}

fn is_arrow_gt(bytes: &[u8], idx: usize) -> bool {
    bytes[idx] == b'>' && idx > 0 && matches!(bytes[idx - 1], b'-' | b'=')
}

fn is_callable_type_expr(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("fn(") || t.starts_with("fn ") || t.starts_with("func(") {
        return true;
    }
    let bytes = t.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if is_arrow_gt(bytes, idx) && depth == 0 {
            return true;
        }
        depth = step_nesting_depth(bytes, idx, depth);
        idx += 1;
    }
    false
}

enum BracketStep {
    Continue,
    Matched(usize),
    Mismatch,
}

fn find_matching_open_for_last_close(bytes: &[u8], open: u8, close: u8) -> Option<usize> {
    if bytes.last().copied() != Some(close) {
        return None;
    }
    let mut stack: Vec<(u8, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if let Some(step) = skip_arrow_token(bytes, idx) {
            idx += step;
            continue;
        }
        match step_bracket_stack(bytes, idx, open, &mut stack) {
            BracketStep::Continue => idx += 1,
            BracketStep::Matched(open_idx) => return Some(open_idx),
            BracketStep::Mismatch => return None,
        }
    }
    None
}

fn skip_arrow_token(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes[idx] == b'<' && bytes.get(idx + 1) == Some(&b'-') {
        return Some(2);
    }
    is_arrow_gt(bytes, idx).then_some(1)
}

fn step_bracket_stack(
    bytes: &[u8],
    idx: usize,
    expected_open: u8,
    stack: &mut Vec<(u8, usize)>,
) -> BracketStep {
    let b = bytes[idx];
    if matches!(b, b'<' | b'[' | b'(' | b'{') {
        stack.push((b, idx));
        return BracketStep::Continue;
    }
    if matches!(b, b'>' | b']' | b')' | b'}') {
        let Some((popped_open, open_idx)) = stack.pop() else {
            return BracketStep::Mismatch;
        };
        if matching_close_byte(popped_open) != b {
            return BracketStep::Mismatch;
        }
        if idx + 1 == bytes.len() {
            return if popped_open == expected_open && stack.is_empty() {
                BracketStep::Matched(open_idx)
            } else {
                BracketStep::Mismatch
            };
        }
    }
    BracketStep::Continue
}

const fn matching_close_byte(open: u8) -> u8 {
    match open {
        b'<' => b'>',
        b'[' => b']',
        b'(' => b')',
        _ => b'}',
    }
}

fn split_depth0_path_segments(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut segs = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if let Some(sep_len) = depth0_path_sep_len(bytes, idx, depth) {
            if let Some(seg) = s.get(start..idx) {
                push_trimmed_seg(&mut segs, seg);
            }
            idx += sep_len;
            start = idx;
            continue;
        }
        idx += step_path_bracket_depth(bytes, idx, &mut depth);
    }
    if let Some(tail) = s.get(start..) {
        push_trimmed_seg(&mut segs, tail);
    }
    segs
}

fn depth0_path_sep_len(bytes: &[u8], idx: usize, depth: usize) -> Option<usize> {
    if depth != 0 {
        return None;
    }
    if bytes[idx] == b':' && bytes.get(idx + 1) == Some(&b':') {
        return Some(2);
    }
    (bytes[idx] == b'.').then_some(1)
}

fn step_path_bracket_depth(bytes: &[u8], idx: usize, depth: &mut usize) -> usize {
    if bytes[idx] == b'<' && bytes.get(idx + 1) == Some(&b'-') {
        return 2;
    }
    match bytes[idx] {
        b'(' | b'<' | b'[' | b'{' => *depth += 1,
        b'>' if is_arrow_gt(bytes, idx) => {}
        b')' | b'>' | b']' | b'}' => *depth = depth.saturating_sub(1),
        _ => {}
    }
    1
}

fn push_trimmed_seg<'a>(out: &mut Vec<&'a str>, seg: &'a str) {
    let clean = seg.trim();
    if !clean.is_empty() {
        out.push(clean);
    }
}

/// Normalizes an identifier (`camelCase`, `PascalCase`, `kebab-case`, `SCREAMING_SNAKE`) to `snake_case`.
#[must_use]
pub fn to_canonical_snake_case(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let mut out = String::with_capacity(chars.len() + 4);
    for (idx, &ch) in chars.iter().enumerate() {
        if is_snake_separator(ch) {
            if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            continue;
        }
        if is_snake_upper_boundary(&chars, idx, ch) && !out.ends_with('_') {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out.trim_matches(|c: char| c == '_' || c.is_whitespace())
        .to_string()
}

fn is_snake_separator(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '-' | '.')
}

fn is_snake_upper_boundary(chars: &[char], idx: usize, ch: char) -> bool {
    if !ch.is_ascii_uppercase() || idx == 0 {
        return false;
    }
    let prev = chars[idx - 1];
    let next_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
    prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower)
}
