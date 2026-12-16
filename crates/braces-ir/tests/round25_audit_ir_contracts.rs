use braces_ir::{
    is_algebraic_bytes_type, split_top_level_type_intersection, split_top_level_type_union,
    strip_type_wrappers_keep_path,
};

// ============================================================================
// Seam S14 — `strip_type_wrappers_keep_path` with whitespace-separated dyn/impl
// ============================================================================

#[test]
fn round25_s14_strip_type_wrappers_newline_tab_dyn_impl() {
    assert_eq!(strip_type_wrappers_keep_path("dyn\nTrait"), "Trait");
    assert_eq!(strip_type_wrappers_keep_path("impl\tpkg::Trait<T>"), "pkg::Trait");
    assert_eq!(
        strip_type_wrappers_keep_path("&'a\nmut\tBox<dyn\n\tpkg::Service<u8>>"),
        "pkg::Service"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("impl\r\nIterator<Item = u8> + Send"),
        "Iterator"
    );
}

// ============================================================================
// Seam S14 — Depth- & quote-aware top-level union/intersection + Rust lifetimes
// ============================================================================

#[test]
fn round25_s14_split_top_level_union_intersection_depth_quote_and_rust_lifetimes() {
    // Nested generic unions must NOT be split at top level
    assert_eq!(
        split_top_level_type_union("dict[str, int | None | str]"),
        vec!["dict[str, int | None | str]"]
    );
    assert_eq!(
        split_top_level_type_union("Record<string, string | null | number>"),
        vec!["Record<string, string | null | number>"]
    );

    // Quoted delimiters must NOT split inside quotes
    assert_eq!(
        split_top_level_type_union("\"a|b\" | null"),
        vec!["\"a|b\"", "null"]
    );
    assert_eq!(
        split_top_level_type_union("'a|b' | \"c|d\" | undefined"),
        vec!["'a|b'", "\"c|d\"", "undefined"]
    );
    assert_eq!(
        split_top_level_type_intersection("Base & { readonly __brand: \"x&y\" } & Extra"),
        vec!["Base", "{ readonly __brand: \"x&y\" }", "Extra"]
    );

    // Rust lifetimes (`'a`, `'b`) must NOT trigger single-quoted string literal mode
    assert_eq!(
        split_top_level_type_union("Result<&'a T, &'b U> | None"),
        vec!["Result<&'a T, &'b U>", "None"]
    );
    assert_eq!(
        split_top_level_type_union("&'a T | &'b U"),
        vec!["&'a T", "&'b U"]
    );
    assert_eq!(
        split_top_level_type_intersection("Result<&'a T, &'b U> & Send"),
        vec!["Result<&'a T, &'b U>", "Send"]
    );
}

// ============================================================================
// Seam S14 — `is_algebraic_bytes_type` polyglot equivalence
// ============================================================================

#[test]
fn round25_s14_is_algebraic_bytes_type_polyglot_equivalence() {
    for raw in [
        "std::vec::Vec<u8>",
        "alloc::vec::Vec< u8 >",
        "&'a [u8]",
        "[core::primitive::u8]",
        "[]byte",
        "[]uint8",
        "byte[]",
        "kotlin.ByteArray",
        "ByteArray",
        "Uint8Array",
        "bytes::Bytes",
        "bytes",
        "bytearray",
        "bytea",
    ] {
        assert!(
            is_algebraic_bytes_type(raw),
            "expected `{raw}` to be recognized as algebraic bytes type"
        );
    }

    for non_bytes in [
        "Vec<i32>",
        "List<Byte>",
        "Vec<String>",
        "[u16]",
        "IntArray",
        "Float64Array",
        "String",
    ] {
        assert!(
            !is_algebraic_bytes_type(non_bytes),
            "expected `{non_bytes}` NOT to be classified as algebraic bytes type"
        );
    }
}
