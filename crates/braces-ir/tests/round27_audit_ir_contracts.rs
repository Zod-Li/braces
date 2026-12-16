use braces_ir::{split_outer_generic, unwrap_ts_brand_generic};

// ============================================================================
// S24 P1-1 — Forward quote-aware `split_outer_generic`
// ============================================================================

#[test]
fn round27_s24_p1_1_split_outer_generic_quote_aware_and_top_level_union_safe() {
    assert_eq!(
        split_outer_generic("NonNullable<unknown | \"a>b\">"),
        Some(("NonNullable", "unknown | \"a>b\""))
    );
    assert_eq!(
        split_outer_generic("Array<\"a>b\" | \"c\">"),
        Some(("Array", "\"a>b\" | \"c\""))
    );
    assert_eq!(
        split_outer_generic("Record<string, \"x>y\">"),
        Some(("Record", "string, \"x>y\""))
    );
    assert_eq!(
        split_outer_generic("list[Literal[\"a]b\", \"c\"]]"),
        Some(("list", "Literal[\"a]b\", \"c\"]"))
    );
    assert_eq!(
        split_outer_generic("Annotated[int, 'a]b', Any]"),
        Some(("Annotated", "int, 'a]b', Any"))
    );
    assert_eq!(
        split_outer_generic("Readonly<\"a<b\">"),
        Some(("Readonly", "\"a<b\""))
    );
    assert_eq!(
        split_outer_generic("Awaited<unknown | \"x>y\">"),
        Some(("Awaited", "unknown | \"x>y\""))
    );

    // Top-level unions, intersections, and callables must NOT be split as generics.
    for non_generic in [
        "Foo | Bar<T>",
        "Foo & Bar<T>",
        "\"a>b\" | Bar<T>",
        "fn(A) -> Result<B, E>",
        "(x: string) => Promise<number>",
    ] {
        assert_eq!(
            split_outer_generic(non_generic),
            None,
            "top-level union/intersection/callable `{non_generic}` must not split as outer generic"
        );
    }
}

// ============================================================================
// S24 P1-4 — Single-source `unwrap_ts_brand_generic`
// ============================================================================

#[test]
fn round27_s24_p1_4_unwrap_ts_brand_generic_nested_and_quoted() {
    assert_eq!(
        unwrap_ts_brand_generic("Brand<Readonly<number>, \"Fee\">"),
        Some("Readonly<number>")
    );
    assert_eq!(
        unwrap_ts_brand_generic("Brand<Array<string>, \"TaggedTags\">"),
        Some("Array<string>")
    );
    assert_eq!(
        unwrap_ts_brand_generic("ns.Opaque<Record<string, \"a>b\">, \"Tag\">"),
        Some("Record<string, \"a>b\">")
    );
    assert_eq!(
        unwrap_ts_brand_generic("Flavor<number, \"Cents\">"),
        Some("number")
    );

    for non_brand in [
        "Option<i32>",
        "Record<string, number>",
        "Readonly<number>",
        "PlainType",
    ] {
        assert_eq!(
            unwrap_ts_brand_generic(non_brand),
            None,
            "non-brand type `{non_brand}` must return None"
        );
    }
}
