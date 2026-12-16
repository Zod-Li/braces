use braces_ir::{
    unwrap_nullability_preserving_wrapper, unwrap_ts_brand_generic, unwrap_ts_brand_intersection,
    unwrap_ts_brand_type,
};

// ============================================================================
// S32 — Single-source TS brand unwrapping (generic, intersection, unified)
// ============================================================================

#[test]
fn round28_s32_ts_brand_generic_intersection_and_unified_unwrap() {
    for (raw, expected) in [
        ("Brand<number, \"Usd\">", "number"),
        ("Opaque<string, \"Id\">", "string"),
        ("Tagged<number, \"Qty\">", "number"),
        ("Flavor<string, \"Sku\">", "string"),
        ("Nominal<number, \"Rate\">", "number"),
    ] {
        assert_eq!(
            unwrap_ts_brand_generic(raw),
            Some(expected),
            "unwrap_ts_brand_generic failed on `{raw}`"
        );
        assert_eq!(
            unwrap_ts_brand_type(raw),
            Some(expected),
            "unwrap_ts_brand_type failed on generic `{raw}`"
        );
    }

    for (raw, expected) in [
        ("string & { readonly __tag: \"OrderId\" }", "string"),
        ("number & { __brand: \"Usd\" }", "number"),
        ("{ readonly __brand: \"Usd\" } & number", "number"),
    ] {
        assert_eq!(
            unwrap_ts_brand_intersection(raw),
            Some(expected),
            "unwrap_ts_brand_intersection failed on `{raw}`"
        );
        assert_eq!(
            unwrap_ts_brand_type(raw),
            Some(expected),
            "unwrap_ts_brand_type failed on intersection `{raw}`"
        );
    }

    for non_brand in ["number", "string | null", "Record<string, number>", "A & B"] {
        assert_eq!(
            unwrap_ts_brand_type(non_brand),
            None,
            "non-brand type `{non_brand}` must return None"
        );
    }
}

// ============================================================================
// S34 — `unwrap_nullability_preserving_wrapper` contract
// ============================================================================

#[test]
fn round28_s34_unwrap_nullability_preserving_wrapper_contract() {
    for (raw, expected) in [
        ("&Option<i32>", "Option<i32>"),
        ("&mut Option<i32>", "Option<i32>"),
        ("&'a Option<i32>", "Option<i32>"),
        ("Box<Option<i32>>", "Option<i32>"),
        ("Arc<Option<String>>", "Option<String>"),
        ("Rc<Option<u64>>", "Option<u64>"),
        ("Readonly<string | null>", "string | null"),
        ("Annotated[int | None, \"meta\"]", "int | None"),
        ("Final[str | None]", "str | None"),
        ("Required[str | None]", "str | None"),
        ("NotRequired[str | None]", "str | None"),
        ("ReadOnly[str | None]", "str | None"),
    ] {
        assert_eq!(
            unwrap_nullability_preserving_wrapper(raw),
            Some(expected),
            "unwrap_nullability_preserving_wrapper must unwrap `{raw}` to `{expected}`"
        );
    }

    // Go `*T` introduces nullability itself; TS `NonNullable<T>` removes nullability -> MUST NOT strip!
    for preserved in [
        "*User",
        "*string",
        "NonNullable<string | null>",
        "Option<i32>",
        "PlainType",
    ] {
        assert_eq!(
            unwrap_nullability_preserving_wrapper(preserved),
            None,
            "unwrap_nullability_preserving_wrapper must NOT strip `{preserved}`"
        );
    }
}
