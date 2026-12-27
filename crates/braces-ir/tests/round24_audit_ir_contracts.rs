use braces_ir::{
    extract_tuple_element_types, peel_transparent_type, peel_type_modifiers, strip_outer_parens,
    unwrap_map_kv_types, unwrap_sequence_elem_type, unwrap_strict_nullable_type,
};

// ============================================================================
// Seam S7 — L0 single-source modifier peeling, transparent wrappers & parens
// ============================================================================

#[test]
fn round24_s7_peel_modifiers_transparent_and_no_space_rust_lifetimes() {
    assert_eq!(strip_outer_parens("((Vec<Price>))"), "Vec<Price>");
    assert_eq!(strip_outer_parens("(Price, String)"), "(Price, String)");

    // No-space Rust lifetimes `&'a[u8]`, `&'a(A, B)`, `&'a&'b mut T`
    assert_eq!(peel_type_modifiers("&'a[u8]"), "[u8]");
    assert_eq!(peel_type_modifiers("&'a(A, B)"), "(A, B)");
    assert_eq!(peel_type_modifiers("&'a&'b mut T"), "T");
    assert_eq!(peel_type_modifiers("(&mut Vec<Price>)"), "Vec<Price>");

    assert_eq!(peel_transparent_type("Box<Arc<Vec<Order>>>"), "Vec<Order>");
    assert_eq!(peel_transparent_type("(&'a mut Pin<Box<Price>>)"), "Price");
}

// ============================================================================
// Seam S7 — Sequences, Kotlin primitive arrays/ranges, JS TypedArrays, Maps, Nullable
// ============================================================================

#[test]
fn round24_s7_sequence_map_option_go_chan_kotlin_and_js_typed_arrays() {
    // Rust no-space lifetimes, nested smart pointers, SmallVec
    assert_eq!(unwrap_sequence_elem_type("&'a[u8]").as_deref(), Some("u8"));
    assert_eq!(
        unwrap_sequence_elem_type("(&mut Vec<Price>)").as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_sequence_elem_type("Box<Arc<Vec<Order>>>").as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_sequence_elem_type("SmallVec<[Order; 4]>").as_deref(),
        Some("Order")
    );

    // Kotlin primitive arrays & ranges
    assert_eq!(unwrap_sequence_elem_type("DoubleArray").as_deref(), Some("Double"));
    assert_eq!(unwrap_sequence_elem_type("IntRange").as_deref(), Some("Int"));
    assert_eq!(unwrap_sequence_elem_type("ULongArray").as_deref(), Some("ULong"));

    // JS TypedArrays
    assert_eq!(unwrap_sequence_elem_type("Float64Array").as_deref(), Some("number"));
    assert_eq!(unwrap_sequence_elem_type("BigInt64Array").as_deref(), Some("bigint"));

    // Maps & Strict Nullable (ADR-0006 trimmed single-use expression unwrappers)
    assert_eq!(
        unwrap_map_kv_types("map[string]Price"),
        Some(("string".to_string(), "Price".to_string()))
    );
    assert_eq!(
        unwrap_map_kv_types("HashMap<String, Vec<Order>>"),
        Some(("String".to_string(), "Vec<Order>".to_string()))
    );
    assert_eq!(
        unwrap_map_kv_types("Record<string, number>"),
        Some(("string".to_string(), "number".to_string()))
    );
    assert_eq!(
        unwrap_strict_nullable_type("Option<Price>", false).as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Price?", false).as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Price | null", false).as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Optional<Order>", false).as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_strict_nullable_type("OptionalDouble", false).as_deref(),
        Some("double")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Price | undefined", false).as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Price | None", false).as_deref(),
        Some("Price")
    );
    assert_eq!(unwrap_strict_nullable_type("Price", false), None);
}

// ============================================================================
// Seam S7 — Tuples & sequence/map extraction
// ============================================================================

#[test]
fn round24_s7_tuples_and_index_output_type() {
    assert_eq!(
        extract_tuple_element_types("&'a(A, B)"),
        Some(vec!["A".to_string(), "B".to_string()])
    );
    assert_eq!(
        extract_tuple_element_types("[number, string]"),
        Some(vec!["number".to_string(), "string".to_string()])
    );
    assert_eq!(
        extract_tuple_element_types("tuple[int, str]"),
        Some(vec!["int".to_string(), "str".to_string()])
    );
    assert_eq!(
        extract_tuple_element_types("(Price, String)"),
        Some(vec!["Price".to_string(), "String".to_string()])
    );
    assert_eq!(
        extract_tuple_element_types("(Price, Price)"),
        Some(vec!["Price".to_string(), "Price".to_string()])
    );
    assert_eq!(extract_tuple_element_types("Price"), None);
    assert_eq!(unwrap_sequence_elem_type("Vec<Order>").as_deref(), Some("Order"));
    assert_eq!(
        unwrap_map_kv_types("map[string]Price").map(|(_, v)| v).as_deref(),
        Some("Price")
    );
    assert_eq!(unwrap_sequence_elem_type("Order"), None);
}
