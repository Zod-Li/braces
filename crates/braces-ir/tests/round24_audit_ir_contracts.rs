use braces_ir::{
    extract_tuple_element_types, peel_transparent_type, peel_type_modifiers, strip_outer_parens,
    unwrap_go_chan_elem_type, unwrap_index_output_type, unwrap_map_kv_types, unwrap_map_value_type,
    unwrap_option_or_result_ok_type, unwrap_sequence_elem_type,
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
// Seam S7 — Sequences, Go channels, Kotlin primitive arrays/ranges, JS TypedArrays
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

    // Go channels
    assert_eq!(unwrap_go_chan_elem_type("<-chan Price").as_deref(), Some("Price"));
    assert_eq!(unwrap_go_chan_elem_type("chan<- Price").as_deref(), Some("Price"));
    assert_eq!(unwrap_go_chan_elem_type("chan Price").as_deref(), Some("Price"));

    // Kotlin primitive arrays & ranges
    assert_eq!(unwrap_sequence_elem_type("DoubleArray").as_deref(), Some("Double"));
    assert_eq!(unwrap_sequence_elem_type("IntRange").as_deref(), Some("Int"));
    assert_eq!(unwrap_sequence_elem_type("ULongArray").as_deref(), Some("ULong"));

    // JS TypedArrays
    assert_eq!(unwrap_sequence_elem_type("Float64Array").as_deref(), Some("number"));
    assert_eq!(unwrap_sequence_elem_type("BigInt64Array").as_deref(), Some("bigint"));

    // Maps & Option/Result
    assert_eq!(
        unwrap_map_kv_types("map[string]Price"),
        Some(("string".to_string(), "Price".to_string()))
    );
    assert_eq!(
        unwrap_map_value_type("HashMap<String, Vec<Order>>").as_deref(),
        Some("Vec<Order>")
    );
    assert_eq!(
        unwrap_map_kv_types("Record<string, number>"),
        Some(("string".to_string(), "number".to_string()))
    );
    assert_eq!(unwrap_option_or_result_ok_type("Option<Price>").as_deref(), Some("Price"));
    assert_eq!(
        unwrap_option_or_result_ok_type("Result<Order, Error>").as_deref(),
        Some("Order")
    );
    assert_eq!(unwrap_option_or_result_ok_type("Price?").as_deref(), Some("Price"));
    assert_eq!(unwrap_option_or_result_ok_type("Price | null").as_deref(), Some("Price"));
    assert_eq!(unwrap_option_or_result_ok_type("OptionalDouble").as_deref(), Some("double"));
}

// ============================================================================
// Seam S7 — Tuples & indexed output types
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

    // Heterogeneous tuple: const index picks slot, dynamic index returns None
    assert_eq!(
        unwrap_index_output_type("(Price, String)", Some(0)).as_deref(),
        Some("Price")
    );
    assert_eq!(
        unwrap_index_output_type("(Price, String)", Some(1)).as_deref(),
        Some("String")
    );
    assert_eq!(unwrap_index_output_type("(Price, String)", None), None);

    // Homogeneous tuple: dynamic index resolves to common element type
    assert_eq!(
        unwrap_index_output_type("(Price, Price)", None).as_deref(),
        Some("Price")
    );

    // Sequence & map indexing
    assert_eq!(
        unwrap_index_output_type("Vec<Order>", Some(0)).as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_index_output_type("map[string]Price", None).as_deref(),
        Some("Price")
    );
}
