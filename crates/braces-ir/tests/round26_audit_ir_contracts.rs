use braces_ir::{
    has_balanced_outer_parens, split_top_level_type_args, strip_top_level_plus_bounds,
    unwrap_strict_nullable_type,
};

// ============================================================================
// Seam S18 — `strip_top_level_plus_bounds`
// ============================================================================

#[test]
fn round26_s18_strip_top_level_plus_bounds_and_nested_strings() {
    assert_eq!(strip_top_level_plus_bounds("dyn Send + Sync"), "dyn Send");
    assert_eq!(
        strip_top_level_plus_bounds("Box<dyn Fn(A) -> B + Send> + 'static"),
        "Box<dyn Fn(A) -> B + Send>"
    );
    assert_eq!(
        strip_top_level_plus_bounds("impl Future<Output = Result<Foo, Bar>> + Send"),
        "impl Future<Output = Result<Foo, Bar>>"
    );
    assert_eq!(strip_top_level_plus_bounds("(A + B)"), "(A + B)");
    assert_eq!(strip_top_level_plus_bounds("[A + B]"), "[A + B]");
    assert_eq!(
        strip_top_level_plus_bounds("\"a+b\""),
        "\"a+b\"",
        "`+` inside string literal must NOT be stripped as a trait bound"
    );
    assert_eq!(
        strip_top_level_plus_bounds("'a+b'"),
        "'a+b'",
        "`+` inside single-quoted string literal must NOT be stripped"
    );
}

// ============================================================================
// Seam S18 — `split_top_level_type_args` & `has_balanced_outer_parens`
// ============================================================================

#[test]
fn round26_s18_split_top_level_type_args_and_balanced_outer_parens() {
    let args = split_top_level_type_args(
        "Fn(A, B) -> Result<&'a T, &'b U>, (x: string) => Map<K, V>, \"a,b\"",
    );
    assert_eq!(
        args,
        vec![
            "Fn(A, B) -> Result<&'a T, &'b U>",
            "(x: string) => Map<K, V>",
            "\"a,b\""
        ]
    );

    assert!(has_balanced_outer_parens("((x: string) => number)"));
    assert!(has_balanced_outer_parens("(Fn(A) -> B)"));
    assert!(has_balanced_outer_parens("(\")\")"));
    assert!(has_balanced_outer_parens("(&'a T)"));
    assert!(!has_balanced_outer_parens("(a) | (b)"));
    assert!(!has_balanced_outer_parens("Foo<Bar>"));
}

// ============================================================================
// Seam S18 — `unwrap_strict_nullable_type`
// ============================================================================

#[test]
fn round26_s18_unwrap_strict_nullable_type_and_non_nullable_exclusions() {
    assert_eq!(unwrap_strict_nullable_type("User?", false).as_deref(), Some("User"));
    assert_eq!(unwrap_strict_nullable_type("Option<User>", false).as_deref(), Some("User"));
    assert_eq!(
        unwrap_strict_nullable_type("std::option::Option<User>", false).as_deref(),
        Some("User")
    );
    assert_eq!(
        unwrap_strict_nullable_type("java.util.Optional<User>", false).as_deref(),
        Some("User")
    );
    assert_eq!(
        unwrap_strict_nullable_type("Nullable<User>", false).as_deref(),
        Some("User")
    );
    assert_eq!(unwrap_strict_nullable_type("OptionalInt", false).as_deref(), Some("int"));
    assert_eq!(unwrap_strict_nullable_type("OptionalLong", false).as_deref(), Some("long"));
    assert_eq!(unwrap_strict_nullable_type("OptionalDouble", false).as_deref(), Some("double"));
    assert_eq!(unwrap_strict_nullable_type("A | B | null", false).as_deref(), Some("A | B"));
    assert_eq!(unwrap_strict_nullable_type("str | None", false).as_deref(), Some("str"));
    assert_eq!(
        unwrap_strict_nullable_type("\"a|b\" | null", false).as_deref(),
        Some("\"a|b\"")
    );
    assert_eq!(unwrap_strict_nullable_type("Union[int, None]", false).as_deref(), Some("int"));
    assert_eq!(unwrap_strict_nullable_type("*User", true).as_deref(), Some("User"));
    assert_eq!(unwrap_strict_nullable_type("*User", false), None);

    // Non-nullable types MUST strictly return None
    for non_null in [
        "Result<User, Err>",
        "std::result::Result<User, Err>",
        "Either<Left, Right>",
        "int | str",
        "Vec<Option<User>>",
        "dict[str, int | None]",
    ] {
        assert_eq!(
            unwrap_strict_nullable_type(non_null, false),
            None,
            "`{non_null}` must NOT be misclassified as nullable"
        );
    }
}
