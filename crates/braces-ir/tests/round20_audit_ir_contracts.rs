use braces_ir::{
    QualifiedTypeRef, ShortTypeName, parse_qualified_type_ref, split_outer_generic,
    strip_type_wrappers_keep_path, strip_type_wrappers_to_leaf,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// S1 — split_outer_generic: right-anchored balanced generics + arrow awareness
// ============================================================================

#[test]
fn round20_s1_split_outer_generic_right_anchored_and_nested() {
    assert_eq!(
        split_outer_generic("Foo<Bar>::Baz<Qux>"),
        Some(("Foo<Bar>::Baz", "Qux")),
        "must anchor on rightmost generic, not truncate at first `<`"
    );
    assert_eq!(
        split_outer_generic("Arc<Foo>::Guard<Bar>"),
        Some(("Arc<Foo>::Guard", "Bar"))
    );
    assert_eq!(
        split_outer_generic("Box<dyn Fn(A) -> B>"),
        Some(("Box", "dyn Fn(A) -> B"))
    );
    assert_eq!(
        split_outer_generic("Option<(i32, Vec<u8>)>"),
        Some(("Option", "(i32, Vec<u8>)"))
    );
    assert_eq!(
        split_outer_generic("std::collections::HashMap<String, Vec<i32>>"),
        Some(("std::collections::HashMap", "String, Vec<i32>"))
    );
    assert_eq!(
        split_outer_generic("Container[int, []string]"),
        Some(("Container", "int, []string"))
    );
    assert_eq!(
        split_outer_generic("pkg.Cache[K, V]"),
        Some(("pkg.Cache", "K, V"))
    );
}

#[test]
fn round20_s1_split_outer_generic_rejects_callable_and_non_generic_forms() {
    for callable in [
        "fn(A) -> Result<B, E>",
        "fn (A) -> Option<B>",
        "Fn(A) -> B",
        "FnMut(i32) -> Result<String, Error>",
        "(a: T) => Promise<U>",
        "() => Array<number>",
        "func(x int) map[string]int",
    ] {
        assert_eq!(
            split_outer_generic(callable),
            None,
            "top-level callable type `{callable}` must not be split as a generic"
        );
        assert_eq!(
            ShortTypeName::from_type_expr(callable),
            None,
            "top-level callable type `{callable}` must not produce a ShortTypeName"
        );
        assert_eq!(
            parse_qualified_type_ref(callable),
            None,
            "top-level callable type `{callable}` must not parse as a QualifiedTypeRef"
        );
    }

    assert_eq!(split_outer_generic("map[string]int"), None);
    assert_eq!(split_outer_generic("Item[]"), None);
    assert_eq!(split_outer_generic("<T as Trait>"), None);
    assert_eq!(split_outer_generic("PlainType"), None);
}

// ============================================================================
// S1 — strip_type_wrappers_to_leaf, ShortTypeName, QualifiedTypeRef, Go idents
// ============================================================================

#[test]
fn round20_s1_strip_type_wrappers_preserves_nested_generic_paths() {
    assert_eq!(
        strip_type_wrappers_to_leaf("Foo<a::b::Bar>::Baz<c::d::Qux>"),
        "Baz"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("Foo<a::b::Bar>::Baz<c::d::Qux>"),
        "Foo<a::b::Bar>::Baz"
    );
    assert_eq!(
        strip_type_wrappers_to_leaf("Arc<crate::store::LiveStore<std::vec::Vec<u8>>>"),
        "LiveStore"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("&'a mut Box<dyn pkg::Client<a::B> + Send>"),
        "pkg::Client"
    );
    assert_eq!(
        strip_type_wrappers_to_leaf("Option<a::b::Order>"),
        "Option"
    );
    assert_eq!(
        strip_type_wrappers_to_leaf("fn(a::In) -> Result<b::Out, c::Err>"),
        "fn(a::In) -> Result<b::Out, c::Err>"
    );
}

#[test]
fn round20_s1_short_type_name_serde_transparent() -> TestResult {
    let short = ShortTypeName::from_type_expr("Arc<&'a mut crate::domain::Order<Money>>")
        .ok_or("expected ShortTypeName")?;
    assert_eq!(short.as_str(), "Order");

    let json = serde_json::to_string(&short)?;
    assert_eq!(
        json, "\"Order\"",
        "ShortTypeName must serialize transparently as a JSON string"
    );
    let roundtrip: ShortTypeName = serde_json::from_str(&json)?;
    assert_eq!(roundtrip, short);

    assert_eq!(ShortTypeName::from_type_expr(""), None);
    assert_eq!(ShortTypeName::from_type_expr("(i32, i64)"), None);
    assert_eq!(ShortTypeName::from_type_expr("<T as Trait>"), None);
    Ok(())
}

#[test]
fn round20_s1_parse_qualified_type_ref_and_go_package_ident() {
    assert_eq!(
        parse_qualified_type_ref("Arc<crate::billing::Invoice<USD>>"),
        Some(QualifiedTypeRef {
            qualifier: Some("billing"),
            short: "Invoice",
            forced_local: true,
        })
    );
    assert_eq!(
        parse_qualified_type_ref("pkg.Reader[Item]"),
        Some(QualifiedTypeRef {
            qualifier: Some("pkg"),
            short: "Reader",
            forced_local: false,
        })
    );
    assert_eq!(
        parse_qualified_type_ref("Foo<a::Bar>::Baz<Qux>"),
        Some(QualifiedTypeRef {
            qualifier: Some("Foo"),
            short: "Baz",
            forced_local: false,
        })
    );
    assert_eq!(
        parse_qualified_type_ref("PlainStruct"),
        Some(QualifiedTypeRef {
            qualifier: None,
            short: "PlainStruct",
            forced_local: false,
        })
    );
}
