use braces_ir::{NewtypeFacts, NewtypeKind, instantiate_newtype_facts};

// ============================================================================
// S37 — Single-source `braces_ir::instantiate_newtype_facts`
// ============================================================================

#[test]
fn round29_s37_instantiate_newtype_facts_passthrough_positional_and_bare_fail_closed() {
    let concrete = NewtypeFacts {
        inner_type: "String".to_string(),
        kind: NewtypeKind::Wrapper,
        has_pub_field: false,
        has_unvalidated_deserialize: false,
        has_unvalidated_constructor: false,
    };
    assert_eq!(
        instantiate_newtype_facts(&concrete, "UserId"),
        Some(concrete.clone()),
        "non-$idx concrete carrier must pass through unchanged"
    );

    let slot0 = NewtypeFacts {
        inner_type: "$0".to_string(),
        kind: NewtypeKind::Wrapper,
        has_pub_field: false,
        has_unvalidated_deserialize: true,
        has_unvalidated_constructor: false,
    };
    let inst0 = instantiate_newtype_facts(&slot0, "CustomBrand<string, \"UserId\">");
    assert_eq!(
        inst0,
        Some(NewtypeFacts {
            inner_type: "string".to_string(),
            kind: NewtypeKind::Wrapper,
            has_pub_field: false,
            has_unvalidated_deserialize: true,
            has_unvalidated_constructor: false,
        }),
        "`$0` carrier applied to `CustomBrand<string, \"UserId\">` must instantiate to `string`"
    );

    let slot1 = NewtypeFacts {
        inner_type: "$1".to_string(),
        kind: NewtypeKind::Wrapper,
        has_pub_field: false,
        has_unvalidated_deserialize: false,
        has_unvalidated_constructor: false,
    };
    let inst1 = instantiate_newtype_facts(&slot1, "WithTag<\"USD\", number>");
    assert_eq!(
        inst1.as_ref().map(|f| f.inner_type.as_str()),
        Some("number"),
        "`$1` carrier applied to `WithTag<\"USD\", number>` must instantiate to `number`"
    );

    // Fail-closed: bare generic brand without type arguments must return None (never leak `$0`)
    assert_eq!(
        instantiate_newtype_facts(&slot0, "CustomBrand"),
        None,
        "bare generic brand without args must return None instead of leaking `$0`"
    );
    assert_eq!(
        instantiate_newtype_facts(&slot1, "CustomBrand<string>"),
        None,
        "out-of-bounds `$1` slot with only 1 generic arg must return None"
    );
}
