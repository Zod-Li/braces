use braces_ir::{substitute_type_template, templatize_type_params};

// ============================================================================
// S44 — L0 generic type-alias templatization & positional substitution
// ============================================================================

#[test]
fn round30_s44_templatize_and_substitute_type_template_contract() {
    let t_only = vec!["T".to_string()];
    let kv = vec!["K".to_string(), "V".to_string()];

    // Standalone type parameter replacement
    assert_eq!(templatize_type_params("T | null", &t_only), "$0 | null");
    assert_eq!(templatize_type_params("Option<T>", &t_only), "Option<$0>");
    // Preserves quoted string literals, `.member` segments, `'lifetime` tokens, and longer idents
    assert_eq!(
        templatize_type_params("Record<K, V | \"K\">", &kv),
        "Record<$0, $1 | \"K\">"
    );
    assert_eq!(
        templatize_type_params("obj.T & Token & &'a T", &t_only),
        "obj.T & Token & &'a $0"
    );
    assert_eq!(
        templatize_type_params("T & { readonly __tag: 'T' }", &t_only),
        "$0 & { readonly __tag: 'T' }"
    );

    // Positional instantiation (including filtering Rust `'a` lifetime arguments)
    assert_eq!(
        substitute_type_template("$0 | null", "MaybeNull<string>"),
        Some("string | null".to_string())
    );
    assert_eq!(
        substitute_type_template("Option<$0>", "Maybe<'a, u64>"),
        Some("Option<u64>".to_string())
    );
    assert_eq!(
        substitute_type_template("Record<$0, $1>", "Pair<string, number>"),
        Some("Record<string, number>".to_string())
    );
    assert_eq!(
        substitute_type_template("$1", "WithTag<\"USD\", number>"),
        Some("number".to_string())
    );

    // Fail-closed on missing / out-of-bounds generic arguments (must never leak `$0`/`$1`)
    assert_eq!(substitute_type_template("$0 | null", "MaybeNull"), None);
    assert_eq!(
        substitute_type_template("Record<$0, $1>", "Pair<string>"),
        None
    );
}
