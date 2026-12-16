use braces_ir::{substitute_type_template, templatize_type_params_with_defaults};

// ============================================================================
// S45 — Generic type-parameter defaults `${idx=default}` & substitution
// ============================================================================

#[test]
fn round31_s45_templatize_with_defaults_and_substitute_contract() {
    let default_unknown = vec![("T".to_string(), Some("unknown".to_string()))];
    let tmpl_default = templatize_type_params_with_defaults("T", &default_unknown);

    // Omitting generic arg falls back to default `unknown`
    assert_eq!(
        substitute_type_template(&tmpl_default, "SneakyDefault"),
        Some("unknown".to_string()),
        "omitted generic arg must fall back to default `unknown` (template: `{tmpl_default}`)"
    );
    // Explicit generic arg overrides default
    assert_eq!(
        substitute_type_template(&tmpl_default, "SneakyDefault<string>"),
        Some("string".to_string()),
        "explicit generic arg must override default"
    );

    // Chained default: `type Pair<T, U = T> = (T, U)`
    let chained = vec![
        ("T".to_string(), None),
        ("U".to_string(), Some("T".to_string())),
    ];
    let tmpl_pair = templatize_type_params_with_defaults("(T, U)", &chained);
    assert_eq!(
        substitute_type_template(&tmpl_pair, "Pair<number>"),
        Some("(number, number)".to_string()),
        "partial generic arg `Pair<number>` must substitute chained default `U = T` -> `(number, number)` (template: `{tmpl_pair}`)"
    );
    assert_eq!(
        substitute_type_template(&tmpl_pair, "Pair<number, string>"),
        Some("(number, string)".to_string())
    );
    // Missing required `$0` with no default must Fail-Closed (`None`)
    assert_eq!(
        substitute_type_template(&tmpl_pair, "Pair"),
        None,
        "missing required non-default placeholder `$0` must Fail-Closed"
    );

    let required_only = vec![("T".to_string(), None)];
    let tmpl_req = templatize_type_params_with_defaults("Option<T>", &required_only);
    assert_eq!(substitute_type_template(&tmpl_req, "Maybe"), None);
    assert_eq!(
        substitute_type_template(&tmpl_req, "Maybe<u64>"),
        Some("Option<u64>".to_string())
    );
}
