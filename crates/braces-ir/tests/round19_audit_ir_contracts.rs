use braces_ir::{
    go_default_package_name, is_go_major_version_token, peel_receiver_base_type,
    strip_type_wrappers_keep_path,
};

#[test]
fn round19_audit_go_major_version_token_and_default_pkg_name() {
    // Valid Go major version tokens: v2+ without leading zeros.
    for valid in ["v2", "v3", "v10", "v12", "v99"] {
        assert!(
            is_go_major_version_token(valid),
            "`{valid}` must be recognized as a Go major version token"
        );
    }
    for invalid in ["", "v", "v0", "v01", "v1", "v02", "v2a", "2", "V2"] {
        assert!(
            !is_go_major_version_token(invalid),
            "`{invalid}` must NOT be recognized as a Go major version token"
        );
    }

    // Default package name resolution according to Go Modules spec.
    assert_eq!(go_default_package_name("example.com/acme/api/v1"), "v1");
    assert_eq!(go_default_package_name("example.com/acme/api/v0"), "v0");
    assert_eq!(go_default_package_name("example.com/billing/v2"), "billing");
    assert_eq!(go_default_package_name("gopkg.in/yaml.v3"), "yaml");
    assert_eq!(go_default_package_name("gopkg.in/check.v1"), "check");
}

#[test]
fn round19_audit_peel_receiver_base_type_and_preserve_slices_maps_arrays() {
    // Generic `[...]` peeling on receiver base types.
    assert_eq!(peel_receiver_base_type("*Box[T]"), "Box");
    assert_eq!(peel_receiver_base_type("*pkg.Base[int]"), "Base");
    assert_eq!(peel_receiver_base_type("BaseRepo[int]"), "BaseRepo");

    // Preserve Go slice / array / map syntax and TS/Java array suffix `[]`.
    assert_eq!(strip_type_wrappers_keep_path("[]Order"), "[]Order");
    assert_eq!(strip_type_wrappers_keep_path("[4]Order"), "[4]Order");
    assert_eq!(
        strip_type_wrappers_keep_path("map[string]Box[int]"),
        "map[string]Box[int]"
    );
    assert_eq!(strip_type_wrappers_keep_path("Order[]"), "Order[]");
    assert_eq!(peel_receiver_base_type("Order[]"), "Order[]");
}
