use braces_ir::{
    go_default_package_name, strip_type_wrappers_keep_path, unwrap_smart_pointer_or_ref,
};

#[test]
fn round18_audit_unwrap_smart_pointer_or_ref() {
    // Preserve tuple parentheses while stripping non-tuple parentheses.
    assert_eq!(
        unwrap_smart_pointer_or_ref("&(i32, i32)").as_deref(),
        Some("(i32, i32)")
    );
    assert_eq!(unwrap_smart_pointer_or_ref("&()").as_deref(), Some("()"));
    assert_eq!(
        unwrap_smart_pointer_or_ref("&((Order))").as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_smart_pointer_or_ref("&(Vec<(i32, i32)>)").as_deref(),
        Some("Vec<(i32, i32)>")
    );

    // Spaceless lifetimes.
    assert_eq!(
        unwrap_smart_pointer_or_ref("&'a(Order)").as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_smart_pointer_or_ref("MutexGuard<'_,Order>").as_deref(),
        Some("Order")
    );

    // Path-qualified smart pointers.
    assert_eq!(
        unwrap_smart_pointer_or_ref("std::sync::Arc<Order>").as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_smart_pointer_or_ref("std::borrow::Cow<'_, Order>").as_deref(),
        Some("Order")
    );
    assert_eq!(
        unwrap_smart_pointer_or_ref("alloc::boxed::Box<Order>").as_deref(),
        Some("Order")
    );

    // Negative controls: plain non-wrapper types return None.
    assert_eq!(unwrap_smart_pointer_or_ref("Order"), None);
    assert_eq!(unwrap_smart_pointer_or_ref("Vec<Order>"), None);
    assert_eq!(unwrap_smart_pointer_or_ref("(i32, i32)"), None);
}

#[test]
fn round18_audit_strip_type_wrappers_keep_path() {
    assert_eq!(
        strip_type_wrappers_keep_path("std::sync::Arc<pkg::Order<T>>"),
        "pkg::Order"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("&(i32, i32)"),
        "(i32, i32)"
    );
    assert_eq!(strip_type_wrappers_keep_path("Order?"), "Order");
    assert_eq!(
        strip_type_wrappers_keep_path("std::sync::Arc<dyn pkg::Repo + Send + Sync>"),
        "pkg::Repo"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("&'a((pkg::Order<u64>))"),
        "pkg::Order"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("alloc::boxed::Box<impl pkg::Store<i32> + Send>"),
        "pkg::Store"
    );
    assert_eq!(
        strip_type_wrappers_keep_path("(Vec<(i32, i32)>)"),
        "Vec"
    );
}

#[test]
fn round18_audit_go_default_package_name() {
    assert_eq!(go_default_package_name("example.com/billing/v2"), "billing");
    assert_eq!(go_default_package_name("github.com/acme/bar/v12"), "bar");
    assert_eq!(go_default_package_name("gopkg.in/yaml.v3"), "yaml");
    assert_eq!(go_default_package_name("fmt"), "fmt");
    assert_eq!(go_default_package_name("v2"), "v2");
}
