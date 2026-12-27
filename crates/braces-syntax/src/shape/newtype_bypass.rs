use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity};

use crate::BracesLang;
use crate::escape_hatches::{is_rust_cfg_test_item, is_test_path};
use crate::scanner::ParsedSourceUnit;
use crate::shape::helpers::{ShapeRuleMeta, make_shape_finding};

const RUST_GUARD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "ensure",
    "bail",
];

const RUST_UNCHECKED_CTOR_NAMES: &[&str] = &["from_raw", "new_unchecked", "from_unchecked"];
const TS_BRAND_WRAPPER_TYPES: &[&str] = &["Brand", "Branded", "Opaque", "Tagged", "Flavor"];
const GO_PRIMITIVE_TYPES: &[&str] = &[
    "string", "bool", "byte", "rune", "int", "int8", "int16", "int32", "int64", "uint", "uint8",
    "uint16", "uint32", "uint64", "uintptr", "float32", "float64",
];

/// Scans a single source unit for same-module unvalidated newtype bypasses (`shape-leaky-unvalidated-newtype`).
///
/// Uses Tree-sitter AST traversal (ignoring comments) to catch:
/// - Rust: free functions constructing refined `T(raw)` or `T { ... }`, unvalidated
///   `From`/`Default`/`TryFrom` impls, unvalidated `from_raw`/`new_unchecked` constructors,
///   `transmute` returning `T`, and inverted fake guards.
/// - Python: mutable `@dataclass` with `__post_init__`, `typing.cast(NewType, ...)`,
///   unguarded `NewType(raw)` calls outside validated factories, and `object.__setattr__`.
/// - TypeScript/TSX: unguarded `as Brand` and `<Brand>x` casts targeting declared branded newtypes.
/// - Go: unguarded direct conversions `OrderId(raw)` when a validated `NewOrderId(...) -> (OrderId, error)` exists.
#[must_use]
pub fn scan_leaky_unvalidated_newtypes(unit: &ParsedSourceUnit<'_>) -> Vec<DiagnosticFinding> {
    if is_test_path(unit.rel_path) {
        return Vec::new();
    }
    let root = unit.root.root();
    let mut out = Vec::new();
    match unit.lang {
        BracesLang::Rust => {
            let encapsulated: BTreeSet<String> = unit
                .type_env
                .exported_newtypes()
                .into_iter()
                .filter(|(_, f)| !f.has_pub_field && !f.is_type_alias())
                .map(|(k, _)| k)
                .collect();
            scan_rust_newtype_bypasses(&root, unit.rel_path, &encapsulated, &mut out);
        }
        BracesLang::Python => scan_python_newtype_bypasses(&root, unit.rel_path, &mut out),
        BracesLang::TypeScript | BracesLang::Tsx => {
            let branded = collect_ts_branded_newtypes(&root);
            scan_ts_brand_casts(&root, unit.rel_path, &branded, &mut out);
        }
        BracesLang::Go => scan_go_newtype_bypasses(&root, unit.rel_path, &mut out),
        _ => {}
    }
    out
}

fn push_newtype_finding(
    out: &mut Vec<DiagnosticFinding>,
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    symbol: &str,
    message: String,
) {
    out.push(make_shape_finding(
        rel_path,
        node,
        symbol,
        ShapeRuleMeta {
            rule_id: "shape-leaky-unvalidated-newtype",
            severity: Severity::Warning,
        },
        message,
    ));
}

fn scan_rust_newtype_bypasses(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    encapsulated: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if encapsulated.is_empty() {
        return;
    }
    let mut validated = BTreeSet::new();
    collect_rust_validated_rec(root, encapsulated, &mut validated);
    scan_rust_bypasses_rec(root, rel_path, encapsulated, &validated, out);
}

fn collect_rust_validated_rec(
    node: &Node<'_, StrDoc<BracesLang>>,
    encapsulated: &BTreeSet<String>,
    validated: &mut BTreeSet<String>,
) {
    if is_rust_cfg_test_item(node) {
        return;
    }
    if node.kind() == "impl_item"
        && node.field("trait").is_none()
        && let Some(ty_node) = node.field("type")
    {
        let ty_text = ty_node.text();
        let ty_leaf = braces_ir::strip_type_wrappers_to_leaf(ty_text.trim()).to_string();
        if encapsulated.contains(&ty_leaf) && impl_has_fallible_constructor(node, &ty_leaf) {
            validated.insert(ty_leaf);
        }
    }
    for child in node.children() {
        collect_rust_validated_rec(&child, encapsulated, validated);
    }
}

fn scan_rust_bypasses_rec(
    node: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    encapsulated: &BTreeSet<String>,
    validated: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if is_rust_cfg_test_item(node) {
        return;
    }
    match node.kind().as_ref() {
        "function_item" if !is_inside_impl(node) => {
            check_rust_free_fn_bypass(node, rel_path, validated, out);
        }
        "impl_item" => {
            check_rust_impl_bypass(node, rel_path, encapsulated, validated, out);
            return;
        }
        _ => {}
    }
    for child in node.children() {
        scan_rust_bypasses_rec(&child, rel_path, encapsulated, validated, out);
    }
}

fn impl_has_fallible_constructor(impl_node: &Node<'_, StrDoc<BracesLang>>, ty_leaf: &str) -> bool {
    let Some(body) = impl_node.field("body") else {
        return false;
    };
    body.children().any(|child| {
        child.kind() == "function_item"
            && child.field("return_type").is_some_and(|ret| {
                let ret_text = ret.text();
                let trimmed = ret_text.trim();
                is_rust_fallible_return(trimmed)
                    && peel_rust_outer_ret_leaf(trimmed)
                        .is_some_and(|inner| inner == "Self" || inner == ty_leaf)
            })
    })
}

fn peel_rust_outer_ret_leaf(ret_text: &str) -> Option<&str> {
    let (head, inner) = braces_ir::split_outer_generic(ret_text.trim())?;
    let head_leaf = head.rsplit("::").next().unwrap_or(head).trim();
    if matches!(head_leaf, "Result" | "Option" | "Vec" | "Box" | "Arc" | "Rc") {
        let first = braces_ir::split_top_level_type_args(inner).into_iter().next()?;
        return Some(braces_ir::strip_type_wrappers_to_leaf(first.trim()));
    }
    None
}

fn extract_rust_ret_target_leaf(ret_text: &str) -> &str {
    let trimmed = ret_text.trim();
    if let Some(inner) = peel_rust_outer_ret_leaf(trimmed) {
        return inner;
    }
    braces_ir::strip_type_wrappers_to_leaf(trimmed)
}

fn is_rust_fallible_return(ret_text: &str) -> bool {
    let head = ret_text.split('<').next().unwrap_or(ret_text).trim();
    let leaf = head.rsplit("::").next().unwrap_or(head).trim();
    matches!(leaf, "Result" | "Option")
}

fn is_inside_impl(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "impl_item" {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn check_rust_free_fn_bypass(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    validated: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let Some(ret_node) = fn_node.field("return_type") else {
        return;
    };
    let ret_text = ret_node.text();
    let ret_leaf = extract_rust_ret_target_leaf(ret_text.trim());
    if !validated.contains(ret_leaf) {
        return;
    }
    let Some(body) = fn_node.field("body") else {
        return;
    };
    let fn_name = fn_node
        .field("name")
        .map_or_else(|| "<fn>".to_string(), |n| n.text().trim().to_string());
    if contains_rust_transmute_call(&body) {
        push_newtype_finding(
            out,
            rel_path,
            fn_node,
            &fn_name,
            format!("free function `{fn_name}` uses `transmute` to bypass `{ret_leaf}` invariant"),
        );
        return;
    }
    if contains_rust_ctor_expr(&body, ret_leaf, false) && !has_ast_rust_guard(&body) {
        push_newtype_finding(
            out,
            rel_path,
            fn_node,
            &fn_name,
            format!(
                "free function `{fn_name}` directly constructs refined newtype `{ret_leaf}` without validation guard"
            ),
        );
    }
}

fn check_rust_impl_bypass(
    impl_node: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    encapsulated: &BTreeSet<String>,
    validated: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let Some(ty_node) = impl_node.field("type") else {
        return;
    };
    let ty_text = ty_node.text();
    let ty_leaf = braces_ir::strip_type_wrappers_to_leaf(ty_text.trim());
    if !encapsulated.contains(ty_leaf) {
        return;
    }
    let trait_name = impl_node
        .field("trait")
        .map(|t| braces_ir::strip_type_wrappers_to_leaf(t.text().trim()).to_string());
    if matches!(trait_name.as_deref(), Some("From" | "Default" | "TryFrom")) {
        if validated.contains(ty_leaf)
            && (contains_rust_transmute_call(impl_node)
                || has_ast_inverted_fake_guard(impl_node, ty_leaf)
                || !has_ast_rust_guard(impl_node))
        {
            push_newtype_finding(
                out,
                rel_path,
                impl_node,
                ty_leaf,
                format!(
                    "unvalidated `impl {} for {ty_leaf}` bypasses newtype construction invariant",
                    trait_name.as_deref().unwrap_or("")
                ),
            );
        }
        return;
    }
    if trait_name.is_none() {
        check_rust_inherent_methods(impl_node, rel_path, ty_leaf, validated, out);
        if has_ast_inverted_fake_guard(impl_node, ty_leaf) {
            push_newtype_finding(
                out,
                rel_path,
                impl_node,
                ty_leaf,
                format!(
                    "inverted fake guard in `impl {ty_leaf}` constructs `{ty_leaf}` inside negative check branch"
                ),
            );
        }
    }
}

fn check_rust_inherent_methods(
    impl_node: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    ty_leaf: &str,
    validated: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let Some(body) = impl_node.field("body") else {
        return;
    };
    for child in body.children().filter(|c| c.kind() == "function_item") {
        let Some(ret_node) = child.field("return_type") else {
            continue;
        };
        let ret_text = ret_node.text();
        let ret_leaf = extract_rust_ret_target_leaf(ret_text.trim());
        if ret_leaf != "Self" && ret_leaf != ty_leaf {
            continue;
        }
        let Some(fn_body) = child.field("body") else {
            continue;
        };
        let fn_name = child
            .field("name")
            .map_or_else(String::new, |n| n.text().trim().to_string());
        if contains_rust_transmute_call(&fn_body) {
            push_newtype_finding(
                out,
                rel_path,
                &child,
                &fn_name,
                format!(
                    "method `{ty_leaf}::{fn_name}` uses `transmute` to bypass newtype invariant"
                ),
            );
        } else if validated.contains(ty_leaf)
            && is_rust_unchecked_ctor_name(&fn_name)
            && !has_ast_rust_guard(&fn_body)
        {
            push_newtype_finding(
                out,
                rel_path,
                &child,
                &fn_name,
                format!(
                    "unvalidated inherent constructor `{ty_leaf}::{fn_name}` bypasses validation guard"
                ),
            );
        }
    }
}

fn is_rust_unchecked_ctor_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    RUST_UNCHECKED_CTOR_NAMES.contains(&low.as_str())
        || low.contains("unchecked")
        || low.starts_with("from_raw")
}

fn contains_rust_transmute_call(body: &Node<'_, StrDoc<BracesLang>>) -> bool {
    body.dfs().any(|n| {
        n.kind() == "call_expression"
            && n.field("function")
                .is_some_and(|f| rust_callee_leaf(&f) == "transmute")
    })
}

fn has_ast_rust_guard(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.dfs().any(|n| {
        matches!(n.kind().as_ref(), "if_expression" | "match_expression")
            || is_rust_guard_macro(&n)
    })
}

fn is_rust_guard_macro(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() != "macro_invocation" {
        return false;
    }
    let Some(mac) = node.field("macro") else {
        return false;
    };
    let raw = mac.text();
    let leaf = raw.trim().rsplit("::").next().unwrap_or("").trim();
    RUST_GUARD_MACROS.contains(&leaf)
}

fn contains_rust_ctor_expr(
    root: &Node<'_, StrDoc<BracesLang>>,
    ty_leaf: &str,
    allow_self: bool,
) -> bool {
    root.dfs().any(|n| {
        rust_node_is_ctor_for(&n, ty_leaf, allow_self) && !is_inside_err_call(&n, root)
    })
}

fn rust_node_is_ctor_for(
    node: &Node<'_, StrDoc<BracesLang>>,
    ty_leaf: &str,
    allow_self: bool,
) -> bool {
    let field = match node.kind().as_ref() {
        "call_expression" => "function",
        "struct_expression" => "name",
        _ => return false,
    };
    node.field(field).is_some_and(|callee| {
        let leaf = rust_callee_leaf(&callee);
        leaf == ty_leaf || (allow_self && leaf == "Self")
    })
}

fn rust_callee_leaf(callee: &Node<'_, StrDoc<BracesLang>>) -> String {
    match callee.kind().as_ref() {
        "identifier" | "type_identifier" => callee.text().trim().to_string(),
        "scoped_identifier" | "scoped_type_identifier" => callee
            .field("name")
            .map_or_else(String::new, |n| n.text().trim().to_string()),
        "generic_function" => callee
            .field("function")
            .map_or_else(String::new, |f| rust_callee_leaf(&f)),
        "generic_type" => callee
            .field("type")
            .map_or_else(String::new, |t| rust_callee_leaf(&t)),
        _ => String::new(),
    }
}

fn is_inside_err_call(
    node: &Node<'_, StrDoc<BracesLang>>,
    stop_at: &Node<'_, StrDoc<BracesLang>>,
) -> bool {
    let stop_range = stop_at.range();
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.range() == stop_range {
            break;
        }
        if p.kind() == "call_expression"
            && p.field("function")
                .is_some_and(|f| rust_callee_leaf(&f) == "Err")
        {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn has_ast_inverted_fake_guard(impl_node: &Node<'_, StrDoc<BracesLang>>, ty_leaf: &str) -> bool {
    for n in impl_node.dfs() {
        if n.kind() != "if_expression" {
            continue;
        }
        let (Some(cond), Some(conseq)) = (n.field("condition"), n.field("consequence")) else {
            continue;
        };
        if is_negative_zero_condition(&cond) && contains_rust_ctor_expr(&conseq, ty_leaf, true) {
            return true;
        }
    }
    false
}

fn is_negative_zero_condition(cond: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if cond.kind() != "binary_expression" {
        return false;
    }
    let op = cond
        .field("operator")
        .map_or_else(String::new, |o| o.text().trim().to_string());
    let rhs_zero = cond.field("right").is_some_and(|n| is_zero_lit(&n));
    let lhs_zero = cond.field("left").is_some_and(|n| is_zero_lit(&n));
    (matches!(op.as_str(), "<" | "<=") && rhs_zero)
        || (matches!(op.as_str(), ">" | ">=") && lhs_zero)
}

fn is_zero_lit(n: &Node<'_, StrDoc<BracesLang>>) -> bool {
    matches!(n.kind().as_ref(), "integer_literal" | "float_literal")
        && matches!(n.text().trim(), "0" | "0.0" | "0.")
}

fn scan_python_newtype_bypasses(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    out: &mut Vec<DiagnosticFinding>,
) {
    let mut validated_types = BTreeSet::new();
    let mut newtypes = BTreeSet::new();
    collect_python_newtypes(root, &mut newtypes);
    scan_python_dataclasses(root, rel_path, &mut validated_types, out);
    let mut protected = newtypes.clone();
    protected.extend(validated_types);
    scan_python_call_bypasses(root, rel_path, &newtypes, &protected, out);
}

fn collect_python_newtypes(root: &Node<'_, StrDoc<BracesLang>>, newtypes: &mut BTreeSet<String>) {
    for node in root.dfs() {
        if node.kind() != "assignment" {
            continue;
        }
        let (Some(lhs), Some(rhs)) = (node.field("left"), node.field("right")) else {
            continue;
        };
        if lhs.kind() != "identifier" || rhs.kind() != "call" {
            continue;
        }
        let is_newtype = rhs
            .field("function")
            .is_some_and(|f| python_callee_leaf(&f) == "NewType");
        if is_newtype {
            newtypes.insert(lhs.text().trim().to_string());
        }
    }
}

fn scan_python_dataclasses(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    validated_types: &mut BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    for node in root.dfs() {
        if node.kind() != "decorated_definition" {
            continue;
        }
        let (has_dataclass, is_frozen) = inspect_python_dataclass_decorators(&node);
        if !has_dataclass {
            continue;
        }
        let Some(class_node) = node.children().find(|c| c.kind() == "class_definition") else {
            continue;
        };
        if !python_class_has_post_init(&class_node) {
            continue;
        }
        let class_name = class_node
            .field("name")
            .map_or_else(|| "<dataclass>".to_string(), |n| n.text().trim().to_string());
        validated_types.insert(class_name.clone());
        if !is_frozen {
            push_newtype_finding(
                out,
                rel_path,
                &node,
                &class_name,
                format!(
                    "Python validated dataclass `{class_name}` is mutable (missing `frozen=True`), allowing post-construction invariant mutation"
                ),
            );
        }
    }
}

fn scan_python_call_bypasses(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    newtypes: &BTreeSet<String>,
    protected: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if protected.is_empty() {
        return;
    }
    for node in root.dfs() {
        if node.kind() != "call" {
            continue;
        }
        let Some(func) = node.field("function") else {
            continue;
        };
        let callee_text = func.text();
        let callee = callee_text.trim();
        let leaf = python_callee_leaf(&func);
        if callee == "object.__setattr__" {
            push_newtype_finding(
                out,
                rel_path,
                &node,
                "object.__setattr__",
                "Python `object.__setattr__` mutates validated/frozen dataclass bypassing invariant"
                    .to_string(),
            );
        } else if leaf == "cast" && matches!(callee, "cast" | "typing.cast") {
            check_python_cast_bypass(&node, rel_path, protected, out);
        } else if newtypes.contains(&leaf) && !is_inside_validated_python_fn(&node) {
            push_newtype_finding(
                out,
                rel_path,
                &node,
                &leaf,
                format!("unguarded Python `NewType` construction `{leaf}(...)` bypasses validation"),
            );
        }
    }
}

fn check_python_cast_bypass(
    call: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    protected: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let Some(args) = call.field("arguments") else {
        return;
    };
    let Some(first) = args.named_children().next() else {
        return;
    };
    let target = first.text().trim().trim_matches(['"', '\'']).to_string();
    if protected.contains(&target) && !is_inside_validated_python_fn(call) {
        push_newtype_finding(
            out,
            rel_path,
            call,
            &target,
            format!("unguarded Python `cast({target}, ...)` bypasses refined type validation"),
        );
    }
}

fn python_callee_leaf(node: &Node<'_, StrDoc<BracesLang>>) -> String {
    match node.kind().as_ref() {
        "identifier" => node.text().trim().to_string(),
        "attribute" => node
            .field("attribute")
            .map_or_else(String::new, |a| a.text().trim().to_string()),
        _ => String::new(),
    }
}

fn is_inside_validated_python_fn(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "function_definition" {
            return p.field("body").is_some_and(|body| {
                body.dfs().any(|n| {
                    matches!(
                        n.kind().as_ref(),
                        "if_statement" | "assert_statement" | "raise_statement"
                    )
                })
            });
        }
        cur = p.parent();
    }
    false
}

fn inspect_python_dataclass_decorators(dec_def: &Node<'_, StrDoc<BracesLang>>) -> (bool, bool) {
    let mut has_dataclass = false;
    let mut is_frozen = false;
    for child in dec_def.children().filter(|c| c.kind() == "decorator") {
        let Some(expr) = child
            .children()
            .find(|c| matches!(c.kind().as_ref(), "call" | "identifier" | "attribute"))
        else {
            continue;
        };
        let target = if expr.kind() == "call" {
            expr.field("function")
        } else {
            Some(expr.clone())
        };
        if target.is_none_or(|t| python_callee_leaf(&t) != "dataclass") {
            continue;
        }
        has_dataclass = true;
        if expr.kind() == "call" && python_call_has_frozen_true(&expr) {
            is_frozen = true;
        }
    }
    (has_dataclass, is_frozen)
}

fn python_call_has_frozen_true(call: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(args) = call.field("arguments") else {
        return false;
    };
    args.children().any(|arg| {
        arg.kind() == "keyword_argument"
            && arg
                .field("name")
                .is_some_and(|n| n.text().trim() == "frozen")
            && arg
                .field("value")
                .is_some_and(|v| v.kind() == "true" || v.text().trim() == "True")
    })
}

fn python_class_has_post_init(class_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(body) = class_node.field("body") else {
        return false;
    };
    body.children().any(|stmt| {
        let fn_node = if stmt.kind() == "decorated_definition" {
            stmt.children().find(|c| c.kind() == "function_definition")
        } else if stmt.kind() == "function_definition" {
            Some(stmt)
        } else {
            None
        };
        fn_node
            .and_then(|f| f.field("name"))
            .is_some_and(|n| n.text().trim() == "__post_init__")
    })
}

fn collect_ts_branded_newtypes(root: &Node<'_, StrDoc<BracesLang>>) -> BTreeSet<String> {
    let mut branded = BTreeSet::new();
    for node in root.dfs() {
        if node.kind() != "type_alias_declaration" {
            continue;
        }
        let (Some(name_node), Some(value_node)) = (node.field("name"), node.field("value")) else {
            continue;
        };
        if is_ts_branded_type_expr(&value_node) {
            branded.insert(name_node.text().trim().to_string());
        }
    }
    branded
}

fn is_ts_branded_type_expr(value_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    for n in value_node.dfs() {
        match n.kind().as_ref() {
            "generic_type"
                if n.field("name")
                    .is_some_and(|nm| TS_BRAND_WRAPPER_TYPES.contains(&nm.text().trim())) =>
            {
                return true;
            }
            "property_signature" if is_ts_brand_property(&n) => return true,
            _ => {}
        }
    }
    false
}

fn is_ts_brand_property(prop: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(name) = prop.field("name") else {
        return false;
    };
    let low = name.text().trim().to_ascii_lowercase();
    low.contains("brand")
        || low.contains("opaque")
        || (name.kind() == "computed_property_name"
            && prop.children().any(|c| c.kind() == "readonly"))
}

fn scan_ts_brand_casts(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    branded: &BTreeSet<String>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if branded.is_empty() {
        return;
    }
    for node in root.dfs() {
        let Some((target, syntax_label)) = extract_ts_cast_target(&node) else {
            continue;
        };
        if !branded.contains(target.as_str()) || is_inside_validated_ts_fn(&node) {
            continue;
        }
        push_newtype_finding(
            out,
            rel_path,
            &node,
            &target,
            format!("unguarded TypeScript `{syntax_label}` cast bypasses branded newtype validation"),
        );
    }
}

fn extract_ts_cast_target(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, String)> {
    match node.kind().as_ref() {
        "as_expression" => {
            let ty_node = node.children().last()?;
            let target = braces_ir::strip_type_wrappers_to_leaf(ty_node.text().trim()).to_string();
            let label = format!("as {target}");
            Some((target, label))
        }
        "type_assertion" => {
            let ty_args = node.children().find(|c| c.kind() == "type_arguments")?;
            let raw = ty_args.text();
            let inner = raw.trim().strip_prefix('<')?.strip_suffix('>')?.trim();
            let target = braces_ir::strip_type_wrappers_to_leaf(inner).to_string();
            (!target.is_empty()).then(|| (target.clone(), format!("<{target}>")))
        }
        _ => None,
    }
}

fn is_inside_validated_ts_fn(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind().as_ref(),
            "function_declaration" | "method_definition" | "arrow_function" | "function_expression"
        ) {
            return p.field("body").is_some_and(|body| {
                body.dfs()
                    .any(|n| matches!(n.kind().as_ref(), "if_statement" | "throw_statement"))
            });
        }
        cur = p.parent();
    }
    false
}

fn scan_go_newtype_bypasses(
    root: &Node<'_, StrDoc<BracesLang>>,
    rel_path: &str,
    out: &mut Vec<DiagnosticFinding>,
) {
    let primitives = collect_go_primitive_newtypes(root);
    if primitives.is_empty() {
        return;
    }
    let validated = collect_go_validated_newtypes(root, &primitives);
    if validated.is_empty() {
        return;
    }
    for node in root.dfs() {
        if node.kind() != "call_expression" {
            continue;
        }
        let Some(func) = node.field("function") else {
            continue;
        };
        let target = func.text().trim().to_string();
        if !validated.contains(&target) || is_inside_validated_go_fn(&node) {
            continue;
        }
        push_newtype_finding(
            out,
            rel_path,
            &node,
            &target,
            format!("unguarded Go conversion `{target}(...)` bypasses validated constructor"),
        );
    }
}

fn collect_go_primitive_newtypes(root: &Node<'_, StrDoc<BracesLang>>) -> BTreeSet<String> {
    let mut types = BTreeSet::new();
    for node in root.dfs() {
        if node.kind() != "type_spec" {
            continue;
        }
        let (Some(name), Some(ty)) = (node.field("name"), node.field("type")) else {
            continue;
        };
        if ty.kind() == "type_identifier" && GO_PRIMITIVE_TYPES.contains(&ty.text().trim()) {
            types.insert(name.text().trim().to_string());
        }
    }
    types
}

fn collect_go_validated_newtypes(
    root: &Node<'_, StrDoc<BracesLang>>,
    primitives: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut validated = BTreeSet::new();
    for node in root.dfs() {
        if node.kind() != "function_declaration" {
            continue;
        }
        let (Some(name), Some(result)) = (node.field("name"), node.field("result")) else {
            continue;
        };
        let fn_name = name.text().trim().to_string();
        if !go_result_has_error_type(&result) {
            continue;
        }
        if let Some(ty) = fn_name.strip_prefix("New")
            && primitives.contains(ty)
        {
            validated.insert(ty.to_string());
        }
    }
    validated
}

fn go_result_has_error_type(result: &Node<'_, StrDoc<BracesLang>>) -> bool {
    result
        .dfs()
        .any(|n| n.kind() == "type_identifier" && n.text().trim() == "error")
}

fn is_inside_validated_go_fn(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(p.kind().as_ref(), "function_declaration" | "method_declaration") {
            let returns_err = p.field("result").is_some_and(|r| go_result_has_error_type(&r));
            let has_if = p
                .field("body")
                .is_some_and(|b| b.dfs().any(|n| matches!(n.kind().as_ref(), "if_statement" | "expression_switch_statement")));
            return returns_err && has_if;
        }
        cur = p.parent();
    }
    false
}
