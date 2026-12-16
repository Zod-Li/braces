use ast_grep_core::{Doc, Node};

use crate::jvm_modifiers::has_jvm_modifier_any;

/// Binding modifier of a Kotlin property or constructor parameter (`None`, `val`, or `var`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KotlinBindingKind {
    None,
    Val,
    Var,
}

/// Extracted structural metadata for a Kotlin `class_parameter` or `property_declaration`.
pub struct KotlinMemberDecl<'a, D: Doc> {
    pub name_node: Node<'a, D>,
    pub type_node: Option<Node<'a, D>>,
    pub binding: KotlinBindingKind,
    pub is_extension: bool,
    pub has_backing_storage: bool,
}

const KOTLIN_PRIM_VARARG_ARRAYS: &[(&str, &str)] = &[
    ("Byte", "ByteArray"),
    ("Short", "ShortArray"),
    ("Int", "IntArray"),
    ("Long", "LongArray"),
    ("Float", "FloatArray"),
    ("Double", "DoubleArray"),
    ("Char", "CharArray"),
    ("Boolean", "BooleanArray"),
    ("UByte", "UByteArray"),
    ("UShort", "UShortArray"),
    ("UInt", "UIntArray"),
    ("ULong", "ULongArray"),
];

/// Computes the effective Kotlin parameter/property type, wrapping `vararg` parameters into
/// their exact Kotlin array type (`IntArray` / `ByteArray` / ... for primitives, `Array<T>` otherwise).
#[must_use]
pub fn kotlin_effective_param_type<D: Doc>(param_node: &Node<'_, D>, clean_ty: &str) -> String {
    let trimmed = clean_ty.trim();
    if trimmed.is_empty() || !has_jvm_modifier_any(param_node, &["vararg"]) {
        return trimmed.to_string();
    }
    let bare = trimmed.strip_prefix("kotlin.").unwrap_or(trimmed);
    KOTLIN_PRIM_VARARG_ARRAYS
        .iter()
        .find_map(|&(prim, arr)| (prim == bare).then(|| arr.to_string()))
        .unwrap_or_else(|| format!("Array<{trimmed}>"))
}

/// Returns the lexical scope segment for a Kotlin AST node (used by `enclosing_symbol_qualname`),
/// distinguishing `Demo.Companion.run` / `Demo.Factory.run` from instance `Demo.run`.
#[must_use]
pub fn kotlin_scope_segment<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    match node.kind().as_ref() {
        "companion_object" => Some(extract_kotlin_companion_name(node)),
        "anonymous_initializer" => Some("init".to_string()),
        "secondary_constructor" => Some("constructor".to_string()),
        "function_declaration" => extract_kotlin_fn_scope_segment(node),
        "property_declaration" => extract_kotlin_prop_scope_segment(node),
        "getter" => Some(extract_kotlin_accessor_segment(node, "get")),
        "setter" => Some(extract_kotlin_accessor_segment(node, "set")),
        "class_declaration" | "object_declaration" => extract_kotlin_decl_name(node),
        _ => None,
    }
}

/// Extracts the declared name of a Kotlin `companion_object` before `:` / `delegation_specifier` /
/// `class_body`, defaulting to `"Companion"` for unnamed companion objects.
#[must_use]
pub fn extract_kotlin_companion_name<D: Doc>(node: &Node<'_, D>) -> String {
    for child in node.children() {
        let k = child.kind();
        if matches!(k.as_ref(), "delegation_specifier" | "class_body")
            || (!child.is_named() && child.text().trim() == ":")
        {
            break;
        }
        if matches!(k.as_ref(), "type_identifier" | "simple_identifier") {
            let txt = child.text().trim().to_string();
            if !txt.is_empty() {
                return txt;
            }
        }
    }
    "Companion".to_string()
}

/// Returns `true` when `kind` is a Kotlin callable or initializer scope root for local alpha-normalization.
#[must_use]
pub fn is_kotlin_callable_root(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "secondary_constructor"
            | "anonymous_initializer"
            | "getter"
            | "setter"
            | "anonymous_function"
            | "lambda_literal"
    )
}

/// Appends local binding identifier nodes introduced directly by `node` in Kotlin, strictly
/// excluding class/object/top-level `property_declaration`s, `function_type_parameters -> parameter`,
/// and secondary identifiers in Kotlin 2.x renamed destructuring.
pub fn collect_kotlin_local_binding_idents<'a, D: Doc>(
    node: &Node<'a, D>,
    out: &mut Vec<Node<'a, D>>,
) {
    let ident = match node.kind().as_ref() {
        "parameter" if !is_fn_type_param(node) => find_first_simple_ident(node),
        "parameter_with_optional_type" => find_first_simple_ident(node),
        "variable_declaration" if !is_kotlin_non_local_property_binding(node) => {
            find_first_simple_ident(node)
        }
        "catch_block" => find_kotlin_catch_ident(node),
        _ => None,
    };
    if let Some(id) = ident {
        out.push(id);
    }
}

fn is_fn_type_param<D: Doc>(node: &Node<'_, D>) -> bool {
    node.parent()
        .is_some_and(|p| p.kind() == "function_type_parameters")
}

fn find_first_simple_ident<'a, D: Doc>(node: &Node<'a, D>) -> Option<Node<'a, D>> {
    node.children().find(|c| c.kind() == "simple_identifier")
}

fn find_kotlin_catch_ident<'a, D: Doc>(node: &Node<'a, D>) -> Option<Node<'a, D>> {
    for child in node.children() {
        if !child.is_named() && child.text().trim() == ":" {
            break;
        }
        if child.kind() == "simple_identifier" {
            return Some(child);
        }
    }
    None
}

/// Inspects a Kotlin `class_parameter` or `property_declaration` (including ASI-detached sibling getters).
#[must_use]
pub fn inspect_kotlin_member<'a, D: Doc>(node: &Node<'a, D>) -> Option<KotlinMemberDecl<'a, D>> {
    match node.kind().as_ref() {
        "class_parameter" => inspect_kotlin_class_param(node),
        "property_declaration" => inspect_kotlin_property_decl(node),
        _ => None,
    }
}

fn inspect_kotlin_class_param<'a, D: Doc>(node: &Node<'a, D>) -> Option<KotlinMemberDecl<'a, D>> {
    let name_node = find_first_simple_ident(node)?;
    let binding = extract_kotlin_binding_kind(node);
    Some(KotlinMemberDecl {
        name_node,
        type_node: find_kotlin_type_child(node),
        binding,
        is_extension: false,
        has_backing_storage: binding != KotlinBindingKind::None,
    })
}

fn inspect_kotlin_property_decl<'a, D: Doc>(
    node: &Node<'a, D>,
) -> Option<KotlinMemberDecl<'a, D>> {
    let holder = node
        .children()
        .find(|c| c.kind() == "variable_declaration")?;
    let name_node = find_first_simple_ident(&holder)?;
    let is_extension = node.field("receiver").is_some()
        || node.children().any(|c| c.kind() == "receiver_type");
    Some(KotlinMemberDecl {
        name_node,
        type_node: find_kotlin_type_child(&holder),
        binding: extract_kotlin_binding_kind(node),
        is_extension,
        has_backing_storage: !is_extension && is_kotlin_stored_property(node),
    })
}

fn extract_kotlin_binding_kind<D: Doc>(node: &Node<'_, D>) -> KotlinBindingKind {
    let bind_kind = node
        .children()
        .find(|c| c.kind() == "binding_pattern_kind")
        .map(|b| b.text().trim().to_string());
    match bind_kind.as_deref() {
        Some("val") => KotlinBindingKind::Val,
        Some("var") => KotlinBindingKind::Var,
        _ => KotlinBindingKind::None,
    }
}

/// Returns `true` when a Kotlin `property_declaration` has backing storage (initializer, delegate,
/// or no custom getter body — checking both inline and ASI-detached sibling `getter` nodes).
#[must_use]
pub fn is_kotlin_stored_property<D: Doc>(node: &Node<'_, D>) -> bool {
    if node.kind() != "property_declaration" {
        return false;
    }
    if node.field("receiver").is_some() || node.children().any(|c| c.kind() == "receiver_type") {
        return false;
    }
    let has_init_or_delegate = node.children().any(|c| {
        (!c.is_named() && c.text().trim() == "=") || c.kind() == "property_delegate"
    });
    if has_init_or_delegate {
        return true;
    }
    !has_kotlin_getter_with_body(node)
}

/// Evaluates whether a Kotlin single-field/value class exposes any public unvalidated constructor.
///
/// Per Kotlin language spec, if `init { require(...) }` is present (`has_validated_init == true`),
/// every constructor executes `init`, so this returns `false`. Otherwise checks primary constructor
/// visibility and all public parameterized `secondary_constructor`s.
#[must_use]
pub fn kotlin_newtype_has_unvalidated_ctor<D: Doc>(
    class_node: &Node<'_, D>,
    primary_ctor: Option<&Node<'_, D>>,
    has_guard: impl Fn(&Node<'_, D>) -> bool,
) -> bool {
    let body = class_node.children().find(|c| c.kind() == "class_body");
    let has_validated_init = body.as_ref().is_some_and(|b| {
        b.children()
            .any(|c| c.kind() == "anonymous_initializer" && has_guard(&c))
    });
    if has_validated_init {
        return false;
    }
    if let Some(ctor) = primary_ctor
        && !has_jvm_modifier_any(ctor, &["private", "internal", "protected"])
    {
        return true;
    }
    let Some(b) = body else {
        return false;
    };
    let primary_arity = primary_ctor.map_or(0, |c| {
        c.children().filter(|p| p.kind() == "class_parameter").count()
    });
    let sec_ctors: Vec<_> = b
        .children()
        .filter(|c| c.kind() == "secondary_constructor")
        .collect();
    sec_ctors.iter().any(|sec| {
        if has_jvm_modifier_any(sec, &["private", "internal", "protected"]) {
            return false;
        }
        let param_count = kotlin_secondary_ctor_arity(sec);
        if param_count == 0 || has_guard(sec) {
            return false;
        }
        !delegates_solely_to_guarded_secondary(sec, primary_arity, &sec_ctors, &has_guard)
    })
}

fn kotlin_secondary_ctor_arity<D: Doc>(sec: &Node<'_, D>) -> usize {
    sec.children()
        .find(|c| c.kind() == "function_value_parameters")
        .map_or(0, |ps| {
            ps.children().filter(|c| c.kind() == "parameter").count()
        })
}

fn delegates_solely_to_guarded_secondary<D: Doc>(
    sec: &Node<'_, D>,
    primary_arity: usize,
    all_secs: &[Node<'_, D>],
    has_guard: &impl Fn(&Node<'_, D>) -> bool,
) -> bool {
    let Some(deleg) = sec
        .children()
        .find(|c| c.kind() == "constructor_delegation_call")
    else {
        return false;
    };
    if !deleg.text().trim_start().starts_with("this") {
        return false;
    }
    let arg_count = deleg
        .children()
        .find(|c| c.kind() == "value_arguments")
        .map_or(0, |a| {
            a.children().filter(|c| c.kind() == "value_argument").count()
        });
    if primary_arity > 0 && arg_count == primary_arity {
        return false;
    }
    let targets: Vec<_> = all_secs
        .iter()
        .filter(|other| other.range() != sec.range() && kotlin_secondary_ctor_arity(other) == arg_count)
        .collect();
    !targets.is_empty() && targets.iter().all(|t| has_guard(t))
}

/// Finds a Kotlin property's inline or sibling `getter` / `setter` node, skipping comments and the paired accessor.
pub(crate) fn find_kotlin_property_accessor<'a, D: Doc>(
    prop: &Node<'a, D>,
    accessor_kind: &str,
) -> Option<Node<'a, D>> {
    if prop.kind() != "property_declaration" {
        return None;
    }
    if let Some(inline) = prop.children().find(|c| c.kind() == accessor_kind) {
        return Some(inline);
    }
    let mut next = prop.next();
    while let Some(sib) = next {
        let kind = sib.kind();
        if kind == accessor_kind {
            return Some(sib);
        }
        if crate::ast_utils::is_non_comment_named(&sib)
            && !matches!(kind.as_ref(), "getter" | "setter")
        {
            break;
        }
        next = sib.next();
    }
    None
}

fn has_kotlin_getter_with_body<D: Doc>(prop: &Node<'_, D>) -> bool {
    find_kotlin_property_accessor(prop, "getter")
        .is_some_and(|g| g.children().any(|c| c.kind() == "function_body"))
}

fn is_kotlin_non_local_property_binding<D: Doc>(var_decl: &Node<'_, D>) -> bool {
    let mut cur = var_decl.parent();
    while let Some(p) = cur {
        let pk = p.kind();
        if matches!(pk.as_ref(), "property_declaration" | "destructuring_declaration") {
            return p.parent().is_some_and(|gp| {
                matches!(
                    gp.kind().as_ref(),
                    "class_body" | "enum_class_body" | "source_file"
                )
            });
        }
        if matches!(
            pk.as_ref(),
            "for_statement" | "lambda_parameters" | "when_subject" | "statements"
        ) {
            return false;
        }
        cur = p.parent();
    }
    false
}

fn find_kotlin_type_child<'a, D: Doc>(node: &Node<'a, D>) -> Option<Node<'a, D>> {
    node.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "user_type" | "nullable_type" | "function_type" | "parenthesized_type"
        )
    })
}

fn extract_kotlin_fn_scope_segment<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let name = extract_kotlin_decl_name(node)?;
    if let Some(recv) = node.children().find(|c| c.kind() == "receiver_type") {
        let base = braces_ir::peel_receiver_base_type(&recv.text());
        if !base.is_empty() {
            return Some(format!("{base}.{name}"));
        }
    }
    Some(name)
}

fn extract_kotlin_prop_scope_segment<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let holder = node
        .children()
        .find(|c| c.kind() == "variable_declaration")?;
    let name = holder
        .children()
        .find(|c| c.kind() == "simple_identifier")?
        .text()
        .trim()
        .to_string();
    if name.is_empty() {
        return None;
    }
    if let Some(recv) = node
        .field("receiver")
        .or_else(|| node.children().find(|c| c.kind() == "receiver_type"))
    {
        let base = braces_ir::peel_receiver_base_type(&recv.text());
        if !base.is_empty() {
            return Some(format!("{base}.{name}"));
        }
    }
    Some(name)
}

fn extract_kotlin_accessor_segment<D: Doc>(node: &Node<'_, D>, kind_label: &str) -> String {
    if node.parent().is_some_and(|p| p.kind() == "property_declaration") {
        return kind_label.to_string();
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "property_declaration" {
            if let Some(prop_name) = extract_kotlin_prop_scope_segment(&sib) {
                return format!("{prop_name}.{kind_label}");
            }
            break;
        }
        if crate::ast_utils::is_non_comment_named(&sib)
            && !matches!(sib.kind().as_ref(), "getter" | "setter")
        {
            break;
        }
        prev = sib.prev();
    }
    kind_label.to_string()
}

fn extract_kotlin_decl_name<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let mut fallback: Option<String> = None;
    for child in node.children() {
        let k = child.kind();
        if matches!(
            k.as_ref(),
            "function_value_parameters" | "primary_constructor" | "class_body" | "enum_class_body"
        ) {
            break;
        }
        if matches!(k.as_ref(), "simple_identifier" | "type_identifier") {
            let txt = child.text().trim().to_string();
            if !txt.is_empty() {
                fallback = Some(txt);
            }
        }
    }
    fallback
}
