use braces_ir::{
    NewtypeFacts, NewtypeKind, RefinementDomainKind, Severity, is_refined_stdlib_whitelist_type,
    peel_receiver_base_type, peel_transparent_type, peel_type_modifiers, unwrap_ts_brand_type,
};

use crate::type_infer::ScopedTypeEnv;

use super::helpers::{
    is_any_raw_primitive_type, is_raw_float_type, is_raw_signed_int_type, is_raw_string_type,
    unwrap_nullable_type,
};

const UNSIGNED_INT_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "uint", "uint8", "uint16", "uint32", "uint64",
    "uintptr", "UByte", "UShort", "UInt", "ULong",
];

const SIGNED_EXACT_TYPES: &[&str] = &[
    "Decimal",
    "BigDecimal",
    "NonZeroI8",
    "NonZeroI16",
    "NonZeroI32",
    "NonZeroI64",
    "NonZeroI128",
    "NonZeroIsize",
];

const NON_ZERO_UNSIGNED_TYPES: &[&str] = &[
    "NonZeroU8",
    "NonZeroU16",
    "NonZeroU32",
    "NonZeroU64",
    "NonZeroU128",
    "NonZeroUsize",
];

pub(super) struct NewtypeDiagnostic {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub reason: &'static str,
}

/// Evaluates whether a field type satisfies `domain`, piercing aliases and inspecting workspace newtypes.
pub(super) fn diagnose_refined_field_type(
    raw_type: &str,
    domain: RefinementDomainKind,
    type_env: &ScopedTypeEnv,
) -> Vec<NewtypeDiagnostic> {
    let resolved = resolve_field_base_type(raw_type, type_env);
    let short = peel_receiver_base_type(&resolved);

    if is_refined_stdlib_whitelist_type(&short, domain) {
        return Vec::new();
    }
    if let Some(reason) = diagnose_raw_domain_kind(&resolved, domain) {
        return vec![NewtypeDiagnostic {
            rule_id: "shape-unrefined-seam-primitive",
            severity: Severity::Error,
            reason,
        }];
    }
    if let Some(facts) = type_env.lookup_newtype(&resolved)
        && let Some(instantiated) = braces_ir::instantiate_newtype_facts(facts, &resolved)
    {
        return diagnose_workspace_newtype_rec(&instantiated, domain, type_env, None, 0);
    }
    if let Some(carrier) = unwrap_ts_brand_type(&resolved) {
        let inline_facts = NewtypeFacts {
            inner_type: carrier.to_string(),
            kind: NewtypeKind::Wrapper,
            ..NewtypeFacts::default()
        };
        return diagnose_workspace_newtype_rec(&inline_facts, domain, type_env, None, 0);
    }
    if let Some(single_field_inner) = lookup_single_field_record_inner(&resolved, type_env) {
        let record_facts = NewtypeFacts {
            inner_type: single_field_inner,
            kind: NewtypeKind::Wrapper,
            ..NewtypeFacts::default()
        };
        return diagnose_workspace_newtype_rec(&record_facts, domain, type_env, None, 0);
    }
    Vec::new()
}

pub(super) fn resolve_field_base_type(raw_type: &str, type_env: &ScopedTypeEnv) -> String {
    let mut cur = raw_type.trim().to_string();
    for _ in 0..4 {
        let no_null = unwrap_nullable_type(&cur);
        let trimmed = no_null.trim();
        let peeled = if trimmed.starts_with('&') && peel_type_modifiers(trimmed) == "str" {
            "&str"
        } else {
            peel_transparent_type(trimmed)
        };
        let expanded = type_env.resolve_type_alias_chain(peeled);
        if expanded == cur {
            break;
        }
        cur = expanded;
    }
    cur
}

fn diagnose_workspace_newtype_rec(
    facts: &NewtypeFacts,
    domain: RefinementDomainKind,
    type_env: &ScopedTypeEnv,
    outer_leak: Option<&'static str>,
    depth: u8,
) -> Vec<NewtypeDiagnostic> {
    if depth >= 4 {
        return Vec::new();
    }
    let this_leak = classify_newtype_leak_reason(facts);
    let chain_leak = if depth == 0 {
        this_leak
    } else {
        outer_leak.filter(|_| this_leak.is_some())
    };
    let inner = resolve_field_base_type(&facts.inner_type, type_env);
    if let Some(next_facts) = lookup_nested_wrapper_facts(&inner, type_env) {
        return diagnose_workspace_newtype_rec(&next_facts, domain, type_env, chain_leak, depth + 1);
    }
    let mut diags = Vec::new();
    if let Some(reason) = chain_leak
        && is_inner_wider_than_domain(&inner, domain)
    {
        diags.push(NewtypeDiagnostic {
            rule_id: "shape-leaky-unvalidated-newtype",
            severity: Severity::Error,
            reason,
        });
    }
    if let Some(float_diag) = check_binary_float_wrapper(&inner, domain) {
        diags.push(float_diag);
    }
    diags
}

fn classify_newtype_leak_reason(facts: &NewtypeFacts) -> Option<&'static str> {
    if facts.has_pub_field {
        return Some(
            "newtype exposes a `pub` field over a wider representation, bypassing constructor invariant checks; make the inner field private with a fallible constructor",
        );
    }
    if facts.has_unvalidated_deserialize {
        return Some(
            "newtype derives `Deserialize` directly over a wider representation without `#[serde(try_from = ...)]` / `deserialize_with`, allowing invalid wire payloads to bypass invariants",
        );
    }
    if facts.has_unvalidated_constructor {
        return Some(
            "newtype exposes an infallible unvalidated constructor or `From<Raw>` conversion over a wider representation; enforce invariants in a fallible constructor or compact/init validator",
        );
    }
    None
}

fn check_binary_float_wrapper(
    inner: &str,
    domain: RefinementDomainKind,
) -> Option<NewtypeDiagnostic> {
    let is_numeric_domain = matches!(
        domain,
        RefinementDomainKind::NonNegativeMonetary
            | RefinementDomainKind::SignedMonetary
            | RefinementDomainKind::NonNegativeQuantity
    );
    (is_numeric_domain && is_raw_float_type(inner)).then_some(NewtypeDiagnostic {
        rule_id: "shape-unrefined-seam-primitive",
        severity: Severity::Error,
        reason: "newtype wraps a binary float, losing exact decimal precision; back it with `Decimal`, `BigDecimal`, or fixed-point integer units",
    })
}

fn lookup_nested_wrapper_facts(inner: &str, type_env: &ScopedTypeEnv) -> Option<NewtypeFacts> {
    if let Some(facts) = type_env.lookup_newtype(inner)
        && let Some(inst) = braces_ir::instantiate_newtype_facts(facts, inner)
    {
        return Some(inst);
    }
    if let Some(carrier) = unwrap_ts_brand_type(inner) {
        return Some(NewtypeFacts {
            inner_type: carrier.to_string(),
            kind: NewtypeKind::Wrapper,
            ..NewtypeFacts::default()
        });
    }
    lookup_single_field_record_inner(inner, type_env).map(|field_ty| NewtypeFacts {
        inner_type: field_ty,
        kind: NewtypeKind::Wrapper,
        ..NewtypeFacts::default()
    })
}

fn lookup_single_field_record_inner(ty_expr: &str, type_env: &ScopedTypeEnv) -> Option<String> {
    let fields = type_env.lookup_type_fields_map(ty_expr)?;
    let mut real: Vec<&String> = Vec::new();
    for (fname, fty) in fields {
        let is_brand_tag = fname.starts_with("__") || fname == "_tag" || fty.contains("unique symbol");
        if !is_brand_tag {
            real.push(fty);
        }
    }
    (real.len() == 1 && !real[0].trim().is_empty()).then(|| real[0].clone())
}

/// C3 precision predicate: returns `true` only when `inner_type` can represent values outside `domain`.
fn is_inner_wider_than_domain(inner_type: &str, domain: RefinementDomainKind) -> bool {
    let short = peel_receiver_base_type(inner_type);
    match domain {
        RefinementDomainKind::NonNegativeMonetary | RefinementDomainKind::NonNegativeQuantity => {
            is_wider_than_non_negative(&short)
        }
        RefinementDomainKind::SignedMonetary => is_wider_than_signed_monetary(&short),
        RefinementDomainKind::DomainNewtype => {
            !is_refined_stdlib_whitelist_type(&short, RefinementDomainKind::DomainNewtype)
                && is_any_raw_primitive_type(&short)
        }
    }
}

fn is_wider_than_non_negative(short: &str) -> bool {
    if UNSIGNED_INT_TYPES.contains(&short) || NON_ZERO_UNSIGNED_TYPES.contains(&short) {
        return false;
    }
    SIGNED_EXACT_TYPES.contains(&short) || is_any_raw_primitive_type(short)
}

fn is_wider_than_signed_monetary(short: &str) -> bool {
    if is_refined_stdlib_whitelist_type(short, RefinementDomainKind::SignedMonetary)
        || UNSIGNED_INT_TYPES.contains(&short)
        || is_raw_signed_int_type(short)
    {
        return false;
    }
    is_any_raw_primitive_type(short)
}

pub(super) fn diagnose_raw_domain_kind(
    raw_type: &str,
    domain: RefinementDomainKind,
) -> Option<&'static str> {
    match domain {
        RefinementDomainKind::NonNegativeMonetary => diagnose_non_negative_monetary(raw_type),
        RefinementDomainKind::SignedMonetary => diagnose_signed_monetary(raw_type),
        RefinementDomainKind::NonNegativeQuantity => {
            if is_raw_float_type(raw_type)
                || is_raw_string_type(raw_type)
                || is_raw_signed_int_type(raw_type)
            {
                Some(
                    "unrefined type allows negative or non-exact quantities; use `NonZeroU*`, unsigned ticks, `Decimal`, or a validated quantity newtype",
                )
            } else {
                None
            }
        }
        RefinementDomainKind::DomainNewtype => is_any_raw_primitive_type(raw_type).then_some(
            "domain refinement requires a dedicated branded newtype rather than a raw primitive",
        ),
    }
}

fn diagnose_non_negative_monetary(raw_type: &str) -> Option<&'static str> {
    if is_raw_float_type(raw_type) {
        Some(
            "binary float loses decimal precision; use `Decimal` or a validated non-negative monetary newtype",
        )
    } else if is_raw_string_type(raw_type) {
        Some(
            "unconstrained string allows malformed/negative monetary payloads; use `Decimal` or a validated newtype",
        )
    } else if is_raw_signed_int_type(raw_type) {
        Some(
            "signed raw integer allows negative values; use `Decimal`, `NonZeroU*`/unsigned fixed-point units, or a validated newtype",
        )
    } else {
        None
    }
}

fn diagnose_signed_monetary(raw_type: &str) -> Option<&'static str> {
    if is_raw_float_type(raw_type) {
        Some("binary float loses decimal precision; use exact `Decimal` or a validated monetary newtype")
    } else if is_raw_string_type(raw_type) {
        Some("unconstrained string allows unparsed monetary values; use exact `Decimal` or a validated newtype")
    } else {
        None
    }
}
