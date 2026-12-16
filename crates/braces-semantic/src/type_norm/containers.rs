use braces_ir::AlgebraicType;

use super::{NormalizedFieldType, normalize_type_rich};

pub(crate) fn peel_balanced_parens(raw: &str) -> &str {
    braces_ir::strip_outer_parens(raw.trim())
}

pub(super) fn unwrap_python_type_wrapper<'a>(lang: &str, raw: &'a str) -> Option<&'a str> {
    if !matches!(lang, "python" | "py") {
        return None;
    }
    if let Some((head, inner)) = braces_ir::split_outer_generic(raw) {
        let leaf = braces_ir::strip_type_wrappers_to_leaf(head);
        if leaf == "Annotated" {
            let parts = braces_ir::split_top_level_type_args(inner);
            return parts.first().copied().filter(|s| !s.is_empty());
        }
        if matches!(leaf, "Final" | "Required" | "NotRequired" | "ReadOnly") {
            return (!inner.is_empty()).then_some(inner);
        }
    }
    unwrap_pydantic_constrained_call(raw)
}

fn unwrap_pydantic_constrained_call(raw: &str) -> Option<&'static str> {
    let open = raw.find('(')?;
    if !raw.ends_with(')') || !braces_ir::has_balanced_outer_parens(&raw[open..]) {
        return None;
    }
    let head = raw[..open].trim();
    if head.is_empty() || head.contains(char::is_whitespace) {
        return None;
    }
    match braces_ir::strip_type_wrappers_to_leaf(head) {
        "conint" => Some("int"),
        "confloat" => Some("float"),
        "condecimal" => Some("Decimal"),
        "constr" => Some("str"),
        _ => None,
    }
}

pub(super) fn unwrap_nullable_syntax(lang: &str, raw: &str) -> Option<String> {
    braces_ir::unwrap_strict_nullable_type(raw, matches!(lang, "go" | "golang"))
}

pub(super) fn try_normalize_map(
    lang: &str,
    clean: &str,
    field_name: &str,
) -> Option<NormalizedFieldType> {
    let (k_raw, v_raw) = braces_ir::unwrap_map_kv_types(clean)?;
    Some(build_map_norm(lang, &k_raw, &v_raw, field_name))
}

pub(super) fn try_normalize_sequence(
    lang: &str,
    clean: &str,
    field_name: &str,
) -> Option<NormalizedFieldType> {
    let elem_raw = braces_ir::unwrap_sequence_elem_type(clean)?;
    let elem = normalize_type_rich(lang, &elem_raw, field_name);
    Some(NormalizedFieldType {
        ty: AlgebraicType::Sequence(Box::new(elem.ty)),
        numeric_meta: elem.numeric_meta,
        refinement: elem.refinement,
    })
}

fn build_map_norm(
    lang: &str,
    k_raw: &str,
    v_raw: &str,
    field_name: &str,
) -> NormalizedFieldType {
    let key = normalize_type_rich(lang, k_raw, "");
    let val = normalize_type_rich(lang, v_raw, field_name);
    NormalizedFieldType {
        ty: AlgebraicType::Map(Box::new(key.ty), Box::new(val.ty)),
        numeric_meta: val.numeric_meta,
        refinement: val.refinement,
    }
}
