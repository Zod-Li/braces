use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{AlgebraicType, NewtypeFacts, RefinementKind, to_canonical_snake_case};
use braces_syntax::{BracesLang, extract_file_newtypes_and_aliases};

use crate::type_norm::{NormalizedFieldType, normalize_type_rich};

const MONETARY_KEYWORDS: &[&str] = &[
    "price", "amount", "balance", "fee", "cost", "total", "pnl", "notional", "money",
    "usd", "eur", "salary", "budget", "revenue", "margin", "tax", "discount", "payment", "credit",
    "debit", "cents", "amount_cents", "bid", "ask", "quote", "strike", "nav", "equity",
];

const NON_MONETARY_META_TAILS: &[&str] = &[
    "id", "ids", "uuid", "key", "arn", "currency", "ccy", "code", "tier", "center", "centre",
    "type", "kind", "name", "source", "status", "state", "schedule", "label", "tag",
];

pub(crate) fn collect_lang_newtypes(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> BTreeMap<String, NewtypeFacts> {
    extract_file_newtypes_and_aliases(lang, root).0
}

pub(crate) fn unwrap_newtype_with_map(
    lang: &str,
    field_name: &str,
    mut norm: NormalizedFieldType,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> NormalizedFieldType {
    for _ in 0..4 {
        let AlgebraicType::Named(name) = norm.ty.unwrap_option() else {
            break;
        };
        let head = braces_ir::split_outer_generic(name).map_or(name.as_str(), |(h, _)| h);
        let Some(raw_nf) = newtypes.get(head) else {
            break;
        };
        let Some(nf) = braces_ir::instantiate_newtype_facts(raw_nf, name) else {
            break;
        };
        let is_opt = norm.ty.is_nullable();
        let prev_ref = norm.refinement.clone();
        let mut unwrapped = normalize_type_rich(lang, &nf.inner_type, field_name);
        let is_binary_float_money = *unwrapped.ty.unwrap_option() == AlgebraicType::Float
            && is_monetary_field_or_type(field_name, head);
        let grants_refinement = newtype_grants_refinement(&nf, is_binary_float_money);
        if is_opt && !unwrapped.ty.is_nullable() {
            unwrapped.ty = AlgebraicType::Option(Box::new(unwrapped.ty));
        }
        unwrapped.refinement = if is_binary_float_money {
            None
        } else if grants_refinement {
            unwrapped.refinement.or(Some(RefinementKind::BrandedNewtype))
        } else {
            unwrapped.refinement.or(prev_ref)
        };
        norm = unwrapped;
    }
    norm
}

pub(crate) const fn newtype_grants_refinement(
    nf: &NewtypeFacts,
    is_binary_float_money: bool,
) -> bool {
    !nf.is_type_alias()
        && !nf.has_pub_field
        && !nf.has_unvalidated_deserialize
        && !nf.has_unvalidated_constructor
        && !is_binary_float_money
}

pub(crate) fn is_monetary_field_or_type(field_name: &str, type_name: &str) -> bool {
    let field_snake = to_canonical_snake_case(field_name);
    let type_snake = to_canonical_snake_case(type_name);
    matches_monetary_ident(&field_snake) || matches_monetary_ident(&type_snake)
}

fn matches_monetary_ident(snake: &str) -> bool {
    if snake.is_empty() {
        return false;
    }
    if NON_MONETARY_META_TAILS
        .iter()
        .any(|tail| snake.ends_with(&format!("_{tail}")))
    {
        return false;
    }
    MONETARY_KEYWORDS.iter().any(|kw| {
        snake == *kw
            || snake.ends_with(&format!("_{kw}"))
            || snake.starts_with(&format!("{kw}_"))
    })
}
