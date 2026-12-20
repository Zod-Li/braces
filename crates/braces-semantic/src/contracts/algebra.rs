use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    AlgebraicType, ContractBindingSpec, ContractField, ContractInvariantKind, ContractSourceSpec,
    DiagnosticFinding, FileSemanticFacts, FindingCategory, NewtypeFacts, NumericMeta,
    RefinementKind, Severity, SourceSpan, StableFingerprint, TimeUnit, to_canonical_snake_case,
};

use crate::newtype_extract::{is_monetary_field_or_type, newtype_grants_refinement};
use crate::type_norm::{NormalizedFieldType, normalize_type_rich};

pub(crate) struct NewtypeLookup {
    pub by_family: BTreeMap<(&'static str, String), NewtypeFacts>,
}

pub(crate) fn lang_ecosystem_family(lang: &str) -> &'static str {
    match lang.trim().to_ascii_lowercase().as_str() {
        "typescript" | "tsx" | "javascript" | "jsx" | "ts" | "js" => "ts",
        "java" | "kotlin" => "jvm",
        "rust" => "rust",
        "python" | "py" => "python",
        "go" | "golang" => "go",
        "sql" | "clickhouse" | "ch" | "postgres" | "postgresql" => "sql",
        _ => "other",
    }
}

impl NewtypeLookup {
    pub(crate) fn get(&self, lang: &str, name: &str) -> Option<&NewtypeFacts> {
        let head = braces_ir::split_outer_generic(name).map_or(name, |(h, _)| h);
        self.by_family
            .get(&(lang_ecosystem_family(lang), head.to_string()))
    }
}

pub(crate) fn resolve_cross_file_field(
    lang: &str,
    field: &ContractField,
    lookup: &NewtypeLookup,
) -> ContractField {
    let mut resolved = field.clone();
    let norm = resolve_algebraic_node(lang, &resolved.ty, &resolved.original_name, lookup, 0);
    resolved.ty = norm.ty;
    resolved.numeric_meta = norm.numeric_meta.or(resolved.numeric_meta);
    resolved.refinement = merge_resolved_refinement(norm.refinement, resolved.refinement, &resolved.ty, &resolved.original_name);
    strip_remaining_named_generics(&mut resolved.ty);
    resolved
}

fn merge_resolved_refinement(
    inner: Option<RefinementKind>,
    existing: Option<RefinementKind>,
    ty: &AlgebraicType,
    field_name: &str,
) -> Option<RefinementKind> {
    let base = unwrap_container_value_type(ty);
    if *base == AlgebraicType::Float && is_monetary_field_or_type(field_name, "") {
        return None;
    }
    inner.or(existing)
}

fn unwrap_container_value_type(ty: &AlgebraicType) -> &AlgebraicType {
    match ty {
        AlgebraicType::Option(i) | AlgebraicType::Sequence(i) => unwrap_container_value_type(i),
        AlgebraicType::Map(_, v) => unwrap_container_value_type(v),
        other => other,
    }
}

fn resolve_algebraic_node(
    lang: &str,
    ty: &AlgebraicType,
    field_name: &str,
    lookup: &NewtypeLookup,
    depth: u8,
) -> NormalizedFieldType {
    if depth >= 4 {
        return plain_resolved(ty.clone());
    }
    match ty {
        AlgebraicType::Named(name) => resolve_named_node(lang, name, field_name, lookup, depth),
        AlgebraicType::Option(inner) => {
            let mut sub = resolve_algebraic_node(lang, inner, field_name, lookup, depth);
            if !sub.ty.is_nullable() {
                sub.ty = AlgebraicType::Option(Box::new(sub.ty));
            }
            sub
        }
        AlgebraicType::Sequence(elem) => {
            let sub = resolve_algebraic_node(lang, elem, field_name, lookup, depth);
            NormalizedFieldType {
                ty: AlgebraicType::Sequence(Box::new(sub.ty)),
                numeric_meta: sub.numeric_meta,
                refinement: sub.refinement,
            }
        }
        AlgebraicType::Map(k, v) => {
            let rk = resolve_algebraic_node(lang, k, "", lookup, depth);
            let rv = resolve_algebraic_node(lang, v, field_name, lookup, depth);
            NormalizedFieldType {
                ty: AlgebraicType::Map(Box::new(rk.ty), Box::new(rv.ty)),
                numeric_meta: rv.numeric_meta,
                refinement: rv.refinement,
            }
        }
        other => plain_resolved(other.clone()),
    }
}

fn resolve_named_node(
    lang: &str,
    name: &str,
    field_name: &str,
    lookup: &NewtypeLookup,
    depth: u8,
) -> NormalizedFieldType {
    let head = braces_ir::split_outer_generic(name).map_or(name, |(h, _)| h);
    let Some(raw_nf) = lookup.get(lang, head) else {
        return plain_resolved(AlgebraicType::Named(name.to_string()));
    };
    let Some(nf) = braces_ir::instantiate_newtype_facts(raw_nf, name) else {
        return plain_resolved(AlgebraicType::Named(name.to_string()));
    };
    let unwrapped = normalize_type_rich(lang, &nf.inner_type, field_name);
    let deep = resolve_algebraic_node(lang, &unwrapped.ty, field_name, lookup, depth + 1);
    let is_binary_float_money = *unwrap_container_value_type(&deep.ty) == AlgebraicType::Float
        && is_monetary_field_or_type(field_name, head);
    let grants_refinement = newtype_grants_refinement(&nf, is_binary_float_money);
    let refinement = if is_binary_float_money {
        None
    } else if grants_refinement {
        deep.refinement
            .or(unwrapped.refinement)
            .or(Some(RefinementKind::BrandedNewtype))
    } else {
        deep.refinement.or(unwrapped.refinement)
    };
    NormalizedFieldType {
        ty: deep.ty,
        numeric_meta: deep.numeric_meta.or(unwrapped.numeric_meta),
        refinement,
    }
}

fn plain_resolved(ty: AlgebraicType) -> NormalizedFieldType {
    NormalizedFieldType {
        ty,
        numeric_meta: None,
        refinement: None,
    }
}

fn strip_remaining_named_generics(ty: &mut AlgebraicType) {
    match ty {
        AlgebraicType::Named(name) => {
            if let Some((head, _)) = braces_ir::split_outer_generic(name) {
                *name = head.to_string();
            }
        }
        AlgebraicType::Option(inner) | AlgebraicType::Sequence(inner) => {
            strip_remaining_named_generics(inner);
        }
        AlgebraicType::Map(k, v) => {
            strip_remaining_named_generics(k);
            strip_remaining_named_generics(v);
        }
        _ => {}
    }
}

pub(crate) struct DriftCheckCtx<'a> {
    pub binding_name: &'a str,
    pub peer_symbol: &'a str,
    pub enum_names: &'a BTreeSet<String>,
    pub invariants: &'a BTreeSet<ContractInvariantKind>,
}

pub(crate) fn classify_type_drift(
    ctx: &DriftCheckCtx<'_>,
    anchor: &ContractField,
    peer: &ContractField,
) -> Option<(&'static str, String)> {
    let a_base = anchor.ty.unwrap_option();
    let p_base = peer.ty.unwrap_option();
    if ctx
        .invariants
        .contains(&ContractInvariantKind::LosslessNumericPrecision)
        && let Some(reason) = detect_precision_loss(anchor, peer)
    {
        return Some((
            "contract-precision-loss",
            format!("contract `{}` field `{}`: {reason}", ctx.binding_name, peer.original_name),
        ));
    }
    if ctx.invariants.contains(&ContractInvariantKind::UnixNanosOnly)
        && is_timestamp_violation(a_base, p_base)
    {
        return Some((
            "contract-timestamp-unit-drift",
            format!(
                "contract `{}` timestamp field `{}` violates `unix_nanos_only` ({a_base:?} vs {p_base:?})",
                ctx.binding_name, peer.original_name
            ),
        ));
    }
    if ctx.invariants.contains(&ContractInvariantKind::BijectiveEnums)
        && is_enum_degraded_to_text(a_base, p_base, ctx.enum_names)
    {
        return Some((
            "contract-enum-bijection-drift",
            format!(
                "contract `{}` field `{}` is a constrained enum on one side but degrades to unconstrained `Text` in `{}`",
                ctx.binding_name, peer.original_name, ctx.peer_symbol
            ),
        ));
    }
    if !types_algebraically_compatible(a_base, p_base) {
        return Some((
            "contract-type-mismatch",
            format!(
                "contract `{}` field `{}` algebraic type mismatch: anchor `{a_base:?}` vs {} `{p_base:?}`",
                ctx.binding_name, peer.original_name, ctx.peer_symbol
            ),
        ));
    }
    None
}

pub(crate) fn concrete_refinements_equal(a: &RefinementKind, b: &RefinementKind) -> bool {
    a == b
}

pub(crate) fn effective_refinement(field: &ContractField) -> Option<RefinementKind> {
    match field.refinement.as_ref()? {
        RefinementKind::NonZero
            if matches!(field.numeric_meta, Some(NumericMeta::IntBits { signed: false, .. })) =>
        {
            Some(RefinementKind::Positive)
        }
        other => Some(other.clone()),
    }
}

pub(crate) const fn is_unsigned_int_field(field: &ContractField) -> bool {
    matches!(field.numeric_meta, Some(NumericMeta::IntBits { signed: false, .. }))
}

fn detect_precision_loss(anchor: &ContractField, peer: &ContractField) -> Option<String> {
    let a = anchor.ty.unwrap_option();
    let b = peer.ty.unwrap_option();
    if let Some(reason) = detect_scalar_precision_drift(a, b) {
        return Some(reason);
    }
    detect_numeric_meta_loss(anchor, peer)
}

fn detect_scalar_precision_drift(a: &AlgebraicType, b: &AlgebraicType) -> Option<String> {
    match (a.unwrap_option(), b.unwrap_option()) {
        (AlgebraicType::Decimal, AlgebraicType::Float)
        | (AlgebraicType::Float, AlgebraicType::Decimal) => {
            Some("narrows financial precision between exact `Decimal` and binary `Float`".into())
        }
        (AlgebraicType::Integer, AlgebraicType::Float)
        | (AlgebraicType::Float, AlgebraicType::Integer) => {
            Some("integer precision degraded to binary `Float`".into())
        }
        (AlgebraicType::Sequence(ia), AlgebraicType::Sequence(ib)) => {
            detect_scalar_precision_drift(ia, ib)
        }
        (AlgebraicType::Map(_, va), AlgebraicType::Map(_, vb)) => {
            detect_scalar_precision_drift(va, vb)
        }
        _ => None,
    }
}

fn detect_numeric_meta_loss(anchor: &ContractField, peer: &ContractField) -> Option<String> {
    match (anchor.numeric_meta?, peer.numeric_meta?) {
        (
            NumericMeta::IntBits { bits: ab, signed: asgn },
            NumericMeta::IntBits { bits: bb, signed: bsgn },
        ) => check_int_bits_loss(ab, asgn, bb, bsgn),
        (NumericMeta::ArbitraryInt, NumericMeta::IntBits { bits, signed }) => {
            check_arbitrary_vs_fixed_int(bits, signed, effective_refinement(anchor).as_ref(), true)
        }
        (NumericMeta::IntBits { bits, signed }, NumericMeta::ArbitraryInt) => {
            check_arbitrary_vs_fixed_int(bits, signed, effective_refinement(peer).as_ref(), false)
        }
        (NumericMeta::FloatBits { bits: ab }, NumericMeta::FloatBits { bits: bb }) if bb < ab => {
            Some(format!("floating-point precision narrowed ({ab}-bit -> {bb}-bit)"))
        }
        (
            NumericMeta::DecimalScale { precision: ap, scale: asc },
            NumericMeta::DecimalScale { precision: bp, scale: bsc },
        ) if bp < ap
            || bsc < asc
            || bp.saturating_sub(bsc) < ap.saturating_sub(asc) =>
        {
            Some(format!(
                "decimal precision/scale/integer-digits narrowed (({ap},{asc}) -> ({bp},{bsc}))"
            ))
        }
        _ => None,
    }
}

fn check_arbitrary_vs_fixed_int(
    bits: u8,
    signed: bool,
    arb_ref: Option<&RefinementKind>,
    arb_is_anchor: bool,
) -> Option<String> {
    if arb_is_anchor && bits < 64 {
        return Some(format!(
            "arbitrary-precision/64-bit integer narrowed to {bits}-bit fixed integer"
        ));
    }
    let arb_non_negative = matches!(
        arb_ref,
        Some(RefinementKind::Positive | RefinementKind::NonNegative)
    );
    if !signed && !arb_non_negative {
        return Some(format!(
            "signed arbitrary-precision integer paired with unsigned {bits}-bit integer (loses negative domain)"
        ));
    }
    None
}

fn check_int_bits_loss(ab: u8, asgn: bool, bb: u8, bsgn: bool) -> Option<String> {
    if bb < ab {
        return Some(format!("integer bit-width narrowed ({ab}-bit -> {bb}-bit)"));
    }
    let signed_to_unsigned = asgn && !bsgn;
    let unsigned_to_narrow_signed = !asgn && bsgn && bb <= ab;
    if signed_to_unsigned || unsigned_to_narrow_signed {
        return Some(format!(
            "integer signedness mismatch (signed={asgn} vs signed={bsgn}, {ab}-bit -> {bb}-bit)"
        ));
    }
    None
}

fn is_timestamp_violation(a: &AlgebraicType, b: &AlgebraicType) -> bool {
    let a_is_ts = matches!(a, AlgebraicType::Timestamp(_));
    let b_is_ts = matches!(b, AlgebraicType::Timestamp(_));
    if !a_is_ts && !b_is_ts {
        return false;
    }
    !matches!(
        (a, b),
        (
            AlgebraicType::Timestamp(TimeUnit::Nanos),
            AlgebraicType::Timestamp(TimeUnit::Nanos)
        )
    )
}

fn types_algebraically_compatible(a: &AlgebraicType, b: &AlgebraicType) -> bool {
    match (a, b) {
        (AlgebraicType::Bool, AlgebraicType::Bool)
        | (AlgebraicType::Integer, AlgebraicType::Integer)
        | (AlgebraicType::Float, AlgebraicType::Float)
        | (AlgebraicType::Decimal, AlgebraicType::Decimal)
        | (AlgebraicType::Text, AlgebraicType::Text)
        | (AlgebraicType::Bytes, AlgebraicType::Bytes)
        | (AlgebraicType::Timestamp(_), AlgebraicType::Timestamp(_)) => true,
        (AlgebraicType::Option(ia), AlgebraicType::Option(ib))
        | (AlgebraicType::Sequence(ia), AlgebraicType::Sequence(ib)) => {
            types_algebraically_compatible(ia, ib)
        }
        (AlgebraicType::Map(ka, va), AlgebraicType::Map(kb, vb)) => {
            types_algebraically_compatible(ka, kb) && types_algebraically_compatible(va, vb)
        }
        (AlgebraicType::Named(na), AlgebraicType::Named(nb)) => {
            to_canonical_snake_case(na) == to_canonical_snake_case(nb)
        }
        _ => false,
    }
}

fn is_enum_degraded_to_text(
    a: &AlgebraicType,
    b: &AlgebraicType,
    enum_names: &BTreeSet<String>,
) -> bool {
    let a_is_enum = matches!(a, AlgebraicType::Named(n) if enum_names.contains(n));
    let b_is_enum = matches!(b, AlgebraicType::Named(n) if enum_names.contains(n));
    (a_is_enum && *b == AlgebraicType::Text) || (b_is_enum && *a == AlgebraicType::Text)
}

pub(crate) fn append_sql_parse_error_findings(
    facts: &[FileSemanticFacts],
    bound_paths: &BTreeSet<String>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if bound_paths.is_empty() {
        return;
    }
    for f in facts {
        if f.declaration_errors.is_empty() {
            continue;
        }
        let norm = f.file_path.replace('\\', "/");
        let is_bound = bound_paths
            .iter()
            .any(|bp| norm == *bp || norm.ends_with(&format!("/{bp}")));
        if !is_bound {
            continue;
        }
        for err in &f.declaration_errors {
            let ast_hash = blake3::hash(format!("sql-err:{}:{err}", f.file_path).as_bytes())
                .to_hex()
                .to_string();
            let fp = StableFingerprint::compute(
                "braces-contracts",
                "contract-sql-parse-error",
                &f.file_path,
                &ast_hash,
            );
            findings.push(DiagnosticFinding {
                tool: "braces-contracts".to_string(),
                rule_id: "contract-sql-parse-error".to_string(),
                category: FindingCategory::ContractDrift,
                severity: Severity::Error,
                message: err.clone(),
                file_path: f.file_path.clone(),
                span: SourceSpan {
                    start_line: 1,
                    start_col: 1,
                    end_line: 1,
                    end_col: 1,
                },
                fingerprint: fp,
                suppression_reason: None,
                description: None,
                proof_class: None,
                shape_metric: None,
            });
        }
    }
}

pub(crate) fn append_sql_immutability_witness_findings(
    facts: &[FileSemanticFacts],
    binding: &ContractBindingSpec,
    findings: &mut Vec<DiagnosticFinding>,
) {
    for src in &binding.sources {
        if !matches!(
            src.lang,
            braces_ir::ContractLang::Sql | braces_ir::ContractLang::ClickHouse
        ) {
            continue;
        }
        check_sql_source_immutability(facts, binding, src, findings);
    }
}

fn check_sql_source_immutability(
    facts: &[FileSemanticFacts],
    binding: &ContractBindingSpec,
    src: &ContractSourceSpec,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let target_table = src.symbol.trim().to_ascii_lowercase();
    let src_norm = src.path.replace('\\', "/");
    let src_suffix = format!("/{src_norm}");
    for f in facts {
        if f.language != "sql" || !f.sql_mutated_targets.iter().any(|t| t == &target_table) {
            continue;
        }
        let f_norm = f.file_path.replace('\\', "/");
        if f_norm == src_norm || f_norm.ends_with(&src_suffix) {
            continue;
        }
        let loc = ContractFindingLoc {
            file_path: &f.file_path,
            line: 1,
        };
        findings.push(make_contract_finding(
            binding,
            "contract-sql-evolution-requires-snapshot",
            src,
            loc,
            format!(
                "bound SQL contract `{}` table `{}` (declared in `{}`) is mutated by `{}`; bind to an authoritative schema snapshot (e.g. pg_dump --schema-only) instead of a mutable migration",
                binding.name, src.symbol, src.path, f.file_path
            ),
        ));
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ContractFindingLoc<'a> {
    pub file_path: &'a str,
    pub line: u32,
}

pub(crate) fn make_missing_symbol_finding(
    binding: &ContractBindingSpec,
    src: &ContractSourceSpec,
) -> DiagnosticFinding {
    let loc = ContractFindingLoc {
        file_path: &src.path,
        line: 1,
    };
    make_contract_finding(
        binding,
        "contract-symbol-not-found",
        src,
        loc,
        format!(
            "contract `{}` cross-language source `{}` (`{}`) not found in `{}`",
            binding.name, src.symbol, src.lang, src.path
        ),
    )
}

pub(crate) fn make_contract_finding(
    binding: &ContractBindingSpec,
    rule_id: &str,
    src: &ContractSourceSpec,
    loc: ContractFindingLoc<'_>,
    message: String,
) -> DiagnosticFinding {
    let qualname = format!("{}::{}::{}", binding.name, src.lang, src.symbol);
    let ast_hash = blake3::hash(format!("{rule_id}:{qualname}:{message}").as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute("braces-contracts", rule_id, &qualname, &ast_hash);
    DiagnosticFinding {
        tool: "braces-contracts".to_string(),
        rule_id: rule_id.to_string(),
        category: FindingCategory::ContractDrift,
        severity: Severity::Error,
        message,
        file_path: loc.file_path.to_string(),
        span: SourceSpan {
            start_line: loc.line.max(1),
            start_col: 1,
            end_line: loc.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
