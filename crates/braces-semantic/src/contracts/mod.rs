mod algebra;
mod ts_expand;

use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    AlgebraicDeclaration, ContractBindingSpec, ContractField, ContractInvariantKind,
    ContractSourceSpec, ContractsConfig, DiagnosticFinding, FileSemanticFacts, RefinementKind,
    to_canonical_screaming_snake, to_canonical_snake_case,
};

use self::algebra::{
    ContractFindingLoc, DriftCheckCtx, NewtypeLookup, append_sql_immutability_witness_findings,
    append_sql_parse_error_findings, classify_type_drift, concrete_refinements_equal,
    effective_refinement, is_unsigned_int_field, make_contract_finding,
    make_missing_symbol_finding, resolve_cross_file_field,
};

use self::ts_expand::{
    TsRecordIndex, collect_global_newtypes, collect_known_enum_names, collect_ts_record_index,
    expand_ts_extends_fields,
};
/// Summary of polyglot algebraic contract isomorphism checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContractReport {
    pub findings: Vec<DiagnosticFinding>,
    pub checked_bindings: usize,
}

/// Verifies every declared cross-language contract binding and fails closed on SQL parse errors.
#[must_use]
pub fn verify_contract_bindings(
    facts: &[FileSemanticFacts],
    cfg: &ContractsConfig,
) -> ContractReport {
    let enum_names = collect_known_enum_names(facts);
    let newtypes = collect_global_newtypes(facts);
    let ts_records = collect_ts_record_index(facts);
    let indexes = ContractIndexes {
        enum_names: &enum_names,
        newtypes: &newtypes,
        ts_records: &ts_records,
    };
    let mut report = ContractReport {
        checked_bindings: cfg.bindings.len(),
        ..ContractReport::default()
    };
    let bound_paths: BTreeSet<String> = cfg
        .bindings
        .iter()
        .flat_map(|b| b.sources.iter())
        .map(|s| s.path.replace('\\', "/"))
        .collect();
    append_sql_parse_error_findings(facts, &bound_paths, &mut report.findings);
    for binding in &cfg.bindings {
        append_sql_immutability_witness_findings(facts, binding, &mut report.findings);
        verify_single_binding(binding, facts, indexes, &mut report.findings);
    }
    report
}

fn verify_single_binding(
    binding: &ContractBindingSpec,
    facts: &[FileSemanticFacts],
    indexes: ContractIndexes<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if binding.sources.len() < 2 {
        return;
    }
    let mut resolved = Vec::new();
    for src in &binding.sources {
        match find_declaration(facts, src) {
            Some(decl) => resolved.push((src, decl)),
            None => findings.push(make_missing_symbol_finding(binding, src)),
        }
    }
    let Some((_, anchor_decl)) = resolved.first().copied() else {
        return;
    };
    for &(peer_src, peer_decl) in resolved.iter().skip(1) {
        let peer = PeerDeclRef {
            src: peer_src,
            decl: peer_decl,
        };
        compare_declarations(binding, anchor_decl, peer, indexes, findings);
    }
    if binding
        .invariants
        .contains(&ContractInvariantKind::PreservedRefinements)
    {
        verify_binding_refinements_symmetric(binding, &resolved, indexes, findings);
    }
}

struct ResolvedRecordSource<'a> {
    src: &'a ContractSourceSpec,
    loc: ContractFindingLoc<'a>,
    fields: BTreeMap<String, ContractField>,
}

fn verify_binding_refinements_symmetric(
    binding: &ContractBindingSpec,
    resolved: &[(&ContractSourceSpec, &AlgebraicDeclaration)],
    indexes: ContractIndexes<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let mut records = Vec::new();
    let mut all_keys = BTreeSet::new();
    for &(src, decl) in resolved {
        let AlgebraicDeclaration::Record { lang, fields, .. } = decl else {
            continue;
        };
        let list = resolve_fields_list(lang, fields, indexes.newtypes, indexes.ts_records);
        let mut by_key = BTreeMap::new();
        for f in list {
            let key = canonical_with_alias(&f, &binding.field_aliases);
            all_keys.insert(key.clone());
            by_key.insert(key, f);
        }
        records.push(ResolvedRecordSource {
            src,
            loc: decl_loc(decl),
            fields: by_key,
        });
    }
    if records.len() < 2 {
        return;
    }
    for key in &all_keys {
        check_field_refinement_symmetry(binding, key, &records, findings);
    }
}

fn check_field_refinement_symmetry(
    binding: &ContractBindingSpec,
    key: &str,
    records: &[ResolvedRecordSource<'_>],
    findings: &mut Vec<DiagnosticFinding>,
) {
    let mut entries: Vec<_> = records
        .iter()
        .filter_map(|rec| {
            let field = rec.fields.get(key)?;
            Some((rec, field, effective_refinement(field)))
        })
        .collect();
    if entries.len() < 2 {
        return;
    }
    if entries
        .iter()
        .any(|(_, _, eff)| matches!(eff, Some(RefinementKind::NonNegative)))
    {
        for (_, field, eff) in &mut entries {
            if eff.is_none() && is_unsigned_int_field(field) {
                *eff = Some(RefinementKind::NonNegative);
            }
        }
    }
    let Some((witness_rec, _, Some(any_witness))) =
        entries.iter().find(|(_, _, eff)| eff.is_some())
    else {
        return;
    };
    for &(rec, field, ref eff) in &entries {
        if eff.is_none() {
            findings.push(make_contract_finding(
                binding,
                "contract-refinement-erased",
                rec.src,
                rec.loc,
                format!(
                    "contract `{}` field `{}` carries refinement `{any_witness:?}` in `{}` but degrades to unrefined primitive in `{}`",
                    binding.name, field.original_name, witness_rec.src.symbol, rec.src.symbol
                ),
            ));
        }
    }
    check_concrete_refinement_agreement(binding, &entries, findings);
}

fn check_concrete_refinement_agreement(
    binding: &ContractBindingSpec,
    entries: &[(&ResolvedRecordSource<'_>, &ContractField, Option<RefinementKind>)],
    findings: &mut Vec<DiagnosticFinding>,
) {
    let concrete: Vec<_> = entries
        .iter()
        .filter_map(|(rec, field, eff)| {
            let r = eff.as_ref()?;
            (!matches!(r, RefinementKind::BrandedNewtype)).then_some((*rec, *field, r))
        })
        .collect();
    let Some(&(witness_rec, _, expected_kind)) = concrete.first() else {
        return;
    };
    for &(other_rec, other_field, other_ref) in concrete.iter().skip(1) {
        if !concrete_refinements_equal(expected_kind, other_ref) {
            findings.push(make_contract_finding(
                binding,
                "contract-refinement-weakened",
                other_rec.src,
                other_rec.loc,
                format!(
                    "contract `{}` field `{}` refinement mismatch: `{}` has `{expected_kind:?}` vs `{}` has `{other_ref:?}`",
                    binding.name, other_field.original_name, witness_rec.src.symbol, other_rec.src.symbol
                ),
            ));
        }
    }
}

fn find_declaration<'a>(
    facts: &'a [FileSemanticFacts],
    src: &ContractSourceSpec,
) -> Option<&'a AlgebraicDeclaration> {
    let target_norm = src.path.replace('\\', "/");
    let suffix = format!("/{target_norm}");
    facts
        .iter()
        .filter(|f| {
            let norm = f.file_path.replace('\\', "/");
            norm == target_norm || norm.ends_with(&suffix)
        })
        .flat_map(|f| f.declarations.iter())
        .find(|decl| decl_symbol_name(decl) == src.symbol)
}

fn decl_symbol_name(decl: &AlgebraicDeclaration) -> &str {
    match decl {
        AlgebraicDeclaration::Record { name, .. } | AlgebraicDeclaration::Enum { name, .. } => name,
    }
}

#[derive(Clone, Copy)]
struct ContractIndexes<'a> {
    enum_names: &'a BTreeSet<String>,
    newtypes: &'a NewtypeLookup,
    ts_records: &'a TsRecordIndex<'a>,
}

#[derive(Clone, Copy)]
struct PeerDeclRef<'a> {
    src: &'a ContractSourceSpec,
    decl: &'a AlgebraicDeclaration,
}

#[derive(Clone, Copy)]
struct RecordSide<'a> {
    lang: &'a str,
    fields: &'a [ContractField],
}

struct PeerCompareCtx<'a> {
    binding: &'a ContractBindingSpec,
    peer_src: &'a ContractSourceSpec,
    peer_path: &'a str,
    peer_line: u32,
    enum_names: &'a BTreeSet<String>,
    newtypes: &'a NewtypeLookup,
    ts_records: &'a TsRecordIndex<'a>,
}

impl PeerCompareCtx<'_> {
    const fn loc(&self) -> ContractFindingLoc<'_> {
        ContractFindingLoc {
            file_path: self.peer_path,
            line: self.peer_line,
        }
    }
}

fn compare_declarations(
    binding: &ContractBindingSpec,
    anchor: &AlgebraicDeclaration,
    peer: PeerDeclRef<'_>,
    indexes: ContractIndexes<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let loc = decl_loc(peer.decl);
    let ctx = PeerCompareCtx {
        binding,
        peer_src: peer.src,
        peer_path: loc.file_path,
        peer_line: loc.line,
        enum_names: indexes.enum_names,
        newtypes: indexes.newtypes,
        ts_records: indexes.ts_records,
    };
    match (anchor, peer.decl) {
        (
            AlgebraicDeclaration::Record { lang: a_lang, fields: a_fields, .. },
            AlgebraicDeclaration::Record { lang: p_lang, fields: p_fields, .. },
        ) => compare_record_fields(
            &ctx,
            RecordSide { lang: a_lang, fields: a_fields },
            RecordSide { lang: p_lang, fields: p_fields },
            findings,
        ),
        (
            AlgebraicDeclaration::Enum { variants: a_vars, .. },
            AlgebraicDeclaration::Enum { variants: p_vars, .. },
        ) => compare_enums(&ctx, a_vars, p_vars, findings),
        (a, b) => findings.push(make_contract_finding(
            binding,
            "contract-kind-mismatch",
            peer.src,
            decl_loc(b),
            format!(
                "contract `{}` declaration kind mismatch between `{}` and `{}` (Record vs Enum)",
                binding.name,
                decl_kind_name(a),
                decl_kind_name(b)
            ),
        )),
    }
}

fn compare_record_fields(
    ctx: &PeerCompareCtx<'_>,
    anchor_side: RecordSide<'_>,
    peer_side: RecordSide<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let anchor_resolved =
        resolve_fields_list(anchor_side.lang, anchor_side.fields, ctx.newtypes, ctx.ts_records);
    let peer_resolved =
        resolve_fields_list(peer_side.lang, peer_side.fields, ctx.newtypes, ctx.ts_records);
    let anchor_map = index_fields_by_canonical(&anchor_resolved, &ctx.binding.field_aliases);
    let peer_map = index_fields_by_canonical(&peer_resolved, &ctx.binding.field_aliases);
    let invariants: BTreeSet<ContractInvariantKind> = ctx.binding.invariants.iter().copied().collect();
    let check_complete =
        invariants.is_empty() || invariants.contains(&ContractInvariantKind::CompleteFields);

    for (key, a_field) in &anchor_map {
        let Some(p_field) = peer_map.get(key) else {
            if check_complete {
                findings.push(make_missing_field_finding(ctx, key, &a_field.original_name));
            }
            continue;
        };
        check_field_pair_invariants(ctx, a_field, p_field, &invariants, findings);
    }
    if check_complete {
        for (key, p_field) in &peer_map {
            if !anchor_map.contains_key(key) {
                findings.push(make_extra_field_finding(ctx, key, &p_field.original_name));
            }
        }
    }
}

fn resolve_fields_list(
    lang: &str,
    fields: &[ContractField],
    newtypes: &NewtypeLookup,
    ts_records: &TsRecordIndex<'_>,
) -> Vec<ContractField> {
    let expanded = if lang == "typescript" {
        expand_ts_extends_fields(fields, ts_records, newtypes)
    } else {
        fields.to_vec()
    };
    expanded
        .iter()
        .map(|f| resolve_cross_file_field(lang, f, newtypes))
        .collect()
}

fn index_fields_by_canonical<'a>(
    fields: &'a [ContractField],
    aliases: &BTreeMap<String, String>,
) -> BTreeMap<String, &'a ContractField> {
    fields
        .iter()
        .map(|f| (canonical_with_alias(f, aliases), f))
        .collect()
}

fn make_missing_field_finding(
    ctx: &PeerCompareCtx<'_>,
    key: &str,
    orig_name: &str,
) -> DiagnosticFinding {
    make_contract_finding(
        ctx.binding,
        "contract-missing-field",
        ctx.peer_src,
        ctx.loc(),
        format!(
            "contract `{}` binding `{}` is missing field `{orig_name}` (canonical `{key}`)",
            ctx.binding.name, ctx.peer_src.symbol
        ),
    )
}

fn make_extra_field_finding(
    ctx: &PeerCompareCtx<'_>,
    key: &str,
    orig_name: &str,
) -> DiagnosticFinding {
    make_contract_finding(
        ctx.binding,
        "contract-extra-field",
        ctx.peer_src,
        ctx.loc(),
        format!(
            "contract `{}` binding `{}` defines extra undeclared field `{orig_name}` (canonical `{key}`)",
            ctx.binding.name, ctx.peer_src.symbol
        ),
    )
}

fn check_field_pair_invariants(
    ctx: &PeerCompareCtx<'_>,
    anchor: &ContractField,
    peer: &ContractField,
    invariants: &BTreeSet<ContractInvariantKind>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if invariants.contains(&ContractInvariantKind::AlignedNullability)
        && anchor.ty.is_nullable() != peer.ty.is_nullable()
    {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-nullability-mismatch",
            ctx.peer_src,
            ctx.loc(),
            format!(
                "contract `{}` field `{}` nullability mismatch (anchor nullable={} vs {} nullable={})",
                ctx.binding.name,
                peer.original_name,
                anchor.ty.is_nullable(),
                ctx.peer_src.symbol,
                peer.ty.is_nullable()
            ),
        ));
    }
    let drift_ctx = DriftCheckCtx {
        binding_name: &ctx.binding.name,
        peer_symbol: &ctx.peer_src.symbol,
        enum_names: ctx.enum_names,
        invariants,
    };
    if let Some((rule_id, msg)) = classify_type_drift(&drift_ctx, anchor, peer) {
        findings.push(make_contract_finding(ctx.binding, rule_id, ctx.peer_src, ctx.loc(), msg));
    }
}

fn compare_enums(
    ctx: &PeerCompareCtx<'_>,
    anchor_vars: &[String],
    peer_vars: &[String],
    findings: &mut Vec<DiagnosticFinding>,
) {
    let a_set: BTreeSet<String> = anchor_vars
        .iter()
        .map(|v| to_canonical_screaming_snake(v))
        .collect();
    let p_set: BTreeSet<String> = peer_vars
        .iter()
        .map(|v| to_canonical_screaming_snake(v))
        .collect();
    if a_set != p_set {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-enum-bijection-drift",
            ctx.peer_src,
            ctx.loc(),
            format!(
                "contract `{}` enum variant bijection mismatch (anchor {:?} vs {} {:?})",
                ctx.binding.name, a_set, ctx.peer_src.symbol, p_set
            ),
        ));
    }
}

fn canonical_with_alias(field: &ContractField, aliases: &BTreeMap<String, String>) -> String {
    if let Some(mapped) = aliases
        .get(&field.original_name)
        .or_else(|| aliases.get(&field.canonical_name))
    {
        to_canonical_snake_case(mapped)
    } else {
        field.canonical_name.clone()
    }
}

fn decl_loc(decl: &AlgebraicDeclaration) -> ContractFindingLoc<'_> {
    match decl {
        AlgebraicDeclaration::Record { file_path, line, .. }
        | AlgebraicDeclaration::Enum { file_path, line, .. } => ContractFindingLoc {
            file_path: file_path.as_str(),
            line: *line,
        },
    }
}

const fn decl_kind_name(decl: &AlgebraicDeclaration) -> &'static str {
    match decl {
        AlgebraicDeclaration::Record { .. } => "Record",
        AlgebraicDeclaration::Enum { .. } => "Enum",
    }
}
