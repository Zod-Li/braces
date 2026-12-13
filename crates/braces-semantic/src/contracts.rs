use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractField, ContractInvariantKind,
    ContractSourceSpec, ContractsConfig, DiagnosticFinding, FileSemanticFacts, FindingCategory,
    Severity, SourceSpan, StableFingerprint, TimeUnit, to_canonical_screaming_snake,
    to_canonical_snake_case,
};

/// Summary of polyglot algebraic contract isomorphism checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContractReport {
    pub findings: Vec<DiagnosticFinding>,
    pub checked_bindings: usize,
}

/// Verifies every declared cross-language contract binding in `cfg`.
#[must_use]
pub fn verify_contract_bindings(
    facts: &[FileSemanticFacts],
    cfg: &ContractsConfig,
) -> ContractReport {
    let enum_names = collect_known_enum_names(facts);
    let mut report = ContractReport {
        checked_bindings: cfg.bindings.len(),
        ..ContractReport::default()
    };
    for binding in &cfg.bindings {
        verify_single_binding(binding, facts, &enum_names, &mut report.findings);
    }
    report
}

fn collect_known_enum_names(facts: &[FileSemanticFacts]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for f in facts {
        for decl in &f.declarations {
            if let AlgebraicDeclaration::Enum { name, .. } = decl {
                names.insert(name.clone());
            }
        }
    }
    names
}

fn verify_single_binding(
    binding: &ContractBindingSpec,
    facts: &[FileSemanticFacts],
    enum_names: &BTreeSet<String>,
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
        compare_declarations(
            binding,
            anchor_decl,
            (peer_src, peer_decl),
            enum_names,
            findings,
        );
    }
}

fn find_declaration<'a>(
    facts: &'a [FileSemanticFacts],
    src: &ContractSourceSpec,
) -> Option<&'a AlgebraicDeclaration> {
    let target_norm = src.path.replace('\\', "/");
    for f in facts {
        let f_norm = f.file_path.replace('\\', "/");
        if f_norm != target_norm && !f_norm.ends_with(&format!("/{target_norm}")) {
            continue;
        }
        for decl in &f.declarations {
            let decl_name = match decl {
                AlgebraicDeclaration::Record { name, .. }
                | AlgebraicDeclaration::Enum { name, .. } => name,
            };
            if decl_name == &src.symbol {
                return Some(decl);
            }
        }
    }
    None
}

struct PeerCompareCtx<'a> {
    binding: &'a ContractBindingSpec,
    peer_src: &'a ContractSourceSpec,
    peer_path: &'a str,
    peer_line: u32,
    enum_names: &'a BTreeSet<String>,
}

fn compare_declarations(
    binding: &ContractBindingSpec,
    anchor: &AlgebraicDeclaration,
    peer: (&ContractSourceSpec, &AlgebraicDeclaration),
    enum_names: &BTreeSet<String>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    match (anchor, peer.1) {
        (
            AlgebraicDeclaration::Record { fields: a_fields, .. },
            AlgebraicDeclaration::Record {
                file_path,
                line,
                fields: p_fields,
                ..
            },
        ) => {
            let ctx = PeerCompareCtx {
                binding,
                peer_src: peer.0,
                peer_path: file_path.as_str(),
                peer_line: *line,
                enum_names,
            };
            compare_record_fields(&ctx, a_fields, p_fields, findings);
        }
        (
            AlgebraicDeclaration::Enum { variants: a_vars, .. },
            AlgebraicDeclaration::Enum {
                file_path,
                line,
                variants: p_vars,
                ..
            },
        ) => {
            let ctx = PeerCompareCtx {
                binding,
                peer_src: peer.0,
                peer_path: file_path.as_str(),
                peer_line: *line,
                enum_names,
            };
            compare_enums(&ctx, a_vars, p_vars, findings);
        }
        (a, b) => findings.push(make_contract_finding(
            binding,
            "contract-kind-mismatch",
            peer.0,
            decl_loc(b),
            format!(
                "契约 `{}` 在 `{}` 与 `{}` 之间的声明种类不一致（Record vs Enum）",
                binding.name,
                decl_kind_name(a),
                decl_kind_name(b)
            ),
        )),
    }
}

fn compare_record_fields(
    ctx: &PeerCompareCtx<'_>,
    anchor_fields: &[ContractField],
    peer_fields: &[ContractField],
    findings: &mut Vec<DiagnosticFinding>,
) {
    let peer_map: BTreeMap<String, &ContractField> = peer_fields
        .iter()
        .map(|f| (canonical_with_alias(f, &ctx.binding.field_aliases), f))
        .collect();
    let invariants: BTreeSet<ContractInvariantKind> = ctx.binding.invariants.iter().copied().collect();
    let check_complete = invariants.is_empty()
        || invariants.contains(&ContractInvariantKind::CompleteFields);

    for a_field in anchor_fields {
        let key = canonical_with_alias(a_field, &ctx.binding.field_aliases);
        let Some(p_field) = peer_map.get(&key) else {
            if check_complete {
                findings.push(make_contract_finding(
                    ctx.binding,
                    "contract-missing-field",
                    ctx.peer_src,
                    (ctx.peer_path, ctx.peer_line),
                    format!(
                        "契约 `{}` 绑定 `{}` 缺少字段 `{}`（规范名 `{key}`）",
                        ctx.binding.name, ctx.peer_src.symbol, a_field.original_name
                    ),
                ));
            }
            continue;
        };
        check_field_pair_invariants(ctx, a_field, p_field, &invariants, findings);
    }
}

fn check_field_pair_invariants(
    ctx: &PeerCompareCtx<'_>,
    anchor: &ContractField,
    peer: &ContractField,
    invariants: &BTreeSet<ContractInvariantKind>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let loc = (ctx.peer_path, ctx.peer_line);
    if invariants.contains(&ContractInvariantKind::AlignedNullability)
        && anchor.ty.is_nullable() != peer.ty.is_nullable()
    {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-nullability-mismatch",
            ctx.peer_src,
            loc,
            format!(
                "契约 `{}` 字段 `{}` 可空性不一致（基准 nullable={} vs {} nullable={}）",
                ctx.binding.name,
                peer.original_name,
                anchor.ty.is_nullable(),
                ctx.peer_src.symbol,
                peer.ty.is_nullable()
            ),
        ));
    }
    check_precision_time_and_enum(ctx, anchor, peer, invariants, findings);
}

fn check_precision_time_and_enum(
    ctx: &PeerCompareCtx<'_>,
    anchor: &ContractField,
    peer: &ContractField,
    invariants: &BTreeSet<ContractInvariantKind>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let loc = (ctx.peer_path, ctx.peer_line);
    let a_base = anchor.ty.unwrap_option();
    let p_base = peer.ty.unwrap_option();
    if invariants.contains(&ContractInvariantKind::LosslessNumericPrecision)
        && *a_base == AlgebraicType::Decimal
        && *p_base == AlgebraicType::Float
    {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-precision-loss",
            ctx.peer_src,
            loc,
            format!(
                "契约 `{}` 字段 `{}` 发生金融精度窄化：`Decimal` 被降级为二进制浮点 `Float`",
                ctx.binding.name, peer.original_name
            ),
        ));
    }
    if invariants.contains(&ContractInvariantKind::UnixNanosOnly)
        && is_timestamp_drift(a_base, p_base)
    {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-timestamp-unit-drift",
            ctx.peer_src,
            loc,
            format!(
                "契约 `{}` 时间字段 `{}` 违反 `unix_nanos_only`（{a_base:?} vs {p_base:?}）",
                ctx.binding.name, peer.original_name
            ),
        ));
    }
    if invariants.contains(&ContractInvariantKind::BijectiveEnums)
        && is_enum_degraded_to_text(a_base, p_base, ctx.enum_names)
    {
        findings.push(make_contract_finding(
            ctx.binding,
            "contract-enum-bijection-drift",
            ctx.peer_src,
            loc,
            format!(
                "契约 `{}` 字段 `{}` 在一侧为受约束枚举，在 `{}` 退化为无约束字符串 `Text`",
                ctx.binding.name, peer.original_name, ctx.peer_src.symbol
            ),
        ));
    }
}

fn is_timestamp_drift(a: &AlgebraicType, b: &AlgebraicType) -> bool {
    match (a, b) {
        (AlgebraicType::Timestamp(u1), AlgebraicType::Timestamp(u2)) => {
            *u1 != *u2 && (*u1 == TimeUnit::Nanos || *u2 == TimeUnit::Nanos || *u2 == TimeUnit::IsoString)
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
            (ctx.peer_path, ctx.peer_line),
            format!(
                "契约 `{}` 枚举变体双射不一致（基准 {:?} vs {} {:?}）",
                ctx.binding.name, a_set, ctx.peer_src.symbol, p_set
            ),
        ));
    }
}

fn canonical_with_alias(field: &ContractField, aliases: &BTreeMap<String, String>) -> String {
    if let Some(mapped) = aliases.get(&field.original_name).or_else(|| aliases.get(&field.canonical_name)) {
        to_canonical_snake_case(mapped)
    } else {
        field.canonical_name.clone()
    }
}

fn decl_loc(decl: &AlgebraicDeclaration) -> (&str, u32) {
    match decl {
        AlgebraicDeclaration::Record { file_path, line, .. }
        | AlgebraicDeclaration::Enum { file_path, line, .. } => (file_path.as_str(), *line),
    }
}

const fn decl_kind_name(decl: &AlgebraicDeclaration) -> &'static str {
    match decl {
        AlgebraicDeclaration::Record { .. } => "Record",
        AlgebraicDeclaration::Enum { .. } => "Enum",
    }
}

fn make_missing_symbol_finding(
    binding: &ContractBindingSpec,
    src: &ContractSourceSpec,
) -> DiagnosticFinding {
    make_contract_finding(
        binding,
        "contract-symbol-not-found",
        src,
        (&src.path, 1),
        format!(
            "契约 `{}` 声明的跨语言源 `{}` (`{}`) 未在 `{}` 中找到",
            binding.name, src.symbol, src.lang, src.path
        ),
    )
}

fn make_contract_finding(
    binding: &ContractBindingSpec,
    rule_id: &str,
    src: &ContractSourceSpec,
    loc: (&str, u32),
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
        file_path: loc.0.to_string(),
        span: SourceSpan {
            start_line: loc.1.max(1),
            start_col: 1,
            end_line: loc.1.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        fix_suggestion: None,
    }
}
