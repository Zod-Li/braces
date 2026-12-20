use std::collections::BTreeMap;

use braces_ir::{
    DiagnosticFinding, FileSemanticFacts, FindingCategory, ProofClass, Severity, SourceSpan,
    StableFingerprint, SymbolDef, SymbolKind,
};

enum RefSpread<'a> {
    SingleFile(&'a str),
    MultipleFiles,
}

pub(super) fn detect_cross_file_dead_symbols(facts: &[&FileSemanticFacts]) -> Vec<DiagnosticFinding> {
    let mut spread: BTreeMap<&str, RefSpread<'_>> = BTreeMap::new();
    let mut qual_spread: BTreeMap<&str, RefSpread<'_>> = BTreeMap::new();
    for f in facts {
        for ident in &f.referenced_identifiers {
            record_spread(&mut spread, ident.as_str(), f.file_path.as_str());
        }
        for qref in &f.qualified_references {
            record_spread(&mut qual_spread, qref.as_str(), f.file_path.as_str());
        }
    }
    facts
        .iter()
        .flat_map(|f| f.symbols.iter())
        .filter(|sym| {
            sym.is_public
                && !sym.is_entrypoint
                && !sym.is_in_seam
                && sym.kind != SymbolKind::ExternalEnumVariant
                && !(sym.kind == SymbolKind::Reexport && matches!(sym.name.as_str(), "*" | "default"))
        })
        .filter(|sym| is_dead_in_spread(sym, &spread, &qual_spread))
        .map(make_dead_symbol_finding)
        .collect()
}

fn record_spread<'a>(
    map: &mut BTreeMap<&'a str, RefSpread<'a>>,
    key: &'a str,
    file_path: &'a str,
) {
    map.entry(key)
        .and_modify(|st| {
            if let RefSpread::SingleFile(prev) = st
                && *prev != file_path
            {
                *st = RefSpread::MultipleFiles;
            }
        })
        .or_insert(RefSpread::SingleFile(file_path));
}

fn is_dead_in_spread(
    sym: &SymbolDef,
    spread: &BTreeMap<&str, RefSpread<'_>>,
    qual_spread: &BTreeMap<&str, RefSpread<'_>>,
) -> bool {
    if sym.kind == SymbolKind::Method {
        let dot_key = format!(".{}", sym.name);
        let col_key = format!("::{}", sym.name);
        let mut absent = is_absent_outside_file(qual_spread.get(dot_key.as_str()), &sym.file_path)
            && is_absent_outside_file(qual_spread.get(col_key.as_str()), &sym.file_path);
        if let Some(owner) = sym.owner_type.as_deref() {
            let own_dot = format!("{owner}.{}", sym.name);
            let own_col = format!("{owner}::{}", sym.name);
            absent = absent
                && is_absent_outside_file(qual_spread.get(own_dot.as_str()), &sym.file_path)
                && is_absent_outside_file(qual_spread.get(own_col.as_str()), &sym.file_path);
        }
        return absent;
    }
    if sym.kind == SymbolKind::EnumVariant
        && let Some(owner) = sym.owner_type.as_deref()
    {
        let q1 = format!("{owner}::{}", sym.name);
        let q2 = format!("{owner}.{}", sym.name);
        let q3 = format!("{owner}::*");
        return is_absent_outside_file(qual_spread.get(q1.as_str()), &sym.file_path)
            && is_absent_outside_file(qual_spread.get(q2.as_str()), &sym.file_path)
            && is_absent_outside_file(qual_spread.get(q3.as_str()), &sym.file_path);
    }
    is_absent_outside_file(spread.get(sym.name.as_str()), &sym.file_path)
}

fn is_absent_outside_file(entry: Option<&RefSpread<'_>>, def_file: &str) -> bool {
    match entry {
        Some(RefSpread::MultipleFiles) => false,
        Some(RefSpread::SingleFile(p)) => *p == def_file,
        None => true,
    }
}

pub(super) fn make_dead_symbol_finding(sym: &SymbolDef) -> DiagnosticFinding {
    let ast_hash = blake3::hash(sym.qualname.as_bytes()).to_hex().to_string();
    let fp = StableFingerprint::compute(
        "braces-reachability",
        "dead-unwired-public-symbol",
        &sym.qualname,
        &ast_hash,
    );
    DiagnosticFinding {
        tool: "braces-reachability".to_string(),
        rule_id: "dead-unwired-public-symbol".to_string(),
        category: FindingCategory::DeadSymbol,
        severity: Severity::Error,
        message: format!(
            "public symbol `{}` is unreachable from any production entrypoint (may be test-only helper or dead wiring)",
            sym.qualname
        ),
        file_path: sym.file_path.clone(),
        span: SourceSpan {
            start_line: sym.line.max(1),
            start_col: 1,
            end_line: sym.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::OpenWorldHeuristic),
        shape_metric: None,
    }
}

pub(super) fn make_dead_private_symbol_finding(sym: &SymbolDef) -> DiagnosticFinding {
    let ast_hash = blake3::hash(format!("dead-priv:{}:{}", sym.file_path, sym.qualname).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute(
        "braces-reachability",
        "dead-private-symbol",
        &sym.qualname,
        &ast_hash,
    );
    DiagnosticFinding {
        tool: "braces-reachability".to_string(),
        rule_id: "dead-private-symbol".to_string(),
        category: FindingCategory::DeadSymbol,
        severity: Severity::Warning,
        message: format!(
            "private symbol `{}` is never referenced anywhere in package `{}`; delete dead code so agents do not copy obsolete logic",
            sym.qualname, sym.package
        ),
        file_path: sym.file_path.clone(),
        span: SourceSpan {
            start_line: sym.line.max(1),
            start_col: 1,
            end_line: sym.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric: None,
    }
}

pub(super) fn make_dead_deprecated_finding(sym: &SymbolDef) -> DiagnosticFinding {
    let ast_hash = blake3::hash(format!("dead-dep:{}", sym.qualname).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute(
        "braces-reachability",
        "dead-deprecated-legacy-api",
        &sym.qualname,
        &ast_hash,
    );
    DiagnosticFinding {
        tool: "braces-reachability".to_string(),
        rule_id: "dead-deprecated-legacy-api".to_string(),
        category: FindingCategory::DeadSymbol,
        severity: Severity::Error,
        message: format!(
            "deprecated legacy symbol `{}` has 0 production callers; delete it immediately to eliminate agent copy-bait",
            sym.qualname
        ),
        file_path: sym.file_path.clone(),
        span: SourceSpan {
            start_line: sym.line.max(1),
            start_col: 1,
            end_line: sym.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric: None,
    }
}

pub(super) fn make_legacy_usage_finding(
    sym: &SymbolDef,
    caller_file: &str,
    call_line: u32,
) -> DiagnosticFinding {
    let ast_hash = blake3::hash(format!("use-dep:{caller_file}:{}", sym.qualname).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute(
        "braces-reachability",
        "legacy-deprecated-api-usage",
        &sym.qualname,
        &ast_hash,
    );
    let line = call_line.max(1);
    DiagnosticFinding {
        tool: "braces-reachability".to_string(),
        rule_id: "legacy-deprecated-api-usage".to_string(),
        category: FindingCategory::DeadSymbol,
        severity: Severity::Warning,
        message: format!(
            "production file `{caller_file}` references deprecated legacy symbol `{}`; migrate callers so the legacy API can be deleted",
            sym.qualname
        ),
        file_path: caller_file.to_string(),
        span: SourceSpan {
            start_line: line,
            start_col: 1,
            end_line: line,
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric: None,
    }
}
