use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, DiagnosticFinding, RefinementDomainKind, RefinementFieldRule, Severity,
};
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    load_rule_suite, scan_parsed_unit,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

const CARDINALITY_RULES: &[&str] = &[
    "shape-boolean-state-explosion",
    "shape-parallel-option-result",
    "shape-nullable-product-explosion",
    "shape-sparse-tag-payload",
];

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn empty_suite() -> Result<&'static LoadedRuleSuite, TestCaseError> {
    static SUITE: OnceLock<Result<LoadedRuleSuite, String>> = OnceLock::new();
    let res = SUITE.get_or_init(|| {
        let mut manifest = BracesManifest::default();
        manifest.rules.use_builtin_packs = false;
        manifest.rules.dirs.clear();
        manifest.rules.test_dirs.clear();
        load_rule_suite(Path::new("."), &manifest).map_err(|e| e.to_string())
    });
    res.as_ref().map_err(|e| TestCaseError::fail(e.clone()))
}

fn builtin_suite() -> Result<&'static LoadedRuleSuite, TestCaseError> {
    static SUITE: OnceLock<Result<LoadedRuleSuite, String>> = OnceLock::new();
    let res = SUITE.get_or_init(|| {
        let mut manifest = BracesManifest::default();
        manifest.rules.use_builtin_packs = true;
        manifest.rules.dirs.clear();
        manifest.rules.test_dirs.clear();
        load_rule_suite(Path::new("."), &manifest).map_err(|e| e.to_string())
    });
    res.as_ref().map_err(|e| TestCaseError::fail(e.clone()))
}

fn scan_source(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> braces_syntax::FileScanOutput {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    scan_parsed_unit(&unit, manifest, suite)
}

fn shape_rule_set(findings: &[DiagnosticFinding]) -> BTreeSet<String> {
    findings
        .iter()
        .filter(|f| f.tool == "braces-shape")
        .map(|f| f.rule_id.clone())
        .collect()
}

fn cardinality_findings(findings: &[DiagnosticFinding]) -> Vec<&DiagnosticFinding> {
    findings
        .iter()
        .filter(|f| CARDINALITY_RULES.contains(&f.rule_id.as_str()))
        .collect()
}

fn capitalize_first(input: &str) -> String {
    let mut chars = input.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn build_rust_alias_chain(
    alias_base: &str,
    struct_name: &str,
    field_name: &str,
    base_prim: &str,
    depth: usize,
) -> String {
    let mut src = String::new();
    let mut prev = base_prim.to_string();
    for step in 1..=depth {
        let cur = format!("{alias_base}{step}");
        let _ = writeln!(src, "pub type {cur} = {prev};");
        prev = cur;
    }
    let _ = writeln!(src, "pub struct {struct_name} {{");
    let _ = writeln!(src, "    pub {field_name}: {prev},");
    let _ = writeln!(src, "}}");
    src
}

fn build_go_alias_chain(
    alias_base: &str,
    struct_name: &str,
    field_name: &str,
    base_prim: &str,
    depth: usize,
) -> String {
    let mut src = String::from("package contracts\n\n");
    let mut prev = base_prim.to_string();
    for step in 1..=depth {
        let cur = format!("{alias_base}{step}");
        let _ = writeln!(src, "type {cur} = {prev}");
        prev = cur;
    }
    let go_field = capitalize_first(field_name);
    let _ = writeln!(src, "type {struct_name} struct {{");
    let _ = writeln!(src, "    {go_field} {prev}");
    let _ = writeln!(src, "}}");
    src
}

fn build_pbt05_violation_src(
    kind_idx: usize,
    nt_name: &str,
    dom_name: &str,
    field_name: &str,
) -> (RefinementDomainKind, String) {
    match kind_idx {
        0 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("pub struct {nt_name}(pub i64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        1 => (
            RefinementDomainKind::NonNegativeQuantity,
            format!("pub struct {nt_name}(pub i64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        2 => (
            RefinementDomainKind::DomainNewtype,
            format!("pub struct {nt_name}(pub String);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        3 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("pub struct {nt_name}(f64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        4 => (
            RefinementDomainKind::NonNegativeQuantity,
            format!("pub struct {nt_name}(f32);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        5 => (
            RefinementDomainKind::SignedMonetary,
            format!("pub struct {nt_name}(f64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        6 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(i64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        7 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(Decimal);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        8 => (
            RefinementDomainKind::NonNegativeQuantity,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(Decimal);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        9 => (
            RefinementDomainKind::DomainNewtype,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(u64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        _ => (
            RefinementDomainKind::DomainNewtype,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(String);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
    }
}

fn build_pbt05_compliant_src(
    kind_idx: usize,
    nt_name: &str,
    dom_name: &str,
    field_name: &str,
) -> (RefinementDomainKind, String) {
    match kind_idx {
        0 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("pub struct {nt_name}(Decimal);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        1 => (
            RefinementDomainKind::NonNegativeQuantity,
            format!("pub struct {nt_name}(u64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        2 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!(
                "#[derive(Deserialize)]\n#[serde(try_from = \"Decimal\")]\npub struct {nt_name}(Decimal);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"
            ),
        ),
        3 => (
            RefinementDomainKind::DomainNewtype,
            format!(
                "#[derive(Deserialize)]\n#[serde(try_from = \"String\")]\npub struct {nt_name}(String);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"
            ),
        ),
        4 => (
            RefinementDomainKind::NonNegativeQuantity,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(NonZeroU64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        5 => (
            RefinementDomainKind::DomainNewtype,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(Uuid);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        6 => (
            RefinementDomainKind::NonNegativeMonetary,
            format!("pub struct {nt_name}(pub u64);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
        _ => (
            RefinementDomainKind::SignedMonetary,
            format!("#[derive(Deserialize)]\npub struct {nt_name}(Decimal);\npub struct {dom_name} {{ pub {field_name}: {nt_name} }}\n"),
        ),
    }
}

fn render_ts_record_fields(
    bool_count: usize,
    has_pair: bool,
    has_disc: bool,
    extra_nulls: usize,
) -> String {
    let mut body = String::from("  prop_id: number;\n");
    for idx in 0..bool_count {
        let _ = writeln!(body, "  prop_flag_{idx}: boolean;");
    }
    if has_pair {
        body.push_str("  data?: string;\n  error?: string;\n");
    }
    if has_disc {
        body.push_str("  status: string;\n");
    }
    for idx in 0..extra_nulls {
        let _ = writeln!(body, "  prop_opt_{idx}?: number;");
    }
    body
}

fn build_rust_enum_sum(
    enum_name: &str,
    variants: usize,
    corrupt_branch: Option<(usize, bool)>,
) -> String {
    let mut src = format!("pub enum {enum_name} {{\n");
    for idx in 0..variants {
        let _ = writeln!(src, "    PropVar{idx} {{");
        let _ = writeln!(src, "        prop_id: u64,");
        let _ = writeln!(src, "        prop_b0: bool,");
        let _ = writeln!(src, "        prop_b1: bool,");
        let _ = writeln!(src, "        prop_note: Option<u64>,");
        if let Some((target, inject_bool)) = corrupt_branch
            && target == idx
        {
            if inject_bool {
                let _ = writeln!(src, "        prop_b2: bool,");
            } else {
                let _ = writeln!(src, "        data: Option<u64>,");
                let _ = writeln!(src, "        error: Option<String>,");
            }
        }
        let _ = writeln!(src, "    }},");
    }
    src.push_str("}\n");
    src
}

fn build_ts_union_sum(
    alias_name: &str,
    variants: usize,
    corrupt_branch: Option<(usize, bool)>,
) -> String {
    let mut parts = Vec::with_capacity(variants);
    for idx in 0..variants {
        let mut branch = format!(
            "{{ kind: 'prop_v{idx}'; prop_id: number; prop_b0: boolean; prop_b1: boolean; prop_note?: number;"
        );
        if let Some((target, inject_bool)) = corrupt_branch
            && target == idx
        {
            if inject_bool {
                branch.push_str(" prop_b2: boolean;");
            } else {
                branch.push_str(" data?: number; error?: string;");
            }
        }
        branch.push_str(" }");
        parts.push(branch);
    }
    format!("export type {alias_name} =\n  | {};\n", parts.join("\n  | "))
}

fn format_forwarded_arg(param: &str, style: u8) -> String {
    match style % 4 {
        0 => param.to_string(),
        1 => format!("&{param}"),
        2 => format!("{param}.clone()"),
        _ => format!("({param})"),
    }
}

fn build_rust_wrapper_fn(
    fn_name: &str,
    params: &[String],
    styles: &[u8],
    stmt_count: usize,
    log_count: usize,
) -> String {
    let sig_params: Vec<String> = params.iter().map(|p| format!("{p}: u64")).collect();
    let args: Vec<String> = params
        .iter()
        .enumerate()
        .map(|(i, p)| format_forwarded_arg(p, styles.get(i).copied().unwrap_or(0)))
        .collect();
    let call_expr = format!("prop_inner_exec({})", args.join(", "));
    let mut body = String::new();
    for idx in 0..log_count {
        let _ = writeln!(body, "    tracing::info!(\"step {idx}\");");
    }
    match stmt_count {
        1 => {
            let _ = writeln!(body, "    {call_expr}");
        }
        2 => {
            let _ = writeln!(body, "    let prop_r0 = {call_expr};");
            body.push_str("    prop_r0\n");
        }
        3 => {
            let _ = writeln!(body, "    let prop_r0 = {call_expr};");
            body.push_str("    let prop_r1 = prop_r0;\n    prop_r1\n");
        }
        _ => {
            let _ = writeln!(body, "    let prop_r0 = {call_expr};");
            body.push_str("    let prop_r1 = prop_r0;\n    let prop_r2 = prop_r1;\n    prop_r2\n");
        }
    }
    format!(
        "pub fn {fn_name}({}) -> u64 {{\n{body}}}\n",
        sig_params.join(", ")
    )
}

fn build_rust_non_wrapper_try_fn(fn_name: &str, params: &[String], styles: &[u8]) -> String {
    let sig_params: Vec<String> = params.iter().map(|p| format!("{p}: u64")).collect();
    let args: Vec<String> = params
        .iter()
        .enumerate()
        .map(|(i, p)| format_forwarded_arg(p, styles.get(i).copied().unwrap_or(0)))
        .collect();
    format!(
        "pub fn {fn_name}({}) -> Result<u64, String> {{\n    let prop_r0 = prop_inner_exec({})?;\n    Ok(prop_r0)\n}}\n",
        sig_params.join(", "),
        args.join(", ")
    )
}

fn build_rust_non_wrapper_convert_fn(fn_name: &str, params: &[String], styles: &[u8]) -> String {
    let sig_params: Vec<String> = params.iter().map(|p| format!("{p}: u64")).collect();
    let mut args = Vec::with_capacity(params.len());
    for (idx, param) in params.iter().enumerate() {
        if idx == 0 {
            args.push(format!("prop_convert({param})"));
        } else {
            args.push(format_forwarded_arg(
                param,
                styles.get(idx).copied().unwrap_or(0),
            ));
        }
    }
    format!(
        "pub fn {fn_name}({}) -> u64 {{\n    let prop_r0 = prop_inner_exec({});\n    prop_r0\n}}\n",
        sig_params.join(", "),
        args.join(", ")
    )
}

fn build_rust_state_struct(
    struct_name: &str,
    field_name: &str,
    field_type: &str,
    method_count: usize,
) -> String {
    let mut src = format!("pub struct {struct_name} {{\n    pub {field_name}: {field_type},\n}}\n");
    let _ = writeln!(src, "impl {struct_name} {{");
    src.push_str("    pub fn new(val: u64) -> Self { Self::default() }\n");
    for idx in 0..method_count {
        let _ = writeln!(src, "    pub fn prop_apply_{idx}(&self) -> u64 {{ {idx} }}");
    }
    src.push_str("}\n");
    src
}

struct Pbt08Case {
    source: String,
    expected_float_lines: BTreeSet<u32>,
    forbidden_int_lines: BTreeSet<u32>,
}

fn push_line(lines: &mut Vec<String>, line: String) -> Result<u32, TestCaseError> {
    lines.push(line);
    u32::try_from(lines.len()).map_err(|e| TestCaseError::fail(e.to_string()))
}

fn build_pbt08_case(
    float_ty: &'static str,
    int_ty: &'static str,
    use_neq: bool,
    local_count: usize,
    fn_suffix: &str,
) -> Result<Pbt08Case, TestCaseError> {
    let op = if use_neq { "!=" } else { "==" };
    let mut lines = Vec::new();
    let mut expected_float_lines = BTreeSet::new();
    let mut forbidden_int_lines = BTreeSet::new();

    push_line(
        &mut lines,
        format!(
            "pub fn prop_eval_{fn_suffix}(prop_x: {float_ty}, prop_y: {float_ty}, prop_a: {int_ty}, prop_b: {int_ty}) {{"
        ),
    )?;
    expected_float_lines.insert(push_line(
        &mut lines,
        format!("    let _ = prop_x {op} prop_y;"),
    )?);
    forbidden_int_lines.insert(push_line(
        &mut lines,
        format!("    let _ = prop_a {op} prop_b;"),
    )?);
    for idx in 0..local_count {
        push_line(
            &mut lines,
            format!("    let prop_lf_{idx}: {float_ty} = prop_x;"),
        )?;
        expected_float_lines.insert(push_line(
            &mut lines,
            format!("    let _ = prop_lf_{idx} {op} prop_y;"),
        )?);
        push_line(
            &mut lines,
            format!("    let prop_li_{idx}: {int_ty} = prop_a;"),
        )?;
        forbidden_int_lines.insert(push_line(
            &mut lines,
            format!("    let _ = prop_li_{idx} {op} prop_b;"),
        )?);
    }
    push_line(&mut lines, "}".to_string())?;

    Ok(Pbt08Case {
        source: lines.join("\n"),
        expected_float_lines,
        forbidden_int_lines,
    })
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB4AC_E504))]

    /// PBT-04 (Bug M4): Rust & Go type alias chains of depth 1..=4 over float primitives
    /// MUST ALWAYS be pierced and flagged with `shape-unrefined-seam-primitive`.
    #[test]
    fn pbt_04_alias_chains_never_bypass_seam_refinement(
        is_go in any::<bool>(),
        rust_seam_idx in 0usize..2,
        depth in 1usize..=4,
        use_f32 in any::<bool>(),
        field_idx in 0usize..6,
        alias_suffix in "[A-Z][a-z]{2,5}",
        struct_suffix in "[A-Z][a-z]{2,5}",
    ) {
        let suite = empty_suite()?;
        let manifest = BracesManifest::default();
        let fields = ["price", "fee", "cost", "notional", "prop_price", "fee_cents"];
        let field_name = fields[field_idx];
        let alias_base = format!("PropAlias{alias_suffix}");
        let struct_name = format!("PropOrder{struct_suffix}");

        let (rel_path, lang, source) = if is_go {
            let prim = if use_f32 { "float32" } else { "float64" };
            (
                "contracts/types.go",
                BracesLang::Go,
                build_go_alias_chain(&alias_base, &struct_name, field_name, prim, depth),
            )
        } else {
            let seam = if rust_seam_idx == 0 {
                "src/contracts.rs"
            } else {
                "src/models.rs"
            };
            let prim = if use_f32 { "f32" } else { "f64" };
            (
                seam,
                BracesLang::Rust,
                build_rust_alias_chain(&alias_base, &struct_name, field_name, prim, depth),
            )
        };

        let out = scan_source(rel_path, lang, &source, &manifest, suite);
        prop_assert!(
            out.findings.iter().any(|f| f.rule_id == "shape-unrefined-seam-primitive"),
            "expected shape-unrefined-seam-primitive for {rel_path} (depth {depth}):\n{source}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB4AC_E505))]

    /// PBT-05 (Bug M4+C3): Leaky `pub` primitive newtypes, float-backed monetary/quantity newtypes,
    /// and bare `#[derive(Deserialize)]` over wider representations MUST emit `>= 1` `braces-shape`
    /// error; compliant private/validated/self-validating newtypes MUST emit `0` violations.
    #[test]
    fn pbt_05_newtype_refinement_violation_vs_compliant_partitions(
        violation_kind in 0usize..11,
        compliant_kind in 0usize..8,
        nt_suffix in "[A-Z][a-z]{2,5}",
        dom_suffix in "[A-Z][a-z]{2,5}",
        field_tail in "[a-z]{3,6}",
    ) {
        let suite = empty_suite()?;
        let nt_name = format!("PropNt{nt_suffix}");
        let dom_name = format!("PropDom{dom_suffix}");
        let field_name = format!("prop_f_{field_tail}");

        let (viol_domain, viol_src) =
            build_pbt05_violation_src(violation_kind, &nt_name, &dom_name, &field_name);
        let mut viol_manifest = BracesManifest::default();
        viol_manifest.ratchet.shape.refinement_rules.push(RefinementFieldRule {
            field: field_name.clone(),
            domain: viol_domain,
        });
        let viol_out = scan_source("src/contracts.rs", BracesLang::Rust, &viol_src, &viol_manifest, suite);
        let viol_errors = viol_out
            .findings
            .iter()
            .filter(|f| f.tool == "braces-shape" && f.severity == Severity::Error)
            .count();
        prop_assert!(
            viol_errors >= 1,
            "expected >= 1 braces-shape error for violation kind {violation_kind}:\n{viol_src}"
        );

        let (ok_domain, ok_src) =
            build_pbt05_compliant_src(compliant_kind, &nt_name, &dom_name, &field_name);
        let mut ok_manifest = BracesManifest::default();
        ok_manifest.ratchet.shape.refinement_rules.push(RefinementFieldRule {
            field: field_name,
            domain: ok_domain,
        });
        let ok_out = scan_source("src/contracts.rs", BracesLang::Rust, &ok_src, &ok_manifest, suite);
        let ok_shape: Vec<_> = ok_out
            .findings
            .iter()
            .filter(|f| f.tool == "braces-shape")
            .collect();
        prop_assert!(
            ok_shape.is_empty(),
            "expected 0 braces-shape violations for compliant kind {compliant_kind}, got {ok_shape:?}:\n{ok_src}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB4AC_E506))]

    /// PBT-06 (Bug M4): TS `export interface` vs `export type = { ... }` MUST produce 100%
    /// isomorphic shape rule sets; Rust `enum` variants and TS discriminated `union_type` branches
    /// MUST evaluate cardinality per branch with 0 cross-branch false positives and >= 1 hit on injection.
    #[test]
    fn pbt_06_ts_type_alias_isomorphism_and_sum_type_branch_isolation(
        bool_count in 0usize..=5,
        has_pair in any::<bool>(),
        has_disc in any::<bool>(),
        extra_nulls in 0usize..=2,
        variants in 2usize..=5,
        corrupt_idx_raw in 0usize..5,
        inject_bool in any::<bool>(),
        type_suffix in "[A-Z][a-z]{2,5}",
    ) {
        let suite = empty_suite()?;
        let manifest = BracesManifest::default();
        let ty_name = format!("PropTy{type_suffix}");
        let body = render_ts_record_fields(bool_count, has_pair, has_disc, extra_nulls);
        let iface_src = format!("export interface {ty_name} {{\n{body}}}\n");
        let alias_src = format!("export type {ty_name} = {{\n{body}}};\n");

        let iface_out = scan_source("src/contracts/types.ts", BracesLang::TypeScript, &iface_src, &manifest, suite);
        let alias_out = scan_source("src/contracts/types.ts", BracesLang::TypeScript, &alias_src, &manifest, suite);
        let iface_rules = shape_rule_set(&iface_out.findings);
        let alias_rules = shape_rule_set(&alias_out.findings);
        prop_assert_eq!(&iface_rules, &alias_rules);
        if bool_count >= 3 {
            prop_assert!(iface_rules.contains("shape-boolean-state-explosion"));
        }
        if has_pair {
            prop_assert!(iface_rules.contains("shape-parallel-option-result"));
        }
        if has_disc {
            prop_assert!(iface_rules.contains("shape-stringly-typed-discriminant"));
        }

        let clean_rs = build_rust_enum_sum(&ty_name, variants, None);
        let clean_ts = build_ts_union_sum(&ty_name, variants, None);
        let clean_rs_out = scan_source("src/contracts.rs", BracesLang::Rust, &clean_rs, &manifest, suite);
        let clean_ts_out = scan_source("src/contracts/types.ts", BracesLang::TypeScript, &clean_ts, &manifest, suite);
        prop_assert!(
            cardinality_findings(&clean_rs_out.findings).is_empty(),
            "unexpected Rust enum cross-branch cardinality finding:\n{clean_rs}"
        );
        prop_assert!(
            cardinality_findings(&clean_ts_out.findings).is_empty(),
            "unexpected TS union cross-branch cardinality finding:\n{clean_ts}"
        );

        let target = corrupt_idx_raw % variants;
        let bad_rs = build_rust_enum_sum(&ty_name, variants, Some((target, inject_bool)));
        let bad_ts = build_ts_union_sum(&ty_name, variants, Some((target, inject_bool)));
        let bad_rs_out = scan_source("src/contracts.rs", BracesLang::Rust, &bad_rs, &manifest, suite);
        let bad_ts_out = scan_source("src/contracts/types.ts", BracesLang::TypeScript, &bad_ts, &manifest, suite);
        prop_assert!(
            !cardinality_findings(&bad_rs_out.findings).is_empty(),
            "expected Rust enum cardinality finding in branch {target}:\n{bad_rs}"
        );
        prop_assert!(
            !cardinality_findings(&bad_ts_out.findings).is_empty(),
            "expected TS union cardinality finding in branch {target}:\n{bad_ts}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB4AC_E507))]

    /// PBT-07 (Bug M5): 1..=4 stmt pure passthrough public wrappers MUST be flagged as shallow
    /// (even with logging); adding `?` or parameter transforms MUST clear `is_shallow_wrapper`.
    /// Non-seam pure Value Records MUST have 0 `shape-leaky-mutable-state`; stateful types with
    /// `>= 2` business methods + `pub` interior mutability MUST always be flagged.
    #[test]
    fn pbt_07_shallow_wrapper_precision_and_leaky_mutable_state(
        param_count in 2usize..=5,
        stmt_count in 1usize..=4,
        log_count in 0usize..=2,
        styles in proptest::collection::vec(0u8..4, 5),
        mut_ty_idx in 0usize..5,
        biz_methods in 2usize..=4,
        low_methods in 0usize..=1,
        name_suffix in "[a-z]{3,6}",
        ty_suffix in "[A-Z][a-z]{2,5}",
    ) {
        let suite = empty_suite()?;
        let manifest = BracesManifest::default();
        let fn_name = format!("prop_wrap_{name_suffix}");
        let params: Vec<String> = (0..param_count).map(|i| format!("prop_p{i}")).collect();

        let wrap_src = build_rust_wrapper_fn(&fn_name, &params, &styles, stmt_count, log_count);
        let wrap_out = scan_source("src/engine/service.rs", BracesLang::Rust, &wrap_src, &manifest, suite);
        let wrap_metric = wrap_out
            .entropy
            .as_ref()
            .and_then(|e| e.functions.iter().find(|f| f.qualname == fn_name))
            .ok_or_else(|| TestCaseError::fail("missing entropy metric for wrapper fn"))?;
        prop_assert!(
            wrap_metric.is_shallow_wrapper,
            "expected is_shallow_wrapper == true for:\n{wrap_src}"
        );

        let try_src = build_rust_non_wrapper_try_fn(&fn_name, &params, &styles);
        let try_out = scan_source("src/engine/service.rs", BracesLang::Rust, &try_src, &manifest, suite);
        let try_metric = try_out
            .entropy
            .as_ref()
            .and_then(|e| e.functions.iter().find(|f| f.qualname == fn_name))
            .ok_or_else(|| TestCaseError::fail("missing entropy metric for try fn"))?;
        prop_assert!(
            !try_metric.is_shallow_wrapper,
            "expected is_shallow_wrapper == false with `?`:\n{try_src}"
        );

        let conv_src = build_rust_non_wrapper_convert_fn(&fn_name, &params, &styles);
        let conv_out = scan_source("src/engine/service.rs", BracesLang::Rust, &conv_src, &manifest, suite);
        let conv_metric = conv_out
            .entropy
            .as_ref()
            .and_then(|e| e.functions.iter().find(|f| f.qualname == fn_name))
            .ok_or_else(|| TestCaseError::fail("missing entropy metric for convert fn"))?;
        prop_assert!(
            !conv_metric.is_shallow_wrapper,
            "expected is_shallow_wrapper == false with param transform:\n{conv_src}"
        );

        let mut_types = [
            "Mutex<u64>",
            "RwLock<String>",
            "AtomicU64",
            "Arc<Mutex<u64>>",
            "RefCell<u64>",
        ];
        let mut_ty = mut_types[mut_ty_idx];
        let struct_name = format!("PropState{ty_suffix}");
        let field_name = format!("prop_f_{name_suffix}");

        let val_low_src = build_rust_state_struct(&struct_name, &field_name, mut_ty, low_methods);
        let val_low_out = scan_source("src/engine/state.rs", BracesLang::Rust, &val_low_src, &manifest, suite);
        prop_assert!(
            !val_low_out.findings.iter().any(|f| f.rule_id == "shape-leaky-mutable-state"),
            "unexpected shape-leaky-mutable-state with {low_methods} business methods:\n{val_low_src}"
        );

        let val_imm_src = build_rust_state_struct(&struct_name, &field_name, "u64", biz_methods);
        let val_imm_out = scan_source("src/engine/state.rs", BracesLang::Rust, &val_imm_src, &manifest, suite);
        prop_assert!(
            !val_imm_out.findings.iter().any(|f| f.rule_id == "shape-leaky-mutable-state"),
            "unexpected shape-leaky-mutable-state on immutable Value Record:\n{val_imm_src}"
        );

        let leaky_src = build_rust_state_struct(&struct_name, &field_name, mut_ty, biz_methods);
        let leaky_out = scan_source("src/engine/state.rs", BracesLang::Rust, &leaky_src, &manifest, suite);
        prop_assert!(
            leaky_out.findings.iter().any(|f| f.rule_id == "shape-leaky-mutable-state"),
            "expected shape-leaky-mutable-state for {mut_ty} with {biz_methods} methods:\n{leaky_src}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB4AC_E508))]

    /// PBT-08 (ADR-0006 Tier-A): Explicit Rust float bindings (`f32`/`f64`, `==`/`!=`, params and
    /// typed locals) MUST always trigger `rs-no-float-equality`, while integer comparisons
    /// (`i64`/`usize`) MUST have 0 false positives.
    #[test]
    fn pbt_08_rust_float_equality_type_inference_invariants(
        use_f32 in any::<bool>(),
        use_usize in any::<bool>(),
        use_neq in any::<bool>(),
        local_count in 1usize..=4,
        fn_suffix in "[a-z]{3,6}",
    ) {
        let suite = builtin_suite()?;
        let manifest = BracesManifest::default();
        let float_ty = if use_f32 { "f32" } else { "f64" };
        let int_ty = if use_usize { "usize" } else { "i64" };
        let case = build_pbt08_case(float_ty, int_ty, use_neq, local_count, &fn_suffix)?;

        let out = scan_source("src/engine/calc.rs", BracesLang::Rust, &case.source, &manifest, suite);
        let actual_lines: BTreeSet<u32> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "rs-no-float-equality")
            .map(|f| f.span.start_line)
            .collect();

        prop_assert!(
            actual_lines.is_disjoint(&case.forbidden_int_lines),
            "false positive rs-no-float-equality on integer line(s): actual={:?}, forbidden={:?}\n{}",
            actual_lines,
            case.forbidden_int_lines,
            case.source
        );
        prop_assert_eq!(
            actual_lines,
            case.expected_float_lines,
            "mismatch in rs-no-float-equality lines:\n{}",
            case.source
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0xB4AC_E509))]

    /// M3-fix1 (#138 PoC9b): Inner block shadowed primitive bindings (`let x: i32`/`f64`/`u64`/`bool`)
    /// at arbitrary nesting depth MUST NEVER leak out to pollute an outer `x: String` parameter.
    #[test]
    fn prop_inner_scope_shadowing_never_leaks_to_outer_scope(
        depth in 1usize..=4usize,
        prim_idx in 0usize..4usize,
        var_suffix in "[a-z]{3,6}",
    ) {
        let suite = builtin_suite()?;
        let manifest = BracesManifest::default();
        let (prim_ty, prim_lit) = match prim_idx {
            0 => ("i32", "1"),
            1 => ("u64", "42"),
            2 => ("f64", "1.5"),
            _ => ("bool", "true"),
        };
        let var = format!("prop_{var_suffix}");
        let mut src = format!("pub fn leak_check({var}: String) -> String {{\n");
        for lvl in 0..depth {
            let indent = "    ".repeat(lvl + 1);
            let _ = writeln!(src, "{indent}if false {{");
            let _ = writeln!(src, "{indent}    let {var}: {prim_ty} = {prim_lit};");
            let _ = writeln!(src, "{indent}    let _inner_{lvl} = {var};");
        }
        for lvl in (0..depth).rev() {
            let indent = "    ".repeat(lvl + 1);
            let _ = writeln!(src, "{indent}}}");
        }
        let _ = writeln!(src, "    {var}.clone()");
        src.push_str("}\n");

        // Outer `x.clone()` on `String` MUST NOT trigger `rs-no-clone-on-copy-primitive`.
        let out = scan_source("src/scope_check.rs", BracesLang::Rust, &src, &manifest, suite);
        let clone_fps: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
            .collect();
        prop_assert!(
            clone_fps.is_empty(),
            "inner shadowed `{}` leaked to outer String param `{}`:\n{}\nfindings={:?}",
            prim_ty,
            var,
            src,
            clone_fps
        );

        // Direct ScopedTypeEnv lookup at outer `{var}.clone()` must resolve to `String`, never `prim_ty`.
        let root = AstGrep::new(&src, BracesLang::Rust);
        let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
        let outer_pos = src
            .rfind(&format!("{var}.clone()"))
            .ok_or_else(|| TestCaseError::fail("missing outer clone call"))?;
        let outer_node = root
            .root()
            .dfs()
            .find(|n| n.kind() == "identifier" && n.text() == var && n.range().start == outer_pos)
            .ok_or_else(|| TestCaseError::fail("missing outer identifier node"))?;
        let outer_tys = env.resolve_expr_types(&outer_node, BracesLang::Rust);
        prop_assert!(
            outer_tys.iter().any(|t| t == "String") && !outer_tys.iter().any(|t| t == prim_ty),
            "outer `{}` must resolve to String without `{}` leak, got {:?}\n{}",
            var,
            prim_ty,
            outer_tys,
            src
        );
    }
}
