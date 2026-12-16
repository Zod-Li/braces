use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, DiagnosticFinding, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, load_rule_suite, peek_file_source_header,
    scan_codebase_shape_with_env, scan_parsed_unit,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn scan_with_builtin_rules(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
) -> Result<Vec<DiagnosticFinding>, Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(tmp.path(), &manifest)?;
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    Ok(scan_parsed_unit(&unit, &manifest, &suite).findings)
}

fn resolve_ident_types(
    source: &str,
    lang: BracesLang,
    needle: &str,
    ident: &str,
) -> Result<Vec<String>, String> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let needle_pos = source
        .find(needle)
        .ok_or_else(|| format!("missing needle `{needle}`"))?;
    let ident_offset = needle
        .find(ident)
        .ok_or_else(|| format!("missing ident `{ident}` in `{needle}`"))?;
    let target_pos = needle_pos + ident_offset;
    let node = root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == ident && n.range().start == target_pos)
        .ok_or_else(|| format!("missing identifier AST node `{ident}` at {target_pos}"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

// ============================================================================
// P1-1 — peek_file_source_header 4096-byte chunk boundary edge cases
// ============================================================================

#[test]
fn round22_p1_1_peek_file_source_header_4096_boundary_comments_and_annotations() -> TestResult {
    let tmp = TempDir::new()?;

    // (a) Byte 4095 is `/` and byte 4096 is `/` splitting a `//` line comment before `package auth`
    let pad_a = 4095 - "/*  */\n".len();
    let src_a = format!("/* {} */\n// split line comment\npackage auth\n", "x".repeat(pad_a));
    assert_eq!(src_a.as_bytes()[4095], b'/');
    assert_eq!(src_a.as_bytes()[4096], b'/');
    write_file(tmp.path(), "a.go", &src_a)?;
    let facts_a = peek_file_source_header(BracesLang::Go, &tmp.path().join("a.go"))
        .ok_or("expected facts for a.go")?;
    assert_eq!(facts_a.package_name.as_deref(), Some("auth"));

    // (b) `package/*c*/auth2` split at byte 4095 (`/`) and byte 4096 (`*`)
    let pad_b = 4095 - "/*  */\npackage".len();
    let src_b = format!("/* {} */\npackage/*c*/auth2\n", "x".repeat(pad_b));
    assert_eq!(src_b.as_bytes()[4095], b'/');
    assert_eq!(src_b.as_bytes()[4096], b'*');
    write_file(tmp.path(), "b.go", &src_b)?;
    let facts_b = peek_file_source_header(BracesLang::Go, &tmp.path().join("b.go"))
        .ok_or("expected facts for b.go")?;
    assert_eq!(facts_b.package_name.as_deref(), Some("auth2"));

    // (c) `package//comment\nauth3` (line comment immediately after `package`)
    let src_c = "package//comment\nauth3\n";
    write_file(tmp.path(), "c.go", src_c)?;
    let facts_c = peek_file_source_header(BracesLang::Go, &tmp.path().join("c.go"))
        .ok_or("expected facts for c.go")?;
    assert_eq!(facts_c.package_name.as_deref(), Some("auth3"));

    // (d) JVM `@Deprecated(...)` annotation crossing the 4096-byte boundary before `package com.acme.core;`
    let ann_prefix = "@Deprecated(since = \"";
    let pad_d = 4096 - ann_prefix.len() + 32;
    let src_d = format!(
        "{ann_prefix}{}\", forRemoval = false)\npackage com.acme.core;\npublic class Core {{}}\n",
        "a".repeat(pad_d)
    );
    assert!(src_d.find("package com.acme.core;").is_some_and(|i| i > 4096));
    write_file(tmp.path(), "Core.java", &src_d)?;
    let facts_d = peek_file_source_header(BracesLang::Java, &tmp.path().join("Core.java"))
        .ok_or("expected facts for Core.java")?;
    assert_eq!(facts_d.package_name.as_deref(), Some("com.acme.core"));
    Ok(())
}

// ============================================================================
// P1-4 — Go `for-range` 1-var and 2-var type inference + `go-no-float-equality`
// ============================================================================

#[test]
fn round22_p1_4_go_for_range_single_var_slice_map_int_inference() -> TestResult {
    let safe_src = r#"
package calc

func SafeRanges(prices []float64, m map[string]float64, j int, n int) bool {
    for i := range prices {
        if i == j {
            return true
        }
    }
    for k := range m {
        if k == "usd" {
            return true
        }
    }
    for idx := range 10 {
        if idx == j {
            return true
        }
    }
    for idx2 := range n {
        if idx2 == j {
            return true
        }
    }
    return false
}
"#;
    assert!(
        resolve_ident_types(safe_src, BracesLang::Go, "i == j", "i")?
            .iter()
            .any(|t| t == "int"),
        "1-var slice range must infer index as `int`"
    );
    let k_tys = resolve_ident_types(safe_src, BracesLang::Go, "k == \"usd\"", "k")?;
    assert!(
        k_tys.iter().any(|t| t == "string") && !k_tys.iter().any(|t| t == "float64"),
        "1-var map range must infer key as `string` (not float64), got: {k_tys:?}"
    );
    assert!(
        resolve_ident_types(safe_src, BracesLang::Go, "idx == j", "idx")?
            .iter()
            .any(|t| t == "int"),
        "Go 1.22+ `for idx := range 10` must infer `int`"
    );
    assert!(
        resolve_ident_types(safe_src, BracesLang::Go, "idx2 == j", "idx2")?
            .iter()
            .any(|t| t == "int"),
        "Go 1.22+ `for idx2 := range n` must infer `int`"
    );

    let safe_findings = scan_with_builtin_rules("pkg/calc.go", BracesLang::Go, safe_src)?;
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.rule_id == "go-no-float-equality"),
        "1-var slice/map/int ranges must NOT trigger go-no-float-equality, got: {safe_findings:?}"
    );
    Ok(())
}

#[test]
fn round22_p1_4_go_for_range_channel_and_two_var_map_float_equality() -> TestResult {
    let chan_src = r"
package calc

func ChanRange(ch chan float64) bool {
    for msg := range ch {
        if msg == 0.0 {
            return true
        }
    }
    return false
}
";
    assert!(
        resolve_ident_types(chan_src, BracesLang::Go, "msg == 0.0", "msg")?
            .iter()
            .any(|t| t == "float64"),
        "1-var channel range must infer element type `float64`"
    );
    let chan_findings = scan_with_builtin_rules("pkg/chan.go", BracesLang::Go, chan_src)?;
    assert!(
        chan_findings
            .iter()
            .any(|f| f.rule_id == "go-no-float-equality"),
        "1-var chan float64 equality must trigger go-no-float-equality, got: {chan_findings:?}"
    );

    let map2_src = r"
package calc

func MapValRange(m map[string]float64) bool {
    for _, v := range m {
        if v == 0.0 {
            return true
        }
    }
    return false
}
";
    assert!(
        resolve_ident_types(map2_src, BracesLang::Go, "v == 0.0", "v")?
            .iter()
            .any(|t| t == "float64"),
        "2-var map range value must infer `float64`"
    );
    let map2_findings = scan_with_builtin_rules("pkg/map2.go", BracesLang::Go, map2_src)?;
    assert!(
        map2_findings
            .iter()
            .any(|f| f.rule_id == "go-no-float-equality"),
        "2-var map value float64 equality must trigger go-no-float-equality, got: {map2_findings:?}"
    );
    Ok(())
}

// ============================================================================
// P1-5 — TypeScript `for...in` (with `of` inside comment) vs `for...of`
// ============================================================================

#[test]
fn round22_p1_5_ts_for_in_comment_with_of_vs_for_of() -> TestResult {
    let for_in_src = r"
export function parseIndices(arr: number[]): number[] {
    const out: number[] = [];
    for (const k /* key of array */ in arr) {
        out.push(parseInt(k));
    }
    return out;
}
";
    let k_tys = resolve_ident_types(for_in_src, BracesLang::TypeScript, "parseInt(k)", "k")?;
    assert!(
        k_tys.iter().any(|t| t == "string") && !k_tys.iter().any(|t| t == "number"),
        "`for (const k /* key of array */ in arr)` must bind `k: string`, got: {k_tys:?}"
    );
    let in_findings = scan_with_builtin_rules("src/in.ts", BracesLang::TypeScript, for_in_src)?;
    assert!(
        !in_findings
            .iter()
            .any(|f| f.rule_id == "ts-no-parseint-number"),
        "`for...in` with `of` in comment must NOT trigger ts-no-parseint-number, got: {in_findings:?}"
    );

    let for_of_src = r"
export function parseNums(nums: number[]): number[] {
    const out: number[] = [];
    for (const x of nums) {
        out.push(parseInt(x));
    }
    return out;
}
";
    let x_tys = resolve_ident_types(for_of_src, BracesLang::TypeScript, "parseInt(x)", "x")?;
    assert!(
        x_tys.iter().any(|t| t == "number"),
        "`for (const x of nums)` must bind `x: number`, got: {x_tys:?}"
    );
    let of_findings = scan_with_builtin_rules("src/of.ts", BracesLang::TypeScript, for_of_src)?;
    assert!(
        of_findings
            .iter()
            .any(|f| f.rule_id == "ts-no-parseint-number"),
        "`for...of` over `number[]` calling `parseInt(x)` MUST trigger ts-no-parseint-number, got: {of_findings:?}"
    );
    Ok(())
}

// ============================================================================
// P2-1 — `shape-leaky-unvalidated-newtype` under NonNegativeMonetary vs DomainNewtype
// ============================================================================

#[test]
fn round22_p2_1_shape_leaky_unvalidated_newtype_non_negative_monetary_vs_domain() {
    let seam_segments = vec!["api".to_string()];
    let policy = ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "price".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "order_id".to_string(),
                domain: RefinementDomainKind::DomainNewtype,
            },
        ],
        ..ShapePolicy::default()
    };

    // GoodPrice(pub u64) for NonNegativeMonetary -> 0 findings
    let good_src = r"
pub struct GoodPrice(pub u64);
pub struct Quote {
    pub price: GoodPrice,
}
";
    let good_root = AstGrep::new(good_src, BracesLang::Rust);
    let good_env = ScopedTypeEnv::build(BracesLang::Rust, &good_root);
    let good_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.rs",
            lang: BracesLang::Rust,
            source: good_src,
            root: &good_root,
            type_env: &good_env,
        },
        &policy,
        &seam_segments,
    );
    assert!(
        good_findings.is_empty(),
        "pub struct GoodPrice(pub u64) for NonNegativeMonetary must produce 0 findings, got: {good_findings:?}"
    );

    // BadPrice(pub i64) for NonNegativeMonetary -> shape-leaky-unvalidated-newtype
    let bad_price_src = r"
pub struct BadPrice(pub i64);
pub struct BadQuote {
    pub price: BadPrice,
}
";
    let bad_price_root = AstGrep::new(bad_price_src, BracesLang::Rust);
    let bad_price_env = ScopedTypeEnv::build(BracesLang::Rust, &bad_price_root);
    let bad_price_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.rs",
            lang: BracesLang::Rust,
            source: bad_price_src,
            root: &bad_price_root,
            type_env: &bad_price_env,
        },
        &policy,
        &seam_segments,
    );
    assert!(
        bad_price_findings
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
        "pub struct BadPrice(pub i64) for NonNegativeMonetary must trigger shape-leaky-unvalidated-newtype, got: {bad_price_findings:?}"
    );

    // BadOrderId(pub u64) for DomainNewtype -> shape-leaky-unvalidated-newtype
    let bad_id_src = r"
pub struct BadOrderId(pub u64);
pub struct Order {
    pub order_id: BadOrderId,
}
";
    let bad_id_root = AstGrep::new(bad_id_src, BracesLang::Rust);
    let bad_id_env = ScopedTypeEnv::build(BracesLang::Rust, &bad_id_root);
    let bad_id_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.rs",
            lang: BracesLang::Rust,
            source: bad_id_src,
            root: &bad_id_root,
            type_env: &bad_id_env,
        },
        &policy,
        &seam_segments,
    );
    assert!(
        bad_id_findings
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
        "pub struct BadOrderId(pub u64) for DomainNewtype must trigger shape-leaky-unvalidated-newtype, got: {bad_id_findings:?}"
    );
}
