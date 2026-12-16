use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EscapeHatchPolicy, FindingCategory, SeamShapeGuards, ShapePolicy,
};
use braces_syntax::escape_hatches::{count_test_assertions, scan_escape_hatches};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
    alpha_normalized_subtree_blake3, load_rule_suite, normalized_subtree_blake3,
    scan_codebase_shape_with_env, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-syntax-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }


}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_last_expr_types(
    lang: BracesLang,
    src: &str,
    needle: &str,
    index: Option<&WorkspaceTypeIndex>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let root = AstGrep::new(src, lang);
    let env = ScopedTypeEnv::build_with_index(lang, &root, index);
    let node = root
        .root()
        .dfs()
        .filter(|n| n.text() == needle)
        .last()
        .ok_or_else(|| format!("expression `{needle}` not found in test fixture"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

#[test]
fn alpha_normalized_blake3_is_invariant_to_local_renames_and_sensitive_to_semantics() -> TestResult {
    let rs_a = r"pub fn calc(price: i64, qty: i64) -> i64 {
    let subtotal = compute_base(price) + qty;
    subtotal * 2
}
";
    let rs_renamed = r"pub fn calc(unit_px: i64, lot_count: i64) -> i64 {
    // comment differences must also be ignored
    let gross = compute_base(unit_px) + lot_count;
    gross * 2
}
";
    let rs_diff_op = r"pub fn calc(price: i64, qty: i64) -> i64 {
    let subtotal = compute_base(price) - qty;
    subtotal * 2
}
";
    let rs_diff_callee = r"pub fn calc(price: i64, qty: i64) -> i64 {
    let subtotal = compute_alt(price) + qty;
    subtotal * 2
}
";
    let rs_diff_lit = r"pub fn calc(price: i64, qty: i64) -> i64 {
    let subtotal = compute_base(price) + qty;
    subtotal * 3
}
";

    let body_hash = |src: &str| -> Result<(String, String), Box<dyn std::error::Error>> {
        let root = AstGrep::new(src, BracesLang::Rust);
        let block = root
            .root()
            .dfs()
            .find(|n| n.kind() == "block")
            .ok_or("missing Rust block")?;
        Ok((
            alpha_normalized_subtree_blake3(&block),
            normalized_subtree_blake3(&block),
        ))
    };

    let (alpha_a, norm_a) = body_hash(rs_a)?;
    let (alpha_renamed, norm_renamed) = body_hash(rs_renamed)?;
    let (alpha_op, _) = body_hash(rs_diff_op)?;
    let (alpha_callee, _) = body_hash(rs_diff_callee)?;
    let (alpha_lit, _) = body_hash(rs_diff_lit)?;

    assert_eq!(alpha_a, norm_a, "normalized_subtree_blake3 must delegate to alpha");
    assert_eq!(alpha_a, alpha_renamed, "renaming locals must preserve fingerprint");
    assert_eq!(norm_a, norm_renamed);
    assert_ne!(alpha_a, alpha_op, "changing operator must change fingerprint");
    assert_ne!(alpha_a, alpha_callee, "changing callee name must change fingerprint");
    assert_ne!(alpha_a, alpha_lit, "changing literal must change fingerprint");

    // Member field names must also remain distinct.
    let field_a = "pub fn f(o: Order) -> i64 { let x = o.bid; x }\n";
    let field_b = "pub fn f(o: Order) -> i64 { let y = o.ask; y }\n";
    let (bid_hash, _) = body_hash(field_a)?;
    let (ask_hash, _) = body_hash(field_b)?;
    assert_ne!(bid_hash, ask_hash, "changing member field name must change fingerprint");

    Ok(())
}

#[test]
fn workspace_type_index_infers_cross_file_returns_chains_aliases_loops_and_if_let() -> TestResult {
    let file_models = r"pub type Price = f64;

pub struct Customer {
    pub email: String,
}

impl Customer {
    pub fn email(&self) -> String {
        self.email.clone()
    }
}

pub struct Order {
    pub customer: Customer,
}

impl Order {
    pub fn customer(&self) -> Customer {
        self.customer
    }
}

pub fn fetch_price() -> Price {
    1.25
}
";
    let file_consumer = r"pub fn inspect(order: Order, items: Vec<Price>, maybe_px: Option<Price>) {
    let px = fetch_price();
    let addr = order.customer().email();
    for item in items {
        let _cur = item;
    }
    if let Some(unwrapped) = maybe_px {
        let _u = unwrapped;
    }
    let _ = (px, addr);
}
";

    let root_models = AstGrep::new(file_models, BracesLang::Rust);
    let mut index = WorkspaceTypeIndex::default();
    index.extend_from_ast_with_module(Some("models"), BracesLang::Rust, &root_models);
    assert_eq!(
        index.type_aliases.get("Price").map(String::as_str),
        Some("f64")
    );

    // Cross-file function return + type alias expansion (`Price` -> `f64`).
    let px_types = find_last_expr_types(BracesLang::Rust, file_consumer, "px", Some(&index))?;
    assert!(
        px_types.iter().any(|t| t == "f64" || t == "Price"),
        "expected cross-file `px` to infer `f64` (via Price alias), got: {px_types:?}"
    );
    assert!(
        px_types.iter().any(|t| t == "f64"),
        "expected type alias `Price` to expand to `f64`, got: {px_types:?}"
    );

    // Chained cross-file method call: `order.customer().email()` -> `String`.
    let addr_types = find_last_expr_types(BracesLang::Rust, file_consumer, "addr", Some(&index))?;
    assert!(
        addr_types.iter().any(|t| t == "String"),
        "expected chained call `order.customer().email()` -> `String`, got: {addr_types:?}"
    );

    // Container element unwrapping (`for item in items`).
    let item_types = find_last_expr_types(BracesLang::Rust, file_consumer, "item", Some(&index))?;
    assert!(
        item_types.iter().any(|t| t == "f64" || t == "Price"),
        "expected `for item in items` element type, got: {item_types:?}"
    );

    // Rust `if let Some(unwrapped) = maybe_px` unwrapping.
    let unwrapped_types =
        find_last_expr_types(BracesLang::Rust, file_consumer, "unwrapped", Some(&index))?;
    assert!(
        unwrapped_types.iter().any(|t| t == "f64" || t == "Price"),
        "expected `if let Some(unwrapped)` to unwrap Option<Price>, got: {unwrapped_types:?}"
    );

    // Index sensitivity: changing exported type alias updates index state.
    let changed_models = file_models.replace("pub type Price = f64;", "pub type Price = i64;");
    let root_changed = AstGrep::new(&changed_models, BracesLang::Rust);
    let mut index_changed = WorkspaceTypeIndex::default();
    index_changed.extend_from_ast_with_module(Some("models"), BracesLang::Rust, &root_changed);
    assert_ne!(index.type_aliases, index_changed.type_aliases);

    Ok(())
}

#[test]
fn shape_policy_enforces_sparse_tag_discriminant_monetary_seam_and_positional_clump() {
    let rs_seam = r"pub struct SparseOrder {
    pub status: OrderStatus,
    pub filled_at: Option<i64>,
    pub cancelled_reason: Option<String>,
}

pub struct StringlyOrder {
    pub status: String,
    pub id: i64,
}

pub struct MoneySeam {
    pub notional: f64,
    pub balance: f64,
    pub fee: f64,
}

pub fn submit_clump(a: i64, b: i64, c: i64, d: i64) -> i64 {
    a + b + c + d
}

pub fn submit_ok(a: i64, b: i64, c: i64) -> i64 {
    a + b + c
}
";
    let root = AstGrep::new(rs_seam, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let policy = ShapePolicy::default();
    let seams = vec!["contracts".to_owned(), "api".to_owned()];

    let seam_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/contracts/orders.rs",
            lang: BracesLang::Rust,
            source: rs_seam,
            root: &root,
            type_env: &env,
        },
        &policy,
        &seams,
    );
    assert!(
        seam_findings
            .iter()
            .all(|f| f.category == FindingCategory::ShapeViolation)
    );
    for expected in [
        "shape-sparse-tag-payload",
        "shape-stringly-typed-discriminant",
        "shape-unrefined-seam-primitive",
        "shape-positional-primitive-clump",
    ] {
        assert!(
            seam_findings.iter().any(|f| f.rule_id == expected),
            "expected `{expected}` on seam file, got: {seam_findings:#?}"
        );
    }

    // `submit_ok` has only 3 primitive params (< default 4) so clump must fire only once (for submit_clump).
    let clump_count = seam_findings
        .iter()
        .filter(|f| f.rule_id == "shape-positional-primitive-clump")
        .count();
    assert_eq!(clump_count, 1, "expected only submit_clump to trigger, got: {seam_findings:#?}");

    // Non-seam path must NOT fire seam-only rules (discriminant, monetary seam, positional clump).
    let internal_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/internal/orders.rs",
            lang: BracesLang::Rust,
            source: rs_seam,
            root: &root,
            type_env: &env,
        },
        &policy,
        &seams,
    );
    for seam_only in [
        "shape-stringly-typed-discriminant",
        "shape-unrefined-seam-primitive",
        "shape-positional-primitive-clump",
    ] {
        assert!(
            !internal_findings.iter().any(|f| f.rule_id == seam_only),
            "seam-only rule `{seam_only}` must not fire on internal path: {internal_findings:#?}"
        );
    }
}

#[test]
fn shape_policy_respects_disabled_seam_guards_and_clean_refined_types() {
    let rs_seam = r"pub struct SparseOrder {
    pub status: OrderStatus,
    pub filled_at: Option<i64>,
    pub cancelled_reason: Option<String>,
}
pub struct StringlyOrder {
    pub status: String,
    pub id: i64,
}
pub struct MoneySeam {
    pub notional: f64,
    pub balance: f64,
}
";
    let root = AstGrep::new(rs_seam, BracesLang::Rust);
    let seams = vec!["contracts".to_owned(), "api".to_owned()];

    // Disabling SeamShapeGuards suppresses the guarded rules.
    let disabled_policy = ShapePolicy {
        seam_guards: SeamShapeGuards {
            enforce_sparse_tag_payload: false,
            enforce_stringly_typed_discriminants: false,
            enforce_monetary_seam_refinement: false,
        },
        refined_seam_fields: Vec::new(),
        ..ShapePolicy::default()
    };
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let disabled_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/contracts/orders.rs",
            lang: BracesLang::Rust,
            source: rs_seam,
            root: &root,
            type_env: &env,
        },
        &disabled_policy,
        &seams,
    );
    for suppressed in [
        "shape-sparse-tag-payload",
        "shape-stringly-typed-discriminant",
        "shape-unrefined-seam-primitive",
    ] {
        assert!(
            !disabled_findings.iter().any(|f| f.rule_id == suppressed),
            "disabled guard `{suppressed}` still fired: {disabled_findings:#?}"
        );
    }

    // Clean refined types on a seam must produce zero findings.
    let clean_rs = r"pub struct CleanOrder {
    pub status: OrderStatus,
    pub price: Decimal,
    pub note: Option<String>,
}
pub fn submit_clean(req: CleanOrder) -> i64 { 0 }
";
    let clean_root = AstGrep::new(clean_rs, BracesLang::Rust);
    let clean_env = ScopedTypeEnv::build(BracesLang::Rust, &clean_root);
    let clean_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/contracts/clean.rs",
            lang: BracesLang::Rust,
            source: clean_rs,
            root: &clean_root,
            type_env: &clean_env,
        },
        &ShapePolicy::default(),
        &seams,
    );
    assert!(
        clean_findings.is_empty(),
        "clean seam types must produce 0 shape violations, got: {clean_findings:#?}"
    );
}

#[test]
fn escape_hatches_detect_type_ignore_signature_sniffing_and_ast_tautological_assertions() {
    let policy = EscapeHatchPolicy::default();

    // 1. Python `# type: ignore` -> TypeIgnore, and `inspect.signature(...)` -> SignatureSniffing.
    let py_src = r"import inspect

def adapt(fn):
    x: int = 'oops'  # type: ignore
    sig = inspect.signature(fn)
    return sig
";
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_findings = scan_escape_hatches("src/adapter.py", BracesLang::Python, &py_root, &policy, None);
    assert!(
        py_findings.iter().any(|f| {
            f.category == FindingCategory::EscapeHatch && f.rule_id.contains("type-ignore")
        }),
        "expected type-ignore EscapeHatch for `# type: ignore`, got: {py_findings:#?}"
    );
    assert!(
        py_findings.iter().any(|f| {
            f.rule_id == "escape-py-signature-sniffing"
                && f.category == FindingCategory::EscapeHatch
        }),
        "expected escape-py-signature-sniffing for inspect.signature, got: {py_findings:#?}"
    );

    // 2. TypeScript `// @ts-ignore` -> TypeIgnore.
    let ts_src = "export function f(x: unknown): number {\n  // @ts-ignore\n  return x;\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_findings = scan_escape_hatches("src/a.ts", BracesLang::TypeScript, &ts_root, &policy, None);
    assert!(
        ts_findings.iter().any(|f| {
            f.category == FindingCategory::EscapeHatch
                && f.rule_id == "escape-suppression-ts"
                && f.message.contains("@ts-ignore")
        }),
        "expected @ts-ignore EscapeHatch, got: {ts_findings:#?}"
    );

    // 3. AST-normalized tautological assertions across Rust, Python, Java.
    let rs_taut = r"#[test]
fn fake() {
    let a = 1;
    let b = 2;
    assert_eq!(a + b, a + b);
}
";
    let rs_real = r"#[test]
fn real() {
    let actual = compute();
    let expected = 42;
    assert_eq!(actual, expected);
}
";
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &AstGrep::new(rs_taut, BracesLang::Rust)),
        0,
        "Rust tautological `assert_eq!(a + b, a + b)` must count as 0"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &AstGrep::new(rs_real, BracesLang::Rust)),
        1,
        "Rust real assertion must count as 1"
    );

    let py_taut = "def test_fake(x):\n    assert x + 1 == x + 1\n";
    let py_real = "def test_real():\n    actual = compute()\n    expected = 42\n    assert actual == expected\n";
    assert_eq!(
        count_test_assertions(BracesLang::Python, &AstGrep::new(py_taut, BracesLang::Python)),
        0,
        "Python tautological `assert x + 1 == x + 1` must count as 0"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Python, &AstGrep::new(py_real, BracesLang::Python)),
        1,
        "Python real assertion comparing two distinct locals must count as 1"
    );

    let java_taut = "class T { void t(Order a) { assertEquals(a.id(), a.id()); } }\n";
    let java_real = "class T { void t(int actual, int expected) { assertEquals(expected, actual); } }\n";
    assert_eq!(
        count_test_assertions(BracesLang::Java, &AstGrep::new(java_taut, BracesLang::Java)),
        0,
        "Java tautological `assertEquals(a.id(), a.id())` must count as 0"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Java, &AstGrep::new(java_real, BracesLang::Java)),
        1,
        "Java real assertion comparing two distinct locals must count as 1"
    );
}

#[test]
fn builtin_semantic_rules_distinguish_matching_and_safe_types() -> TestResult {
    let tmp = TempDir::new("semantic-rules")?;
    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    // Rust: `rs-no-float-equality` & `rs-no-clone-on-copy-primitive`.
    let rs_src = r"pub fn check(a: f64, b: f64, n: i64, m: i64, s: String) -> (bool, bool, i64, String) {
    let bad_eq = a == b;
    let ok_eq = n == m;
    let bad_clone = n.clone();
    let ok_clone = s.clone();
    (bad_eq, ok_eq, bad_clone, ok_clone)
}
";
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_env = ScopedTypeEnv::build(BracesLang::Rust, &rs_root);
    let rs_unit = ParsedSourceUnit {
        rel_path: "src/lib.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &rs_root,
        type_env: &rs_env,
    };
    let rs_out = scan_parsed_unit(&rs_unit, &manifest, &suite);
    let rs_float_eq: Vec<_> = rs_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-no-float-equality")
        .collect();
    assert_eq!(rs_float_eq.len(), 1, "expected 1 rs-no-float-equality (only f64), got: {rs_float_eq:#?}");
    assert_eq!(rs_float_eq[0].span.start_line, 2);

    let rs_clone: Vec<_> = rs_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
        .collect();
    assert_eq!(rs_clone.len(), 1, "expected 1 rs-no-clone-on-copy-primitive (only i64), got: {rs_clone:#?}");
    assert_eq!(rs_clone[0].span.start_line, 4);

    // TypeScript: `ts-no-parseint-number` fires on `number` but not `string`.
    let ts_src = r"export function parseBoth(n: number, s: string): number {
  const bad = parseInt(n);
  const ok = parseInt(s);
  return bad + ok;
}
";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
    let ts_unit = ParsedSourceUnit {
        rel_path: "src/parse.ts",
        lang: BracesLang::TypeScript,
        source: ts_src,
        root: &ts_root,
        type_env: &ts_env,
    };
    let ts_out = scan_parsed_unit(&ts_unit, &manifest, &suite);
    let ts_parseint: Vec<_> = ts_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "ts-no-parseint-number")
        .collect();
    assert_eq!(ts_parseint.len(), 1, "expected 1 ts-no-parseint-number, got: {ts_parseint:#?}");
    assert_eq!(ts_parseint[0].span.start_line, 2);

    Ok(())
}
