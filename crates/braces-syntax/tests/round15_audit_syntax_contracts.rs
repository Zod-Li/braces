use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{EntropyLimits, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, TsPathResolver, scan_codebase_shape_with_env,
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
            "braces-r15-syn-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// P0-1 & P0-2 (Syntax): Pure-memory TsPathResolver & exact fallback array order
// ============================================================================

#[test]
fn round15_audit_ts_paths_pure_memory_and_fallback_order() -> TestResult {
    let tmp = TempDir::new("p0-1-2-ts-paths")?;
    tmp.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@lib/*": ["packages/primary/src/*", "packages/fallback/src/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "tsconfig.json",
        "{\n  \"extends\": \"./tsconfig.base.json\"\n}\n",
    )?;

    // Notice neither primary nor fallback files exist on disk — purely in-memory resolution.
    let base_resolver =
        TsPathResolver::from_config_files(&tmp.path, &[tmp.path.join("tsconfig.json")]);
    assert!(
        base_resolver
            .loaded_files()
            .iter()
            .any(|p| p.ends_with("tsconfig.base.json")),
        "TsPathResolver must record extended base config"
    );

    // Case 1: Only second fallback exists in known_ts_files -> resolves to fallback only.
    let fallback_only: BTreeSet<String> =
        ["packages/fallback/src/money.ts".to_owned()].into_iter().collect();
    let r_fallback = base_resolver.clone().with_known_ts_files(fallback_only);
    let hits_fallback = r_fallback.resolve_alias("packages/app/src/main.ts", "@lib/money");
    assert_eq!(
        hits_fallback,
        vec!["packages/fallback/src/money".to_owned()],
        "must resolve to second fallback when first does not exist in known_ts_files"
    );

    // Case 2: Both primary and fallback exist -> must return ONLY primary (first existing), not both.
    let both_files: BTreeSet<String> = [
        "packages/primary/src/money.ts".to_owned(),
        "packages/fallback/src/money.ts".to_owned(),
    ]
    .into_iter()
    .collect();
    let r_both = base_resolver.with_known_ts_files(both_files);
    let hits_both = r_both.resolve_alias("packages/app/src/main.ts", "@lib/money");
    assert_eq!(
        hits_both,
        vec!["packages/primary/src/money".to_owned()],
        "fallback array must short-circuit on the first existing candidate"
    );
    Ok(())
}

// ============================================================================
// P1-3: TS constructor parameter properties & bodyless contract signatures
// ============================================================================

#[test]
fn round15_audit_shape_ts_ctor_props_and_bodyless_signatures() {
    // Part A: TS constructor parameter properties trigger `shape-boolean-state-explosion`.
    let ctor_bad = concat!(
        "export class FeatureFlags {\n",
        "  constructor(\n",
        "    private a: boolean,\n",
        "    readonly b: boolean,\n",
        "    public c: boolean,\n",
        "    protected d: boolean,\n",
        "  ) {}\n",
        "}\n",
    );
    let ctor_ok = concat!(
        "export class SmallConfig {\n",
        "  constructor(private a: boolean, readonly b: boolean, public name: string) {}\n",
        "}\n",
    );
    let shape_policy = ShapePolicy::default();
    let seams = vec!["api".to_owned()];

    let bad_root = AstGrep::new(ctor_bad, BracesLang::TypeScript);
    let bad_env = ScopedTypeEnv::build(BracesLang::TypeScript, &bad_root);
    let bad_unit = ParsedSourceUnit {
        rel_path: "src/config.ts",
        lang: BracesLang::TypeScript,
        source: ctor_bad,
        root: &bad_root,
        type_env: &bad_env,
    };
    let bad_hits = scan_codebase_shape_with_env(&bad_unit, &shape_policy, &seams);
    assert!(
        bad_hits
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "TS ctor parameter properties with 4 booleans must trigger shape-boolean-state-explosion: {bad_hits:#?}"
    );

    let ok_root = AstGrep::new(ctor_ok, BracesLang::TypeScript);
    let ok_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ok_root);
    let ok_unit = ParsedSourceUnit {
        rel_path: "src/config.ts",
        lang: BracesLang::TypeScript,
        source: ctor_ok,
        root: &ok_root,
        type_env: &ok_env,
    };
    let ok_hits = scan_codebase_shape_with_env(&ok_unit, &shape_policy, &seams);
    assert!(
        !ok_hits
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "TS ctor parameter properties with <=2 booleans must not false-positive: {ok_hits:#?}"
    );

    // Part B: Bodyless TS interface tuple parameter triggers `shape-anonymous-tuple-parameter`.
    let ts_iface = concat!(
        "export interface OrderGateway {\n",
        "  submit(triple: [string, number, boolean]): void;\n",
        "}\n",
    );
    let iface_root = AstGrep::new(ts_iface, BracesLang::TypeScript);
    let iface_env = ScopedTypeEnv::build(BracesLang::TypeScript, &iface_root);
    let iface_unit = ParsedSourceUnit {
        rel_path: "src/api/gateway.ts",
        lang: BracesLang::TypeScript,
        source: ts_iface,
        root: &iface_root,
        type_env: &iface_env,
    };
    let iface_hits = scan_codebase_shape_with_env(&iface_unit, &shape_policy, &seams);
    assert!(
        iface_hits
            .iter()
            .any(|f| f.rule_id == "shape-anonymous-tuple-parameter"),
        "bodyless TS interface signature with 3-tuple must trigger shape-anonymous-tuple-parameter: {iface_hits:#?}"
    );
}

#[test]
fn round15_audit_shape_bodyless_boolean_trap_and_shallow_denominator() -> TestResult {
    let limits = EntropyLimits {
        enforce_boolean_traps: true,
        ..EntropyLimits::default()
    };

    let bodyless_cases = [
        (
            "src/api/runner.ts",
            BracesLang::TypeScript,
            "export abstract class Runner {\n  abstract run(flag: boolean): void;\n}\n",
            "run",
        ),
        (
            "src/api/traits.rs",
            BracesLang::Rust,
            "pub trait Runner {\n    fn go(&self, flag: bool);\n}\n",
            "go",
        ),
        (
            "src/api/Runner.java",
            BracesLang::Java,
            "public interface Runner {\n    void invoke(boolean flag);\n}\n",
            "invoke",
        ),
    ];

    for (rel, lang, src, expected_name) in bodyless_cases {
        let root = AstGrep::new(src, lang);
        let report = analyze_file_entropy(rel, lang, src, &root, &limits)
            .ok_or_else(|| format!("expected entropy report for {rel}"))?;
        assert!(
            report
                .functions
                .iter()
                .any(|f| f.qualname.ends_with(expected_name) && f.has_boolean_trap),
            "{rel} bodyless `{expected_name}` must trigger boolean trap: {report:#?}"
        );
        assert!(
            !report.is_shallow_module,
            "{rel} pure bodyless contract signatures must not falsely flag is_shallow_module: {report:#?}"
        );
    }

    // Implementation file with 3 shallow public wrappers + 5 bodyless trait signatures:
    // bodyless signatures MUST NOT dilute the shallow-module denominator.
    let mixed_rs = concat!(
        "pub trait Ports {\n",
        "    fn p1(&self, x: i32) -> i32;\n",
        "    fn p2(&self, x: i32) -> i32;\n",
        "    fn p3(&self, x: i32) -> i32;\n",
        "    fn p4(&self, x: i32) -> i32;\n",
        "    fn p5(&self, x: i32) -> i32;\n",
        "}\n",
        "pub fn wrap_a(x: i32) -> i32 { inner_a(x) }\n",
        "pub fn wrap_b(x: i32) -> i32 { inner_b(x) }\n",
        "pub fn wrap_c(x: i32) -> i32 { inner_c(x) }\n",
    );
    let mixed_root = AstGrep::new(mixed_rs, BracesLang::Rust);
    let mixed_report =
        analyze_file_entropy("src/service.rs", BracesLang::Rust, mixed_rs, &mixed_root, &limits)
            .ok_or("expected entropy report for mixed src/service.rs")?;
    assert!(
        mixed_report.is_shallow_module,
        "bodyless trait signatures must not dilute is_shallow_module denominator: {mixed_report:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-4 (Syntax): Java class fields do NOT leak into sibling enum/interface
// ============================================================================

#[test]
fn round15_audit_type_infer_java_field_does_not_leak_to_sibling_enum_or_interface() -> TestResult {
    // ADR-0006: Tier-A isolates Java local method parameter types between sibling declarations;
    // deep class-field scope tracking (`local_names_ext.rs`) is delegated to Error Prone/javac.
    let java_src = concat!(
        "class Holder {\n",
        "    void inside(Worker svc) { svc.run(); }\n",
        "}\n",
        "enum Mode {\n",
        "    FAST;\n",
        "    void useEnum(Other svc) { svc.run(); }\n",
        "}\n",
        "interface Port {\n",
        "    default void useIface(PortWorker svc) { svc.run(); }\n",
        "}\n",
    );
    let root = AstGrep::new(java_src, BracesLang::Java);
    let env = ScopedTypeEnv::build(BracesLang::Java, &root);

    let resolve_at = |needle: &str| -> Result<Vec<String>, String> {
        let pos = java_src
            .find(needle)
            .ok_or_else(|| format!("missing {needle}"))?
            + needle.find("svc.run").ok_or("missing svc.run")?;
        let node = root
            .root()
            .dfs()
            .find(|n| n.kind() == "identifier" && n.text() == "svc" && n.range().start == pos)
            .ok_or_else(|| format!("missing svc at {pos}"))?;
        Ok(env.resolve_expr_types(&node, BracesLang::Java))
    };

    let inside_tys = resolve_at("void inside(Worker svc) { svc.run(); }")?;
    let enum_tys = resolve_at("void useEnum(Other svc) { svc.run(); }")?;
    let iface_tys = resolve_at("default void useIface(PortWorker svc) { svc.run(); }")?;

    assert!(
        inside_tys.iter().any(|t| t == "Worker"),
        "Holder param `svc` must resolve to Worker: {inside_tys:?}"
    );
    assert!(
        enum_tys.iter().any(|t| t == "Other") && !enum_tys.iter().any(|t| t == "Worker"),
        "enum Mode param `svc` must resolve to Other without Worker leak: {enum_tys:?}"
    );
    assert!(
        iface_tys.iter().any(|t| t == "PortWorker") && !iface_tys.iter().any(|t| t == "Worker"),
        "interface Port param `svc` must resolve to PortWorker without Worker leak: {iface_tys:?}"
    );
    Ok(())
}

// ============================================================================
// P2-1: Production test-double type aliases trigger `escape-prod-test-double`
// ============================================================================

#[test]
fn round15_audit_prod_pollution_type_alias() {
    let strict_policy = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let default_policy = EscapeHatchPolicy::default();

    let bad_cases = [
        (
            "src/transport.rs",
            BracesLang::Rust,
            "pub struct RealTransport;\npub type MockTransport = RealTransport;\n",
        ),
        (
            "src/repo.ts",
            BracesLang::TypeScript,
            "export interface RealRepo { get(): void; }\nexport type FakeRepo = RealRepo;\n",
        ),
    ];

    for (rel, lang, src) in bad_cases {
        let root = AstGrep::new(src, lang);
        let strict_hits = scan_escape_hatches(rel, lang, &root, &strict_policy, None);
        assert!(
            strict_hits
                .iter()
                .any(|f| f.rule_id == "escape-prod-test-double"),
            "{rel} test-double type alias must trigger escape-prod-test-double: {strict_hits:#?}"
        );

        let default_hits = scan_escape_hatches(rel, lang, &root, &default_policy, None);
        assert!(
            !default_hits
                .iter()
                .any(|f| f.rule_id == "escape-prod-test-double"),
            "{rel} must not report escape-prod-test-double when forbid_inline_tests_and_mocks is default None"
        );
    }

    // Negative controls: normal production aliases & test-directory aliases -> 0 false positives.
    let ok_cases = [
        (
            "src/transport.rs",
            BracesLang::Rust,
            "pub struct RealTransport;\npub type HttpTransport = RealTransport;\n",
        ),
        (
            "src/repo.ts",
            BracesLang::TypeScript,
            "export interface RealRepo { get(): void; }\nexport type UserRepo = RealRepo;\n",
        ),
        (
            "tests/transport_test.rs",
            BracesLang::Rust,
            "pub struct RealTransport;\npub type MockTransport = RealTransport;\n",
        ),
    ];
    for (rel, lang, src) in ok_cases {
        let root = AstGrep::new(src, lang);
        let hits = scan_escape_hatches(rel, lang, &root, &strict_policy, None);
        assert!(
            !hits.iter().any(|f| f.rule_id == "escape-prod-test-double"),
            "{rel} control case must not report escape-prod-test-double: {hits:#?}"
        );
    }
}
