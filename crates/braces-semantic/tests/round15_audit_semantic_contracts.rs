use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, DiagnosticFinding, FileSemanticFacts,
};
use braces_semantic::tsconfig_paths::TsPathResolver;
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r15-sem-{prefix}-{}-{seq}",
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

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, reg)
}

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

fn has_dead_symbol(findings: &[DiagnosticFinding], symbol: &str) -> bool {
    let quoted = format!("`{symbol}`");
    findings.iter().any(|f| {
        (f.rule_id == "dead-unwired-public-symbol" || f.rule_id == "dead-private-symbol")
            && f.message.contains(&quoted)
    })
}

// ============================================================================
// P0-1: `braces_semantic::tsconfig_paths::TsPathResolver` re-export & digest
// ============================================================================

#[test]
fn round15_audit_ts_paths_pure_memory_and_digest() -> TestResult {
    let tmp = TempDir::new("p0-1-digest")?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@svc/*": ["packages/override/src/*", "packages/safe/src/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "packages/safe/package.json",
        "{\"name\":\"safe\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/override/package.json",
        "{\"name\":\"override\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/safe/src/auth.ts",
        "export function login(): boolean { return true; }\n",
    )?;

    // Verify re-exported TsPathResolver supports `.with_known_ts_files(...)` in pure memory.
    let known: BTreeSet<String> = ["packages/safe/src/auth.ts".to_owned()].into_iter().collect();
    let resolver =
        TsPathResolver::from_config_files(&tmp.path, &[tmp.path.join("tsconfig.json")])
            .with_known_ts_files(known);
    assert_eq!(
        resolver.resolve_alias("packages/app/src/main.ts", "@svc/auth"),
        vec!["packages/safe/src/auth".to_owned()]
    );

    let cfg = DagConfig::default();
    let digest_before = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();

    // Add a `.ts` file matching the first fallback entry WITHOUT changing any manifest/tsconfig.
    tmp.write(
        "packages/override/src/auth.ts",
        "export function login(): boolean { return false; }\n",
    )?;
    let digest_after = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();

    assert_ne!(
        digest_before, digest_after,
        "adding a .ts file affecting tsconfig fallback resolution must change manifest_digest_blake3"
    );
    Ok(())
}

// ============================================================================
// P0-4: TS `export class` DTO, string enum wire values, discriminated union
//       guard, and `PreservedRefinements` (`Positive` vs `NonNegative` vs bare)
// ============================================================================

#[test]
fn round15_audit_polyglot_contracts_ts_class_dto() {
    let dag = DagConfig::default();

    // TS `export class` DTO with normal public field + constructor parameter property.
    let rs_order = "pub struct Order {\n    pub sku: String,\n    pub qty: f64,\n}\n";
    let ts_order_ok = concat!(
        "export class OrderDto {\n",
        "    public sku: string;\n",
        "    constructor(public qty: number) {\n",
        "        this.sku = \"\";\n",
        "    }\n",
        "}\n",
    );
    let ts_order_bad = concat!(
        "export class OrderDtoBad {\n",
        "    public sku: string;\n",
        "    constructor(public qty: string) {\n",
        "        this.sku = \"\";\n",
        "    }\n",
        "}\n",
    );
    let f_rs_order = extract_facts("src/order.rs", BracesLang::Rust, rs_order, &dag, None);
    let f_ts_ok = extract_facts("src/order_ok.ts", BracesLang::TypeScript, ts_order_ok, &dag, None);
    let f_ts_bad =
        extract_facts("src/order_bad.ts", BracesLang::TypeScript, ts_order_bad, &dag, None);

    let dto_cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderDtoAligned".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/order.rs", "Order"),
                    src_spec(ContractLang::TypeScript, "src/order_ok.ts", "OrderDto"),
                ],
            },
            ContractBindingSpec {
                name: "OrderDtoMismatch".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/order.rs", "Order"),
                    src_spec(ContractLang::TypeScript, "src/order_bad.ts", "OrderDtoBad"),
                ],
            },
        ],
    };
    let dto_hits = verify_contract_bindings(&[f_rs_order, f_ts_ok, f_ts_bad], &dto_cfg);
    assert!(
        !dto_hits
            .findings
            .iter()
            .any(|f| f.file_path == "src/order_ok.ts"),
        "aligned TS export class DTO must pass cleanly: {dto_hits:#?}"
    );
    assert!(
        dto_hits
            .findings
            .iter()
            .any(|f| f.file_path == "src/order_bad.ts" && f.rule_id == "contract-type-mismatch"),
        "mismatched TS class ctor param property must trigger contract-type-mismatch: {dto_hits:#?}"
    );
}

#[test]
fn round15_audit_polyglot_contracts_ts_enum_wire_and_union_guard() {
    let dag = DagConfig::default();

    // TS string enum uses actual wire string values; discriminated union NOT misparsed as enum.
    let rs_enums = concat!(
        "pub enum Status { InProgress, Done }\n",
        "pub enum Event { Created, Cancelled }\n",
    );
    let ts_enums = concat!(
        "export enum Status { InProgress = \"in_flight\", Done = \"Done\" }\n",
        "export type Event = { kind: \"Created\" } | { kind: \"Cancelled\" };\n",
    );
    let rust_enum_facts = extract_facts("src/enums.rs", BracesLang::Rust, rs_enums, &dag, None);
    let ts_enum_facts = extract_facts("src/enums.ts", BracesLang::TypeScript, ts_enums, &dag, None);
    let enum_cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "StatusWire".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/enums.rs", "Status"),
                    src_spec(ContractLang::TypeScript, "src/enums.ts", "Status"),
                ],
            },
            ContractBindingSpec {
                name: "EventUnionGuard".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/enums.rs", "Event"),
                    src_spec(ContractLang::TypeScript, "src/enums.ts", "Event"),
                ],
            },
        ],
    };
    let enum_hits = verify_contract_bindings(&[rust_enum_facts, ts_enum_facts], &enum_cfg);
    assert!(
        enum_hits.findings.iter().any(|f| {
            f.rule_id == "contract-enum-bijection-drift"
                && f.message.to_ascii_lowercase().contains("in_flight")
        }),
        "TS string enum wire value `in_flight` vs Rust `InProgress` must emit contract-enum-bijection-drift: {enum_hits:#?}"
    );
    assert!(
        enum_hits.findings.iter().any(|f| f.message.contains("Event")),
        "TS discriminated union object type must NOT silently pass as plain string enum: {enum_hits:#?}"
    );
}

#[test]
fn round15_audit_polyglot_contracts_preserved_refinements_positive_vs_nonnegative() {
    let dag = DagConfig::default();
    let rs_src = "use std::num::NonZeroU64;\npub struct Quota {\n    pub limit: NonZeroU64,\n}\n";
    let py_pos = "from pydantic import BaseModel, PositiveInt\nclass QuotaPos(BaseModel):\n    limit: PositiveInt\n";
    let py_nonneg = "from pydantic import BaseModel, NonNegativeInt\nclass QuotaNonNeg(BaseModel):\n    limit: NonNegativeInt\n";
    let py_bare = "from pydantic import BaseModel\nclass QuotaBare(BaseModel):\n    limit: int\n";

    let facts = [
        extract_facts("src/quota.rs", BracesLang::Rust, rs_src, &dag, None),
        extract_facts("src/quota_pos.py", BracesLang::Python, py_pos, &dag, None),
        extract_facts("src/quota_nonneg.py", BracesLang::Python, py_nonneg, &dag, None),
        extract_facts("src/quota_bare.py", BracesLang::Python, py_bare, &dag, None),
    ];

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "QuotaPositive".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/quota.rs", "Quota"),
                    src_spec(ContractLang::Python, "src/quota_pos.py", "QuotaPos"),
                ],
            },
            ContractBindingSpec {
                name: "QuotaWeakened".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/quota.rs", "Quota"),
                    src_spec(ContractLang::Python, "src/quota_nonneg.py", "QuotaNonNeg"),
                ],
            },
            ContractBindingSpec {
                name: "QuotaErased".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/quota.rs", "Quota"),
                    src_spec(ContractLang::Python, "src/quota_bare.py", "QuotaBare"),
                ],
            },
        ],
    };

    let hits = verify_contract_bindings(&facts, &cfg);
    assert!(
        !hits
            .findings
            .iter()
            .any(|f| f.file_path == "src/quota_pos.py"),
        "Rust NonZeroU64 <-> Python PositiveInt must have 0 findings: {hits:#?}"
    );
    assert!(
        hits.findings.iter().any(|f| {
            f.file_path == "src/quota_nonneg.py" && f.rule_id == "contract-refinement-weakened"
        }),
        "Positive -> NonNegativeInt must trigger contract-refinement-weakened: {hits:#?}"
    );
    assert!(
        hits.findings.iter().any(|f| {
            f.file_path == "src/quota_bare.py" && f.rule_id == "contract-refinement-erased"
        }),
        "Positive -> bare int must trigger contract-refinement-erased: {hits:#?}"
    );
}

// ============================================================================
// P1-1: Exact polymorphic RTA dispatch (subtype alive, unrelated same-name dead)
// ============================================================================

#[test]
fn round15_audit_polymorphic_rta_subtype_exact() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };

    let animal_ts = "export abstract class Animal {\n  abstract speak(): string;\n}\n";
    let dog_ts = concat!(
        "import { Animal } from \"./animal\";\n",
        "export class Dog extends Animal {\n",
        "  speak(): string { return \"woof\"; }\n",
        "}\n",
    );
    let printer_ts = concat!(
        "export class Printer {\n",
        "  speak(): string { return \"beep\"; }\n",
        "}\n",
    );
    let main_ts = concat!(
        "import { Animal } from \"./animal\";\n",
        "import { Dog } from \"./dog\";\n",
        "import { Printer } from \"./printer\";\n",
        "export function main(): string {\n",
        "  const p = new Printer();\n",
        "  void p;\n",
        "  const a: Animal = new Dog();\n",
        "  return a.speak();\n",
        "}\n",
    );

    let facts = [
        extract_facts("src/animal.ts", BracesLang::TypeScript, animal_ts, &cfg, None),
        extract_facts("src/dog.ts", BracesLang::TypeScript, dog_ts, &cfg, None),
        extract_facts("src/printer.ts", BracesLang::TypeScript, printer_ts, &cfg, None),
        extract_facts("src/main.ts", BracesLang::TypeScript, main_ts, &cfg, None),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/dog.ts" && f.message.contains("speak")),
        "true subtype Dog.speak must remain reachable via Animal dispatch: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/printer.ts"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("speak")
        }),
        "unrelated Printer.speak must be flagged dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-2: Rust trait default methods, Java/Kotlin static imports, Go struct embed
// ============================================================================

#[test]
fn round15_audit_rta_trait_default_and_go_embed() -> TestResult {
    // 1. Rust `pub trait` default method & its private helper stay alive; unused `pub fn` caught.
    let rs_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };
    let rs_trait = concat!(
        "fn default_helper() -> i32 { 42 }\n",
        "pub trait Stepper {\n",
        "    fn default_step(&self) -> i32 { default_helper() }\n",
        "}\n",
        "pub struct Impl;\n",
        "impl Stepper for Impl {}\n",
        "pub fn unused_api() -> i32 { 0 }\n",
    );
    let rs_main = concat!(
        "mod stepper;\n",
        "use stepper::{Impl, Stepper};\n",
        "fn main() {\n",
        "    let s = Impl;\n",
        "    let _ = s.default_step();\n",
        "}\n",
    );
    let rs_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/stepper.rs", BracesLang::Rust, rs_trait, &rs_cfg, None),
            extract_facts("src/main.rs", BracesLang::Rust, rs_main, &rs_cfg, None),
        ],
        &rs_cfg,
        &[],
    )?;
    assert!(
        !has_dead_symbol(&rs_rep.findings, "default_step")
            && !has_dead_symbol(&rs_rep.findings, "default_helper"),
        "trait default method and its private helper must stay alive: {:#?}",
        rs_rep.findings
    );
    assert!(
        has_dead_symbol(&rs_rep.findings, "unused_api"),
        "unused pub fn in trait file must still be flagged: {:#?}",
        rs_rep.findings
    );

    // 2. Go anonymous struct embedding keeps `Inner` and `Inner.Ping` alive, catches `DeadType`.
    let go_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/main.go".to_owned()],
        ..DagConfig::default()
    };
    let go_types = concat!(
        "package main\n",
        "type Inner struct{}\n",
        "func (Inner) Ping() int { return 1 }\n",
        "type Outer struct { Inner }\n",
        "type DeadType struct{}\n",
    );
    let go_main = "package main\nfunc main() {\n    o := Outer{}\n    _ = o.Ping()\n}\n";
    let go_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("cmd/types.go", BracesLang::Go, go_types, &go_cfg, None),
            extract_facts("cmd/main.go", BracesLang::Go, go_main, &go_cfg, None),
        ],
        &go_cfg,
        &[],
    )?;
    assert!(
        !has_dead_symbol(&go_rep.findings, "Inner")
            && !has_dead_symbol(&go_rep.findings, "Inner.Ping")
            && !has_dead_symbol(&go_rep.findings, "Ping"),
        "embedded Go struct Inner and Inner.Ping must stay alive: {:#?}",
        go_rep.findings
    );
    assert!(
        has_dead_symbol(&go_rep.findings, "DeadType"),
        "unreferenced Go DeadType must be caught: {:#?}",
        go_rep.findings
    );
    Ok(())
}

#[test]
fn round15_audit_rta_java_static_imports() -> TestResult {
    let util_java = concat!(
        "package util;\n",
        "public class Util {\n",
        "    public static int compute() { return 1; }\n",
        "    public static int deadHelper() { return 2; }\n",
        "}\n",
    );
    let main_exact = concat!(
        "package app;\n",
        "import static util.Util.compute;\n",
        "public class Main {\n",
        "    public static void main(String[] args) { compute(); }\n",
        "}\n",
    );
    let main_wild = concat!(
        "package app;\n",
        "import static util.Util.*;\n",
        "public class Main {\n",
        "    public static void main(String[] args) { compute(); }\n",
        "}\n",
    );

    // Run both exact and wildcard static imports in (a) manifest-less repo AND (b) root pom.xml repo.
    for with_root_pom in [false, true] {
        let tmp = TempDir::new("p1-2-jvm-static")?;
        if with_root_pom {
            tmp.write(
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>demo</artifactId><version>1.0</version></project>\n",
            )?;
        }
        tmp.write("src/main/java/util/Util.java", util_java)?;
        let cfg = DagConfig {
            enabled: Some(true),
            enforce_entrypoint_reachability: true,
            entrypoints: vec!["src/main/java/app/Main.java".to_owned()],
            ..DagConfig::default()
        };

        for (label, main_src) in [("exact", main_exact), ("wildcard", main_wild)] {
            tmp.write("src/main/java/app/Main.java", main_src)?;
            let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
            let f_util = extract_facts(
                "src/main/java/util/Util.java",
                BracesLang::Java,
                util_java,
                &cfg,
                Some(&reg),
            );
            let f_main = extract_facts(
                "src/main/java/app/Main.java",
                BracesLang::Java,
                main_src,
                &cfg,
                Some(&reg),
            );
            let rep = analyze_architecture_dag_with_extra_edges(&[f_util, f_main], &cfg, &[])?;
            assert!(
                !has_dead_symbol(&rep.findings, "Util")
                    && !has_dead_symbol(&rep.findings, "Util.compute"),
                "Java static import ({label}, pom={with_root_pom}) must keep Util & compute alive: {:#?}",
                rep.findings
            );
            assert!(
                has_dead_symbol(&rep.findings, "Util.deadHelper"),
                "Java static import ({label}, pom={with_root_pom}) must catch deadHelper: {:#?}",
                rep.findings
            );
        }
    }
    Ok(())
}

#[test]
fn round15_audit_rta_kotlin_member_imports() -> TestResult {
    // Kotlin `import kutil.KUtil.kcompute` (no `static` keyword).
    let kt_tmp = TempDir::new("p1-2-kt-member")?;
    let kt_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };
    let kutil_kt = concat!(
        "package kutil\n",
        "object KUtil {\n",
        "    fun kcompute(): Int = 1\n",
        "    fun kdead(): Int = 2\n",
        "}\n",
    );
    let kmain_kt = concat!(
        "package app\n",
        "import kutil.KUtil.kcompute\n",
        "fun main() { kcompute() }\n",
    );
    kt_tmp.write("src/KUtil.kt", kutil_kt)?;
    kt_tmp.write("src/Main.kt", kmain_kt)?;
    let kotlin_registry = WorkspacePackageRegistry::discover(&kt_tmp.path, &[], &kt_cfg);
    let kotlin_report = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts(
                "src/KUtil.kt",
                BracesLang::Kotlin,
                kutil_kt,
                &kt_cfg,
                Some(&kotlin_registry),
            ),
            extract_facts(
                "src/Main.kt",
                BracesLang::Kotlin,
                kmain_kt,
                &kt_cfg,
                Some(&kotlin_registry),
            ),
        ],
        &kt_cfg,
        &[],
    )?;
    assert!(
        !has_dead_symbol(&kotlin_report.findings, "KUtil")
            && !has_dead_symbol(&kotlin_report.findings, "KUtil.kcompute"),
        "Kotlin member import must keep KUtil & kcompute alive: {:#?}",
        kotlin_report.findings
    );
    assert!(
        has_dead_symbol(&kotlin_report.findings, "KUtil.kdead"),
        "Kotlin unused KUtil.kdead must be caught: {:#?}",
        kotlin_report.findings
    );
    Ok(())
}

// ============================================================================
// P1-4 (Semantic): Java hoisting guard & Go `if` short-var scoping in RTA
// ============================================================================

#[test]
fn round15_audit_type_infer_java_hoist_and_go_if_scope() -> TestResult {
    // 1. Java: calling sibling method `helper().run()` BEFORE later `Other helper = new Other();`
    let java_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.java".to_owned()],
        ..DagConfig::default()
    };
    let worker_java = "public class Worker {\n    public void run() {}\n}\n";
    let other_java = "public class Other {\n    public void run() {}\n}\n";
    let main_java = concat!(
        "public class Main {\n",
        "    Worker helper() { return new Worker(); }\n",
        "    public static void main(String[] args) {\n",
        "        Main m = new Main();\n",
        "        m.exec();\n",
        "    }\n",
        "    void exec() {\n",
        "        helper().run();\n",
        "        Other helper = new Other();\n",
        "        Object sink = helper;\n",
        "    }\n",
        "}\n",
    );
    let java_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/Worker.java", BracesLang::Java, worker_java, &java_cfg, None),
            extract_facts("src/Other.java", BracesLang::Java, other_java, &java_cfg, None),
            extract_facts("src/Main.java", BracesLang::Java, main_java, &java_cfg, None),
        ],
        &java_cfg,
        &[],
    )?;
    assert!(
        !java_rep
            .findings
            .iter()
            .any(|f| f.file_path == "src/Worker.java" && f.message.contains("run")),
        "Worker.run called via helper() before later local must stay alive: {:#?}",
        java_rep.findings
    );
    assert!(
        java_rep.findings.iter().any(|f| {
            f.file_path == "src/Other.java"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("run")
        }),
        "Other.run must NOT be resurrected by later local `Other helper`: {:#?}",
        java_rep.findings
    );

    // 2. Go: `if x := (B{}); true { ... }` must not overwrite outer `x := A{}`
    let go_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["cmd/main.go".to_owned()],
        ..DagConfig::default()
    };
    let go_defs = concat!(
        "package main\n",
        "type Alpha struct{}\n",
        "func (Alpha) Ping() int { return 1 }\n",
        "type Beta struct{}\n",
        "func (Beta) Ping() int { return 2 }\n",
    );
    let go_main = concat!(
        "package main\n",
        "func main() {\n",
        "    x := Alpha{}\n",
        "    if x := (Beta{}); true {\n",
        "        _ = x\n",
        "    }\n",
        "    _ = x.Ping()\n",
        "}\n",
    );
    let go_rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("cmd/defs.go", BracesLang::Go, go_defs, &go_cfg, None),
            extract_facts("cmd/main.go", BracesLang::Go, go_main, &go_cfg, None),
        ],
        &go_cfg,
        &[],
    )?;
    assert!(
        !go_rep
            .findings
            .iter()
            .any(|f| f.file_path == "cmd/defs.go" && f.message.contains("Alpha.Ping")),
        "outer Alpha.Ping must stay reachable: {:#?}",
        go_rep.findings
    );
    assert!(
        go_rep.findings.iter().any(|f| {
            f.file_path == "cmd/defs.go"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("Beta.Ping")
        }),
        "Beta.Ping shadowed only inside Go if-init must be flagged dead: {:#?}",
        go_rep.findings
    );
    Ok(())
}
