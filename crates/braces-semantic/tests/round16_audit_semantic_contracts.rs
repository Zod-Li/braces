use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, DiagnosticFinding, FileSemanticFacts,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r16-sem-{prefix}-{}-{seq}",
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

fn extract_facts_indexed(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    index: Option<&WorkspaceTypeIndex>,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build_with_index(lang, &root, index);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, reg)
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    extract_facts_indexed(rel_path, lang, source, cfg, None, reg)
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
        (f.rule_id == "dead-unwired-public-symbol"
            || f.rule_id == "dead-private-symbol"
            || f.rule_id == "dead-unused-private-symbol")
            && f.message.contains(&quoted)
    })
}

// ============================================================================
// P1-3: Python `class Status(str, Enum)` wire string values in `bijective_enums`
// ============================================================================

#[test]
fn round16_audit_contracts_python_str_enum_wire_values() {
    let dag = DagConfig::default();
    let py_src = concat!(
        "from enum import Enum\n\n",
        "class Status(str, Enum):\n",
        "    PENDING = \"waiting\"\n",
        "    ACTIVE = \"active\"\n",
    );
    let ts_ok = concat!(
        "export enum StatusOk {\n",
        "    Pending = \"waiting\",\n",
        "    Active = \"active\",\n",
        "}\n",
    );
    let ts_mismatch = concat!(
        "export enum StatusMismatch {\n",
        "    Pending = \"pending\",\n",
        "    Active = \"active\",\n",
        "}\n",
    );
    let facts = [
        extract_facts("src/status.py", BracesLang::Python, py_src, &dag, None),
        extract_facts("src/status_ok.ts", BracesLang::TypeScript, ts_ok, &dag, None),
        extract_facts(
            "src/status_bad.ts",
            BracesLang::TypeScript,
            ts_mismatch,
            &dag,
            None,
        ),
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "StatusAligned".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Python, "src/status.py", "Status"),
                    src_spec(ContractLang::TypeScript, "src/status_ok.ts", "StatusOk"),
                ],
            },
            ContractBindingSpec {
                name: "StatusDrift".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Python, "src/status.py", "Status"),
                    src_spec(
                        ContractLang::TypeScript,
                        "src/status_bad.ts",
                        "StatusMismatch",
                    ),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/status_ok.ts"),
        "aligned Python str Enum wire values must produce 0 findings: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/status_bad.ts" && f.rule_id == "contract-enum-bijection-drift"
        }),
        "mismatched Python str Enum wire value must emit contract-enum-bijection-drift: {rep:#?}"
    );
}

// ============================================================================
// P1-4: Kotlin nested class primary constructor isolation
// ============================================================================

#[test]
fn round16_audit_contracts_kotlin_nested_class_isolation() {
    let dag = DagConfig::default();
    let rs_src = "pub struct Order {\n    pub id: String,\n    pub note: String,\n}\n";
    let kt_ok = concat!(
        "data class Order(val id: String, val note: String) {\n",
        "    data class LineItem(val sku: String)\n",
        "}\n",
    );
    let kt_extra = concat!(
        "data class OrderExtra(val id: String, val note: String, val leaked: String) {\n",
        "    data class LineItem(val sku: String)\n",
        "}\n",
    );
    let facts = [
        extract_facts("src/order.rs", BracesLang::Rust, rs_src, &dag, None),
        extract_facts("src/Order.kt", BracesLang::Kotlin, kt_ok, &dag, None),
        extract_facts("src/OrderExtra.kt", BracesLang::Kotlin, kt_extra, &dag, None),
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "OrderClean".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/order.rs", "Order"),
                    src_spec(ContractLang::Kotlin, "src/Order.kt", "Order"),
                ],
            },
            ContractBindingSpec {
                name: "OrderExtraCheck".to_owned(),
                invariants: vec![ContractInvariantKind::CompleteFields],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Rust, "src/order.rs", "Order"),
                    src_spec(ContractLang::Kotlin, "src/OrderExtra.kt", "OrderExtra"),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings.iter().any(|f| f.file_path == "src/Order.kt"),
        "Kotlin nested LineItem ctor params must not pollute outer Order contract: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/OrderExtra.kt" && f.rule_id == "contract-extra-field"
        }),
        "genuine extra field on outer Kotlin Order must still emit contract-extra-field: {rep:#?}"
    );
}

// ============================================================================
// P1-5: SQL `CHECK (length(col) > 0)` / `col <> ''` -> `NonEmptyText`
// ============================================================================

#[test]
fn round16_audit_contracts_sql_length_check_non_empty_text() {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE profiles (\n",
        "    name TEXT NOT NULL CHECK (length(name) > 0),\n",
        "    bio TEXT NOT NULL CHECK (bio <> '')\n",
        ");\n",
    );
    let py_ok = concat!(
        "from pydantic import BaseModel, Field\n",
        "class ProfileOk(BaseModel):\n",
        "    name: str = Field(min_length=1)\n",
        "    bio: str = Field(min_length=1)\n",
    );
    let py_bare = concat!(
        "from pydantic import BaseModel\n",
        "class ProfileBare(BaseModel):\n",
        "    name: str\n",
        "    bio: str\n",
    );
    let facts = [
        extract_facts("db/profiles.sql", BracesLang::Sql, sql_src, &dag, None),
        extract_facts("src/profile_ok.py", BracesLang::Python, py_ok, &dag, None),
        extract_facts("src/profile_bare.py", BracesLang::Python, py_bare, &dag, None),
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "ProfileRefined".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/profiles.sql", "profiles"),
                    src_spec(ContractLang::Python, "src/profile_ok.py", "ProfileOk"),
                ],
            },
            ContractBindingSpec {
                name: "ProfileErased".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/profiles.sql", "profiles"),
                    src_spec(ContractLang::Python, "src/profile_bare.py", "ProfileBare"),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/profile_ok.py"),
        "SQL length/non-empty CHECK must align with Python min_length=1 with 0 findings: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/profile_bare.py" && f.rule_id == "contract-refinement-erased"
        }),
        "erasing NonEmptyText to bare str must trigger contract-refinement-erased: {rep:#?}"
    );
}

// ============================================================================
// P1-6: JVM `@Override` external `Object.toString` vs dead class vs in-repo base
// ============================================================================

#[test]
fn round16_audit_rta_jvm_override_object_vs_in_repo() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.java".to_owned()],
        ..DagConfig::default()
    };

    let live_svc = concat!(
        "public class LiveService {\n",
        "    private String fmt() { return \"live\"; }\n",
        "    @Override\n",
        "    public String toString() { return fmt(); }\n",
        "}\n",
    );
    let dead_svc = concat!(
        "public class DeadService {\n",
        "    @Override\n",
        "    public String toString() { return \"dead\"; }\n",
        "}\n",
    );
    let animal = concat!(
        "public class Animal {\n",
        "    public String speak() { return \"...\"; }\n",
        "}\n",
    );
    let dog = concat!(
        "public class Dog extends Animal {\n",
        "    @Override\n",
        "    public String speak() { return \"woof\"; }\n",
        "}\n",
    );
    let main_src = concat!(
        "public class Main {\n",
        "    public static void main(String[] args) {\n",
        "        LiveService s = new LiveService();\n",
        "        Dog d = new Dog();\n",
        "        System.out.println(s);\n",
        "        System.out.println(d);\n",
        "    }\n",
        "}\n",
    );

    let facts = [
        extract_facts("src/LiveService.java", BracesLang::Java, live_svc, &cfg, None),
        extract_facts("src/DeadService.java", BracesLang::Java, dead_svc, &cfg, None),
        extract_facts("src/Animal.java", BracesLang::Java, animal, &cfg, None),
        extract_facts("src/Dog.java", BracesLang::Java, dog, &cfg, None),
        extract_facts("src/Main.java", BracesLang::Java, main_src, &cfg, None),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/LiveService.java"),
        "LiveService @Override toString() and private fmt() must stay reachable: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "DeadService")
            && has_dead_symbol(&rep.findings, "DeadService.toString"),
        "DeadService and its @Override toString() must be flagged dead: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "Animal.speak")
            && has_dead_symbol(&rep.findings, "Dog.speak"),
        "uncalled in-repo @Override Dog.speak and Animal.speak must both be flagged dead: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-7 (Semantic): TS ctor param properties enter `ScopedTypeEnv` & RTA
// ============================================================================

#[test]
fn round16_audit_ts_ctor_param_props_type_infer_and_rta() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };

    let client_ts = "export class Client {\n  send(): number { return 1; }\n}\n";
    let unrelated_ts = "export class Unrelated {\n  send(): number { return 2; }\n}\n";
    let service_ts = concat!(
        "import { Client } from \"./client\";\n",
        "export class Gateway {\n",
        "  constructor(private readonly client: Client) {}\n",
        "  exec(): number { return this.client.send(); }\n",
        "}\n",
    );
    let main_ts = concat!(
        "import { Client } from \"./client\";\n",
        "import { Unrelated } from \"./unrelated\";\n",
        "import { Gateway } from \"./gateway\";\n",
        "export function main(): number {\n",
        "  const u = new Unrelated();\n",
        "  void u;\n",
        "  const g = new Gateway(new Client());\n",
        "  return g.exec();\n",
        "}\n",
    );

    let facts = [
        extract_facts("src/client.ts", BracesLang::TypeScript, client_ts, &cfg, None),
        extract_facts(
            "src/unrelated.ts",
            BracesLang::TypeScript,
            unrelated_ts,
            &cfg,
            None,
        ),
        extract_facts(
            "src/gateway.ts",
            BracesLang::TypeScript,
            service_ts,
            &cfg,
            None,
        ),
        extract_facts("src/main.ts", BracesLang::TypeScript, main_ts, &cfg, None),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/client.ts" && f.message.contains("send")),
        "Client.send invoked via TS ctor param property must remain reachable: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/unrelated.ts"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("send")
        }),
        "Unrelated.send must be flagged dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-8 (Semantic): Rust trait & TS interface return types in RTA
// ============================================================================

#[test]
fn round16_audit_interface_trait_return_types_rust_rta() -> TestResult {
    // Rust `pub trait Store { fn get(&self) -> Item; }` across files with 2-phase WorkspaceTypeIndex.
    let rs_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.rs".to_owned()],
        ..DagConfig::default()
    };
    let rs_types = concat!(
        "pub struct Item;\n",
        "impl Item { pub fn process(&self) -> i32 { 1 } }\n",
        "pub struct Other;\n",
        "impl Other { pub fn process(&self) -> i32 { 2 } }\n",
        "pub trait Store { fn get(&self) -> Item; }\n",
        "pub struct MemStore;\n",
        "impl Store for MemStore { fn get(&self) -> Item { Item } }\n",
    );
    let rs_main = concat!(
        "mod types;\n",
        "use types::{MemStore, Other, Store};\n",
        "fn run(s: &dyn Store) -> i32 { let x = s.get(); x.process() }\n",
        "fn main() {\n",
        "    let _unused_other = Other;\n",
        "    let st = MemStore;\n",
        "    let _ = run(&st);\n",
        "}\n",
    );
    let rs_files = [("src/types.rs", rs_types), ("src/main.rs", rs_main)];
    let mut rs_idx = WorkspaceTypeIndex::default();
    for (p, s) in rs_files {
        let r = AstGrep::new(s, BracesLang::Rust);
        rs_idx.extend_from_ast_with_module(module_stem_from_path(p).as_deref(), BracesLang::Rust, &r);
    }
    let rs_facts: Vec<FileSemanticFacts> = rs_files
        .into_iter()
        .map(|(p, s)| extract_facts_indexed(p, BracesLang::Rust, s, &rs_cfg, Some(&rs_idx), None))
        .collect();
    let rs_rep = analyze_architecture_dag_with_extra_edges(&rs_facts, &rs_cfg, &[])?;
    assert!(
        !has_dead_symbol(&rs_rep.findings, "Item::process")
            && !has_dead_symbol(&rs_rep.findings, "Item.process"),
        "Rust Item.process called via trait method return must stay reachable: {:#?}",
        rs_rep.findings
    );
    assert!(
        rs_rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("Other")
                && f.message.contains("process")
        }),
        "Rust Other.process must be flagged dead-unwired-public-symbol: {:#?}",
        rs_rep.findings
    );
    Ok(())
}

#[test]
fn round16_audit_interface_trait_return_types_ts_rta() -> TestResult {
    // TypeScript `export interface Store { get(): Item; }` across files with 2-phase WorkspaceTypeIndex.
    let ts_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/main.ts".to_owned()],
        ..DagConfig::default()
    };
    let ts_item = "export class Item {\n  process(): number { return 1; }\n}\n";
    let ts_other = "export class Other {\n  process(): number { return 2; }\n}\n";
    let ts_store = concat!(
        "import { Item } from \"./item\";\n",
        "export interface Store { get(): Item; }\n",
        "export class MemStore implements Store { get(): Item { return new Item(); } }\n",
    );
    let ts_main = concat!(
        "import { Other } from \"./other\";\n",
        "import { MemStore, Store } from \"./store\";\n",
        "function run(s: Store): number { const x = s.get(); return x.process(); }\n",
        "export function main(): number {\n",
        "  const o = new Other();\n",
        "  void o;\n",
        "  return run(new MemStore());\n",
        "}\n",
    );
    let ts_files = [
        ("src/item.ts", ts_item),
        ("src/other.ts", ts_other),
        ("src/store.ts", ts_store),
        ("src/main.ts", ts_main),
    ];
    let mut ts_idx = WorkspaceTypeIndex::default();
    for (p, s) in ts_files {
        let r = AstGrep::new(s, BracesLang::TypeScript);
        ts_idx.extend_from_ast_with_module(
            module_stem_from_path(p).as_deref(),
            BracesLang::TypeScript,
            &r,
        );
    }
    let ts_facts: Vec<FileSemanticFacts> = ts_files
        .into_iter()
        .map(|(p, s)| {
            extract_facts_indexed(p, BracesLang::TypeScript, s, &ts_cfg, Some(&ts_idx), None)
        })
        .collect();
    let ts_rep = analyze_architecture_dag_with_extra_edges(&ts_facts, &ts_cfg, &[])?;
    assert!(
        !ts_rep
            .findings
            .iter()
            .any(|f| f.file_path == "src/item.ts" && f.message.contains("process")),
        "TS Item.process called via interface method return must stay reachable: {:#?}",
        ts_rep.findings
    );
    assert!(
        ts_rep.findings.iter().any(|f| {
            f.file_path == "src/other.ts"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("process")
        }),
        "TS Other.process must be flagged dead-unwired-public-symbol: {:#?}",
        ts_rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-10: Kotlin `Companion` member imports & direct `Holder.Companion.fn()` calls
// ============================================================================

#[test]
fn round16_audit_rta_kotlin_companion_imports_and_calls() -> TestResult {
    let tmp = TempDir::new("p1-10-kt-companion")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };
    let holder_kt = concat!(
        "package com.acme.util\n",
        "class Holder {\n",
        "    companion object {\n",
        "        fun compUsed(): Int = 1\n",
        "        fun compDirect(): Int = 2\n",
        "        fun compDead(): Int = 3\n",
        "    }\n",
        "}\n",
    );
    let main_kt = concat!(
        "package com.acme.app\n",
        "import com.acme.util.Holder\n",
        "import com.acme.util.Holder.Companion.compUsed\n",
        "fun main() {\n",
        "    compUsed()\n",
        "    Holder.Companion.compDirect()\n",
        "}\n",
    );
    tmp.write("src/Holder.kt", holder_kt)?;
    tmp.write("src/Main.kt", main_kt)?;
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/Holder.kt", BracesLang::Kotlin, holder_kt, &cfg, Some(&reg)),
            extract_facts("src/Main.kt", BracesLang::Kotlin, main_kt, &cfg, Some(&reg)),
        ],
        &cfg,
        &[],
    )?;

    for alive in ["Holder", "Holder.compUsed", "Holder.compDirect"] {
        assert!(
            !has_dead_symbol(&rep.findings, alive),
            "Kotlin companion symbol `{alive}` must stay reachable: {:#?}",
            rep.findings
        );
    }
    assert!(
        has_dead_symbol(&rep.findings, "Holder.compDead"),
        "unused Kotlin companion method `Holder.compDead` must be flagged dead: {:#?}",
        rep.findings
    );
    Ok(())
}
