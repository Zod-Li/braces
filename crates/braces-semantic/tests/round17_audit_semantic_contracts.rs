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
            "braces-r17-sem-{prefix}-{}-{seq}",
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
        (f.rule_id == "dead-unwired-public-symbol"
            || f.rule_id == "dead-private-symbol"
            || f.rule_id == "dead-unused-private-symbol")
            && f.message.contains(&quoted)
    })
}

// ============================================================================
// P1-1: SQL table-level `CHECK (length(email) > 0)` & `CHECK (trim(bio) <> '')`
// ============================================================================

#[test]
fn round17_audit_sql_table_level_check_non_empty_text() {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE accounts (\n",
        "    email TEXT NOT NULL,\n",
        "    bio TEXT NOT NULL,\n",
        "    CHECK (length(email) > 0),\n",
        "    CHECK (trim(bio) <> '')\n",
        ");\n",
    );
    let rs_bare = "pub struct Account {\n    pub email: String,\n    pub bio: String,\n}\n";
    let py_refined = concat!(
        "from pydantic import BaseModel, Field\n",
        "class AccountPy(BaseModel):\n",
        "    email: str = Field(min_length=1)\n",
        "    bio: str = Field(min_length=1)\n",
    );

    let facts = [
        extract_facts("db/accounts.sql", BracesLang::Sql, sql_src, &dag, None),
        extract_facts("src/account.rs", BracesLang::Rust, rs_bare, &dag, None),
        extract_facts("src/account.py", BracesLang::Python, py_refined, &dag, None),
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "AccountRustErased".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/accounts.sql", "accounts"),
                    src_spec(ContractLang::Rust, "src/account.rs", "Account"),
                ],
            },
            ContractBindingSpec {
                name: "AccountPythonAligned".to_owned(),
                invariants: vec![ContractInvariantKind::PreservedRefinements],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/accounts.sql", "accounts"),
                    src_spec(ContractLang::Python, "src/account.py", "AccountPy"),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    let rs_erased: Vec<&DiagnosticFinding> = rep
        .findings
        .iter()
        .filter(|f| f.file_path == "src/account.rs" && f.rule_id == "contract-refinement-erased")
        .collect();
    assert_eq!(
        rs_erased.len(),
        2,
        "both table-level CHECK email and bio must emit contract-refinement-erased against bare Rust String: {rep:#?}"
    );
    assert!(
        !rep.findings.iter().any(|f| f.file_path == "src/account.py"),
        "Python Field(min_length=1) aligned with SQL table-level CHECK must produce 0 findings: {rep:#?}"
    );
}

// ============================================================================
// P1-2: Kotlin use-site target annotations (`@field:`, `@param:`, `@get:`)
// ============================================================================

#[test]
fn round17_audit_kotlin_use_site_target_annotations() {
    let dag = DagConfig::default();
    let sql_src = concat!(
        "CREATE TABLE ledgers (\n",
        "    acct_no TEXT NOT NULL CHECK (length(acct_no) > 0),\n",
        "    amount BIGINT NOT NULL CHECK (amount > 0)\n",
        ");\n",
    );
    let kt_ok = concat!(
        "data class LedgerOk(\n",
        "    @field:JsonProperty(\"acct_no\") @field:NotBlank val accountNumber: String,\n",
        "    @param:Positive val amount: Long,\n",
        "    @get:JsonIgnore val transientNote: String,\n",
        ")\n",
    );
    let kt_missing_ref = concat!(
        "data class LedgerUnrefined(\n",
        "    @field:JsonProperty(\"acct_no\") val accountNumber: String,\n",
        "    val amount: Long,\n",
        "    @field:JsonIgnore val transientNote: String,\n",
        ")\n",
    );

    let facts = [
        extract_facts("db/ledgers.sql", BracesLang::Sql, sql_src, &dag, None),
        extract_facts("src/LedgerOk.kt", BracesLang::Kotlin, kt_ok, &dag, None),
        extract_facts(
            "src/LedgerUnrefined.kt",
            BracesLang::Kotlin,
            kt_missing_ref,
            &dag,
            None,
        ),
    ];
    let invariants = vec![
        ContractInvariantKind::CompleteFields,
        ContractInvariantKind::AlignedNullability,
        ContractInvariantKind::PreservedRefinements,
    ];
    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "LedgerAligned".to_owned(),
                invariants: invariants.clone(),
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/ledgers.sql", "ledgers"),
                    src_spec(ContractLang::Kotlin, "src/LedgerOk.kt", "LedgerOk"),
                ],
            },
            ContractBindingSpec {
                name: "LedgerErased".to_owned(),
                invariants,
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Sql, "db/ledgers.sql", "ledgers"),
                    src_spec(
                        ContractLang::Kotlin,
                        "src/LedgerUnrefined.kt",
                        "LedgerUnrefined",
                    ),
                ],
            },
        ],
    };

    let rep = verify_contract_bindings(&facts, &cfg);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.file_path == "src/LedgerOk.kt"),
        "Kotlin use-site target annotations must align cleanly with SQL contract (0 findings): {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/LedgerUnrefined.kt" && f.rule_id == "contract-refinement-erased"
        }),
        "omitting Kotlin refinement annotations must still trigger contract-refinement-erased: {rep:#?}"
    );
}

// ============================================================================
// P1-8: Java `enum` methods & `@Override toString()` RTA ownership
// ============================================================================

#[test]
fn round17_audit_rta_java_enum_methods_and_override() -> TestResult {
    let tmp = TempDir::new("p1-8-java-enum-rta")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.java".to_owned()],
        ..DagConfig::default()
    };

    let helper_java = concat!(
        "public class Helper {\n",
        "    public static String formatActive() { return \"ACTIVE\"; }\n",
        "    public static String deadHelper() { return \"DEAD\"; }\n",
        "}\n",
    );
    let status_java = concat!(
        "public enum Status {\n",
        "    ACTIVE;\n",
        "    public String label() { return Helper.formatActive(); }\n",
        "    private String internalTag() { return \"status-tag\"; }\n",
        "    @Override\n",
        "    public String toString() { return internalTag(); }\n",
        "}\n",
    );
    let main_java = concat!(
        "public class Main {\n",
        "    public static void main(String[] args) {\n",
        "        System.out.println(Status.ACTIVE.label());\n",
        "        System.out.println(Status.ACTIVE);\n",
        "    }\n",
        "}\n",
    );
    tmp.write("src/Helper.java", helper_java)?;
    tmp.write("src/Status.java", status_java)?;
    tmp.write("src/Main.java", main_java)?;
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/Helper.java", BracesLang::Java, helper_java, &cfg, Some(&reg)),
            extract_facts("src/Status.java", BracesLang::Java, status_java, &cfg, Some(&reg)),
            extract_facts("src/Main.java", BracesLang::Java, main_java, &cfg, Some(&reg)),
        ],
        &cfg,
        &[],
    )?;

    assert!(
        !rep.findings.iter().any(|f| f.file_path == "src/Status.java"),
        "Java enum Status methods and private internalTag() called by @Override toString() must stay alive: {:#?}",
        rep.findings
    );
    assert!(
        !has_dead_symbol(&rep.findings, "Helper")
            && !has_dead_symbol(&rep.findings, "Helper.formatActive"),
        "Helper and Helper.formatActive called from enum Status must stay alive: {:#?}",
        rep.findings
    );
    assert!(
        has_dead_symbol(&rep.findings, "Helper.deadHelper"),
        "unused Helper.deadHelper must still be caught: {:#?}",
        rep.findings
    );
    Ok(())
}

// ============================================================================
// P1-9: Kotlin top-level extension functions in RTA
// ============================================================================

#[test]
fn round17_audit_rta_kotlin_extension_functions() -> TestResult {
    let tmp = TempDir::new("p1-9-kt-ext-fn")?;
    let cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["src/Main.kt".to_owned()],
        ..DagConfig::default()
    };

    let money_kt = concat!(
        "package billing\n\n",
        "class Money(val cents: Long)\n",
        "fun Money.formatUsd(): String = \"$cents\"\n",
        "fun String.toSlug(): String = this.lowercase()\n",
        "fun Money.deadExt(): String = \"unused\"\n",
    );
    let main_kt = concat!(
        "package app\n\n",
        "import billing.Money\n",
        "import billing.formatUsd\n",
        "import billing.toSlug\n\n",
        "fun main() {\n",
        "    val m = Money(100)\n",
        "    val s = \"Hello\"\n",
        "    println(m.formatUsd())\n",
        "    println(s.toSlug())\n",
        "}\n",
    );
    tmp.write("src/Money.kt", money_kt)?;
    tmp.write("src/Main.kt", main_kt)?;
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let rep = analyze_architecture_dag_with_extra_edges(
        &[
            extract_facts("src/Money.kt", BracesLang::Kotlin, money_kt, &cfg, Some(&reg)),
            extract_facts("src/Main.kt", BracesLang::Kotlin, main_kt, &cfg, Some(&reg)),
        ],
        &cfg,
        &[],
    )?;

    assert!(
        !rep.findings.iter().any(|f| {
            f.file_path == "src/Money.kt"
                && (f.message.contains("formatUsd") || f.message.contains("toSlug"))
        }),
        "called Kotlin extension functions formatUsd and toSlug must remain reachable: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.file_path == "src/Money.kt"
                && f.rule_id == "dead-unwired-public-symbol"
                && f.message.contains("deadExt")
        }),
        "uncalled Kotlin extension function Money.deadExt must be flagged dead-unwired-public-symbol: {:#?}",
        rep.findings
    );
    Ok(())
}
