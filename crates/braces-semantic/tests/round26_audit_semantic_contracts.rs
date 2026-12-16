use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractField, ContractInvariantKind,
    ContractLang, ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts,
};
use braces_semantic::type_norm::normalize_type_rich;
use braces_semantic::{extract_file_semantic_facts_with_registry, verify_contract_bindings};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts(rel_path: &str, lang: BracesLang, source: &str) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, &DagConfig::default(), None)
}

fn find_field<'a>(
    facts: &'a FileSemanticFacts,
    record: &str,
    col: &str,
) -> Result<&'a ContractField, String> {
    let fields = facts
        .declarations
        .iter()
        .find_map(|d| match d {
            AlgebraicDeclaration::Record { name, fields, .. } if name == record => {
                Some(fields.as_slice())
            }
            _ => None,
        })
        .ok_or_else(|| format!("missing record `{record}` in {:?}", facts.declarations))?;
    fields
        .iter()
        .find(|f| f.canonical_name == col)
        .ok_or_else(|| format!("missing field `{col}` in `{record}`"))
}

// ============================================================================
// S18 P1-5 — TS quoted/arrow unions, JVM wildcard/variance containers,
//            and TS interface/alias inheritance expansion
// ============================================================================

#[test]
fn round26_s18_p1_5_ts_quoted_and_arrow_unions_and_jvm_variance_containers() -> TestResult {
    // Quoted pipe literal unions normalize to Option(Text)
    assert_eq!(
        normalize_type_rich("typescript", "\"a|b\" | null", "code").ty,
        AlgebraicType::Option(Box::new(AlgebraicType::Text))
    );
    assert_eq!(
        normalize_type_rich("typescript", "\"open\" | \"closed\" | null", "status").ty,
        AlgebraicType::Option(Box::new(AlgebraicType::Text))
    );

    // Arrow function union with null stays nullable without corrupting type
    let arrow_norm = normalize_type_rich("typescript", "((x: string) => number) | null", "cb");
    assert!(
        arrow_norm.ty.is_nullable(),
        "`((x: string) => number) | null` must normalize as nullable, got: {:?}",
        arrow_norm.ty
    );

    // Java `List<? extends User>` / `List<? super User>` & Kotlin `List<out User>` / `List<in User>`
    // match Rust `Vec<User>` with 0 contract findings
    let java_facts = extract_facts(
        "src/Group.java",
        BracesLang::Java,
        "import java.util.List;\npublic class Group {\n    private List<? extends User> readers;\n    private List<? super User> writers;\n}\n",
    );
    let kt_facts = extract_facts(
        "src/Group.kt",
        BracesLang::Kotlin,
        "class Group(val readers: List<out User>, val writers: List<in User>)\n",
    );
    let rs_facts = extract_facts(
        "src/group.rs",
        BracesLang::Rust,
        "pub struct User;\npub struct Group { pub readers: Vec<User>, pub writers: Vec<User> }\n",
    );

    let expected_seq = AlgebraicType::Sequence(Box::new(AlgebraicType::Named("User".to_string())));
    for (label, facts) in [("Java", &java_facts), ("Kotlin", &kt_facts)] {
        assert_eq!(
            find_field(facts, "Group", "readers")?.ty,
            expected_seq,
            "{label} wildcard/variance `readers` must normalize to Sequence(Named(User))"
        );
        assert_eq!(
            find_field(facts, "Group", "writers")?.ty,
            expected_seq,
            "{label} wildcard/variance `writers` must normalize to Sequence(Named(User))"
        );
    }

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "jvm-variance-rust-vec".to_string(),
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Java,
                    path: "src/Group.java".to_string(),
                    symbol: "Group".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Kotlin,
                    path: "src/Group.kt".to_string(),
                    symbol: "Group".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/group.rs".to_string(),
                    symbol: "Group".to_string(),
                },
            ],
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    let report = verify_contract_bindings(&[java_facts, kt_facts, rs_facts], &cfg);
    assert!(
        report.findings.is_empty(),
        "Java/Kotlin wildcard & variance lists must match Rust Vec<User> with 0 findings, got: {:#?}",
        report.findings
    );
    Ok(())
}

#[test]
fn round26_s18_p1_5_ts_inheritance_and_alias_unions_with_quoted_pipes_and_generics() -> TestResult {
    let ts_src = concat!(
        "export interface Base {\n",
        "    tag: \"a|b\" | \"c|d\" | null;\n",
        "    meta: Record<string, string | null>;\n",
        "    skip: string;\n",
        "}\n",
        "export type Child = Omit<Base, \"skip\"> & {\n",
        "    label: \"x|y\" | null;\n",
        "};\n",
    );
    let ts_facts = extract_facts("web/model.ts", BracesLang::TypeScript, ts_src);

    let tag = find_field(&ts_facts, "Child", "tag")?;
    assert_eq!(
        tag.ty,
        AlgebraicType::Option(Box::new(AlgebraicType::Text)),
        "inherited union `\"a|b\" | \"c|d\" | null` must normalize to Option(Text)"
    );

    let label = find_field(&ts_facts, "Child", "label")?;
    assert_eq!(
        label.ty,
        AlgebraicType::Option(Box::new(AlgebraicType::Text)),
        "direct field `\"x|y\" | null` must normalize to Option(Text)"
    );

    let meta = find_field(&ts_facts, "Child", "meta")?;
    assert!(
        !meta.ty.is_nullable(),
        "inherited `Record<string, string | null>` must stay non-nullable Map, got: {:?}",
        meta.ty
    );
    Ok(())
}
