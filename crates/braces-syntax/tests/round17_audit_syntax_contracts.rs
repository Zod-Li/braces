use ast_grep_core::AstGrep;
use braces_ir::{RefinementDomainKind, RefinementFieldRule, ShapePolicy};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex, scan_codebase_shape_with_env,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn resolve_ident_types_with_index(
    source: &str,
    lang: BracesLang,
    needle: &str,
    ident: &str,
) -> Result<Vec<String>, String> {
    let root = AstGrep::new(source, lang);
    let mut idx = WorkspaceTypeIndex::default();
    idx.extend_from_ast_with_module(None, lang, &root);
    let env = ScopedTypeEnv::build_with_index(lang, &root, Some(&idx));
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
        .ok_or_else(|| format!("missing identifier `{ident}` at {target_pos}"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

// ============================================================================
// P1-3: Kotlin value class ctor visibility & companion init boundary
// ============================================================================

#[test]
fn round17_audit_kotlin_value_class_ctor_visibility_and_init_boundary() {
    let kt_src = concat!(
        "package api\n\n",
        "@JvmInline\n",
        "value class PriceA(private val cents: Long)\n\n",
        "class PriceB(val cents: Long) {\n",
        "    companion object {\n",
        "        init { require(true) }\n",
        "    }\n",
        "}\n\n",
        "@JvmInline\n",
        "value class PriceC private constructor(private val cents: Long)\n\n",
        "class PriceD(val cents: Long) {\n",
        "    init { require(cents > 0) }\n",
        "}\n\n",
        "data class OrderBadA(val price: PriceA)\n",
        "data class OrderBadB(val price: PriceB)\n",
        "data class OrderSafeC(val price: PriceC)\n",
        "data class OrderSafeD(val price: PriceD)\n",
    );

    let policy = ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: "price".to_owned(),
            domain: RefinementDomainKind::DomainNewtype,
        }],
        ..ShapePolicy::default()
    };
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let env = ScopedTypeEnv::build(BracesLang::Kotlin, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/api/Order.kt",
        lang: BracesLang::Kotlin,
        source: kt_src,
        root: &root,
        type_env: &env,
    };
    let hits = scan_codebase_shape_with_env(&unit, &policy, &["api".to_owned()]);
    let leaky_msgs: Vec<&str> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .map(|f| f.message.as_str())
        .collect();

    assert!(
        leaky_msgs.iter().any(|m| m.contains("PriceA")),
        "public-ctor value class PriceA without init guard must trigger shape-leaky-unvalidated-newtype: {hits:#?}"
    );
    assert!(
        leaky_msgs.iter().any(|m| m.contains("PriceB")),
        "class PriceB with only companion init must trigger shape-leaky-unvalidated-newtype: {hits:#?}"
    );
    assert!(
        !hits
            .iter()
            .any(|f| f.message.contains("PriceC") || f.message.contains("PriceD")),
        "private-ctor PriceC and instance-init-guarded PriceD must not false-positive: {hits:#?}"
    );
}

// ============================================================================
// P1-6 (Syntax): Rust `Arc<dyn Repo + Send + Sync>` & `&(dyn Repo + Send)`
// ============================================================================

#[test]
fn round17_audit_rust_trait_object_send_sync_return_type_infer() -> TestResult {
    let rs_src = concat!(
        "use std::sync::Arc;\n",
        "pub struct User;\n",
        "impl User { pub fn notify(&self) {} }\n",
        "pub struct Other;\n",
        "impl Other { pub fn notify(&self) {} }\n",
        "pub trait Repo { fn fetch(&self) -> User; }\n",
        "pub trait OtherRepo { fn fetch(&self) -> Other; }\n",
        "pub fn via_arc(repo: Arc<dyn Repo + Send + Sync>) {\n",
        "    let u_arc = repo.fetch();\n",
        "    u_arc.notify();\n",
        "}\n",
        "pub fn via_ref(repo: &(dyn Repo + Send), other: &(dyn OtherRepo + Send)) {\n",
        "    let u_ref = repo.fetch();\n",
        "    u_ref.notify();\n",
        "    let o_ref = other.fetch();\n",
        "    o_ref.notify();\n",
        "}\n",
    );
    let u_arc = resolve_ident_types_with_index(rs_src, BracesLang::Rust, "u_arc.notify()", "u_arc")?;
    assert!(
        u_arc.iter().any(|t| t == "User"),
        "Arc<dyn Repo + Send + Sync> must infer User: {u_arc:?}"
    );
    let u_ref = resolve_ident_types_with_index(rs_src, BracesLang::Rust, "u_ref.notify()", "u_ref")?;
    assert!(
        u_ref.iter().any(|t| t == "User"),
        "&(dyn Repo + Send) must infer User: {u_ref:?}"
    );
    let o_ref = resolve_ident_types_with_index(rs_src, BracesLang::Rust, "o_ref.notify()", "o_ref")?;
    assert!(
        o_ref.iter().any(|t| t == "Other") && !o_ref.iter().any(|t| t == "User"),
        "OtherRepo receiver must infer Other, not User: {o_ref:?}"
    );
    Ok(())
}

// ============================================================================
// P1-7 (Syntax): Go named multi-return & shared-type named multi-return
// ============================================================================

#[test]
fn round17_audit_go_named_multi_return_type_infer() -> TestResult {
    let go_src = concat!(
        "package svc\n\n",
        "type User struct{}\n",
        "func (u *User) Touch() {}\n",
        "type Other struct{}\n",
        "func (o *Other) Touch() {}\n\n",
        "type Store interface {\n",
        "    GetNamed(id string) (u *User, err error)\n",
        "    GetPair(id string) (a, b *User, err error)\n",
        "    GetOther(id string) (o *Other, err error)\n",
        "}\n\n",
        "func Run(s Store) {\n",
        "    u, _ := s.GetNamed(\"1\")\n",
        "    u.Touch()\n",
        "    a, b, _ := s.GetPair(\"2\")\n",
        "    a.Touch()\n",
        "    b.Touch()\n",
        "    o, _ := s.GetOther(\"3\")\n",
        "    o.Touch()\n",
        "}\n",
    );
    for (needle, ident) in [("u.Touch()", "u"), ("a.Touch()", "a"), ("b.Touch()", "b")] {
        let tys = resolve_ident_types_with_index(go_src, BracesLang::Go, needle, ident)?;
        assert!(
            tys.iter().any(|t| t == "User" || t == "*User"),
            "Go named multi-return `{ident}` must infer User: {tys:?}"
        );
    }
    let o_tys = resolve_ident_types_with_index(go_src, BracesLang::Go, "o.Touch()", "o")?;
    assert!(
        !o_tys.iter().any(|t| t == "User" || t == "*User"),
        "Go Other named return must not infer User: {o_tys:?}"
    );
    Ok(())
}
