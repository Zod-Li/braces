use std::fs;
use std::path::PathBuf;

use braces_formal::{
    ProverExecCtx, TlcExecCtx, TlcToolchain, audit_crosshair_python_source,
    audit_kani_rust_source, audit_lean4_source, audit_rocq_source, audit_verus_source,
    discover_spec_suite, generate_refinement_harnesses, run_tlc_model_check,
    validate_lean4_print_axioms, verify_aeneas_lean4, verify_rocq,
};
use braces_ir::{AssuranceLevel, DaemonConfig, FormalConfig, FormalProfile};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(path: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    let out = std::process::Command::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()?;
    if !out.status.success() {
        return Err("shasum failed".into());
    }
    let text = String::from_utf8(out.stdout)?;
    Ok(text
        .split_whitespace()
        .next()
        .ok_or("missing shasum digest")?
        .to_owned())
}

#[test]
fn s5_lean4_extended_forbidden_words_multiline_axioms_and_import_depth() -> TestResult {
    for kw in [
        "eval",
        "elab",
        "macro",
        "syntax",
        "initialize",
        "builtin_initialize",
        "run_cmd",
        "run_elab",
        "meta",
        "addDecl",
        "axiomDecl",
        "ofReduceBool",
        "trustCompiler",
        "mkSorry",
        "export",
    ] {
        let src = format!("def bad : Nat := {kw}\n");
        let hits = audit_lean4_source(&src);
        assert!(
            hits.iter().any(|h| h.contains(kw)),
            "Lean 4 forbidden word `{kw}` must be rejected: {hits:?}"
        );
    }

    let multiline_ok = "'thm' depends on axioms: [\n  propext,\n  Quot.sound\n]\n";
    assert_eq!(validate_lean4_print_axioms(multiline_ok), [] as [String; 0]);

    let multiline_bad = "'thm' depends on axioms: [\n  propext,\n  sorryAx\n]\n";
    assert_ne!(validate_lean4_print_axioms(multiline_bad), [] as [String; 0]);

    let unclosed = "'thm' depends on axioms: [\n  propext\n";
    assert_ne!(validate_lean4_print_axioms(unclosed), [] as [String; 0]);

    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src"))?;
    fs::create_dir_all(repo.join("proofs"))?;
    let rs = repo.join("src/d.rs");
    fs::write(&rs, "pub fn id(x: u32) -> u32 { x }\n")?;
    let sha = sha256_hex(&rs)?;
    for i in 0..=9 {
        let body = if i == 0 {
            format!("-- source_sha256: {sha}\nimport M1\ntheorem ok : True := trivial\n")
        } else if i < 9 {
            format!("import M{}\ntheorem t{i} : True := trivial\n", i + 1)
        } else {
            "theorem leaf : True := trivial\n".to_owned()
        };
        fs::write(repo.join(format!("proofs/M{i}.lean")), body)?;
    }
    let cfg = FormalConfig::default();
    let rec = verify_aeneas_lean4(&ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &rs,
        proof_path: Some(&repo.join("proofs/M0.lean")),
    })?;
    assert_eq!(rec.status, "invalid_proof_artifact");
    assert_eq!(rec.granted_assurance, AssuranceLevel::Unverified);
    assert!(
        rec.rejection_reasons.iter().any(|r| r.contains("depth limit")),
        "expected import depth limit reason: {:?}",
        rec.rejection_reasons
    );
    Ok(())
}

#[test]
fn s5_rocq_extended_forbidden_words_import_depth_and_dot_modules() -> TestResult {
    for bad in [
        "Definition x := bypass_check 1.\n",
        "Redirect \"out\" Print nat.\n",
        "Primitive p := #nat.\n",
        "Register bool as kernel.bool.\n",
        "Drop.\n",
        "Cd \"/tmp\".\n",
        "Declare ML Module \"evil\".\n",
    ] {
        let hits = audit_rocq_source(bad);
        assert_ne!(hits, [] as [String; 0], "Rocq must reject: {bad}");
    }

    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("proofs"))?;
    for i in 0..=9 {
        let body = if i < 9 {
            format!("Require Import R{}.\nTheorem t{i} : True. Proof. exact I. Qed.\n", i + 1)
        } else {
            "Theorem leaf : True. Proof. exact I. Qed.\n".to_owned()
        };
        fs::write(repo.join(format!("proofs/R{i}.v")), body)?;
    }
    let cfg = FormalConfig::default();
    let rec = verify_rocq(&ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &repo.join("proofs/R0.v"),
        proof_path: None,
    })?;
    assert_eq!(rec.status, "invalid_proof_artifact");
    assert_eq!(rec.granted_assurance, AssuranceLevel::Unverified);
    assert!(
        rec.rejection_reasons.iter().any(|r| r.contains("depth limit")),
        "expected Rocq import depth limit reason: {:?}",
        rec.rejection_reasons
    );

    // Relative dot/dotdot module refs must be skipped without escaping repo.
    let dot_v = repo.join("proofs/Dot.v");
    fs::write(
        &dot_v,
        "Require Import ../outside.\nRequire Import .hidden.\nTheorem ok : True. Proof. exact I. Qed.\n",
    )?;
    let dot_rec = verify_rocq(&ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &dot_v,
        proof_path: None,
    })?;
    assert_ne!(dot_rec.status, "invalid_proof_artifact", "dot refs should be skipped: {dot_rec:?}");
    Ok(())
}

#[test]
fn s5_crosshair_verus_and_kani_new_hardening_guards() {
    // CrossHair guards.
    for bad_py in [
        "# CROSSHAIR: OFF\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
        "#CrossHair:Off\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
        "def fake_doc(x: int) -> int:\n    s = \"post: x >= 0\"\n    return x\n",
        "import deal\n@deal.post(lambda r: True)\ndef f(x: int) -> int:\n    return x\n",
        "import deal\n@deal.ensure(lambda x, result: True)\ndef f(x: int) -> int:\n    return x\n",
        "import deal\n@deal.pre(lambda x: (False))\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
        "import deal\n@deal.pre(lambda x: not True)\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
    ] {
        assert_ne!(
            audit_crosshair_python_source(bad_py),
            [] as [String; 0],
            "CrossHair must reject:\n{bad_py}"
        );
    }
    let valid_doc = "def ok(x: int) -> int:\n    \"\"\"ensures: __return__ >= 0\"\"\"\n    return x if x >= 0 else -x\n";
    assert_eq!(audit_crosshair_python_source(valid_doc), [] as [String; 0]);

    // Verus guards.
    for bad_v in [
        "#[verifier::external_trait_specification]\npub trait T {}\n",
        "#[verifier::exec_allows_no_decreases_clause]\npub fn loop_fn() {}\n",
        "#[verifier::no_verify]\npub fn skip_fn() {}\n",
        "#[verifier(external_body)]\npub fn old_ext() {}\n",
        "#[verifier(external)]\npub fn old_ext2() {}\n",
        "#[verifier(external_fn_specification)]\npub fn old_ext3() {}\n",
        "#[verifier(external_type_specification)]\npub struct OldExt(u32);\n",
        "extern \"C\" { fn ffi(); }\n",
    ] {
        assert_ne!(
            audit_verus_source(bad_v, "src/v.rs", &[], None, "2026-12-26"),
            [] as [String; 0],
            "Verus must reject:\n{bad_v}"
        );
    }

    // Kani guards.
    for bad_k in [
        "#[kani::proof]\npub fn p() { unsafe { let _ = 1; } }\n",
        "#[kani::proof]\npub fn p() { std::hint::unreachable_unchecked(); }\n",
        "#[kani::proof]\npub fn p() { let _ = std::mem::MaybeUninit::<u32>::uninit().assume_init(); }\n",
        "#[kani::proof]\n#[unwind(0)]\npub fn p() { assert!(1 == 1); }\n",
        "#[kani::proof]\n#[kani::unwind(0)]\npub fn p() { assert!(1 == 1); }\n",
    ] {
        assert_ne!(audit_kani_rust_source(bad_k), [] as [String; 0], "Kani must reject:\n{bad_k}");
    }
}

#[test]
fn s5_harness_gen_exact_ctor_excludes_classvar_initvar_and_template_header() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("src/types.rs"),
        concat!(
            "pub struct Foo(u32);\n",
            "impl FooBar {\n",
            "    pub fn try_new(v: u32) -> Result<Self, &'static str> { Ok(Self(v)) }\n",
            "}\n",
            "impl Foo {\n",
            "    pub fn new(v: u32) -> Result<Self, &'static str> { Ok(Self(v)) }\n",
            "}\n",
            "pub struct FooBar(u32);\n",
        ),
    )?;
    fs::write(
        repo.join("src/models.py"),
        concat!(
            "from dataclasses import dataclass, InitVar\n",
            "from typing import ClassVar\n",
            "@dataclass(frozen=True)\n",
            "class Account:\n",
            "    tag: ClassVar[str] = 'acct'\n",
            "    seed: InitVar[int]\n",
            "    balance: int\n",
        ),
    )?;

    let rep = generate_refinement_harnesses(repo, None)?;
    let foo = rep
        .generated
        .iter()
        .find(|h| h.target_lang == "rust" && h.type_name == "Foo")
        .ok_or("missing Foo harness")?;
    assert!(foo.content.contains("TEMPLATE ONLY"), "missing TEMPLATE ONLY: {}", foo.content);
    assert!(
        foo.content.contains("Foo::new(") && !foo.content.contains("Foo::try_new("),
        "Foo ctor must match Foo impl exactly, not FooBar: {}",
        foo.content
    );

    let acct = rep
        .generated
        .iter()
        .find(|h| h.target_lang == "python" && h.type_name == "Account")
        .ok_or("missing Account harness")?;
    assert!(acct.content.contains("TEMPLATE ONLY"), "missing TEMPLATE ONLY: {}", acct.content);
    assert!(
        acct.content.contains("balance: int"),
        "expected real field balance: {}",
        acct.content
    );
    assert!(
        !acct.content.contains("tag:") && !acct.content.contains("seed:"),
        "ClassVar and InitVar must be excluded from harness signature: {}",
        acct.content
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn s5_tlc_runner_rejects_symlink_cfg_via_bounded_regular_file() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(repo.join("specs"))?;
    fs::create_dir_all(&outside)?;
    let tla = repo.join("specs/Mini.tla");
    fs::write(
        &tla,
        "---- MODULE Mini ----\nVARIABLE x\nInit == x = 0\nNext == x' = x\n====\n",
    )?;
    let real_cfg = outside.join("real.cfg");
    fs::write(&real_cfg, "INIT Init\nNEXT Next\n")?;
    let sym_cfg = repo.join("specs/Mini.cfg");
    symlink(&real_cfg, &sym_cfg)?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: false,
        cache_dir: None,
    };
    let tc = TlcToolchain {
        java_bin: PathBuf::from("/usr/bin/java"),
        tlc_jar: repo.join("missing.jar"),
        community_jar: None,
        toolchain_blake3: "0".repeat(64),
    };
    let suite = discover_spec_suite(&repo, &formal_cfg)?;
    let spec = suite.specs.first().ok_or("missing Mini spec")?;
    let ctx = TlcExecCtx {
        repo_root: &repo,
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &tc,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };
    let res = run_tlc_model_check(&ctx, spec, &sym_cfg);
    assert!(res.is_err(), "symlinked .cfg must be rejected by read_bounded_regular_file");
    Ok(())
}
