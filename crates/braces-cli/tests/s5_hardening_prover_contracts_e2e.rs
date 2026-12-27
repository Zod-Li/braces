#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

const DANGEROUS_ENV_VARS: &[&str] = &[
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "LEAN_PATH",
    "COQPATH",
    "ROCQPATH",
    "OCAMLPATH",
    "COQFLAGS",
    "ROCQFLAGS",
    "PYTHONPATH",
    #[cfg(not(target_os = "linux"))]
    "LD_PRELOAD",
    #[cfg(not(target_os = "macos"))]
    "DYLD_INSERT_LIBRARIES",
    "KANI_ARGS",
];

fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

fn make_exec(path: &Path, body: &str) -> Result<String, Box<dyn std::error::Error>> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    let out = Command::new("shasum").args(["-a", "256"]).arg(path).output()?;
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

fn run_with_poisoned_env(
    repo: &Path,
    extra_env: &[(&str, &Path)],
    args: &[&str],
) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(BRACES_BIN);
    cmd.env_remove("BRACES_AGENT_CONTEXT").current_dir(repo).args(args);
    for var in DANGEROUS_ENV_VARS {
        cmd.env(var, "POISON");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
}

fn base_manifest(toolchains: &str) -> String {
    format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"s5-hardening-mocks\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[formal.toolchains]\n{toolchains}\n",
        ),
        toolchains = toolchains
    )
}

fn env_guard_snippet() -> String {
    let mut s = String::new();
    for var in DANGEROUS_ENV_VARS {
        let _ = writeln!(
            s,
            "if [ \"${{{var}:-}}\" = \"POISON\" ]; then echo \"LEAKED:{var}\" >&2; exit 9; fi"
        );
    }
    s
}

fn parse_receipt_json(out: &Output, label: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "{label} invalid json ({e}): rc={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

#[test]
fn s5_mock_crosshair_verus_kani_positive_evidence_and_env_sanitization() -> TestResult {
    let outer = TempDir::new()?;
    let tools = outer.path().join("tools");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&tools)?;
    fs::create_dir_all(&repo)?;
    let guard = env_guard_snippet();

    let ch_empty = tools.join("ch_empty.sh");
    let sha_ch_empty = make_exec(&ch_empty, &format!("#!/bin/sh\n{guard}echo 'ok'\nexit 0\n"))?;
    let ch_bad = tools.join("ch_bad.sh");
    let sha_ch_bad = make_exec(
        &ch_bad,
        &format!("#!/bin/sh\n{guard}echo 'Confirmed over all paths'\necho 'Not confirmed'\nexit 0\n"),
    )?;
    let ch_ok = tools.join("ch_ok.sh");
    let sha_ch_ok = make_exec(
        &ch_ok,
        &format!("#!/bin/sh\n{guard}echo 'Confirmed over all paths'\nexit 0\n"),
    )?;

    let v_empty = tools.join("v_empty.sh");
    let sha_v_empty = make_exec(&v_empty, &format!("#!/bin/sh\n{guard}echo 'verification results:: 0 verified, 0 errors'\nexit 0\n"))?;
    let v_ok = tools.join("v_ok.sh");
    let verus_ok_sha = make_exec(&v_ok, &format!("#!/bin/sh\n{guard}echo 'verification results:: 3 verified, 0 errors'\nexit 0\n"))?;

    let k_bare = tools.join("k_bare.sh");
    let sha_k_bare = make_exec(&k_bare, &format!("#!/bin/sh\n{guard}printf 'REACHABLE\\nVERIFICATION:- SUCCESSFUL\\n'\nexit 0\n"))?;
    let k_failed = tools.join("k_failed.sh");
    let sha_k_failed = make_exec(&k_failed, &format!("#!/bin/sh\n{guard}printf 'FAILED check\\nComplete - 1\\nVERIFICATION:- SUCCESSFUL\\n'\nexit 0\n"))?;
    let k_zero = tools.join("k_zero.sh");
    let sha_k_zero = make_exec(&k_zero, &format!("#!/bin/sh\n{guard}printf 'SUMMARY: ** 0 of 0 failed\\nVERIFICATION:- SUCCESSFUL\\n'\nexit 0\n"))?;
    let k_ok = tools.join("k_ok.sh");
    let kani_ok_sha = make_exec(&k_ok, &format!("#!/bin/sh\n{guard}printf 'SUMMARY: ** 0 of 2 failed\\nVERIFICATION:- SUCCESSFUL\\n'\nexit 0\n"))?;

    write_file(&repo, "src/ok.py", "import deal\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x if x >= 0 else -x\n")?;
    write_file(&repo, "src/ok.rs", "#[kani::proof]\npub fn p() { let x: u32 = kani::any(); assert!(x == x); }\n")?;

    // CrossHair: empty -> fail, mixed Not confirmed -> fail, Confirmed -> pass.
    for (bin, sha, exp_status, exp_ok) in [
        (&ch_empty, &sha_ch_empty, "failed", false),
        (&ch_bad, &sha_ch_bad, "failed", false),
        (&ch_ok, &sha_ch_ok, "passed", true),
    ] {
        write_file(&repo, "braces.toml", &base_manifest(&format!("crosshair = \"{sha}\"")))?;
        let out = run_with_poisoned_env(
            &repo,
            &[("CROSSHAIR_BIN", bin)],
            &["formal", "verify", "--driver", "crosshair", "--target", "src/ok.py", "--format", "json"],
        )?;
        let json = parse_receipt_json(&out, "crosshair")?;
        assert_eq!(out.status.success(), exp_ok, "crosshair stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(json["status"], exp_status, "json={json}");
    }

    // Verus: 0 verified -> fail, 3 verified -> pass (code_proved).
    for (bin, sha, exp_status, exp_level) in [
        (&v_empty, &sha_v_empty, "failed", "unverified"),
        (&v_ok, &verus_ok_sha, "passed", "code_proved"),
    ] {
        write_file(&repo, "braces.toml", &base_manifest(&format!("verus = \"{sha}\"")))?;
        let out = run_with_poisoned_env(
            &repo,
            &[("VERUS_BIN", bin)],
            &["formal", "verify", "--driver", "verus", "--target", "src/ok.rs", "--format", "json"],
        )?;
        let json = parse_receipt_json(&out, "verus")?;
        assert_eq!(json["status"], exp_status, "json={json} stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(json["granted_assurance"], exp_level, "json={json}");
    }

    // Kani: bare REACHABLE -> invalid_proof_artifact, FAILED -> failed, 0 of 0 -> invalid_proof_artifact, 0 of 2 -> passed.
    for (bin, sha, exp_status, exp_level) in [
        (&k_bare, &sha_k_bare, "invalid_proof_artifact", "unverified"),
        (&k_failed, &sha_k_failed, "failed", "unverified"),
        (&k_zero, &sha_k_zero, "invalid_proof_artifact", "unverified"),
        (&k_ok, &kani_ok_sha, "passed", "code_bounded_checked"),
    ] {
        write_file(&repo, "braces.toml", &base_manifest(&format!("kani = \"{sha}\"")))?;
        let out = run_with_poisoned_env(
            &repo,
            &[("KANI_BIN", bin)],
            &["formal", "verify", "--driver", "kani", "--target", "src/ok.rs", "--format", "json"],
        )?;
        let json = parse_receipt_json(&out, "kani")?;
        assert_eq!(json["status"], exp_status, "json={json} stderr={}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(json["granted_assurance"], exp_level, "json={json}");
    }
    Ok(())
}

#[test]
fn s5_mock_lean4_namespace_zero_thm_bad_mod_rocq_tempdir_and_apalache_args() -> TestResult {
    let outer = TempDir::new()?;
    let tools = outer.path().join("tools");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&tools)?;
    fs::create_dir_all(&repo)?;
    let guard = env_guard_snippet();

    let lean_mock = tools.join("lean_mock.sh");
    let lean_script = format!(
        "#!/bin/sh\n{guard}if [ \"$1\" = \"-o\" ]; then touch \"$2\"; exit 0; fi\n\
         grep -q '#print axioms Foo.Bar.my_thm' \"$1\" || {{ echo 'missing ns axiom print' >&2; exit 2; }}\n\
         echo \"'Foo.Bar.my_thm' depends on axioms: [propext]\"\nexit 0\n"
    );
    let sha_lean = make_exec(&lean_mock, &lean_script)?;
    let chk_mock = tools.join("chk_mock.sh");
    let sha_chk = make_exec(&chk_mock, "#!/bin/sh\nexit 0\n")?;

    write_file(&repo, "src/t.rs", "pub fn id(x: u32) -> u32 { x }\n")?;
    let rs_sha_out = Command::new("shasum").args(["-a", "256"]).arg(repo.join("src/t.rs")).output()?;
    let rs_sha = String::from_utf8(rs_sha_out.stdout)?.split_whitespace().next().ok_or("no sha")?.to_owned();

    write_file(
        &repo,
        "proofs/Good.lean",
        &format!(
            "-- source_sha256: {rs_sha}\nnamespace Foo\nnamespace Bar\n@[simp] private noncomputable theorem my_thm : True := trivial\nend Bar\nend Foo\n"
        ),
    )?;
    write_file(&repo, "proofs/ZeroThm.lean", &format!("-- source_sha256: {rs_sha}\ndef x : Nat := 1\n"))?;
    write_file(&repo, "proofs/Bad-Mod.lean", &format!("-- source_sha256: {rs_sha}\ntheorem t : True := trivial\n"))?;

    write_file(
        &repo,
        "braces.toml",
        &base_manifest(&format!("lean4 = \"{sha_lean}\"\nlean4checker = \"{sha_chk}\"")),
    )?;
    for (proof, exp_status) in [
        ("proofs/Good.lean", "passed"),
        ("proofs/ZeroThm.lean", "failed"),
        ("proofs/Bad-Mod.lean", "failed"),
    ] {
        let out = run_with_poisoned_env(
            &repo,
            &[("LEAN_BIN", &lean_mock), ("LEAN4CHECKER_BIN", &chk_mock)],
            &["formal", "verify", "--driver", "aeneas-lean4", "--target", "src/t.rs", "--proof", proof, "--format", "json"],
        )?;
        let json = parse_receipt_json(&out, proof)?;
        assert_eq!(json["status"], exp_status, "proof={proof} json={json}");
    }

    // Rocq: isolated TempDir cwd != repo_root, coqchk -silent -o <mod>.
    let coqc_mock = tools.join("coqc_mock.sh");
    let sha_coqc = make_exec(
        &coqc_mock,
        &format!("#!/bin/sh\n{guard}if [ \"$(pwd)\" = \"{}\" ]; then echo 'NOT_ISOLATED' >&2; exit 4; fi\necho 'Closed under the global context'\nexit 0\n", repo.display()),
    )?;
    let coqchk_mock = tools.join("coqchk_mock.sh");
    let sha_coqchk = make_exec(
        &coqchk_mock,
        "#!/bin/sh\nif [ \"$1\" != \"-silent\" ] || [ \"$2\" != \"-o\" ]; then echo 'BAD_FLAGS' >&2; exit 5; fi\nexit 0\n",
    )?;
    write_file(&repo, "proofs/Ok.v", "Theorem ok : True. Proof. exact I. Qed.\n")?;
    write_file(&repo, "braces.toml", &base_manifest(&format!("rocq = \"{sha_coqc}\"\ncoqchk = \"{sha_coqchk}\"")))?;
    let rocq_out = run_with_poisoned_env(
        &repo,
        &[("ROCQ_BIN", &coqc_mock), ("COQCHK_BIN", &coqchk_mock)],
        &["formal", "verify", "--driver", "rocq", "--target", "proofs/Ok.v", "--format", "json"],
    )?;
    let rocq_json = parse_receipt_json(&rocq_out, "rocq")?;
    assert_eq!(rocq_json["status"], "passed", "rocq={rocq_json} stderr={}", String::from_utf8_lossy(&rocq_out.stderr));

    // Apalache: checks --out-dir=..., -- before module_path, and sanitized env.
    let apa_mock = tools.join("apa_mock.sh");
    let sha_apa = make_exec(
        &apa_mock,
        &format!(
            "#!/bin/sh\n{guard}echo \"$*\" | grep -q -- '--out-dir=' || exit 3\n\
             echo \"$*\" | grep -q -- ' -- ' || exit 4\n\
             echo 'The outcome is: NoError'\nexit 0\n"
        ),
    )?;
    write_file(
        &repo,
        "specs/Demo.tla",
        "---- MODULE Demo ----\n\\* @type: Int;\nVARIABLE x\nInit == x = 0\nNext == x' = x\nIndInv == x >= 0\n====\n",
    )?;
    let apa_out = run_with_poisoned_env(
        &repo,
        &[("APALACHE_BIN", &apa_mock)],
        &["formal", "apalache", "--spec", "specs/Demo.tla", "--expected-sha256", &sha_apa],
    )?;
    assert!(
        apa_out.status.success(),
        "apalache mock failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apa_out.stdout),
        String::from_utf8_lossy(&apa_out.stderr)
    );
    Ok(())
}
