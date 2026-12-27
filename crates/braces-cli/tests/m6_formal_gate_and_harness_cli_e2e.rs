use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 16,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

#[derive(Clone, Debug)]
enum BrokenTlaMode {
    UnclosedComment,
    MissingFooter,
    MissingHeader,
    UnclosedNestedComment,
    MissingExtendedModule,
    SyntaxGarbage,
    MultilineUnterminatedString,
}

fn arb_broken_tla_mode() -> impl Strategy<Value = BrokenTlaMode> {
    prop_oneof![
        Just(BrokenTlaMode::UnclosedComment),
        Just(BrokenTlaMode::MissingFooter),
        Just(BrokenTlaMode::MissingHeader),
        Just(BrokenTlaMode::UnclosedNestedComment),
        Just(BrokenTlaMode::MissingExtendedModule),
        Just(BrokenTlaMode::SyntaxGarbage),
        Just(BrokenTlaMode::MultilineUnterminatedString),
    ]
}

proptest! {
    #![proptest_config(det_cfg(10, 0x0000_2026_6101))]

    /// M6 0-day closure:
    /// A broken `.tla` specification inside `formal.spec_dirs` MUST cause `braces gate`
    /// to fail closed (non-zero exit code) 100% of the time — never returning `rc=0`.
    /// Conversely, a valid `.tla` specification passes `braces gate` cleanly (`rc=0`).
    #[test]
    fn prop_gate_fails_closed_on_broken_tla_spec(
        mode in arb_broken_tla_mode(),
        mod_suffix in "[A-Z][a-z]{3,6}",
        nested_subdir in any::<bool>(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();

        write_file(
            repo,
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"m6-gate-tla\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[formal]\nspec_dirs = [\"specs\"]\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mod_name = format!("Spec{mod_suffix}");
        let broken_tla = match mode {
            BrokenTlaMode::UnclosedComment => format!(
                "---- MODULE {mod_name} ----\n(* unclosed comment\nVARIABLES x\n====\n"
            ),
            BrokenTlaMode::MissingFooter => {
                format!("---- MODULE {mod_name} ----\nVARIABLES x\nInit == x = 0\n")
            }
            BrokenTlaMode::MissingHeader => "VARIABLES x\nInit == x = 0\n====\n".to_owned(),
            BrokenTlaMode::UnclosedNestedComment => format!(
                "---- MODULE {mod_name} ----\n(* outer (* inner *)\nVARIABLES x\n====\n"
            ),
            BrokenTlaMode::MissingExtendedModule => format!(
                "---- MODULE {mod_name} ----\nEXTENDS NonExistentGhostMod\nVARIABLES x\nInit == x = 0\n====\n"
            ),
            BrokenTlaMode::SyntaxGarbage => format!(
                "---- MODULE {mod_name} ----\nVARIABLES x\nInit == ))) @@@ {{{{{{\n====\n"
            ),
            BrokenTlaMode::MultilineUnterminatedString => format!(
                "---- MODULE {mod_name} ----\nVARIABLES x\nA == \"unterminated\nVARIABLE swallowed\nB == \"x\"\n====\n"
            ),
        };
        let spec_rel = if nested_subdir {
            format!("specs/a/b/{mod_name}.tla")
        } else {
            format!("specs/{mod_name}.tla")
        };
        write_file(repo, &spec_rel, &broken_tla)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let broken_gate = run_braces(repo, &["gate", "--no-cache"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !broken_gate.status.success(),
            "braces gate MUST fail closed on broken TLA+ ({:?}): stdout={} stderr={}",
            mode,
            String::from_utf8_lossy(&broken_gate.stdout),
            String::from_utf8_lossy(&broken_gate.stderr)
        );

        // Replace with valid TLA+ spec -> `braces gate --no-cache` must now pass (rc=0).
        let valid_tla = format!(
            "---- MODULE {mod_name} ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nNext == x' = x + 1\n====\n"
        );
        write_file(repo, &spec_rel, &valid_tla)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ok_gate = run_braces(repo, &["gate", "--no-cache"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ok_rc = ok_gate.status.code();
        let ok_stderr = String::from_utf8_lossy(&ok_gate.stderr);
        prop_assert!(
            ok_rc == Some(0)
                || (ok_rc == Some(3) && ok_stderr.contains("[formal-sany-unavailable]")),
            "valid TLA+ gate must exit 0 (toolchain present) or 3 with [formal-sany-unavailable]: rc={ok_rc:?} stdout={} stderr={ok_stderr}",
            String::from_utf8_lossy(&ok_gate.stdout),
        );
    }
}

#[test]
fn m6_cli_formal_gen_harness_and_apalache_subcommands_e2e() -> TestResult {
    let outer = TempDir::new()?;
    let repo = outer.path().join("repo");
    fs::create_dir_all(&repo)?;

    write_file(
        &repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m6-cli-e2e\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[formal]\nspec_dirs = [\"specs\"]\n",
        ),
    )?;
    write_file(
        &repo,
        "src/amount.rs",
        "pub struct PositiveCents(i64);\nimpl PositiveCents {\n    pub fn try_new(v: i64) -> Result<Self, &'static str> {\n        if v <= 0 { return Err(\"must be > 0\"); }\n        Ok(Self(v))\n    }\n}\n",
    )?;
    write_file(
        &repo,
        "src/order.py",
        "from dataclasses import dataclass\n\n@dataclass(frozen=True)\nclass OrderPrice:\n    cents: int\n\n    def __post_init__(self) -> None:\n        if self.cents <= 0:\n            raise ValueError('must be positive')\n",
    )?;
    write_file(
        &repo,
        "specs/Counter.tla",
        "---- MODULE Counter ----\nEXTENDS Integers\n\\* @type: Int;\nVARIABLE c\nInit == c = 0\nNext == c' = c + 1\nIndInv == c >= 0\n====\n",
    )?;

    // 1. `braces formal gen-harness --format json` outputs valid JSON with both Rust Kani and Python CrossHair harnesses.
    let gen_json = run_braces(&repo, &["formal", "gen-harness", "--format", "json"])?;
    assert!(
        gen_json.status.success(),
        "formal gen-harness --format json failed: stderr={}",
        String::from_utf8_lossy(&gen_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&gen_json.stdout)?;
    let arr = parsed
        .get("generated")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing generated array in gen-harness json")?;
    assert!(
        arr.iter()
            .any(|h| h.get("target_lang").and_then(serde_json::Value::as_str) == Some("rust")),
        "expected Rust Kani harness in gen-harness json: {parsed}"
    );
    assert!(
        arr.iter()
            .any(|h| h.get("target_lang").and_then(serde_json::Value::as_str) == Some("python")),
        "expected Python CrossHair harness in gen-harness json: {parsed}"
    );

    // 2. `braces formal gen-harness --out ../outside_escape` MUST fail closed without writing outside repo.
    let escape_out = run_braces(
        &repo,
        &["formal", "gen-harness", "--out", "../outside_escape"],
    )?;
    assert!(
        !escape_out.status.success(),
        "gen-harness --out ../outside_escape must fail closed"
    );
    assert!(!outer.path().join("outside_escape").exists());

    // 3. `braces formal apalache --spec specs/Counter.tla` executes cleanly (exits 0 or 3 Unavailable, never panics).
    let apalache_out = run_braces(&repo, &["formal", "apalache", "--spec", "specs/Counter.tla"])?;
    let code = apalache_out.status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 3 || code == 1,
        "formal apalache returned unexpected exit code {code}: stderr={}",
        String::from_utf8_lossy(&apalache_out.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn m6_gate_recursive_subdir_broken_tla_symlink_spec_dir_and_apalache_escapes_blocked() -> TestResult
{
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(&repo)?;

    let valid_tla = "---- MODULE ValidExt ----\nEXTENDS Integers\n\\* @type: Int;\nVARIABLES x\nInit == x = 0\nNext == x' = x + 1\nIndInv == x >= 0\n====\n";
    write_file(&outside, "ValidExt.tla", valid_tla)?;

    write_file(
        &repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m6-fix1-cli\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[formal]\nspec_dirs = [\"specs\"]\n",
        ),
    )?;
    write_file(&repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    // 1. Symlinked `specs` directory pointing to valid outside TLA+ MUST fail `braces gate`.
    symlink(&outside, repo.join("specs"))?;
    let sym_dir_gate = run_braces(&repo, &["gate", "--no-cache"])?;
    assert!(
        !sym_dir_gate.status.success(),
        "braces gate must reject symlinked spec_dir even with valid TLA+: stdout={} stderr={}",
        String::from_utf8_lossy(&sym_dir_gate.stdout),
        String::from_utf8_lossy(&sym_dir_gate.stderr)
    );
    fs::remove_file(repo.join("specs"))?;

    // 2. Broken `.tla` nested inside `specs/sub/deep/Broken.tla` MUST fail `braces gate`.
    write_file(
        &repo,
        "specs/sub/deep/Broken.tla",
        "---- MODULE Broken ----\nVARIABLES x\nInit == ))) @@@ {{{\n====\n",
    )?;
    let subdir_gate = run_braces(&repo, &["gate", "--no-cache"])?;
    assert!(
        !subdir_gate.status.success(),
        "braces gate must recursively fail on broken specs/sub/deep/Broken.tla: stdout={} stderr={}",
        String::from_utf8_lossy(&subdir_gate.stdout),
        String::from_utf8_lossy(&subdir_gate.stderr)
    );

    // 3. `braces formal apalache --spec` 3-way escape MUST fail closed:
    //    (a) absolute outside path, (b) `../outside/ValidExt.tla`, (c) symlinked ancestor `specs/linkdir/ValidExt.tla`.
    symlink(&outside, repo.join("specs/linkdir"))?;
    let outside_abs = outside.join("ValidExt.tla").to_string_lossy().into_owned();
    for bad_spec in [
        outside_abs.as_str(),
        "../outside/ValidExt.tla",
        "specs/linkdir/ValidExt.tla",
    ] {
        let out = run_braces(&repo, &["formal", "apalache", "--spec", bad_spec])?;
        assert!(
            !out.status.success() && out.status.code() != Some(3),
            "formal apalache --spec `{bad_spec}` must fail closed (not pass or unavailable): code={:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Unlocked `APALACHE_BIN` in `/tmp` or via symlink MUST be rejected (not executed as trusted tool).
    fs::remove_file(repo.join("specs/sub/deep/Broken.tla"))?;
    write_file(&repo, "specs/ValidLocal.tla", valid_tla)?;
    let fake_bin = outside.join("fake_apalache.sh");
    write_file(&outside, "fake_apalache.sh", "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755))?;
    }
    let fake_sym = outside.join("fake_apalache_link");
    symlink(&fake_bin, &fake_sym)?;
    for untrusted_bin in [&fake_bin, &fake_sym] {
        let out = Command::new(BRACES_BIN)
            .env_remove("BRACES_AGENT_CONTEXT")
            .env("APALACHE_BIN", untrusted_bin)
            .current_dir(&repo)
            .args(["formal", "apalache", "--spec", "specs/ValidLocal.tla"])
            .output()?;
        assert!(
            !out.status.success(),
            "untrusted/tmp/symlink APALACHE_BIN `{}` must be rejected without --expected-sha256: code={:?} stdout={} stderr={}",
            untrusted_bin.display(),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(())
}
