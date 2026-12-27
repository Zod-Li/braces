use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use proptest::collection::vec as prop_vec;
use proptest::prelude::{
    Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
};
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), TestCaseError> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
    fs::write(&full, content).map_err(|e| TestCaseError::fail(e.to_string()))
}

fn run_braces(args: &[&str]) -> Result<Output, TestCaseError> {
    Command::new(BRACES_BIN)
        .args(args)
        .output()
        .map_err(|e| TestCaseError::fail(format!("failed to invoke braces: {e}")))
}



// ============================================================================
// PBT-14: Sliced Stage-2 Cache Locality vs 2-Hop Transitive Type Soundness
// ============================================================================








// ============================================================================
// PBT-15: Toolchain Merkle Cache Accuracy & Never-Cache-Failure State Machine
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum TcOp {
    RunPass,
    RunFail,
    EditSource { pass: bool },
    EditManifest { pass: bool },
}

fn arb_tc_ops() -> impl Strategy<Value = Vec<TcOp>> {
    let op = prop_oneof![
        proptest::strategy::Just(TcOp::RunPass),
        proptest::strategy::Just(TcOp::RunFail),
        any::<bool>().prop_map(|pass| TcOp::EditSource { pass }),
        any::<bool>().prop_map(|pass| TcOp::EditManifest { pass }),
    ];
    prop_vec(op, 3..=4)
}

fn read_counter(path: &Path) -> Result<u64, TestCaseError> {
    let raw = fs::read_to_string(path).map_err(|e| TestCaseError::fail(e.to_string()))?;
    raw.trim()
        .parse::<u64>()
        .map_err(|e| TestCaseError::fail(format!("invalid counter `{raw}`: {e}")))
}

fn setup_pbt15_workspace(
    repo_root: &Path,
    state_root: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf), TestCaseError> {
    let counter_path = state_root.join("counter.txt");
    let mode_path = state_root.join("mode.txt");
    let script_path = state_root.join("tc_counter.sh");

    fs::write(&counter_path, "0\n").map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(&mode_path, "pass\n").map_err(|e| TestCaseError::fail(e.to_string()))?;

    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         c=$(cat \"{}\")\n\
         c=$((c + 1))\n\
         printf '%s\\n' \"$c\" > \"{}\"\n\
         mode=$(cat \"{}\")\n\
         if [ \"$mode\" = \"pass\" ]; then\n\
             exit 0\n\
         fi\n\
         echo \"src/lib.rs:1:1: error[E0308]: synthetic pbt15 typecheck failure\" >&2\n\
         exit 1\n",
        counter_path.display(),
        counter_path.display(),
        mode_path.display(),
    );
    fs::write(&script_path, script).map_err(|e| TestCaseError::fail(e.to_string()))?;

    let braces_toml = format!(
        "schema_version = \"2.0\"\n\
         [project]\nname = \"pbt15\"\n\
         [rules]\nuse_builtin_packs = false\n\
         [daemon]\nenabled = true\n\
         [architecture.dag]\nenabled = false\n\
         [toolchain]\n\
         typecheck_commands = [[\"/bin/sh\", \"{}\"]]\n\
         format_check_commands = [[\"/bin/sh\", \"-c\", \"exit 0\"]]\n",
        script_path.display()
    );
    write_rel(repo_root, "braces.toml", &braces_toml)?;
    write_rel(
        repo_root,
        "Cargo.toml",
        "[package]\nname = \"prop-tc-pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_rel(
        repo_root,
        "src/lib.rs",
        "pub fn prop_tc_rev() -> i64 {\n    let base = 10;\n    base + 0\n}\n",
    )?;
    Ok((counter_path, mode_path))
}

// ============================================================================
// PBT-16: PostTool DeadSymbol Exemption + Bidirectional Anchor Contract Block
// ============================================================================









proptest! {
    #![proptest_config(det_cfg(2, 0x1015_2026_0015))]

    #[test]
    fn pbt15_toolchain_merkle_cache_and_never_cache_failure(ops in arb_tc_ops()) {
        let repo_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let state_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo_root = repo_tmp.path();
        let root_str = repo_root.to_string_lossy().to_string();
        let (counter_path, mode_path) = setup_pbt15_workspace(repo_root, state_tmp.path())?;

        let mut src_rev: u32 = 0;
        let mut manifest_rev: u32 = 0;
        let mut last_passed: Option<(u32, u32)> = None;

        for (step, op) in ops.iter().enumerate() {
            let want_pass = match *op {
                TcOp::RunPass => true,
                TcOp::RunFail => false,
                TcOp::EditSource { pass } => {
                    src_rev += 1;
                    write_rel(
                        repo_root,
                        "src/lib.rs",
                        &format!(
                            "pub fn prop_tc_rev() -> i64 {{\n    let base = 10;\n    base + {src_rev}\n}}\n"
                        ),
                    )?;
                    pass
                }
                TcOp::EditManifest { pass } => {
                    manifest_rev += 1;
                    write_rel(
                        repo_root,
                        "Cargo.toml",
                        &format!(
                            "[package]\nname = \"prop-tc-pkg\"\nversion = \"0.1.{manifest_rev}\"\nedition = \"2024\"\n"
                        ),
                    )?;
                    pass
                }
            };
            fs::write(&mode_path, if want_pass { "pass\n" } else { "fail\n" })
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let before = read_counter(&counter_path)?;
            let out = run_braces(&[
                "gate",
                "--toolchain",
                "--path",
                &root_str,
                "--format",
                "json",
            ])?;
            let after = read_counter(&counter_path)?;
            let delta = after.saturating_sub(before);

            let expected_hit = last_passed == Some((src_rev, manifest_rev));
            let expected_delta = u64::from(!expected_hit);
            prop_assert_eq!(
                delta,
                expected_delta,
                "step {} ({:?}) counter delta mismatch (src_rev={}, manifest_rev={}, last_passed={:?})",
                step,
                op,
                src_rev,
                manifest_rev,
                last_passed
            );

            if expected_hit {
                prop_assert!(
                    out.status.success(),
                    "step {} cached pass should exit 0, got {:?}",
                    step,
                    out.status.code()
                );
            } else if want_pass {
                prop_assert!(
                    out.status.success(),
                    "step {} passing toolchain should exit 0, stderr={}",
                    step,
                    String::from_utf8_lossy(&out.stderr)
                );
                last_passed = Some((src_rev, manifest_rev));
            } else {
                prop_assert!(
                    !out.status.success(),
                    "step {} failing toolchain should exit non-zero",
                    step
                );
            }
        }
    }
}

