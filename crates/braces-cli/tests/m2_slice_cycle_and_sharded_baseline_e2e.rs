use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use braces_ir::MAX_MANIFEST_BYTES;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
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

proptest! {
    #![proptest_config(det_cfg(6, 0x0000_2026_2010))]

    #[test]
    fn prop_cli_slice_vs_full_dag_same_layer_cycle_parity(
        inject_cycle in any::<bool>(),
        pkg_count in 2usize..=4usize,
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        // Build a pnpm multi-package TS workspace where ALL packages live in the SAME layer.
        write_file(repo, "pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let pkg_names: Vec<String> = (0..pkg_count).map(|i| format!("pkg{i}")).collect();
        let pkg_list = pkg_names
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");

        let manifest = format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"slice-cycle-pbt\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = true\n",
                "[[architecture.dag.layers]]\n",
                "name = \"L1_same\"\nrank = 1\npackages = [{pkgs}]\n",
            ),
            pkgs = pkg_list
        );
        write_file(repo, "braces.toml", &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        for i in 0..pkg_count {
            let pkg = &pkg_names[i];
            let next_dep = if i + 1 < pkg_count {
                Some(&pkg_names[i + 1])
            } else if inject_cycle {
                // Close same-layer cycle: pkg_{n-1} -> pkg_0.
                Some(&pkg_names[0])
            } else {
                None
            };

            let pkg_json = match next_dep {
                Some(dep) => format!(
                    r#"{{"name":"{pkg}","version":"1.0.0","dependencies":{{"{dep}":"workspace:*"}}}}"#
                ),
                None => format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#),
            };
            write_file(repo, &format!("packages/{pkg}/package.json"), &pkg_json)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let src_body = match next_dep {
                Some(dep) => format!(
                    "import {{ val as depVal }} from \"../../{dep}/src/index\";\nexport const val = depVal + 1;\n"
                ),
                None => "export const val = 1;\n".to_owned(),
            };
            write_file(repo, &format!("packages/{pkg}/src/index.ts"), &src_body)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }

        // 1. Full `braces dag --format json`.
        let dag_out = run_braces(repo, &["dag", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let dag_stdout = String::from_utf8_lossy(&dag_out.stdout);
        let dag_has_cycle = dag_stdout.contains("dag-cycle-detected");

        // 2. Single-file `braces check --slice --path packages/pkg0/src/index.ts --format json`.
        let slice_out = run_braces(
            repo,
            &[
                "check",
                "--slice",
                "--path",
                "packages/pkg0/src/index.ts",
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let slice_stdout = String::from_utf8_lossy(&slice_out.stdout);
        let slice_has_cycle = slice_stdout.contains("dag-cycle-detected");

        prop_assert_eq!(
            dag_has_cycle,
            inject_cycle,
            "full `braces dag` cycle detection mismatch (inject_cycle={}): stdout={} stderr={}",
            inject_cycle,
            dag_stdout,
            String::from_utf8_lossy(&dag_out.stderr)
        );
        prop_assert_eq!(
            slice_has_cycle,
            dag_has_cycle,
            "`braces check --slice` MUST match full `braces dag` on same-layer cross-package cycle (inject_cycle={}): slice={} dag={}",
            inject_cycle,
            slice_stdout,
            dag_stdout
        );
        if inject_cycle {
            prop_assert!(
                !slice_out.status.success(),
                "`braces check --slice` must exit non-zero when same-layer cross-package cycle exists"
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_2011))]

    #[test]
    fn prop_cli_sharded_baseline_suppress_prune_and_new_violation_block(
        pkg_a in "pkga[a-z]{2,4}",
        pkg_b in "pkgb[a-z]{2,4}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        write_file(
            repo,
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"sharded-pbt\"\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[ratchet]\nsharded_baseline_dir = \".braces/baseline\"\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Two packages with real Rust violations (`unwrap()`).
        let file_a = format!("crates/{pkg_a}/src/lib.rs");
        let file_b = format!("crates/{pkg_b}/src/lib.rs");
        write_file(repo, &file_a, "pub fn a(x: Option<i32>) -> i32 { x.unwrap() }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, &file_b, "pub fn b(x: Option<i32>) -> i32 { x.unwrap() }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. `--suppress-all` writes sorted per-package shard JSON files under `.braces/baseline/`.
        let sup_out = run_braces(repo, &["ratchet", "--suppress-all"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            sup_out.status.success(),
            "braces ratchet --suppress-all failed: stderr={}",
            String::from_utf8_lossy(&sup_out.stderr)
        );
        let shard_a = repo.join(format!(".braces/baseline/crates__{pkg_a}.json"));
        let shard_b = repo.join(format!(".braces/baseline/crates__{pkg_b}.json"));
        prop_assert!(shard_a.is_file(), "expected shard {}", shard_a.display());
        prop_assert!(shard_b.is_file(), "expected shard {}", shard_b.display());

        // 2. `braces check` passes against sharded suppression baseline.
        let chk_ok = run_braces(repo, &["check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            chk_ok.status.success(),
            "braces check should PASS after --suppress-all: stdout={} stderr={}",
            String::from_utf8_lossy(&chk_ok.stdout),
            String::from_utf8_lossy(&chk_ok.stderr)
        );

        // 3. Fix pkg_a completely, run `--prune-suppressions` -> shard_a deleted, shard_b preserved!
        write_file(repo, &file_a, "pub fn a(x: Option<i32>) -> i32 { x.unwrap_or(0) }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let prune_out = run_braces(repo, &["ratchet", "--prune-suppressions"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            prune_out.status.success(),
            "braces ratchet --prune-suppressions failed: stderr={}",
            String::from_utf8_lossy(&prune_out.stderr)
        );
        prop_assert!(
            !shard_a.exists(),
            "zero-debt shard `{}` must be deleted after --prune-suppressions",
            shard_a.display()
        );
        prop_assert!(shard_b.is_file(), "remaining debt shard must stay");

        // 4. Re-introducing violation in pruned pkg_a MUST fail `braces check`!
        write_file(repo, &file_a, "pub fn a(x: Option<i32>) -> i32 { x.unwrap() }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let chk_fail = run_braces(repo, &["check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !chk_fail.status.success(),
            "regression after --prune-suppressions MUST fail braces check: stdout={}",
            String::from_utf8_lossy(&chk_fail.stdout)
        );
    }
}

#[test]
fn cli_toml_waivers_allow_valid_and_block_expired_unknown_and_missing() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();

    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"waiver-cli\"\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[ratchet]\n",
            "waivers_file = \"config/braces_waivers.toml\"\n",
            "require_waiver_ids = true\n",
        ),
    )?;
    write_file(
        repo,
        "config/braces_waivers.toml",
        concat!(
            "[[waivers]]\n",
            "id = \"allow-legacy-ok\"\n",
            "rule = \"dead_code\"\n",
            "path_glob = \"src/**\"\n",
            "owner = \"@platform\"\n",
            "expires = \"2099-12-31\"\n",
            "reason = \"active migration\"\n\n",
            "[[waivers]]\n",
            "id = \"allow-expired\"\n",
            "rule = \"dead_code\"\n",
            "path_glob = \"src/**\"\n",
            "owner = \"@platform\"\n",
            "expires = \"2020-01-01\"\n",
            "reason = \"expired migration\"\n",
        ),
    )?;

    // 1. Valid unexpired waiver:<id> passes `braces check`.
    write_file(
        repo,
        "src/lib.rs",
        "#[allow(dead_code)] // waiver:allow-legacy-ok\npub fn ok() -> i32 { 1 }\n",
    )?;
    let pass_out = run_braces(repo, &["check", "--format", "json"])?;
    assert!(
        pass_out.status.success(),
        "valid unexpired waiver:<id> must pass check: stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );

    // 2. Expired waiver:<id> fails `braces check` with `waiver-expired`.
    write_file(
        repo,
        "src/lib.rs",
        "#[allow(dead_code)] // waiver:allow-expired\npub fn ok() -> i32 { 1 }\n",
    )?;
    let exp_out = run_braces(repo, &["check", "--format", "json"])?;
    assert!(!exp_out.status.success());
    assert!(
        String::from_utf8_lossy(&exp_out.stdout).contains("waiver-expired"),
        "expired waiver must emit waiver-expired: stdout={}",
        String::from_utf8_lossy(&exp_out.stdout)
    );

    // 3. Unknown waiver:<id> fails `braces check` with `waiver-unknown-id`.
    write_file(
        repo,
        "src/lib.rs",
        "#[allow(dead_code)] // waiver:nonexistent-999\npub fn ok() -> i32 { 1 }\n",
    )?;
    let unk_out = run_braces(repo, &["check", "--format", "json"])?;
    assert!(!unk_out.status.success());
    assert!(
        String::from_utf8_lossy(&unk_out.stdout).contains("waiver-unknown-id"),
        "unknown waiver must emit waiver-unknown-id: stdout={}",
        String::from_utf8_lossy(&unk_out.stdout)
    );

    // 4. Missing waiver:<id> fails `braces check` with `waiver-missing-id`.
    write_file(
        repo,
        "src/lib.rs",
        "#[allow(dead_code)]\npub fn ok() -> i32 { 1 }\n",
    )?;
    let miss_out = run_braces(repo, &["check", "--format", "json"])?;
    assert!(!miss_out.status.success());
    assert!(
        String::from_utf8_lossy(&miss_out.stdout).contains("waiver-missing-id"),
        "missing waiver id must emit waiver-missing-id: stdout={}",
        String::from_utf8_lossy(&miss_out.stdout)
    );

    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_2012))]

    #[test]
    fn prop_cli_waivers_symlink_and_oversized_rejected(
        extra_bytes in 64usize..=2048usize,
        symlink_to_dev_null in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Oversized `config/braces_waivers.toml` (> 1 MiB) MUST fail closed on both `check` and `check --slice`.
        let big_repo = tmp.path().join("big_repo");
        write_file(
            &big_repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[project]\nname = \"w-big\"\n[daemon]\nenabled = false\n[architecture.dag]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(&big_repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut big = b"# oversized waivers\n".to_vec();
        big.resize(
            usize::try_from(MAX_MANIFEST_BYTES).unwrap_or(1024 * 1024) + extra_bytes,
            b' ',
        );
        fs::create_dir_all(big_repo.join("config"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(big_repo.join("config/braces_waivers.toml"), &big)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let chk_big = run_braces(&big_repo, &["check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !chk_big.status.success(),
            "oversized braces_waivers.toml MUST fail closed on `braces check`"
        );
        let slice_big = run_braces(&big_repo, &["check", "--slice", "--path", "src/lib.rs"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !slice_big.status.success(),
            "oversized braces_waivers.toml MUST fail closed on `braces check --slice`"
        );

        // 2. Symlinked `config/braces_waivers.toml` MUST fail closed on both `check` and `check --slice`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sym_repo = tmp.path().join("sym_repo");
            write_file(
                &sym_repo,
                "braces.toml",
                "schema_version = \"2.0\"\n[project]\nname = \"w-sym\"\n[daemon]\nenabled = false\n[architecture.dag]\nenabled = false\n",
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            write_file(&sym_repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::create_dir_all(sym_repo.join("config"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let target = if symlink_to_dev_null {
                std::path::PathBuf::from("/dev/null")
            } else {
                let outside = tmp.path().join("outside_waivers.toml");
                fs::write(&outside, "waivers = []\n")
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                outside
            };
            symlink(&target, sym_repo.join("config/braces_waivers.toml"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let chk_sym = run_braces(&sym_repo, &["check", "--format", "json"])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                !chk_sym.status.success(),
                "symlinked braces_waivers.toml MUST fail closed on `braces check`"
            );
            let slice_sym = run_braces(&sym_repo, &["check", "--slice", "--path", "src/lib.rs"])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                !slice_sym.status.success(),
                "symlinked braces_waivers.toml MUST fail closed on `braces check --slice`"
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_2013))]

    #[test]
    fn prop_cli_waiver_never_launders_same_line_unwrap(
        wid in "w-[a-z]{3,6}-[0-9]{2}",
        fn_name in "fn_[a-z]{3,6}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        write_file(
            repo,
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"same-line-pbt\"\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[ratchet]\n",
                "waivers_file = \"config/braces_waivers.toml\"\n",
                "require_waiver_ids = true\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            repo,
            "config/braces_waivers.toml",
            &format!(
                concat!(
                    "[[waivers]]\n",
                    "id = \"{wid}\"\n",
                    "rule = \"dead_code\"\n",
                    "path_glob = \"src/**\"\n",
                    "owner = \"@sec\"\n",
                    "expires = \"2099-12-31\"\n",
                    "reason = \"waive dead_code only\"\n",
                ),
                wid = wid
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Valid waiver for `dead_code` on the SAME line as `.unwrap()` MUST NOT launder `.unwrap()`.
        let src = format!(
            "#[allow(dead_code)] pub fn {fn_name}(x: Option<i32>) -> i32 {{ x.unwrap() }} // waiver:{wid}\n"
        );
        write_file(repo, "src/lib.rs", &src).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let out = run_braces(repo, &["check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        prop_assert!(
            !out.status.success(),
            "same-line valid waiver for dead_code MUST NOT launder `.unwrap()`: stdout={stdout}"
        );
        prop_assert!(
            stdout.contains("escape-rs-unwrap"),
            "expected escape-rs-unwrap violation to survive same-line waiver: stdout={stdout}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_2014))]

    #[test]
    fn prop_cli_go_same_layer_cycle_dag_and_slice_parity(
        inject_cycle in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        write_file(repo, "go.mod", "module example.com/gocyc\n\ngo 1.22\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            repo,
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"go-cycle-pbt\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = true\n",
                "[[architecture.dag.layers]]\n",
                "name = \"L1_same\"\nrank = 1\npackages = [\"pkga\", \"pkgb\"]\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        write_file(
            repo,
            "pkga/a.go",
            "package pkga\n\nimport \"example.com/gocyc/pkgb\"\n\nfunc A() int { return pkgb.B() }\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let pkgb_src = if inject_cycle {
            "package pkgb\n\nimport \"example.com/gocyc/pkga\"\n\nfunc B() int { return pkga.A() }\n"
        } else {
            "package pkgb\n\nfunc B() int { return 1 }\n"
        };
        write_file(repo, "pkgb/b.go", pkgb_src).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let dag_out = run_braces(repo, &["dag", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let dag_stdout = String::from_utf8_lossy(&dag_out.stdout);
        let dag_has_cycle = dag_stdout.contains("dag-cycle-detected");

        let slice_out = run_braces(
            repo,
            &["check", "--slice", "--path", "pkga/a.go", "--format", "json"],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let slice_stdout = String::from_utf8_lossy(&slice_out.stdout);
        let slice_has_cycle = slice_stdout.contains("dag-cycle-detected");

        prop_assert_eq!(
            dag_has_cycle,
            inject_cycle,
            "Go full `braces dag` cycle mismatch (inject_cycle={}): stdout={} stderr={}",
            inject_cycle,
            dag_stdout,
            String::from_utf8_lossy(&dag_out.stderr)
        );
        prop_assert_eq!(
            slice_has_cycle,
            dag_has_cycle,
            "Go `braces check --slice` MUST match full `braces dag` (inject_cycle={}): slice={} dag={}",
            inject_cycle,
            slice_stdout,
            dag_stdout
        );
    }
}
