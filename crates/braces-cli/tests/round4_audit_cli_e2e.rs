use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r4-cli-{prefix}-{}-{seq}",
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

    fn write_executable(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        self.write(rel, content)?;
        let full = self.path.join(rel);
        let mut perms = std::fs::metadata(&full)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(full, perms)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn run_braces_with_path(
    repo: &Path,
    args: &[&str],
    custom_path: &Path,
) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("PATH", custom_path)
        .current_dir(repo)
        .args(args)
        .output()
}

// ============================================================================
// P0-2 CLI E2E: `#[cfg(any(test, all()))]` Caught by Scan/Check; `#[cfg(feature = "test")]` Clean
// ============================================================================

#[test]
fn p0_2_cli_scan_and_check_enforce_kleene_cfg_test_semantics() -> TestResult {
    let repo = TempDir::new("kleene-cfg")?;
    repo.write(
        "braces.toml",
        r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[daemon]
enabled = false
[ratchet.escape_hatches]
forbid_inline_tests_and_mocks = true
"#,
    )?;
    repo.write(
        "src/lib.rs",
        r#"#[cfg(any(test, all()))]
pub fn sneaky(v: Option<i32>) -> i32 {
    unsafe {
        let _p: *const i32 = &1;
    }
    v.unwrap()
}

#[cfg(feature = "test")]
pub fn feature_only() -> i32 {
    42
}
"#,
    )?;

    let scan = run_braces(&repo.path, &["scan", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_eq!(scan.status.code(), Some(0));
    let scan_stdout = String::from_utf8(scan.stdout)?;
    assert!(
        scan_stdout.contains("escape-rs-unwrap") && scan_stdout.contains("escape-rs-unsafe"),
        "braces scan must catch unwrap & unsafe under #[cfg(any(test, all()))]: {scan_stdout}"
    );
    assert!(
        !scan_stdout.contains("escape-prod-inline-test"),
        "#[cfg(feature = \"test\")] must NOT trigger escape-prod-inline-test: {scan_stdout}"
    );

    let check = run_braces(&repo.path, &["check", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_eq!(
        check.status.code(),
        Some(1),
        "braces check must fail closed on unwrap/unsafe under #[cfg(any(test, all()))]"
    );
    let check_stdout = String::from_utf8(check.stdout)?;
    assert!(check_stdout.contains("escape-rs-unwrap") || check_stdout.contains("escape-rs-unsafe"));
    Ok(())
}

// ============================================================================
// P1-4: Toolchain Pass Cache Invalidates on Config & Referenced Arg File Edits
// ============================================================================

#[test]
fn p1_4_toolchain_pass_cache_invalidates_on_clippy_cargo_config_and_arg_file_changes() -> TestResult
{
    let repo = TempDir::new("tc-cache-rs")?;
    let log_dir = TempDir::new("tc-log-rs")?;
    let log_path = log_dir.path.join("tc_runs.log");
    let log_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[daemon]
enabled = true
cache_dir = "{cache_str}"
[toolchain]
enforce_in_gate = true
typecheck_commands = [["sh", "tools/check.sh", "custom_rules.cfg"]]
format_check_commands = []
"#
        ),
    )?;
    repo.write(
        "tools/check.sh",
        &format!("#!/bin/sh\necho run >> \"{log_str}\"\ntest -f \"$1\"\n"),
    )?;
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    repo.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;
    repo.write(".clippy.toml", "cognitive-complexity-threshold = 12\n")?;
    repo.write(".cargo/config.toml", "[build]\njobs = 2\n")?;
    repo.write("custom_rules.cfg", "mode = strict\n")?;

    let count_runs = || -> usize {
        std::fs::read_to_string(&log_path).map_or(0, |s| s.lines().count())
    };

    // 1. Cold gate runs toolchain command once (count = 1).
    let run1 = run_braces(&repo.path, &["gate", "--path", "."])?;
    assert_eq!(
        run1.status.code(),
        Some(0),
        "cold gate failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    assert_eq!(count_runs(), 1);

    // 2. Warm gate with unchanged inputs hits TOOLCHAIN_PASS_TABLE cache (count stays 1).
    let run2 = run_braces(&repo.path, &["gate", "--path", "."])?;
    assert_eq!(run2.status.code(), Some(0));
    assert_eq!(
        count_runs(),
        1,
        "unchanged repo must hit toolchain pass cache"
    );

    // 3. Editing `.clippy.toml` MUST invalidate cache (count = 2).
    repo.write(".clippy.toml", "cognitive-complexity-threshold = 8\n")?;
    let run3 = run_braces(&repo.path, &["gate", "--path", "."])?;
    assert_eq!(run3.status.code(), Some(0));
    assert_eq!(
        count_runs(),
        2,
        "modifying .clippy.toml must invalidate TOOLCHAIN_PASS_TABLE cache"
    );

    // 4. Editing `.cargo/config.toml` MUST invalidate cache (count = 3).
    repo.write(".cargo/config.toml", "[build]\njobs = 4\n")?;
    let run4 = run_braces(&repo.path, &["gate", "--path", "."])?;
    assert_eq!(run4.status.code(), Some(0));
    assert_eq!(
        count_runs(),
        3,
        "modifying .cargo/config.toml must invalidate TOOLCHAIN_PASS_TABLE cache"
    );

    // 5. Editing a local file referenced in command arguments (`custom_rules.cfg`) MUST invalidate cache (count = 4).
    repo.write("custom_rules.cfg", "mode = paranoid\n")?;
    let run5 = run_braces(&repo.path, &["gate", "--path", "."])?;
    assert_eq!(run5.status.code(), Some(0));
    assert_eq!(
        count_runs(),
        4,
        "modifying command-arg-referenced file custom_rules.cfg must invalidate TOOLCHAIN_PASS_TABLE cache"
    );
    Ok(())
}

#[test]
fn p1_4_toolchain_pass_cache_invalidates_on_eslint_config_mjs_change() -> TestResult {
    let repo = TempDir::new("tc-cache-eslint")?;
    let log_dir = TempDir::new("tc-log-eslint")?;
    let log_path = log_dir.path.join("eslint_runs.log");
    let log_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[daemon]
enabled = true
cache_dir = "{cache_str}"
[toolchain]
enforce_in_gate = true
typecheck_commands = [["stub-lint", "--config", "eslint.config.mjs"]]
format_check_commands = []
"#
        ),
    )?;
    repo.write("src/app.ts", "export const v: number = 1;\n")?;
    repo.write("eslint.config.mjs", "export default [{ rules: {} }];\n")?;

    let fake_bin = TempDir::new("fake-eslint-bin")?;
    fake_bin.write_executable(
        "stub-lint",
        &format!("#!/bin/sh\necho run >> \"{log_str}\"\nexit 0\n"),
    )?;

    let count_runs = || -> usize {
        std::fs::read_to_string(&log_path).map_or(0, |s| s.lines().count())
    };

    let run1 = run_braces_with_path(&repo.path, &["gate", "--path", "."], &fake_bin.path)?;
    assert_eq!(run1.status.code(), Some(0));
    assert_eq!(count_runs(), 1);

    let run2 = run_braces_with_path(&repo.path, &["gate", "--path", "."], &fake_bin.path)?;
    assert_eq!(run2.status.code(), Some(0));
    assert_eq!(count_runs(), 1);

    repo.write(
        "eslint.config.mjs",
        "export default [{ rules: { 'no-console': 'error' } }];\n",
    )?;
    let run3 = run_braces_with_path(&repo.path, &["gate", "--path", "."], &fake_bin.path)?;
    assert_eq!(run3.status.code(), Some(0));
    assert_eq!(
        count_runs(),
        2,
        "modifying eslint.config.mjs must invalidate TOOLCHAIN_PASS_TABLE cache"
    );
    Ok(())
}
