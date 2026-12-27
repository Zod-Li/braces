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
            "braces-m2m8-cli-{prefix}-{}-{seq}",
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

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}





#[test]
fn m8_c2_dual_speed_check_vs_gate_toolchain_pass_cache_and_never_caches_failures() -> TestResult {
    let tmp = TempDir::new("m8-tc-cache")?;
    let cache_dir = tmp.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "tc-cache-test"

[daemon]
enabled = true
cache_dir = "{cache_str}"

[toolchain]
enforce_in_gate = true
typecheck_commands = [["sh", "tools/tc_check.sh"]]
"#
        ),
    )?;
    tmp.write("src/lib.rs", "pub fn healthy(x: i32) -> i32 { x + 1 }\n")?;
    tmp.write(
        "tools/tc_check.sh",
        r#"#!/bin/sh
echo "run" >> tools/tc_count.log
if [ -f tools/fail.flag ]; then
  echo "src/lib.rs:1:1: error: simulated typecheck failure" >&2
  exit 1
fi
exit 0
"#,
    )?;

    let count_runs = || -> usize {
        std::fs::read_to_string(tmp.path.join("tools/tc_count.log"))
            .map_or(0, |s| s.lines().count())
    };

    // 1. `braces check` defaults `enforce_in_check = false` -> skips toolchain (0 executions).
    let check_out = run_braces(&tmp.path, &["check", "--path", "."])?;
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "braces check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    assert_eq!(
        count_runs(),
        0,
        "braces check must skip external toolchain by default"
    );

    // 2. First `braces gate` executes toolchain once and caches PASS.
    let gate1 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_eq!(
        gate1.status.code(),
        Some(0),
        "first braces gate failed: {}",
        String::from_utf8_lossy(&gate1.stderr)
    );
    assert_eq!(count_runs(), 1, "first braces gate must execute toolchain once");

    // 3. Second `braces gate` with unchanged repo hits PASS cache and skips external command!
    let gate2 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_eq!(
        gate2.status.code(),
        Some(0),
        "second braces gate failed: {}",
        String::from_utf8_lossy(&gate2.stderr)
    );
    assert_eq!(
        count_runs(),
        1,
        "second braces gate must hit toolchain PASS cache and skip re-running command"
    );

    // 4. Introduce failure + source change -> gate fails and executes command (count = 2).
    tmp.write("tools/fail.flag", "1\n")?;
    tmp.write("src/lib.rs", "pub fn healthy(x: i32) -> i32 { x + 2 }\n")?;
    let gate_fail1 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_ne!(
        gate_fail1.status.code(),
        Some(0),
        "failing toolchain command must fail braces gate"
    );
    assert_eq!(count_runs(), 2);

    // 5. Re-run `braces gate` immediately -> failure state must NEVER be cached (count = 3).
    let gate_fail2 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_ne!(
        gate_fail2.status.code(),
        Some(0),
        "repeated failing braces gate must still fail"
    );
    assert_eq!(
        count_runs(),
        3,
        "toolchain failure state must NEVER be cached; command must re-run"
    );

    Ok(())
}
