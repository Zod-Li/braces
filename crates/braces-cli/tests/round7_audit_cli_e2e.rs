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
            "braces-r7-cli-{prefix}-{}-{seq}",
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


// ============================================================================
// P0-5: Toolchain cache follows symlink targets for invalidation
// ============================================================================

#[cfg(unix)]
#[test]
fn round7_audit_p0_5_toolchain_cache_follows_symlink_target_modification() -> TestResult {
    let repo = TempDir::new("p0-5-symlink-tc")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\n",
                "use_builtin_packs = false\n",
                "[daemon]\n",
                "enabled = true\n",
                "cache_dir = \"{cache}\"\n",
                "[toolchain]\n",
                "enforce_in_gate = true\n",
                "typecheck_commands = [[\"sh\", \"-c\", \"grep -q v1 tsconfig.json\"]]\n",
            ),
            cache = cache_str
        ),
    )?;
    repo.write("src/app.ts", "export const ok = 1;\n")?;
    repo.write("real.txt", "v1\n")?;
    std::os::unix::fs::symlink(repo.path.join("real.txt"), repo.path.join("tsconfig.json"))?;

    let first = run_braces(&repo.path, &["gate", "--toolchain"])?;
    assert_eq!(
        first.status.code(),
        Some(0),
        "first braces gate --toolchain must pass with symlink target v1: stdout={} stderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    // Modify ONLY the symlink target `real.txt` (symlink path itself unchanged).
    repo.write("real.txt", "v2\n")?;
    let second = run_braces(&repo.path, &["gate", "--toolchain"])?;
    assert_ne!(
        second.status.code(),
        Some(0),
        "modifying symlink target real.txt -> v2 must invalidate toolchain cache and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    Ok(())
}

// ============================================================================
// P0-3 & P0-6 (CLI E2E): Cross-package aliased newtypes & same-name isolation
// ============================================================================

