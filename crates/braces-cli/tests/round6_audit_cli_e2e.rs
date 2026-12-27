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
            "braces-r6-cli-{prefix}-{}-{seq}",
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

    fn remove(&self, rel: &str) -> Result<(), std::io::Error> {
        std::fs::remove_file(self.path.join(rel))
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
// P0-3: Stage-2 cache invalidates implicit/ambient cross-pkg symbol & isolates
// ============================================================================


// ============================================================================
// P0-4: Toolchain cache includes non-source compile assets Merkle
// ============================================================================

#[test]
fn round6_audit_p0_4_toolchain_cache_includes_non_source_assets_merkle() -> TestResult {
    let repo = TempDir::new("p0-4-asset-merkle")?;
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
                "typecheck_commands = [[\"cargo\", \"check\", \"--quiet\"]]\n",
            ),
            cache = cache_str
        ),
    )?;
    repo.write(
        "Cargo.toml",
        concat!(
            "[package]\n",
            "name = \"asset_probe\"\n",
            "version = \"0.1.0\"\n",
            "edition = \"2021\"\n",
        ),
    )?;
    repo.write("src/data.txt", "hello asset\n")?;
    repo.write(
        "src/lib.rs",
        "pub const EMBEDDED: &str = include_str!(\"data.txt\");\n",
    )?;

    let first = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_eq!(
        first.status.code(),
        Some(0),
        "initial braces check --toolchain must pass when src/data.txt exists: stdout={} stderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    // Delete non-source compile asset referenced by include_str!.
    repo.remove("src/data.txt")?;
    let second = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_ne!(
        second.status.code(),
        Some(0),
        "deleting src/data.txt must bust toolchain pass cache and fail cargo check (no stale PASS): stdout={} stderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    // Restoring asset makes toolchain check pass again.
    repo.write("src/data.txt", "restored asset\n")?;
    let third = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_eq!(
        third.status.code(),
        Some(0),
        "restoring src/data.txt must pass toolchain check again: stdout={} stderr={}",
        String::from_utf8_lossy(&third.stdout),
        String::from_utf8_lossy(&third.stderr),
    );
    Ok(())
}

// ============================================================================
// P0-7: Multi-file package-level unvalidated newtype aggregation & isolation
// ============================================================================

