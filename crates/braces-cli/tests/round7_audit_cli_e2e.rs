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

fn has_rule(report: &serde_json::Value, file_path: &str, rule_id: &str) -> bool {
    report["findings"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["file_path"].as_str() == Some(file_path) && f["rule_id"].as_str() == Some(rule_id)
        })
    })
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

#[test]
fn round7_audit_p0_3_p0_6_cli_cross_pkg_aliased_newtype_and_same_name_isolation() -> TestResult {
    let repo = TempDir::new("p0-3-p0-6-e2e")?;
    let fixtures = [
        (
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[ratchet.shape]\nrefined_seam_fields = [\"user_id\", \"email\"]\n",
            ),
        ),
        (
            "crates/good/Cargo.toml",
            "[package]\nname = \"good\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/good/src/lib.rs",
            concat!(
                "pub struct UserId(String);\n",
                "impl UserId {\n",
                "    pub fn try_new(raw: String) -> Result<Self, &'static str> {\n",
                "        if raw.is_empty() { return Err(\"empty\"); }\n",
                "        Ok(Self(raw))\n",
                "    }\n",
                "}\n",
            ),
        ),
        (
            "crates/bad/Cargo.toml",
            "[package]\nname = \"bad\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/bad/src/lib.rs",
            "pub struct UserId(pub String);\npub type RawEmail = String;\n",
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/app/src/api.rs",
            concat!(
                "use good::UserId as GoodId;\n",
                "use bad::{UserId as BadId, RawEmail as Email};\n",
                "pub struct SafeAccount { pub user_id: GoodId }\n",
                "pub struct LeakyAccount { pub user_id: BadId, pub email: Email }\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let out = run_braces(
        &repo.path,
        &["scan", "--path", ".", "--no-cache", "--format", "json"],
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;

    assert!(
        !findings.iter().any(|f| {
            f["message"]
                .as_str()
                .is_some_and(|m| m.contains("SafeAccount"))
        }),
        "good::UserId as GoodId must produce 0 false positives in CLI scan: {report}"
    );
    assert!(
        has_rule(
            &report,
            "crates/app/src/api.rs",
            "shape-leaky-unvalidated-newtype"
        ),
        "bad::UserId as BadId must trigger shape-leaky-unvalidated-newtype: {report}"
    );
    assert!(
        has_rule(
            &report,
            "crates/app/src/api.rs",
            "shape-unrefined-seam-primitive"
        ),
        "bad::RawEmail as Email must trigger shape-unrefined-seam-primitive: {report}"
    );
    Ok(())
}
