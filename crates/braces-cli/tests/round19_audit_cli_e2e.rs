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
            "braces-r19-cli-{prefix}-{}-{seq}",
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
// 1d (CLI): Go `/v1`, `api/v2` (`package v2`), `billing/v2` (`package billing`)
// ============================================================================


// ============================================================================
// 6 (CLI): Kotlin `OrderService.forwardOrder` reports real qualname (not `<top>`)
// ============================================================================

#[test]
fn round19_audit_kotlin_qualname_not_top_in_cli_check() -> TestResult {
    let repo = TempDir::new("kt-qualname-cli")?;
    repo.write(
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[ratchet.entropy]\n",
            "enforce_shallow_wrappers = true\n",
        ),
    )?;
    repo.write(
        "src/OrderService.kt",
        concat!(
            "class OrderService {\n",
            "    fun forwardOrder(a: Int, b: Int, c: Int): Int = target(a, b, c)\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["check", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_ne!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let violations = json["violations"]
        .as_array()
        .ok_or("expected JSON violations array")?;
    assert!(
        violations.iter().any(|v| {
            v["rule_id"].as_str() == Some("entropy-function")
                && v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("OrderService.forwardOrder") && !m.contains("<top>"))
        }),
        "Kotlin class method violation must report `OrderService.forwardOrder` rather than `<top>`: {json:#}"
    );
    Ok(())
}
