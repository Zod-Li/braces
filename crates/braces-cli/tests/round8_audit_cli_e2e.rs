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
            "braces-r8-cli-{prefix}-{}-{seq}",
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
// P1-6 (CLI E2E): Path-qualified cross-package same-name newtype isolation
// ============================================================================

#[test]
fn round8_audit_p1_6_cli_path_qualified_cross_pkg_same_name_newtypes_isolated() -> TestResult {
    let repo = TempDir::new("p1-6-path-qual")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "crates/bad/Cargo.toml",
            "[package]\nname = \"bad\"\nversion = \"0.1.0\"\n",
        ),
        ("crates/bad/src/lib.rs", "pub struct Price(pub i64);\n"),
        (
            "crates/good/Cargo.toml",
            "[package]\nname = \"good\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/good/src/lib.rs",
            concat!(
                "pub struct Price(u64);\n",
                "impl Price {\n",
                "    pub fn try_new(raw: u64) -> Result<Self, &'static str> {\n",
                "        if raw == 0 { return Err(\"zero\"); }\n",
                "        Ok(Self(raw))\n",
                "    }\n",
                "}\n",
            ),
        ),
        (
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/app/src/api.rs",
            concat!(
                "pub struct Order {\n",
                "    pub bad_price: bad::Price,\n",
                "    pub good_price: good::Price,\n",
                "}\n",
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
        findings.iter().any(|f| {
            f["file_path"].as_str() == Some("crates/app/src/api.rs")
                && f["rule_id"].as_str() == Some("shape-leaky-unvalidated-newtype")
                && f["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("bad_price"))
        }),
        "path-qualified bad::Price must trigger shape-leaky-unvalidated-newtype: {report}"
    );
    assert!(
        !findings.iter().any(|f| {
            f["message"]
                .as_str()
                .is_some_and(|m| m.contains("good_price"))
        }),
        "path-qualified good::Price must produce 0 false positives: {report}"
    );
    Ok(())
}
