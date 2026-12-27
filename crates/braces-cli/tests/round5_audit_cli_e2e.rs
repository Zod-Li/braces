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
            "braces-r5-cli-{prefix}-{}-{seq}",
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

fn run_cached_scan_json(repo: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = run_braces(repo, &["scan", "--path", ".", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn has_rule(report: &serde_json::Value, file_path: &str, rule_id: &str) -> bool {
    report["findings"]
        .as_array()
        .is_some_and(|arr| {
            arr.iter().any(|f| {
                f["file_path"].as_str() == Some(file_path) && f["rule_id"].as_str() == Some(rule_id)
            })
        })
}



#[test]
fn r5_1_two_distinct_non_git_dirs_scanned_via_dot_do_not_collide_in_default_cache() -> TestResult {
    let repo_a = TempDir::new("nongit-e2e-a")?;
    let repo_b = TempDir::new("nongit-e2e-b")?;

    let manifest = "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = true\n";
    repo_a.write("braces.toml", manifest)?;
    repo_b.write("braces.toml", manifest)?;
    repo_a.write("src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 1 }\n")?;
    repo_b.write("src/lib.rs", "pub fn bad(o: Option<i32>) -> i32 { o.unwrap() }\n")?;

    let scan_a = run_cached_scan_json(&repo_a.path)?;
    let scan_b = run_cached_scan_json(&repo_b.path)?;
    assert!(
        !has_rule(&scan_a, "src/lib.rs", "escape-rs-unwrap"),
        "clean non-Git dir A must have 0 unwrap findings: {scan_a}"
    );
    assert!(
        has_rule(&scan_b, "src/lib.rs", "escape-rs-unwrap"),
        "polluted non-Git dir B must detect unwrap without hitting dir A's cache: {scan_b}"
    );
    Ok(())
}
