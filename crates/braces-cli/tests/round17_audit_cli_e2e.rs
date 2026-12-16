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
            "braces-r17-cli-{prefix}-{}-{seq}",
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
// P1-6 & P1-7 (CLI): Rust `Arc<dyn Repo + Send + Sync>` & Go named multi-return
//                    in `braces scan` semantic `type_matches: [User]`
// ============================================================================

#[test]
fn round17_audit_rust_trait_object_cli_scan() -> TestResult {
    let repo = TempDir::new("p1-6-rust-scan-cli")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\ndirs = [\"rules\"]\n[daemon]\nenabled = false\n",
    )?;
    repo.write(
        "rules/rs_user.yml",
        concat!(
            "id: rs-user-notify\n",
            "language: rust\n",
            "severity: warning\n",
            "message: \"Disallow User.notify\"\n",
            "rule:\n",
            "  pattern: $X.notify()\n",
            "semantic:\n",
            "  X:\n",
            "    type_matches: [User]\n",
        ),
    )?;
    repo.write(
        "src/repo.rs",
        concat!(
            "use std::sync::Arc;\n",
            "pub struct User;\n",
            "impl User { pub fn notify(&self) {} }\n",
            "pub struct Other;\n",
            "impl Other { pub fn notify(&self) {} }\n",
            "pub trait Repo { fn fetch(&self) -> User; }\n",
            "pub trait OtherRepo { fn fetch(&self) -> Other; }\n",
            "pub fn run(a: Arc<dyn Repo + Send + Sync>, b: &(dyn Repo + Send), c: &(dyn OtherRepo + Send)) {\n",
            "    let u1 = a.fetch();\n",
            "    u1.notify();\n",
            "    let u2 = b.fetch();\n",
            "    u2.notify();\n",
            "    let o = c.fetch();\n",
            "    o.notify();\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["scan", "--no-cache", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "Rust scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    let mut lines: Vec<u64> = findings
        .iter()
        .filter(|f| {
            f["file_path"].as_str() == Some("src/repo.rs")
                && f["rule_id"].as_str() == Some("rs-user-notify")
        })
        .filter_map(|f| f["span"]["start_line"].as_u64())
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![10, 12],
        "Rust Arc<dyn Repo + Send + Sync> and &(dyn Repo + Send) must match User only (lines 10, 12): {report:#}"
    );
    Ok(())
}

#[test]
fn round17_audit_go_named_multi_return_cli_scan() -> TestResult {
    let repo = TempDir::new("p1-7-go-scan-cli")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\ndirs = [\"rules\"]\n[daemon]\nenabled = false\n",
    )?;
    repo.write(
        "rules/go_user.yml",
        concat!(
            "id: go-user-touch\n",
            "language: go\n",
            "severity: warning\n",
            "message: \"Disallow User.Touch\"\n",
            "rule:\n",
            "  pattern: $X.Touch()\n",
            "semantic:\n",
            "  X:\n",
            "    type_matches: [User]\n",
        ),
    )?;
    repo.write(
        "pkg/store.go",
        concat!(
            "package store\n\n",
            "type User struct{}\n",
            "func (u *User) Touch() {}\n",
            "type Other struct{}\n",
            "func (o *Other) Touch() {}\n\n",
            "type Store interface {\n",
            "    GetNamed(id string) (u *User, err error)\n",
            "    GetPair(id string) (a, b *User, err error)\n",
            "    GetOther(id string) (o *Other, err error)\n",
            "}\n\n",
            "func Run(s Store) {\n",
            "    u, _ := s.GetNamed(\"1\")\n",
            "    u.Touch()\n",
            "    a, b, _ := s.GetPair(\"2\")\n",
            "    a.Touch()\n",
            "    b.Touch()\n",
            "    o, _ := s.GetOther(\"3\")\n",
            "    o.Touch()\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["scan", "--no-cache", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "Go scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    let mut lines: Vec<u64> = findings
        .iter()
        .filter(|f| {
            f["file_path"].as_str() == Some("pkg/store.go")
                && f["rule_id"].as_str() == Some("go-user-touch")
        })
        .filter_map(|f| f["span"]["start_line"].as_u64())
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![16, 18, 19],
        "Go named multi-return must match User only (lines 16, 18, 19): {report:#}"
    );
    Ok(())
}
