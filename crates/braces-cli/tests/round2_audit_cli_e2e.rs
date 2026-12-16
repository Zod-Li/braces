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
            "braces-r2-cli-{prefix}-{}-{seq}",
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

#[test]
fn p1_1_monorepo_subdir_go_mod_toolchain_auto_discovers_and_reports_repo_relative_path()
-> TestResult {
    let repo = TempDir::new("mono-go")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    // No root go.mod/Cargo.toml/tsconfig.json; only subdirectory `svc/go.mod`.
    repo.write("svc/go.mod", "module example.com/svc\n\ngo 1.22\n")?;
    repo.write("svc/main.go", "package main\nfunc main(){}\n")?;

    let fake_bin = TempDir::new("fake-go-bin")?;
    fake_bin.write_executable(
        "gofmt",
        "#!/bin/sh\npwd > gofmt_cwd.log\necho \"main.go\"\nexit 0\n",
    )?;
    fake_bin.write_executable(
        "go",
        "#!/bin/sh\npwd > go_cwd.log\nexit 0\n",
    )?;

    let out = run_braces_with_path(
        &repo.path,
        &["gate", "--path", ".", "--toolchain", "--no-cache", "--format", "json"],
        &fake_bin.path,
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "monorepo subdir gofmt failure must exit with gate violation (1), stdout: {}, stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        repo.path.join("svc/gofmt_cwd.log").exists(),
        "gofmt must execute inside discovered subdirectory `svc/`"
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout.contains("svc/main.go"),
        "monorepo toolchain finding must normalize path relative to repo root (`svc/main.go`): {stdout}"
    );
    Ok(())
}

#[test]
fn p1_1_monorepo_subdir_cargo_toml_toolchain_auto_discovers_and_reports_repo_relative_path()
-> TestResult {
    let repo = TempDir::new("mono-cargo")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    // No root Cargo.toml; only subdirectory `backend/Cargo.toml`.
    repo.write(
        "backend/Cargo.toml",
        "[package]\nname = \"backend\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    repo.write("backend/src/lib.rs", "pub fn broken() -> i32 { 1 }\n")?;

    let fake_bin = TempDir::new("fake-cargo-bin")?;
    fake_bin.write_executable(
        "cargo",
        "#!/bin/sh\nif [ \"$1\" = \"fmt\" ]; then\n  exit 0\nfi\npwd > cargo_cwd.log\nprintf 'error[E0308]: mismatched types\\n --> src/lib.rs:1:26\\n' >&2\nexit 1\n",
    )?;

    let out = run_braces_with_path(
        &repo.path,
        &["gate", "--path", ".", "--toolchain", "--no-cache", "--format", "json"],
        &fake_bin.path,
    )?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "monorepo subdir cargo check failure must exit with gate violation (1), stdout: {}, stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        repo.path.join("backend/cargo_cwd.log").exists(),
        "cargo must execute inside discovered subdirectory `backend/`"
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(
        stdout.contains("backend/src/lib.rs"),
        "monorepo cargo diagnostic must normalize path relative to repo root (`backend/src/lib.rs`): {stdout}"
    );
    Ok(())
}
