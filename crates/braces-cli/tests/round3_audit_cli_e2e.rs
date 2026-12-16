use std::collections::BTreeSet;
use std::fmt::Write as _;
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
            "braces-r3-cli-{prefix}-{}-{seq}",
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
fn p2_rustc_warnings_and_notes_do_not_crowd_out_real_errors_past_25_cap() -> TestResult {
    let repo = TempDir::new("rustc-warn-cap")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"warn-flood\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    repo.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let mut script = String::from("#!/bin/sh\nif [ \"$1\" = \"fmt\" ]; then exit 0; fi\n");
    for i in 1..=30 {
        let _ = writeln!(
            script,
            "printf 'warning: unused variable `v{i}`\\n --> src/lib.rs:{i}:9\\nnote: consider prefixing with underscore\\n --> src/lib.rs:{i}:9\\nhelp: silence it\\n --> src/lib.rs:{i}:9\\n' >&2"
        );
    }
    script.push_str(
        "printf 'error[E0308]: mismatched types\\n --> src/lib.rs:42:5\\n' >&2\nexit 1\n",
    );

    let fake_bin = TempDir::new("fake-cargo-warn")?;
    fake_bin.write_executable("cargo", &script)?;

    let out = run_braces_with_path(
        &repo.path,
        &["gate", "--path", ".", "--toolchain", "--no-cache", "--format", "json"],
        &fake_bin.path,
    )?;
    assert_eq!(out.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let text = payload.to_string();
    assert!(
        text.contains("E0308") && text.contains("42"),
        "real rustc error[E0308] at line 42 must NOT be crowded out by 30 warnings/notes/helps: {payload}"
    );
    assert!(
        !text.contains("unused variable"),
        "rustc warning/note/help arrow blocks must be skipped: {payload}"
    );
    Ok(())
}

#[test]
fn p2_monorepo_subdir_venv_resolution_and_remapped_path_fingerprint_uniqueness() -> TestResult {
    // 1. Subdirectory `.venv/bin` resolution with empty PATH.
    let py_repo = TempDir::new("mono-venv")?;
    py_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    py_repo.write("svc/pyproject.toml", "[project]\nname = \"svc\"\n")?;
    py_repo.write("svc/app.py", "def ok(x: int) -> int:\n    return x\n")?;
    py_repo.write_executable(
        "svc/.venv/bin/ruff",
        "#!/bin/sh\necho \"invoked\" > venv_ruff.log\nexit 0\n",
    )?;

    let empty_path = TempDir::new("empty-path")?;
    let py_out = run_braces_with_path(
        &py_repo.path,
        &["gate", "--path", ".", "--toolchain", "--no-cache"],
        &empty_path.path,
    )?;
    assert_eq!(
        py_out.status.code(),
        Some(0),
        "monorepo subdir .venv/bin/ruff should resolve and succeed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(
        py_repo.path.join("svc/venv_ruff.log").exists(),
        "expected svc/.venv/bin/ruff to execute inside svc/"
    );

    // 2. Identical error at same local path in two sibling subdirs must produce distinct fingerprints.
    let rs_repo = TempDir::new("mono-fp-uniq")?;
    rs_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    for svc in ["svc-a", "svc-b"] {
        rs_repo.write(
            &format!("{svc}/Cargo.toml"),
            &format!("[package]\nname = \"{svc}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )?;
        rs_repo.write(&format!("{svc}/src/lib.rs"), "pub fn broken() -> i32 { 1 }\n")?;
    }
    let fake_bin = TempDir::new("fake-cargo-fp")?;
    fake_bin.write_executable(
        "cargo",
        "#!/bin/sh\nif [ \"$1\" = \"fmt\" ]; then exit 0; fi\nprintf 'error[E0308]: mismatched types\\n --> src/lib.rs:1:26\\n' >&2\nexit 1\n",
    )?;

    let rs_out = run_braces_with_path(
        &rs_repo.path,
        &["check", "--path", ".", "--toolchain", "--no-cache", "--format", "json"],
        &fake_bin.path,
    )?;
    assert_eq!(rs_out.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&rs_out.stdout)?;
    let findings = json
        .get("violations")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("expected violations array in check JSON: {json}"))?;
    let mut paths = BTreeSet::new();
    let mut distinct_single_count_violations = 0usize;
    for item in findings {
        if let Some(p) = item.get("file_path").and_then(serde_json::Value::as_str)
            && (p == "svc-a/src/lib.rs" || p == "svc-b/src/lib.rs")
        {
            paths.insert(p.to_owned());
            if item
                .get("message")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|m| m.contains("count 1 > baseline 0"))
            {
                distinct_single_count_violations += 1;
            }
        }
    }
    assert_eq!(
        paths.len(),
        2,
        "expected remapped diagnostics for both svc-a/src/lib.rs and svc-b/src/lib.rs: {json}"
    );
    assert_eq!(
        distinct_single_count_violations, 2,
        "remapped diagnostics from svc-a and svc-b must not collide on fingerprint (each must have count 1): {json}"
    );
    Ok(())
}
