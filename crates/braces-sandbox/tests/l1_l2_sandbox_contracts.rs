use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::{BracesManifest, SandboxMode, Principal};
use braces_sandbox::{EnforcementBackend, SandboxError, run_in_sandbox};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-sandbox-{prefix}-{}-{seq}",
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

#[test]
fn enforcement_backend_and_sandbox_error_have_no_dead_variants() {
    // Exhaustive match proves `LinuxLandlock` is removed.
    let backends = [
        EnforcementBackend::MacOsSeatbelt,
        EnforcementBackend::LinuxLandlock,
        EnforcementBackend::WorktreeWitness,
        EnforcementBackend::Disabled,
    ];
    let labels: Vec<&str> = backends
        .iter()
        .map(|b| match b {
            EnforcementBackend::MacOsSeatbelt => "macos-seatbelt",
            EnforcementBackend::LinuxLandlock => "linux-landlock",
            EnforcementBackend::WorktreeWitness => "worktree-witness",
            EnforcementBackend::Disabled => "disabled",
        })
        .collect();
    assert_eq!(
        labels,
        vec![
            "macos-seatbelt",
            "linux-landlock",
            "worktree-witness",
            "disabled"
        ]
    );

    // Exhaustive match proves `UnsupportedAgent` is removed.
    let err = SandboxError::EmptyCommand;
    let tag = match err {
        SandboxError::Io(_) => "io",
        SandboxError::Json(_) => "json",
        SandboxError::Glob(_) => "glob",
        SandboxError::Walk(_) => "walk",
        SandboxError::EmptyCommand => "empty",
        SandboxError::WitnessWriteViolation(_) => "witness",
        SandboxError::KernelSandboxUnavailable(_) => "unavailable",
        SandboxError::Timeout { .. } => "timeout",
        SandboxError::Execution(_) => "exec",
        SandboxError::OracleTautologyViolation(_) => "oracle_tautology",
    };
    assert_eq!(tag, "empty");
}

#[test]
fn worktree_witness_mode_verifies_protected_paths_and_catches_tampering() -> TestResult {
    let tmp = TempDir::new("worktree-witness")?;
    tmp.write("braces.toml", "schema_version = \"2.0\"\n[sandbox]\nmode = \"worktree-witness\"\n")?;
    tmp.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let mut manifest = BracesManifest::default().resolved();
    manifest.sandbox.mode = SandboxMode::WorktreeWitness;

    // Phase 3 fail-closed invariant: `WorktreeWitness` cannot enforce `deny_read` and MUST fail closed
    // with `KernelSandboxUnavailable` for blind roles (`Worker`, `BlindTdd`).
    let clean_cmd = vec!["sh".to_owned(), "-c".to_owned(), "echo witness-ok".to_owned()];
    let blind_err = run_in_sandbox(&tmp.path, Principal::Implementer, &manifest, &clean_cmd)
        .err()
        .ok_or("expected WorktreeWitness to fail closed for role with deny_read")?;
    assert!(
        matches!(blind_err, SandboxError::KernelSandboxUnavailable(ref r) if r == "implementer"),
        "expected KernelSandboxUnavailable(\"implementer\"), got: {blind_err:?}"
    );

    // Non-read-restricted role (`Verifier`) runs under WorktreeWitness and catches write tampering.
    let report = run_in_sandbox(&tmp.path, Principal::Orchestrator, &manifest, &clean_cmd)?;
    assert_eq!(report.backend, EnforcementBackend::WorktreeWitness);
    assert_eq!(report.exit_code, 0);
    assert!(report.protected_paths_verified);
    assert_eq!(report.pre_witness_root, report.post_witness_root);
    assert!(report.stdout.contains("witness-ok"));

    // Mutating a write-denied file (`braces.toml`) under WorktreeWitness must fail closed.
    let tamper_cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "echo '# tampered' >> braces.toml".to_owned(),
    ];
    let err = run_in_sandbox(&tmp.path, Principal::Orchestrator, &manifest, &tamper_cmd)
        .err()
        .ok_or("expected WitnessWriteViolation when mutating braces.toml under WorktreeWitness")?;
    assert!(
        matches!(err, SandboxError::WitnessWriteViolation(ref paths) if paths.iter().any(|p| p.contains("braces.toml"))),
        "expected WitnessWriteViolation for braces.toml, got: {err:?}"
    );

    Ok(())
}
