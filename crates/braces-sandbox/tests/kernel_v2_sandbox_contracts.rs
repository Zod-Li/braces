use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use braces_ir::{
    BracesManifest, NetworkPolicy, PackageSurfaceSpec, ProfileKind, RoleSandboxPolicy, SandboxMode,
    Principal,
};
use braces_sandbox::{
    HookDecision, HookEvalContext, HookOutcome, HookPhase, LatchDelta, SandboxError,
    capture_worktree_oid, compile_seatbelt_profile_for_manifest, create_sealed_worktree,
    diff_worktree_files, evaluate_hook_event, load_or_init_session_seal,
    redact_private_impl_frames, render_hook_wire_response, run_in_sandbox, run_test_broker,
    update_session_latch,
};
use globset::{Glob, GlobSetBuilder};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn git_cmd(repo: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn init_git_repo(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    git_cmd(root, &["init", "-q"])?;
    git_cmd(root, &["config", "user.email", "test@braces.dev"])?;
    git_cmd(root, &["config", "user.name", "Braces Test"])?;
    std::fs::write(root.join("braces.toml"), "schema_version = \"2.0\"\n")?;
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::create_dir_all(root.join("tests"))?;
    std::fs::write(root.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n")?;
    std::fs::write(root.join("tests/secret_test.rs"), "fn secret_case() {}\n")?;
    std::fs::write(root.join(".env"), "API_SECRET=supersecret\n")?;
    git_cmd(root, &["add", "braces.toml", "src/lib.rs", "tests/secret_test.rs"])?;
    git_cmd(root, &["commit", "-q", "-m", "init"])?;
    Ok(())
}

#[test]
fn kernel_v2_4stage_sbpl_compiler_emits_network_public_surface_toolcache_and_stage4_overrides()
-> TestResult {
    let dir = TempDir::new()?;
    init_git_repo(dir.path())?;

    let mut manifest = BracesManifest::default().resolved();
    manifest
        .architecture
        .dag
        .public_roots
        .push("src/contracts.rs".to_owned());
    manifest.architecture.dag.packages.push(PackageSurfaceSpec {
        name: "core".to_owned(),
        public: vec!["src/public_api.rs".to_owned()],
    });

    // Stage 1: NetworkPolicy::None vs LoopbackOnly vs Full via `compile_seatbelt_profile_for_manifest`.
    let mut m_none = manifest.clone();
    m_none.sandbox.roles.insert(
        Principal::Implementer,
        RoleSandboxPolicy {
            deny_read: vec!["tests/**".to_owned()],
            network: Some(NetworkPolicy::None),
            ..RoleSandboxPolicy::default()
        },
    );
    let sbpl_none = compile_seatbelt_profile_for_manifest(dir.path(), Principal::Implementer, &m_none)?;
    assert!(sbpl_none.contains("(deny network*)"));
    assert!(sbpl_none.contains("(allow network* (local unix))"));
    assert!(!sbpl_none.contains("localhost:*"));

    let mut m_loopback = manifest.clone();
    m_loopback.sandbox.roles.insert(
        Principal::Implementer,
        RoleSandboxPolicy {
            deny_read: vec!["tests/**".to_owned()],
            network: Some(NetworkPolicy::LoopbackOnly),
            ..RoleSandboxPolicy::default()
        },
    );
    let sbpl_loopback =
        compile_seatbelt_profile_for_manifest(dir.path(), Principal::Implementer, &m_loopback)?;
    assert!(sbpl_loopback.contains("(deny network*)"));
    assert!(sbpl_loopback.contains("(allow network* (local ip \"localhost:*\"))"));

    let mut m_full = manifest.clone();
    m_full.sandbox.roles.insert(
        Principal::Implementer,
        RoleSandboxPolicy {
            network: Some(NetworkPolicy::Full),
            ..RoleSandboxPolicy::default()
        },
    );
    let sbpl_full = compile_seatbelt_profile_for_manifest(dir.path(), Principal::Implementer, &m_full)?;
    assert!(!sbpl_full.contains("(deny network*)"));

    // Full manifest 4-stage SBPL for Worker.
    let worker_sbpl = compile_seatbelt_profile_for_manifest(
        dir.path(),
        Principal::Implementer,
        &manifest,
    )?;
    // Stage 2: Directory enumeration leak removed (no blanket DIRECTORY read-data) + APFS case-insensitive PublicSurface allow_read.
    assert!(!worker_sbpl.contains("(allow file-read-data (vnode-type DIRECTORY))"));
    assert!(
        worker_sbpl.contains("src/contracts.rs")
            || worker_sbpl.contains("[sS][rR][cC]/[cC][oO][nN][tT][rR][aA][cC][tT][sS]"),
        "PublicSurface allow_read rule must cover src/contracts.rs"
    );
    // Stage 3: ToolCache write exemptions (APFS case-insensitive expanded).
    assert!(
        worker_sbpl.contains(".mypy_cache")
            || worker_sbpl.contains("\\.[mM][yY][pP][yY]_[cC][aA][cC][hH][eE]")
    );
    assert!(
        worker_sbpl.contains(".pytest_cache")
            || worker_sbpl.contains("\\.[pP][yY][tT][eE][sS][tT]_[cC][aA][cC][hH][eE]")
    );
    assert!(
        worker_sbpl.contains("target") || worker_sbpl.contains("[tT][aA][rR][gG][eE][tT]")
    );
    // Stage 4 Final Override: secrets, .git/config, .git/objects/index/logs deny + HEAD/refs allow + ControlPlane write deny.
    assert!(worker_sbpl.contains(".git/config"));
    assert!(worker_sbpl.contains(".git/objects"));
    assert!(worker_sbpl.contains(".git/index"));
    assert!(worker_sbpl.contains(".git/logs"));
    assert!(worker_sbpl.contains(".git/HEAD"));
    assert!(worker_sbpl.contains(".git/refs"));
    assert!(worker_sbpl.contains(".git/packed-refs"));
    assert!(
        worker_sbpl.contains("braces.toml")
            || worker_sbpl.contains("[bB][rR][aA][cC][eE][sS]\\.[tT][oO][mM][lL]"),
        "ControlPlane deny_write rule must cover braces.toml"
    );

    Ok(())
}

#[test]
fn kernel_v2_watchdog_timeout_and_live_seatbelt_git_proxy_enforcement() -> TestResult {
    let dir = TempDir::new()?;
    init_git_repo(dir.path())?;

    // Dual watchdog kills hung process group and returns `SandboxError::Timeout`.
    let mut timeout_manifest = BracesManifest::default().resolved();
    timeout_manifest.sandbox.mode = SandboxMode::Disabled;
    timeout_manifest.sandbox.idle_timeout_secs = 1;
    timeout_manifest.sandbox.wall_timeout_secs = 2;
    let timeout_err = run_in_sandbox(
        dir.path(),
        Principal::Orchestrator,
        &timeout_manifest,
        &["/bin/sh".to_owned(), "-c".to_owned(), "sleep 10".to_owned()],
    )
    .err()
    .ok_or("expected SandboxError::Timeout for sleeping child")?;
    assert!(
        matches!(timeout_err, SandboxError::Timeout { .. }),
        "expected SandboxError::Timeout, got: {timeout_err:?}"
    );

    #[cfg(target_os = "macos")]
    {
        let manifest = BracesManifest::default().resolved();
        // Worker inside Seatbelt cannot read `.env` or `.git/config` or `tests/secret_test.rs`.
        for denied in [".env", ".git/config", "tests/secret_test.rs"] {
            let res = run_in_sandbox(
                dir.path(),
                Principal::Implementer,
                &manifest,
                &["cat".to_owned(), denied.to_owned()],
            )?;
            assert_ne!(
                res.exit_code, 0,
                "macOS Seatbelt MUST deny worker reading `{denied}`"
            );
        }
        // Worker CAN read `.git/HEAD` and run `git status` via ephemeral UDS git proxy!
        let head_res = run_in_sandbox(
            dir.path(),
            Principal::Implementer,
            &manifest,
            &["cat".to_owned(), ".git/HEAD".to_owned()],
        )?;
        assert_eq!(head_res.exit_code, 0, "worker must read .git/HEAD");

        let git_status = run_in_sandbox(
            dir.path(),
            Principal::Implementer,
            &manifest,
            &[
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "test -n \"$BRACES_GIT_SOCK\" && test -n \"$GIT_HASH\"".to_owned(),
            ],
        )?;
        assert_eq!(
            git_status.exit_code, 0,
            "seatbelt must inject BRACES_GIT_SOCK and GIT_HASH for blind roles"
        );
    }

    Ok(())
}

#[test]
fn kernel_v2_test_broker_redacts_private_impl_frames_and_rejects_unsafe_flags() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    let mut manifest = BracesManifest::default().resolved();
    manifest.sandbox.test_runners = BTreeMap::from([(
        "fake-runner".to_owned(),
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            concat!(
                "printf 'Traceback (most recent call last):\\n",
                "  File \"tests/test_order.py\", line 12, in test_buy\\n",
                "    assert buy(1) == 2\\n",
                "  File \"src/contracts.py\", line 5, in buy\\n",
                "    return impl_buy(x)\\n",
                "  File \"src/private_impl.py\", line 42, in impl_buy\\n",
                "    secret_formula = x * 1337\\n",
                "AssertionError: assert 1337 == 2\\n'"
            )
            .to_owned(),
        ],
    )]);
    manifest
        .architecture
        .dag
        .public_roots
        .push("src/contracts.py".to_owned());

    // Unknown runner rejected.
    assert!(run_test_broker(root, &manifest, "nonexistent", &[]).is_err());

    // Forbidden debugger/source-leak flags rejected.
    for bad_flag in ["--pdb", "--showlocals", "--tb=long", "--tb=native", "-s", "-c"] {
        assert!(
            run_test_broker(root, &manifest, "fake-runner", &[bad_flag.to_owned()]).is_err(),
            "test broker must reject `{bad_flag}`"
        );
    }

    // Valid execution strips free-text stdout/stderr (M5 structured-only TestBroker contract)
    // and guarantees zero leakage of private ProdImpl source lines.
    let report = run_test_broker(root, &manifest, "fake-runner", &[])?;
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.redacted_frames, 0);
    assert!(
        report.stdout.is_empty(),
        "M5 TestBroker must clear free-text stdout: {}",
        report.stdout
    );
    assert!(
        report.stderr.is_empty(),
        "M5 TestBroker must clear free-text stderr: {}",
        report.stderr
    );
    assert!(
        !report.structured_results.is_empty(),
        "M5 TestBroker must emit structured_results: {report:?}"
    );
    let report_json = serde_json::to_string(&report)?;
    assert!(
        !report_json.contains("secret_formula"),
        "private ProdImpl source excerpt must never appear in TestBrokerReport: {report_json}"
    );
    assert!(
        !report_json.contains("1337"),
        "private ProdImpl literal must never appear in TestBrokerReport: {report_json}"
    );

    // Direct unit check on `redact_private_impl_frames`.
    let mut gb = GlobSetBuilder::new();
    gb.add(Glob::new("src/public/**")?);
    let public_set = gb.build()?;
    let (redacted, count) = redact_private_impl_frames(
        "src/internal/secret.rs:19:5:\n    let secret_key = 42;\nAssertionError: 42 != 0\n",
        root,
        &public_set,
    );
    assert_eq!(count, 1);
    assert!(redacted.contains("[REDACTED ProdImpl frame: src/internal/secret.rs]"));
    assert!(!redacted.contains("secret_key"));
    assert!(redacted.contains("AssertionError: 42 != 0"));

    Ok(())
}

#[test]
fn kernel_v2_session_seal_worktree_oid_diff_and_latch_delta() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    init_git_repo(root)?;

    // 1. SessionSeal is write-once, captures base_tree_oid, and diffs modified files.
    let oid1 = capture_worktree_oid(root).ok_or("expected initial worktree oid")?;
    let seal1 = load_or_init_session_seal(root, "sess-alpha", Some(Principal::Implementer));
    assert_eq!(seal1.base_tree_oid, oid1);
    assert_eq!(seal1.role, Some(Principal::Implementer));
    // Re-loading with a different role must preserve write-once sealed role.
    let seal2 = load_or_init_session_seal(root, "sess-alpha", Some(Principal::Orchestrator));
    assert_eq!(seal2.role, Some(Principal::Implementer));

    std::fs::write(root.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n")?;
    let oid2 = capture_worktree_oid(root).ok_or("expected updated worktree oid")?;
    assert_ne!(oid1, oid2);
    let diff = diff_worktree_files(root, &oid1, &oid2);
    assert_eq!(diff, vec!["src/lib.rs".to_owned()]);
    assert_eq!(diff_worktree_files(root, &oid2, &oid2), Vec::<String>::new());

    // 2. Sealed git worktree creation.
    let wt_dest = root.join(".tmp_wt_worker");
    let wt_seal = create_sealed_worktree(root, Principal::Implementer, &wt_dest, Some("wt-test"))?;
    assert_eq!(wt_seal.role, Some(Principal::Implementer));

    // Direct `update_session_latch` with `LatchDelta` preserves write-once `role` and `base_tree_oid`.
    update_session_latch(
        root,
        "sess-alpha",
        LatchDelta {
            read_tests: true,
            wrote_prod: false,
            wrote_tests: false,
        },
    );
    let seal_latched = load_or_init_session_seal(root, "sess-alpha", None);
    assert!(seal_latched.read_tests);
    assert!(!seal_latched.wrote_prod);
    assert_eq!(seal_latched.role, Some(Principal::Implementer));
    assert_eq!(seal_latched.base_tree_oid, oid1);

    Ok(())
}

#[test]
fn kernel_v2_coordinator_epistemic_latch_and_overwrite_wire_rendering() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    init_git_repo(root)?;

    // Coordinator Epistemic Write-Exclusion Latch under `ProfileKind::BlindTdd`.
    let mut manifest = BracesManifest::default();
    manifest.project.profiles = vec![ProfileKind::BlindTdd];
    let manifest = manifest.resolved();

    // Session A: reads test -> latches against prod write!
    let read_test = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"coord-a","tool":"Read","file_path":"tests/secret_test.rs"}"#,
    })?;
    assert_eq!(read_test.outcome, HookOutcome::Allow);

    let write_prod_after_test_read = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"coord-a","tool":"Edit","file_path":"src/lib.rs"}"#,
    })?;
    assert_eq!(write_prod_after_test_read.outcome, HookOutcome::Block);
    assert!(write_prod_after_test_read.reason.contains("epistemic latch"));

    // Session B: writes prod -> latches against test read AND test write!
    let write_prod = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"coord-b","tool":"Edit","file_path":"src/lib.rs"}"#,
    })?;
    assert_eq!(write_prod.outcome, HookOutcome::Allow);

    let read_test_after_prod_write = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"coord-b","tool":"Read","file_path":"tests/secret_test.rs"}"#,
    })?;
    assert_eq!(read_test_after_prod_write.outcome, HookOutcome::Block);

    let write_test_after_prod_write = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"coord-b","tool":"Edit","file_path":"tests/secret_test.rs"}"#,
    })?;
    assert_eq!(write_test_after_prod_write.outcome, HookOutcome::Block);

    // 4. `HookDecision.overwrite_command` wire rendering for Antigravity and Claude Code.
    let wrapped_cmd = "braces sandbox run --role worker -- /bin/sh -c 'cargo check'".to_owned();
    let agy_wire = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_owned(),
        agent: "antigravity".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: Some(wrapped_cmd.clone()),
    });
    assert_eq!(agy_wire.exit_code, 0);
    let agy_json: serde_json::Value = serde_json::from_str(&agy_wire.stdout_json)?;
    assert_eq!(
        agy_json.pointer("/overwrite/CommandLine").and_then(serde_json::Value::as_str),
        Some(wrapped_cmd.as_str())
    );

    let claude_wire = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: Some(wrapped_cmd.clone()),
    });
    assert_eq!(claude_wire.exit_code, 0);
    let claude_json: serde_json::Value = serde_json::from_str(&claude_wire.stdout_json)?;
    assert_eq!(
        claude_json
            .pointer("/hookSpecificOutput/updatedInput/command")
            .and_then(serde_json::Value::as_str),
        Some(wrapped_cmd.as_str())
    );

    Ok(())
}
