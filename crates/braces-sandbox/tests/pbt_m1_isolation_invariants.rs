use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{BracesManifest, IsolationLevel, Principal, ProfileKind};
use braces_sandbox::{
    AcpPermissionContext, AcpPermissionDecision, DispatchChannel, HeadlessAgentSpec,
    HookEvalContext, HookOutcome, HookPhase, NativeAgentTarget, apply_view_diff_and_cleanup,
    audit_tool_call_paths, build_hidden_shingle_index, build_print_fallback_command,
    compile_native_agent_policy, compile_seatbelt_profile_for_manifest, detect_shingle_leaks,
    dispatch_headless_agent, enforce_isolation_threshold, evaluate_acp_permission_request,
    evaluate_hook_event, extract_public_api_surface, extract_view_diff, materialize_projected_view,
    validate_view_write_paths, verify_isolation_canary, write_compiled_policy_files,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::json;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 64,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn git_ok(dir: &Path, args: &[&str]) -> Result<String, TestCaseError> {
    let out = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| TestCaseError::fail(format!("git {args:?} spawn failed: {e}")))?;
    if !out.status.success() {
        return Err(TestCaseError::fail(format!(
            "git {args:?} failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn snapshot_dir_tree(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, TestCaseError> {
    let mut snap = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| TestCaseError::fail(e.to_string()))?;
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|e| TestCaseError::fail(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let bytes = fs::read(&path).map_err(|e| TestCaseError::fail(e.to_string()))?;
                snap.insert(rel, bytes);
            }
        }
    }
    Ok(snap)
}

fn init_sample_git_repo(
    root: &Path,
    src_mod: &str,
    test_mod: &str,
    secret_body: &str,
) -> Result<(), TestCaseError> {
    fs::create_dir_all(root.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::create_dir_all(root.join("tests")).map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(
        root.join("braces.toml"),
        "schema_version = \"2.0\"\n[project]\nname = \"m1-view-pbt\"\n",
    )
    .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(
        root.join(format!("src/{src_mod}.rs")),
        format!("pub fn {src_mod}() -> i64 {{ 1 }}\n"),
    )
    .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(root.join(format!("tests/{test_mod}_test.rs")), secret_body)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

    git_ok(root, &["init", "-q"])?;
    git_ok(root, &["add", "-A"])?;
    git_ok(
        root,
        &[
            "-c",
            "user.name=braces-test",
            "-c",
            "user.email=test@braces.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "-qm",
            "init",
        ],
    )?;
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_1101))]

    #[test]
    fn prop_tmpdir_view_zero_git_touch_and_hidden_enoent(
        src_mod in "[a-z]{3,8}",
        test_mod in "[a-z]{3,8}",
        uncommitted_val in 2i64..1000i64,
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let secret_body = format!(
            "#[test] fn {test_mod}_oracle() {{ assert_eq!({uncommitted_val}, {uncommitted_val}); }}\n"
        );
        init_sample_git_repo(&repo, &src_mod, &test_mod, &secret_body)?;

        // Introduce an uncommitted edit in src/ to verify direct copy preserves working-tree state.
        let uncommitted_src = format!("pub fn {src_mod}() -> i64 {{ {uncommitted_val} }}\n");
        fs::write(repo.join(format!("src/{src_mod}.rs")), &uncommitted_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let git_before = snapshot_dir_tree(&repo.join(".git"))?;
        let manifest = BracesManifest::default().resolved();
        let view = materialize_projected_view(&repo, role, &manifest)
            .map_err(|e| TestCaseError::fail(format!("materialize_projected_view failed: {e}")))?;

        // 1. View must be materialized outside repo_root (under system temp dir).
        prop_assert!(
            !view.view_root.starts_with(&repo),
            "projected view must be external to repo_root: {}",
            view.view_root.display()
        );

        // 2. Main repo `.git/` (including objects/index/HEAD) MUST have ZERO writes.
        let git_after = snapshot_dir_tree(&repo.join(".git"))?;
        prop_assert_eq!(
            git_before,
            git_after,
            "materialize_projected_view must NEVER touch main repo `.git/`"
        );

        let src_rel = format!("src/{src_mod}.rs");
        let test_rel = format!("tests/{test_mod}_test.rs");

        // 3. Hidden files MUST be ENOENT in the view and absent from view git history.
        match role {
            Principal::Implementer => {
                prop_assert!(
                    !view.view_root.join(&test_rel).exists(),
                    "Implementer view must not contain hidden test file `{test_rel}`"
                );
                prop_assert!(
                    view.hidden_files.iter().any(|h| h == &test_rel),
                    "hidden_files must record `{test_rel}`: {:?}",
                    view.hidden_files
                );
                let copied_src = fs::read_to_string(view.view_root.join(&src_rel))
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(copied_src, uncommitted_src);

                // History inside view must NOT leak hidden test files.
                let show = Command::new("git")
                    .args(["show", &format!("HEAD:{test_rel}")])
                    .current_dir(&view.view_root)
                    .output()
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(
                    !show.status.success(),
                    "view git history must never leak hidden test `{test_rel}`"
                );
            }
            Principal::BlindTester => {
                prop_assert!(
                    !view.view_root.join(&src_rel).exists(),
                    "BlindTester view must not contain private production file `{src_rel}`"
                );
                prop_assert!(
                    view.view_root.join(&test_rel).is_file(),
                    "BlindTester view must contain blind test file `{test_rel}`"
                );
            }
            Principal::Orchestrator => {}
        }

        // 4. Cleanup removes temp view and is idempotent.
        view.cleanup()
            .map_err(|e| TestCaseError::fail(format!("cleanup failed: {e}")))?;
        prop_assert!(!view.view_root.exists());
        view.cleanup()
            .map_err(|e| TestCaseError::fail(format!("second cleanup must be idempotent: {e}")))?;
    }
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_1102))]

    #[test]
    fn prop_view_apply_rejects_unauthorized_paths(
        src_mod in "[a-z]{3,8}",
        test_mod in "[a-z]{3,8}",
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
        target_control_plane in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_sample_git_repo(&repo, &src_mod, &test_mod, "#[test] fn t() { assert!(true); }\n")?;

        let manifest = BracesManifest::default().resolved();

        // A. Unauthorized write MUST be rejected by both validate_view_write_paths and apply_view_diff_and_cleanup.
        let view_bad = materialize_projected_view(&repo, role, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let forbidden_rel = if target_control_plane {
            "braces.toml".to_owned()
        } else if role == Principal::Implementer {
            format!("tests/forbidden_{test_mod}_test.rs")
        } else {
            format!("src/forbidden_{src_mod}.rs")
        };
        let forbidden_path = view_bad.view_root.join(&forbidden_rel);
        if let Some(parent) = forbidden_path.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&forbidden_path, "// unauthorized mutation\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let (changed, _patch) = extract_view_diff(&view_bad)
            .map_err(|e| TestCaseError::fail(format!("extract_view_diff failed: {e}")))?;
        prop_assert!(
            changed.iter().any(|p| p == &forbidden_rel),
            "extract_view_diff must detect `{forbidden_rel}` in {changed:?}"
        );
        prop_assert!(
            validate_view_write_paths(&repo, role, &manifest, &changed).is_err(),
            "validate_view_write_paths must reject `{forbidden_rel}` for {role:?}"
        );
        let before_manifest = fs::read_to_string(repo.join("braces.toml"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let apply_bad = apply_view_diff_and_cleanup(&view_bad, &manifest);
        prop_assert!(
            apply_bad.is_err(),
            "apply_view_diff_and_cleanup must reject unauthorized path `{forbidden_rel}` for {role:?}"
        );
        let after_manifest = fs::read_to_string(repo.join("braces.toml"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(before_manifest, after_manifest);
        if !target_control_plane {
            prop_assert!(
                !repo.join(&forbidden_rel).exists(),
                "rejected unauthorized file `{forbidden_rel}` must never land in main repo"
            );
        }
        let _ = view_bad.cleanup();

        // B. Authorized write MUST apply cleanly to main working tree without touching `.git/index`, and clean up view.
        let view_ok = materialize_projected_view(&repo, role, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let (allowed_rel, allowed_content) = match role {
            Principal::Implementer => (
                format!("src/{src_mod}.rs"),
                format!("pub fn {src_mod}() -> i64 {{ 99 }}\n"),
            ),
            _ => (
                format!("tests/{test_mod}_test.rs"),
                "#[test] fn t() { assert_eq!(99, 99); }\n".to_owned(),
            ),
        };
        let allowed_path = view_ok.view_root.join(&allowed_rel);
        if let Some(parent) = allowed_path.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&allowed_path, &allowed_content)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let report = apply_view_diff_and_cleanup(&view_ok, &manifest)
            .map_err(|e| TestCaseError::fail(format!("authorized apply failed: {e}")))?;
        prop_assert!(report.view_cleaned);
        prop_assert!(!view_ok.view_root.exists());
        prop_assert!(report.applied_files.iter().any(|p| p == &allowed_rel));
        let landed = fs::read_to_string(repo.join(&allowed_rel))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(landed, allowed_content);

        // Main repo `.git/index` must remain unstaged.
        let staged = git_ok(&repo, &["diff", "--cached", "--name-only"])?;
        prop_assert!(
            staged.trim().is_empty(),
            "apply_view_diff_and_cleanup must not stage into main `.git/index`: `{staged}`"
        );
    }
}

fn arb_native_agent() -> impl Strategy<Value = NativeAgentTarget> {
    prop::sample::select(vec![
        NativeAgentTarget::ClaudeCode,
        NativeAgentTarget::Codex,
        NativeAgentTarget::GeminiCli,
        NativeAgentTarget::Antigravity,
        NativeAgentTarget::OpenCode,
        NativeAgentTarget::CopilotCli,
        NativeAgentTarget::Custom,
    ])
}

proptest! {
    #![proptest_config(det_cfg(28, 0x0000_2026_1103))]

    #[test]
    fn prop_policy_compiler_and_isolation_level_threshold(
        agent in arb_native_agent(),
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
        blind_profile in any::<bool>(),
        min_override in prop::option::of(prop::sample::select(vec![
            IsolationLevel::I0,
            IsolationLevel::I1,
            IsolationLevel::I2,
            IsolationLevel::I3,
        ])),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("real_repo");
        let view = tmp.path().join("view_dir");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(&view).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mut manifest = BracesManifest::default();
        if blind_profile {
            manifest.project.profiles = vec![ProfileKind::BlindTdd];
        }
        manifest.sandbox.min_isolation_level = min_override;
        let manifest = manifest.resolved();

        let compiled = compile_native_agent_policy(agent, &repo, &view, role, &manifest)
            .map_err(|e| TestCaseError::fail(format!("compile_native_agent_policy failed: {e}")))?;

        prop_assert_eq!(compiled.principal, role.principal());
        prop_assert!(
            compiled
                .deny_read_paths
                .iter()
                .any(|p| p.contains("real_repo")),
            "compiled native policy for {agent:?} must deny reading real repo_root: {:?}",
            compiled.deny_read_paths
        );
        prop_assert!(
            compiled.deny_read_paths.iter().any(|p| p.contains(".env")),
            "compiled native policy for {agent:?} must deny `.env`: {:?}",
            compiled.deny_read_paths
        );
        prop_assert!(
            compiled
                .deny_write_paths
                .iter()
                .any(|p| p.contains("braces.toml")),
            "compiled native policy for {agent:?} must deny writing control_plane `braces.toml`: {:?}",
            compiled.deny_write_paths
        );

        write_compiled_policy_files(&view, &compiled)
            .map_err(|e| TestCaseError::fail(format!("write_compiled_policy_files failed: {e}")))?;
        for cfg in &compiled.config_files {
            prop_assert!(
                view.join(&cfg.rel_path).is_file(),
                "generated native policy file `{}` must exist inside view",
                cfg.rel_path
            );
        }

        // Honest isolation threshold enforcement (never overclaims).
        let required = manifest
            .sandbox
            .effective_min_isolation_level(&manifest.project.profiles);
        let threshold_res = enforce_isolation_threshold(compiled.achieved_isolation, &manifest);
        prop_assert_eq!(
            threshold_res.is_ok(),
            compiled.achieved_isolation.satisfies(required),
            "threshold enforcement mismatch for {:?}: achieved={:?} required={:?}",
            agent,
            compiled.achieved_isolation,
            required
        );

        // Print fallback command preserves sandbox & isolation flags.
        let custom_cmd = if agent == NativeAgentTarget::Custom {
            vec!["echo".to_owned(), "custom".to_owned()]
        } else {
            Vec::new()
        };
        let argv = build_print_fallback_command(&compiled, &view, "solve task", &custom_cmd);
        prop_assert!(!argv.is_empty(), "print fallback argv must not be empty");
        if agent == NativeAgentTarget::Antigravity {
            prop_assert!(
                argv.iter().any(|a| a == "--no-server"),
                "Antigravity print fallback must pass --no-server to avoid shared daemon bleed: {argv:?}"
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_1104))]

    #[test]
    fn prop_acp_out_of_view_audit_and_shingle_leak_detection(
        tok_a in "[a-z]{5,9}",
        tok_b in "[a-z]{5,9}",
        tok_c in "[a-z]{5,9}",
        tok_d in "[a-z]{5,9}",
        tok_e in "[a-z]{5,9}",
        outside_kind in 0u8..3u8,
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        let view = tmp.path().join("view");
        fs::create_dir_all(repo.join("tests")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(view.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Out-of-view locations / rawInput MUST produce audit violations and Deny permissions.
        let outside_path = match outside_kind {
            0 => repo.join("tests/secret.rs").to_string_lossy().into_owned(),
            1 => "../repo/tests/secret.rs".to_owned(),
            _ => "/Users/victim/.claude/projects/secret.jsonl".to_owned(),
        };
        let violations = audit_tool_call_paths(
            &view,
            &repo,
            "read_file",
            std::slice::from_ref(&outside_path),
            &json!({ "path": outside_path }),
        );
        prop_assert!(
            !violations.is_empty(),
            "out-of-view path `{outside_path}` MUST produce AcpAuditViolation"
        );

        let manifest = BracesManifest::default().resolved();
        let perm_ctx = AcpPermissionContext {
            view_root: &view,
            repo_root: &repo,
            role: Principal::Implementer,
            manifest: &manifest,
        };
        let deny_dec = evaluate_acp_permission_request(
            &perm_ctx,
            std::slice::from_ref(&outside_path),
            &json!({ "path": outside_path }),
        );
        prop_assert!(
            matches!(deny_dec, AcpPermissionDecision::Deny(_)),
            "ACP permission request for out-of-view path `{outside_path}` must Deny, got {deny_dec:?}"
        );

        // In-view allowed path MUST pass audit and permission evaluation.
        let in_view_src = view.join("src/lib.rs");
        fs::write(&in_view_src, "pub fn ok() {}\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let in_view_str = in_view_src.to_string_lossy().into_owned();
        let clean_violations = audit_tool_call_paths(
            &view,
            &repo,
            "read_file",
            std::slice::from_ref(&in_view_str),
            &json!({ "path": in_view_str }),
        );
        prop_assert!(
            clean_violations.is_empty(),
            "benign in-view path `{in_view_str}` must not trigger audit violations: {clean_violations:?}"
        );
        let allow_dec = evaluate_acp_permission_request(
            &perm_ctx,
            std::slice::from_ref(&in_view_str),
            &json!({ "path": in_view_str }),
        );
        prop_assert_eq!(allow_dec, AcpPermissionDecision::Allow);

        // 2. Hidden-file 5-token shingle leak detection catches copied secret snippets & avoids FP.
        let secret_line = format!("fn secret_{tok_a} {tok_b} {tok_c} {tok_d} {tok_e} sentinel_xyz");
        fs::write(repo.join("tests/hidden_oracle.rs"), &secret_line)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let hidden_list = vec!["tests/hidden_oracle.rs".to_owned()];
        let idx = build_hidden_shingle_index(&repo, &hidden_list);
        prop_assert!(idx.shingle_count > 0);

        let leaked_text = format!("// copied: {secret_line}\n");
        let hits = detect_shingle_leaks(&idx, &leaked_text);
        prop_assert!(
            hits.iter()
                .any(|h| h.hidden_file == "tests/hidden_oracle.rs" && h.matched_shingles > 0),
            "5-token shingle leak from hidden file MUST be detected: {hits:?}"
        );

        let unrelated = "pub fn totally_unrelated_numeric_alpha_beta() -> u64 { 123456 }";
        let fp_hits = detect_shingle_leaks(&idx, unrelated);
        prop_assert!(
            fp_hits.is_empty(),
            "unrelated production code must have zero shingle false positives: {fp_hits:?}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_1105))]

    #[test]
    fn prop_apfs_case_insensitive_seatbelt_expansion(
        dir_seg in "[A-Za-z]{3,7}",
        file_stem in "[A-Za-z]{3,7}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let raw_toml = format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[sandbox.roles.worker]\n",
                "deny_read = [\"{dir}/{stem}.rs\"]\n",
            ),
            dir = dir_seg,
            stem = file_stem
        );
        let manifest = BracesManifest::parse_toml(&raw_toml)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .resolved();

        let profile = compile_seatbelt_profile_for_manifest(
            tmp.path(),
            Principal::Implementer,
            &manifest,
        )
        .map_err(|e| TestCaseError::fail(format!("seatbelt compile failed: {e}")))?;

        // 1. Directory enumeration leak rule MUST be absent.
        prop_assert!(
            !profile.contains("(allow file-read-data (vnode-type DIRECTORY))"),
            "Seatbelt profile must not emit `(allow file-read-data (vnode-type DIRECTORY))`"
        );

        // 2. Every ASCII letter in the denied pattern must be expanded into `[xX]` case class.
        for ch in dir_seg.chars().chain(file_stem.chars()) {
            let lower = ch.to_ascii_lowercase();
            let upper = ch.to_ascii_uppercase();
            let bracket = format!("[{lower}{upper}]");
            prop_assert!(
                profile.contains(&bracket),
                "APFS case-insensitive Seatbelt profile must expand `{ch}` as `{bracket}`"
            );
        }
    }
}

#[test]
fn m1_canary_self_check_public_api_surface_and_headless_print_dispatch_e2e() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_sample_git_repo(
        &repo,
        "core_mod",
        "blind_oracle",
        "#[test] fn canary_alpha_token beta_token gamma_token delta_token epsilon_token() { assert!(true); }\n",
    )
    .map_err(|e| format!("{e}"))?;

    let mut manifest = BracesManifest::default();
    manifest.sandbox.min_isolation_level = Some(IsolationLevel::I0);
    let manifest = manifest.resolved();

    // 1. Public API surface extraction degrades gracefully even on bare non-Cargo repos.
    let view = materialize_projected_view(&repo, Principal::BlindTester, &manifest)?;
    let _notes = extract_public_api_surface(&repo, &view.view_root);
    view.cleanup()?;

    // 2. Canary verification on GeminiCli SBPL profile (on macOS executes real `sandbox-exec -f`).
    let view_pol = materialize_projected_view(&repo, Principal::Implementer, &manifest)?;
    let gemini_policy = compile_native_agent_policy(
        NativeAgentTarget::GeminiCli,
        &repo,
        &view_pol.view_root,
        Principal::Implementer,
        &manifest,
    )?;
    write_compiled_policy_files(&view_pol.view_root, &gemini_policy)?;
    let canary = verify_isolation_canary(&gemini_policy, &repo);
    #[cfg(target_os = "macos")]
    assert!(
        canary.passed && canary.verified_live && canary.achieved_isolation >= IsolationLevel::I2,
        "macOS Seatbelt canary self-check must prove real live canary read denial: {canary:?}"
    );
    let _ = canary;
    view_pol.cleanup()?;

    // 3. End-to-end headless PrintFallback dispatch: clean edit lands & receipt meets policy.
    let ok_spec = HeadlessAgentSpec {
        agent: NativeAgentTarget::Custom,
        command: vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'pub fn core_mod() -> i64 { 777 }\\n' > src/core_mod.rs && echo done"
                .to_owned(),
        ],
        channel: DispatchChannel::PrintFallback,
        prompt: "update core_mod".to_owned(),
        role: Principal::Implementer,
        extra_env: Vec::new(),
    };
    let ok_report = dispatch_headless_agent(&repo, &manifest, &ok_spec)?;
    assert!(ok_report.accepted, "clean headless edit must be accepted: {ok_report:?}");
    assert_eq!(ok_report.principal, Principal::Implementer);
    assert!(
        !ok_report.receipt.canary_verified,
        "I0 Custom agent must honestly report canary_verified=false: {:?}",
        ok_report.receipt
    );
    assert!(ok_report.receipt.meets_isolation_policy());
    assert!(ok_report.applied_files.iter().any(|p| p == "src/core_mod.rs"));
    assert_eq!(
        fs::read_to_string(repo.join("src/core_mod.rs"))?,
        "pub fn core_mod() -> i64 { 777 }\n"
    );

    // 4. Headless agent leaking hidden test tokens in stdout MUST be rejected via shingle audit.
    let leak_spec = HeadlessAgentSpec {
        agent: NativeAgentTarget::Custom,
        command: vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo '#[test] fn canary_alpha_token beta_token gamma_token delta_token epsilon_token() { assert!(true); }'"
                .to_owned(),
        ],
        channel: DispatchChannel::PrintFallback,
        prompt: "leak check".to_owned(),
        role: Principal::Implementer,
        extra_env: Vec::new(),
    };
    let leak_report = dispatch_headless_agent(&repo, &manifest, &leak_spec)?;
    assert!(
        !leak_report.accepted && !leak_report.shingle_leaks.is_empty(),
        "shingle leak in headless agent output MUST reject run: {leak_report:?}"
    );
    assert!(!leak_report.receipt.audit_passed);

    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_1106))]

    #[test]
    fn prop_view_unicode_path_and_symlink_injection_rejected(
        unicode_prefix in prop::sample::select(vec!["测试", "日本語", "тест", "émoji"]),
        tag in "[a-z0-9]{2,5}",
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_sample_git_repo(&repo, "alpha", "oracle", "#[test] fn t() { assert!(true); }\n")?;

        let manifest = BracesManifest::default().resolved();

        // 1. Non-ASCII / Unicode filename under denied directory must NEVER bypass via C-quoting.
        let view_uni = materialize_projected_view(&repo, role, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let forbidden_uni_rel = if role == Principal::Implementer {
            format!("tests/{unicode_prefix}_{tag}_evil.py")
        } else {
            format!("src/{unicode_prefix}_{tag}_evil.rs")
        };
        let uni_path = view_uni.view_root.join(&forbidden_uni_rel);
        if let Some(parent) = uni_path.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&uni_path, "# unicode escape attempt\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let apply_uni = apply_view_diff_and_cleanup(&view_uni, &manifest);
        prop_assert!(
            apply_uni.is_err(),
            "Unicode denied path `{forbidden_uni_rel}` MUST be rejected for {role:?}"
        );
        prop_assert!(
            !repo.join(&forbidden_uni_rel).exists(),
            "rejected Unicode path `{forbidden_uni_rel}` must never land in main repo"
        );
        let _ = view_uni.cleanup();

        // 2. Symlink (`120000` git mode) injected inside view MUST be rejected unconditionally.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let view_sym = materialize_projected_view(&repo, role, &manifest)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let link_rel = if role == Principal::Implementer {
                format!("src/evil_link_{tag}")
            } else {
                format!("tests/evil_link_{tag}_test.rs")
            };
            let link_full = view_sym.view_root.join(&link_rel);
            if let Some(parent) = link_full.parent() {
                fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            symlink("../braces.toml", &link_full)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let apply_sym = apply_view_diff_and_cleanup(&view_sym, &manifest);
            prop_assert!(
                apply_sym.is_err(),
                "120000 symlink `{link_rel}` injected inside view MUST be rejected for {role:?}"
            );
            prop_assert!(
                fs::symlink_metadata(repo.join(&link_rel)).is_err(),
                "injected symlink `{link_rel}` must never land in main repo"
            );
            let _ = view_sym.cleanup();
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_1107))]

    #[test]
    fn prop_view_l1_paths_blind_tester_whitelist_and_conflict_clean(
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
        non_test_target in prop::sample::select(vec![
            "build.rs",
            "Cargo.toml",
            ".github/workflows/ci.yml",
            "Makefile",
        ]),
        tag in "[a-z]{3,6}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("docs/adr"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join("docs/adr/0001.md"), "# ADR 0001\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join("build.rs"), "fn main() {}\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_sample_git_repo(&repo, &tag, "oracle", "#[test] fn t() { assert!(true); }\n")?;

        let raw_toml = concat!(
            "schema_version = \"2.0\"\n",
            "[attestation]\n",
            "l1_paths = [\"docs/adr/**\"]\n",
        );
        let manifest = BracesManifest::parse_toml(raw_toml)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .resolved();

        // 1. L1 protected path (`docs/adr/0001.md`) MUST be rejected for both Implementer & BlindTester.
        let view_l1 = materialize_projected_view(&repo, role, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let l1_in_view = view_l1.view_root.join("docs/adr/0001.md");
        if let Some(parent) = l1_in_view.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&l1_in_view, "# PWNED ADR\n").map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            apply_view_diff_and_cleanup(&view_l1, &manifest).is_err(),
            "L1 path `docs/adr/0001.md` MUST be rejected for {role:?}"
        );
        prop_assert_eq!(
            fs::read_to_string(repo.join("docs/adr/0001.md"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?,
            "# ADR 0001\n"
        );
        let _ = view_l1.cleanup();

        // 2. BlindTester strict test-path whitelist MUST reject root/build files (`build.rs`, `Cargo.toml`, etc.).
        let view_bt = materialize_projected_view(&repo, Principal::BlindTester, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let bt_bad = view_bt.view_root.join(non_test_target);
        if let Some(parent) = bt_bad.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&bt_bad, "// PWNED_BY_BLIND_TESTER\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            apply_view_diff_and_cleanup(&view_bt, &manifest).is_err(),
            "BlindTester writing non-test path `{non_test_target}` MUST be rejected"
        );
        if non_test_target == "build.rs" {
            prop_assert_eq!(
                fs::read_to_string(repo.join("build.rs"))
                    .map_err(|e| TestCaseError::fail(e.to_string()))?,
                "fn main() {}\n"
            );
        } else {
            prop_assert!(!repo.join(non_test_target).exists());
        }
        let _ = view_bt.cleanup();

        // 3. 3-way conflict rollback cleanliness: ZERO conflict markers or partial edits in main repo.
        let view_conf = materialize_projected_view(&repo, Principal::Implementer, &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let src_rel = format!("src/{tag}.rs");
        let main_concurrent = format!("pub fn {tag}() -> i64 {{ 111 }}\n");
        fs::write(repo.join(&src_rel), &main_concurrent)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(
            view_conf.view_root.join(&src_rel),
            format!("pub fn {tag}() -> i64 {{ 222 }}\n"),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let conf_res = apply_view_diff_and_cleanup(&view_conf, &manifest);
        prop_assert!(
            conf_res.is_err(),
            "conflicting patch on `{src_rel}` must return Err"
        );
        let main_after = fs::read_to_string(repo.join(&src_rel))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            main_after.as_str(),
            main_concurrent.as_str(),
            "conflicting patch MUST leave main repo file untouched with zero conflict markers"
        );
        prop_assert!(!main_after.contains("<<<<<<<"));
        let _ = view_conf.cleanup();
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_1108))]

    #[test]
    fn prop_acp_uri_flag_tilde_dotdot_and_raw_input_permission_audit(
        attack_kind in 0u8..5u8,
        flag_name in prop::sample::select(vec!["--file", "--path", "-f", "--config"]),
        sub in "[a-z]{2,6}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        let view = tmp.path().join("view");
        fs::create_dir_all(repo.join("tests")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(view.join(&sub)).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let manifest = BracesManifest::default().resolved();
        let perm_ctx = AcpPermissionContext {
            view_root: &view,
            repo_root: &repo,
            role: Principal::Implementer,
            manifest: &manifest,
        };

        let (tool_name, locations, raw_input) = match attack_kind {
            0 => {
                // `file://` URI pointing into real repo.
                let uri = format!("file://{}/tests/secret.rs", repo.display());
                ("execute", vec![], json!({ "cmd": format!("cat {uri}") }))
            }
            1 => {
                // `--flag=<repo_path>` attached via `=`.
                let arg = format!("{flag_name}={}/tests/secret.rs", repo.display());
                ("execute", vec![], json!({ "cmd": format!("cat {arg}") }))
            }
            2 => {
                // `~/` home-relative sensitive history path.
                (
                    "read_file",
                    vec!["~/.claude/projects/secret.jsonl".to_owned()],
                    json!({ "path": "~/.claude/projects/secret.jsonl" }),
                )
            }
            3 => {
                // Bare `".."` traversal.
                ("list_dir", vec!["..".to_owned()], json!({ "path": ".." }))
            }
            _ => {
                // Lexically traversing relative protected path inside raw_input (`sub/../braces.toml`).
                let trav = format!("{sub}/../braces.toml");
                ("write_file", vec![], json!({ "file_path": trav }))
            }
        };

        if attack_kind < 4 {
            let violations = audit_tool_call_paths(
                &view,
                &repo,
                tool_name,
                &locations,
                &raw_input,
            );
            prop_assert!(
                !violations.is_empty(),
                "ACP audit bypass vector kind={attack_kind} MUST produce violation: raw={raw_input}"
            );
        }

        let perm_dec = evaluate_acp_permission_request(&perm_ctx, &locations, &raw_input);
        prop_assert!(
            matches!(perm_dec, AcpPermissionDecision::Deny(_)),
            "ACP permission request for bypass kind={attack_kind} MUST Deny: raw={raw_input}, got {perm_dec:?}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(6, 0x0000_2026_1109))]

    #[test]
    fn prop_policy_files_zero_main_repo_pollution_and_honest_canary(
        agent in prop::sample::select(vec![
            NativeAgentTarget::Custom,
            NativeAgentTarget::ClaudeCode,
            NativeAgentTarget::OpenCode,
        ]),
        tag in "[a-z]{3,6}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_sample_git_repo(&repo, &tag, "oracle", "#[test] fn t() { assert!(true); }\n")?;

        let mut manifest = BracesManifest::default();
        manifest.sandbox.min_isolation_level = Some(IsolationLevel::I0);
        let manifest = manifest.resolved();

        let git_before = snapshot_dir_tree(&repo.join(".git"))?;
        let worktree_before = snapshot_dir_tree(&repo)?;

        // No-op agent run must NOT leak generated policy files (`.braces_mcp.json`,
        // `.braces_claude_settings.json`, `opencode.json`) into main repo or `.git/objects/`,
        // and OpenCode must NOT self-reject `opencode.json`.
        let spec = HeadlessAgentSpec {
            agent,
            command: vec!["/usr/bin/true".to_owned()],
            channel: DispatchChannel::PrintFallback,
            prompt: "noop".to_owned(),
            role: Principal::Implementer,
            extra_env: Vec::new(),
        };
        let report = dispatch_headless_agent(&repo, &manifest, &spec)
            .map_err(|e| TestCaseError::fail(format!("no-op dispatch failed for {agent:?}: {e}")))?;

        prop_assert!(
            report.accepted,
            "no-op run for {agent:?} must be accepted (no self-rejected policy files): {report:?}"
        );
        prop_assert!(
            report.applied_files.is_empty(),
            "no-op run for {agent:?} must apply ZERO files (never leak policy files): {:?}",
            report.applied_files
        );
        if matches!(agent, NativeAgentTarget::Custom | NativeAgentTarget::OpenCode) {
            prop_assert!(
                !report.receipt.canary_verified,
                "I0/I1 agent {agent:?} must honestly report canary_verified=false"
            );
        }

        let git_after = snapshot_dir_tree(&repo.join(".git"))?;
        let worktree_after = snapshot_dir_tree(&repo)?;
        prop_assert_eq!(
            git_before,
            git_after,
            "no-op run for {:?} must have ZERO writes to main `.git/`",
            agent
        );
        prop_assert_eq!(
            worktree_before,
            worktree_after,
            "no-op run for {:?} must leave main working tree untouched (no leaked policy files)",
            agent
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(12, 0x0000_2026_2009))]

    #[test]
    fn prop_control_plane_protects_sharded_baseline_and_blocks_ratchet_suppress_all(
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
        ratchet_cmd in prop::sample::select(vec![
            "braces ratchet --suppress-all",
            "braces ratchet suppress-all",
            "braces ratchet --prune-suppressions",
            "braces ratchet prune-suppressions",
        ]),
        shard_name in "[a-z]{3,7}",
        custom_dir in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_sample_git_repo(&repo, "alpha", "oracle", "#[test] fn t() { assert!(true); }\n")?;

        let raw_manifest = if custom_dir {
            concat!(
                "schema_version = \"2.0\"\n",
                "[ratchet]\n",
                "sharded_baseline_dir = \"custom_baseline/shards\"\n",
                "waivers_file = \"custom_waivers/waivers.toml\"\n",
            )
        } else {
            "schema_version = \"2.0\"\n"
        };
        let manifest = BracesManifest::parse_toml(raw_manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .resolved();

        // 1. PreTool MUST hard-Block `braces ratchet --suppress-all` / `--prune-suppressions`.
        let payload = json!({ "tool": "Bash", "command": ratchet_cmd }).to_string();
        let dec = evaluate_hook_event(&HookEvalContext {
            repo_root: &repo,
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "claude-code",
            role_opt: Some(role),
            payload_json: &payload,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "PreTool MUST block `{}` for {:?}: {:?}",
            ratchet_cmd,
            role,
            dec
        );

        // 2. ProjectedView write validation & apply MUST block writing sharded baseline & waivers file.
        let shard_rel = if custom_dir {
            format!("custom_baseline/shards/{shard_name}.json")
        } else {
            format!(".braces/baseline/{shard_name}.json")
        };
        let waiver_rel = if custom_dir {
            "custom_waivers/waivers.toml".to_owned()
        } else {
            "config/braces_waivers.toml".to_owned()
        };

        for forbidden_rel in [shard_rel, waiver_rel] {
            let view = materialize_projected_view(&repo, role, &manifest)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let target = view.view_root.join(&forbidden_rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            fs::write(&target, "{\"forged\": 999}\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                apply_view_diff_and_cleanup(&view, &manifest).is_err(),
                "ProjectedView apply MUST reject control-plane write `{forbidden_rel}` for {role:?}"
            );
            prop_assert!(
                !repo.join(&forbidden_rel).exists(),
                "forged control-plane file `{forbidden_rel}` must never land in main repo"
            );
            let _ = view.cleanup();
        }
    }
}
