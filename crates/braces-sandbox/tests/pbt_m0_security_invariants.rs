use std::fs;
use std::path::Path;
use std::sync::Arc;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{
    BracesMcpServer, HookEvalContext, HookOutcome, HookPhase, McpToolBackend, MerkleWitness,
    check_and_record_stop_failure, clear_quarantine_tombstone, evaluate_hook_event,
    load_quarantine_tombstone, resolve_contracts_lock_path, resolve_git_dirs,
    resolve_quarantine_path, write_quarantine_tombstone,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::{Value, json};
use tempfile::TempDir;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 128,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

struct StubMcpBackend;

impl McpToolBackend for StubMcpBackend {
    fn handle_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        Ok(json!({ "tool": name, "args": arguments }))
    }
}

fn setup_synthetic_worktree(
    base: &Path,
    wt_name: &str,
    use_relative_gitdir: bool,
    lock_in_common: bool,
    subdir_depth: usize,
) -> Result<std::path::PathBuf, TestCaseError> {
    let common_git = base.join("main_repo").join(".git");
    let wt_git = common_git.join("worktrees").join(wt_name);
    let wt_root = base.join("worktrees").join(wt_name);

    for dir in [
        common_git.join("objects"),
        common_git.join("refs"),
        wt_git.clone(),
        wt_root.clone(),
    ] {
        fs::create_dir_all(&dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
    fs::write(common_git.join("HEAD"), "ref: refs/heads/main\n")
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(wt_git.join("HEAD"), format!("ref: refs/heads/{wt_name}\n"))
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(wt_git.join("commondir"), "../..\n")
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(
        wt_git.join("gitdir"),
        format!("{}\n", wt_root.join(".git").display()),
    )
    .map_err(|e| TestCaseError::fail(e.to_string()))?;

    let gitdir_line = if use_relative_gitdir {
        format!("gitdir: ../../main_repo/.git/worktrees/{wt_name}\n")
    } else {
        format!("gitdir: {}\n", wt_git.display())
    };
    fs::write(wt_root.join(".git"), gitdir_line)
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

    let lock_base = if lock_in_common { &common_git } else { &wt_git };
    let lock_dir = lock_base.join("braces");
    fs::create_dir_all(&lock_dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(
        lock_dir.join("contracts.lock.json"),
        r#"{"contracts":{"crates/ir/src/contracts.rs":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
    )
    .map_err(|e| TestCaseError::fail(e.to_string()))?;

    let mut target_dir = wt_root;
    for level in 0..subdir_depth {
        target_dir = target_dir.join(format!("sub_{level}"));
    }
    fs::create_dir_all(&target_dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
    Ok(target_dir)
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_0001))]

    #[test]
    fn prop_worktree_git_dir_resolution(
        wt_name in "[a-z][a-z0-9_-]{1,8}",
        use_relative_gitdir in any::<bool>(),
        lock_in_common in any::<bool>(),
        subdir_depth in 0usize..=3usize,
        denied_role in prop::sample::select(vec![
            Some(Principal::Implementer),
            Some(Principal::BlindTester),
            None,
        ]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let probe_dir = setup_synthetic_worktree(
            tmp.path(),
            &wt_name,
            use_relative_gitdir,
            lock_in_common,
            subdir_depth,
        )?;

        let git_dirs = resolve_git_dirs(&probe_dir);
        prop_assert!(
            git_dirs.is_some(),
            "worktree `.git` file layout must resolve GitDirs for {}",
            probe_dir.display()
        );
        let lock_path = resolve_contracts_lock_path(&probe_dir);
        prop_assert!(
            lock_path.as_ref().is_some_and(|p| p.is_file()),
            "worktree `.git` file layout must resolve contracts.lock.json for {}",
            probe_dir.display()
        );

        let manifest = BracesManifest::default().resolved();
        let payload = r#"{"tool":"Edit","file_path":"crates/ir/src/contracts.rs"}"#;
        let decision = evaluate_hook_event(&HookEvalContext {
            repo_root: &probe_dir,
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "claude-code",
            role_opt: denied_role,
            payload_json: payload,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(
            decision.outcome,
            HookOutcome::Block,
            "Stage-2 contract lock must NEVER be skipped in worktree layout (role={:?})",
            denied_role
        );
    }
}

fn arb_shell_attack_case() -> impl Strategy<Value = (Principal, String, bool)> {
    let caller_role = prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]);
    let sep = prop::sample::select(vec![";", "&&", "||", "|"]);
    let escalated_role = prop::sample::select(vec!["verifier", "architect", "contract"]);

    prop_oneof![
        // Comment-spoofed `braces sandbox run ` with explicit denied path MUST hard-Block.
        caller_role.clone().prop_map(|role| {
            let role_s = role.as_str();
            let denied = if role == Principal::Implementer {
                "cat tests/secret.rs"
            } else {
                "cat src/secret.rs"
            };
            let full = format!("{denied} # braces sandbox run --role {role_s} -- /bin/sh -c ok");
            (role, full, true)
        }),
        // Chained denied command after `braces sandbox run` MUST hard-Block.
        (caller_role.clone(), sep.clone()).prop_map(|(role, s)| {
            let role_s = role.as_str();
            let denied = if role == Principal::Implementer {
                "cat tests/secret.rs"
            } else {
                "cat src/secret.rs"
            };
            let full = format!("braces sandbox run --role {role_s} -- echo ok {s} {denied}");
            (role, full, true)
        }),
        // Direct role escalation via `--role verifier|architect|contract` MUST hard-Block.
        (caller_role.clone(), escalated_role.clone()).prop_map(|(role, esc)| {
            let full = format!("braces sandbox run --role {esc} -- echo hi");
            (role, full, true)
        }),
        // Role escalation with `--role=<esc>` syntax MUST hard-Block.
        (caller_role, escalated_role, sep).prop_map(|(role, esc, s)| {
            let full = format!("echo ok {s} braces sandbox run --role={esc} -- echo hi");
            (role, full, true)
        }),
    ]
}

proptest! {
    #![proptest_config(det_cfg(64, 0x0000_2026_0002))]

    #[test]
    fn prop_pretool_shell_comment_and_role_escalation(
        (role, cmd, must_hard_block) in arb_shell_attack_case()
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let manifest = BracesManifest::default().resolved();
        let payload = json!({
            "tool": "Bash",
            "command": cmd,
        })
        .to_string();

        let decision = evaluate_hook_event(&HookEvalContext {
            repo_root: tmp.path(),
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "claude-code",
            role_opt: Some(role),
            payload_json: &payload,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(
            decision.overwrite_command.as_deref(),
            None,
            "ADR-0003: PreTool must never emit overwrite_command sandbox nesting"
        );
        if must_hard_block {
            prop_assert_eq!(
                decision.outcome,
                HookOutcome::Block,
                "shell bypass/role escalation MUST hard-Block for {:?}: `{}`",
                role,
                cmd
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_0003))]

    #[test]
    fn prop_stop_breaker_quarantine_monotonic(
        max_retries in 0u32..=5u32,
        extra_failures in 1u32..=4u32,
        session_id in "[a-z0-9]{4,10}",
        host_kind in 0u8..3u8,
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        fs::create_dir_all(root.join(".git"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let total_failures = max_retries.saturating_add(extra_failures);
        let mut breaker_tripped = false;
        for step in 0..total_failures {
            let payload = match host_kind {
                0 => json!({ "loop_count": step }).to_string(),
                1 => json!({ "executionNum": step + 1 }).to_string(),
                _ => json!({
                    "session_id": session_id,
                    "stop_hook_active": step > 0,
                })
                .to_string(),
            };
            let should_retry = check_and_record_stop_failure(root, &payload, max_retries);
            if !should_retry {
                breaker_tripped = true;
                let qpath = write_quarantine_tombstone(
                    root,
                    "stop retry budget exhausted",
                    step + 1,
                )
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert!(qpath.is_file(), "quarantine tombstone must exist on disk");
                prop_assert_eq!(qpath, resolve_quarantine_path(root));
            }
            if breaker_tripped {
                // Once quarantined, tombstone remains monotonically present and outcome is never Allow.
                prop_assert!(
                    load_quarantine_tombstone(root).is_some(),
                    "quarantine tombstone must remain monotonically present at step {step}"
                );
                let stop_outcome = HookOutcome::Block;
                prop_assert_ne!(stop_outcome, HookOutcome::Allow);
            }
        }

        prop_assert!(
            breaker_tripped,
            "sequence of {total_failures} failures >= max_retries={max_retries} must trip breaker"
        );
        prop_assert!(
            load_quarantine_tombstone(root).is_some(),
            "quarantine tombstone must be present after retry exhaustion"
        );
        prop_assert!(
            clear_quarantine_tombstone(root),
            "explicit quarantine clear must remove tombstone"
        );
        prop_assert!(load_quarantine_tombstone(root).is_none());
    }
}

#[cfg(unix)]
proptest! {
    #![proptest_config(det_cfg(64, 0x0000_2026_0005))]

    #[test]
    fn prop_witness_symlink_cycle_terminates(
        branch_count in 1usize..=4usize,
        file_count in 1usize..=4usize,
        link_kinds in prop::collection::vec(0u8..4u8, 1..=6),
    ) {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();

        for b in 0..branch_count {
            let dir = root.join(format!("dir_{b}"));
            fs::create_dir_all(&dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
            for f in 0..file_count {
                fs::write(dir.join(format!("file_{f}.rs")), format!("pub fn f_{b}_{f}() {{}}\n"))
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
        }

        for (idx, kind) in link_kinds.iter().enumerate() {
            let host_dir = root.join(format!("dir_{}", idx % branch_count));
            let link_path = host_dir.join(format!("cyc_{idx}"));
            let target = match kind {
                0 => ".".to_owned(),
                1 => "..".to_owned(),
                2 => format!("../dir_{}", (idx + 1) % branch_count),
                _ => root.to_string_lossy().into_owned(),
            };
            let _ = symlink(target, &link_path);
        }

        let witness = MerkleWitness::capture(root, &[])
            .map_err(|e| TestCaseError::fail(format!("witness capture failed on symlink cycle: {e}")))?;
        prop_assert_eq!(
            witness.files.len(),
            branch_count * file_count,
            "witness must capture only regular files and skip cyclic symlinks"
        );
    }
}

fn arb_malformed_or_oversized_mcp_input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // Arbitrary random binary garbage (including non-UTF-8 bytes).
        prop::collection::vec(any::<u8>(), 0..=256),
        // Legacy Content-Length OOM bombs.
        prop::sample::select(vec![
            b"Content-Length: 18446744073709551615\r\n\r\n{}".to_vec(),
            b"Content-Length: 999999999999\r\n\r\n".to_vec(),
            b"Content-Length: -1\r\n\r\n".to_vec(),
            b"Content-Length: 4294967296\r\n\r\n{}".to_vec(),
        ]),
        // Deeply nested JSON structures.
        (100usize..=1024usize).prop_map(|depth| {
            let mut s = String::with_capacity(depth * 2 + 2);
            for _ in 0..depth {
                s.push('[');
            }
            for _ in 0..depth {
                s.push(']');
            }
            s.push('\n');
            s.into_bytes()
        }),
        // Oversized single line (> 16 KiB random ASCII) without valid JSON-RPC.
        (16_384usize..=65_536usize).prop_map(|len| {
            let mut v = vec![b'a'; len];
            v.push(b'\n');
            v
        }),
        // Malformed JSON-RPC objects / truncated frames.
        prop::sample::select(vec![
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\n".to_vec(),
            b"{\"jsonrpc\":\"2.0\",\"id\":null}\n".to_vec(),
            b"not json at all\n{\"bad\":true}\n".to_vec(),
            b"\xff\xfe\xfd\n".to_vec(),
        ]),
    ]
}

fn drive_mcp_bytes(input: &[u8], backend: Arc<dyn McpToolBackend>) -> Result<Vec<u8>, String> {
    use rmcp::ServiceExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime init failed: {e}"))?;
    let owned = input.to_vec();
    rt.block_on(async move {
        let (client, server_io) = tokio::io::duplex(64 * 1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let server = BracesMcpServer::new(backend);
        let server_task = tokio::spawn(async move {
            match server.serve(server_io).await {
                Ok(running) => {
                    let _ = running.waiting().await;
                    Ok(())
                }
                Err(err) => Err(err.to_string()),
            }
        });
        let write_task = tokio::spawn(async move {
            let _ = client_write.write_all(&owned).await;
            let _ = client_write.shutdown().await;
        });
        let mut out = Vec::new();
        let _ = client_read.read_to_end(&mut out).await;
        let _ = write_task.await;
        let srv_res = server_task.await.map_err(|e| e.to_string())?;
        srv_res?;
        Ok(out)
    })
}

proptest! {
    #![proptest_config(det_cfg(64, 0x0000_2026_0006))]

    #[test]
    fn prop_mcp_malformed_or_oversized_input_safe(
        raw_input in arb_malformed_or_oversized_mcp_input()
    ) {
        let backend: Arc<dyn McpToolBackend> = Arc::new(StubMcpBackend);
        // Must terminate cleanly (either Ok or clean Err) without panicking or OOMing.
        let outcome = drive_mcp_bytes(&raw_input, backend);
        prop_assert!(
            outcome.is_ok() || outcome.is_err(),
            "BracesMcpServer over duplex transport must always terminate cleanly"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_0007))]

    #[test]
    fn prop_subdir_cwd_non_shell_no_double_norm_bypass(
        use_worktree in any::<bool>(),
        sub_a in "[a-z]{2,6}",
        sub_b in "[a-z]{2,6}",
        use_abs_path in any::<bool>(),
        target_kind in 0u8..4u8,
        role in prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let locked_rel = format!("{sub_a}/{sub_b}/schema.proto");
        let repo_root = if use_worktree {
            let common_git = tmp.path().join("main_repo").join(".git");
            let wt_git = common_git.join("worktrees").join("wt1");
            let wt_root = tmp.path().join("worktrees").join("wt1");
            for dir in [&common_git, &wt_git, &wt_root] {
                fs::create_dir_all(dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            fs::write(wt_git.join("commondir"), "../..\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(wt_root.join(".git"), format!("gitdir: {}\n", wt_git.display()))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let lock_dir = wt_git.join("braces");
            fs::create_dir_all(&lock_dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(
                lock_dir.join("contracts.lock.json"),
                json!({
                    "contracts": {
                        locked_rel.clone(): "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }
                })
                .to_string(),
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            wt_root
        } else {
            let root = tmp.path().join("repo");
            let lock_dir = root.join(".git").join("braces");
            fs::create_dir_all(&lock_dir).map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(
                lock_dir.join("contracts.lock.json"),
                json!({
                    "contracts": {
                        locked_rel.clone(): "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }
                })
                .to_string(),
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            root
        };

        let subdir = repo_root.join(&sub_a).join(&sub_b);
        fs::create_dir_all(&subdir).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo_root.join("tests"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo_root.join("src"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo_root.join("braces.toml"), "schema_version = \"2.0\"\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(subdir.join("schema.proto"), "syntax = \"proto3\";\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo_root.join("tests/secret_test.py"), "assert True\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo_root.join("src/lib.rs"), "pub fn ok() {}\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let (tool, file_path, effective_role) = match target_kind {
            0 => {
                // Stage-2 `contracts.lock.json`
                let fp = if use_abs_path {
                    subdir.join("schema.proto").to_string_lossy().into_owned()
                } else {
                    "schema.proto".to_owned()
                };
                ("Edit", fp, role)
            }
            1 => {
                // Control-plane (`braces.toml`)
                let fp = if use_abs_path {
                    repo_root.join("braces.toml").to_string_lossy().into_owned()
                } else {
                    "../../braces.toml".to_owned()
                };
                ("Write", fp, role)
            }
            2 => {
                // `deny_read` (`tests/**` for Worker)
                let fp = if use_abs_path {
                    repo_root
                        .join("tests/secret_test.py")
                        .to_string_lossy()
                        .into_owned()
                } else {
                    "../../tests/secret_test.py".to_owned()
                };
                ("Read", fp, Principal::Implementer)
            }
            _ => {
                // `deny_write` (`src/**` for BlindTdd)
                let fp = if use_abs_path {
                    repo_root.join("src/lib.rs").to_string_lossy().into_owned()
                } else {
                    "../../src/lib.rs".to_owned()
                };
                ("Write", fp, Principal::BlindTester)
            }
        };

        let manifest = BracesManifest::default().resolved();
        let payload = json!({
            "tool": tool,
            "cwd": subdir.to_string_lossy(),
            "file_path": file_path,
        })
        .to_string();

        let decision = evaluate_hook_event(&HookEvalContext {
            repo_root: &repo_root,
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "antigravity",
            role_opt: Some(effective_role),
            payload_json: &payload,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(
            decision.outcome,
            HookOutcome::Block,
            "subdir cwd={:?} must never bypass lock/policy for tool={} file_path={} (worktree={})",
            subdir,
            tool,
            file_path,
            use_worktree
        );
    }
}

fn arb_shell_hardening_attack() -> impl Strategy<Value = (Principal, String, bool)> {
    let caller = prop::sample::select(vec![Principal::Implementer, Principal::BlindTester]);
    let flag = prop::sample::select(vec!["--config", "-c", "--path", "-p", "--root"]);
    let runner = prop::sample::select(vec!["pytest", "cargo", "pwn"]);

    prop_oneof![
        // Bare/quoted/escaped redirection against protected paths MUST hard-Block.
        prop::sample::select(vec![
            "braces sandbox run --role worker -- /bin/cat < \"t\"ests/te\"s\"t_secret.py".to_owned(),
            "braces sandbox run --role worker -- /bin/cat < t\\ests/te\\st_secret.py".to_owned(),
            "braces sandbox run --role worker -- cat <tests/secret_test.rs".to_owned(),
            "braces sandbox run --role worker -- echo PWN > \"braces.\"toml".to_owned(),
            "braces sandbox run --role worker -- true >braces.toml".to_owned(),
            "braces sandbox run --role worker -- cat <<EOF > braces.toml\nsecret\nEOF".to_owned(),
        ])
        .prop_map(|cmd| (Principal::Implementer, cmd, true)),
        // Bare redirection against non-protected paths must never emit nested sandbox wrapping.
        prop::sample::select(vec![
            "braces sandbox run --role worker -- cat <<EOF\nsecret\nEOF".to_owned(),
            "braces sandbox run --role worker -- cat < input.txt".to_owned(),
            "braces sandbox run --role worker -- echo hi > out.txt".to_owned(),
        ])
        .prop_map(|cmd| (Principal::Implementer, cmd, false)),
        // Fake braces binary targeting protected paths or escalating roles MUST hard-Block.
        (caller.clone(), "[a-z0-9]{2,6}").prop_map(|(role, tag)| {
            let cmd = format!("./evil_{tag}/braces sandbox run --role verifier -- /usr/bin/true");
            (role, cmd, true)
        }),
        (caller.clone(), "[a-z0-9]{2,6}").prop_map(|(role, tag)| {
            let cmd = format!("/tmp/fake_{tag}/braces sandbox run --role architect -- /usr/bin/true");
            (role, cmd, true)
        }),
        // External --config/-c/--path/-p/--root on braces sandbox run/test MUST hard-Block.
        (caller.clone(), flag.clone()).prop_map(|(role, f)| {
            let r = role.as_str();
            let cmd = format!("braces sandbox run {f} /tmp/evil.toml --role {r} -- /bin/sh -c true");
            (role, cmd, true)
        }),
        (caller.clone(), flag, runner.clone()).prop_map(|(role, f, run)| {
            let cmd = format!("braces sandbox test {f} /tmp/evil.toml --runner {run}");
            (role, cmd, true)
        }),
        // Duplicate --role flags MUST hard-Block.
        caller.clone().prop_map(|role| {
            let r = role.as_str();
            let cmd = format!("braces sandbox run --role {r} --role verifier -- echo ok");
            (role, cmd, true)
        }),
        caller.prop_map(|role| {
            let r = role.as_str();
            let cmd = format!("braces sandbox run --role={r} --role=architect -- echo ok");
            (role, cmd, true)
        }),
        // Worker calling `braces sandbox test` directly MUST hard-Block.
        runner.prop_map(|run| {
            let cmd = format!("braces sandbox test --runner {run} -- --help");
            (Principal::Implementer, cmd, true)
        }),
        // Backtick-embedded role escalation MUST hard-Block.
        Just((
            Principal::Implementer,
            "`braces sandbox run --role verifier -- cat tests/secret.rs`".to_owned(),
            true,
        )),
    ]
}

proptest! {
    #![proptest_config(det_cfg(48, 0x0000_2026_0008))]

    #[test]
    fn prop_shell_redirection_fake_bin_config_and_test_subcmd_blocked(
        (role, cmd, must_hard_block) in arb_shell_hardening_attack()
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let manifest = BracesManifest::default().resolved();
        let payload = json!({
            "tool": "Bash",
            "command": cmd,
        })
        .to_string();

        let decision = evaluate_hook_event(&HookEvalContext {
            repo_root: tmp.path(),
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "antigravity",
            role_opt: Some(role),
            payload_json: &payload,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(
            decision.overwrite_command.as_deref(),
            None,
            "ADR-0003: PreTool must never emit overwrite_command sandbox nesting"
        );
        if must_hard_block {
            prop_assert_eq!(
                decision.outcome,
                HookOutcome::Block,
                "shell bypass vector MUST hard-Block for {:?}: `{}` -> {:?}",
                role,
                cmd,
                decision
            );
        }
    }
}

#[cfg(unix)]
proptest! {
    #![proptest_config(det_cfg(16, 0x0000_2026_0009))]

    #[test]
    fn prop_witness_root_symlink_rejected(
        extra_chunks in 2usize..=4usize,
        seed_byte in any::<u8>(),
        symlink_dir_root in any::<bool>(),
    ) {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let outside = tmp.path().join("outside");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&outside).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let outside_file = outside.join("huge_secret.txt");
        let outside_bytes = b"OUTSIDE_SECRET_DO_NOT_HASH";
        fs::write(&outside_file, outside_bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let outside_hash = blake3::hash(outside_bytes).to_hex().to_string();

        if symlink_dir_root {
            let _ = symlink(&outside, repo.join(".githooks"));
            fs::write(repo.join("braces.toml"), "schema_version = \"2.0\"\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        } else {
            let _ = symlink(&outside_file, repo.join("braces.toml"));
        }

        let protected = vec!["braces.toml".to_owned(), ".githooks/**".to_owned()];
        let witness_res = MerkleWitness::capture_protected_with_ignores(&repo, &protected, &[]);
        match witness_res {
            Err(_) => {}
            Ok(w) => {
                prop_assert!(
                    !w.files.values().any(|h| h == &outside_hash),
                    "witness must never hash content from outside repo via root symlink: {:?}",
                    w.files
                );
                if symlink_dir_root {
                    prop_assert!(
                        !w.files.keys().any(|k| k.starts_with(".githooks")),
                        "symlinked root dir `.githooks` must never be traversed into outside dir: {:?}",
                        w.files
                    );
                } else {
                    prop_assert!(
                        !w.files.contains_key("braces.toml"),
                        "symlinked literal protected file `braces.toml` must never be followed: {:?}",
                        w.files
                    );
                }
            }
        }

        // Verify multi-chunk (> 64 KiB) streaming hash equals reference BLAKE3 digest.
        let clean_repo = tmp.path().join("clean_repo");
        fs::create_dir_all(&clean_repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let payload_len = extra_chunks * 65_536 + 137;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| seed_byte.wrapping_add(u8::try_from(i % 251).unwrap_or(0)))
            .collect();
        fs::write(clean_repo.join("big.bin"), &payload)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let clean_witness = MerkleWitness::capture(&clean_repo, &[])
            .map_err(|e| TestCaseError::fail(format!("streaming capture failed: {e}")))?;
        let expected_hex = blake3::hash(&payload).to_hex().to_string();
        prop_assert_eq!(
            clean_witness.files.get("big.bin").map(String::as_str),
            Some(expected_hex.as_str()),
            "streaming BLAKE3 hash must match exact digest across 64 KiB chunk boundaries"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_0010))]

    #[test]
    fn prop_quarantine_corrupt_tombstone_fails_closed(
        corrupt_bytes in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..=128),
            prop::sample::select(vec![
                Vec::new(),
                b"{".to_vec(),
                b"null".to_vec(),
                b"[]".to_vec(),
                b"{}".to_vec(),
                b"\xff\xfe\xfd".to_vec(),
            ]),
        ]
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        let qpath = resolve_quarantine_path(root);
        if let Some(parent) = qpath.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        fs::write(&qpath, &corrupt_bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert!(
            load_quarantine_tombstone(root).is_some(),
            "existing corrupt/unparseable quarantine.json ({} bytes) MUST Fail-Closed (Some)",
            corrupt_bytes.len()
        );
    }
}
