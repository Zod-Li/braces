use braces_ir::{BracesManifest, RoleSandboxPolicy, Principal};
use braces_sandbox::{HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};
use globset::{Glob, GlobSet, GlobSetBuilder};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::json;
use tempfile::TempDir;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

const ALL_ROLES: [Principal; 5] = [
    Principal::Orchestrator,
    Principal::Orchestrator,
    Principal::Implementer,
    Principal::BlindTester,
    Principal::Orchestrator,
];

const DENY_READ_GLOBS: &[&str] = &[
    "app/**",
    "app/internal/**",
    "tests/**",
    "crates/*/src/**",
    "secret/**",
    "**/*.key",
    "docs/**",
];

const ALLOW_READ_GLOBS: &[&str] = &[
    "app/public/**",
    "app/public/api.rs",
    "**/contracts.*",
    "crates/*/src/lib.rs",
    "secret/public.md",
    "docs/spec.md",
];

const DENY_WRITE_GLOBS: &[&str] = &[
    "app/**",
    "app/public/**",
    "crates/*/src/**",
    "**/contracts.*",
    "secret/**",
    "docs/**",
];

const ORDINARY_PATHS: &[&str] = &[
    "app/internal/engine.rs",
    "app/public/api.rs",
    "app/public/contracts.rs",
    "tests/integration.rs",
    "crates/core/src/lib.rs",
    "crates/core/src/worker.rs",
    "secret/private.dat",
    "secret/public.md",
    "docs/spec.md",
    "docs/notes.txt",
    "plain/module.rs",
];

fn sandbox_role_strategy() -> impl Strategy<Value = Principal> {
    prop::sample::select(ALL_ROLES.to_vec())
}

fn glob_subset_strategy(pool: &'static [&'static str]) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(prop::sample::select(pool.to_vec()), 0..=4)
        .prop_map(|v| v.into_iter().map(str::to_string).collect())
}

fn compile_glob_set(patterns: &[String]) -> Result<GlobSet, TestCaseError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|e| TestCaseError::fail(e.to_string()))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| TestCaseError::fail(e.to_string()))
}

fn matches_path_or_dir(set: &GlobSet, norm: &str) -> bool {
    let trimmed = norm.trim_end_matches('/');
    set.is_match(trimmed) || set.is_match(format!("{trimmed}/__braces_probe__"))
}

fn build_pretool_payload(path: &str, is_write: bool, via_shell: bool) -> String {
    if via_shell {
        let command = if is_write {
            format!("echo ok > {path}")
        } else {
            format!("cat {path}")
        };
        json!({
            "tool_name": "run_command",
            "tool_input": { "command": command }
        })
        .to_string()
    } else if is_write {
        json!({
            "tool_name": "write_file",
            "tool_input": { "file_path": path }
        })
        .to_string()
    } else {
        json!({
            "tool_name": "read_file",
            "tool_input": { "file_path": path }
        })
        .to_string()
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB013_0001_0001_0001))]

    #[test]
    fn pbt_13_role_policy_read_write_evaluation_is_sound_and_deterministic(
        role_opt in prop::option::of(sandbox_role_strategy()),
        deny_read in glob_subset_strategy(DENY_READ_GLOBS),
        allow_read in glob_subset_strategy(ALLOW_READ_GLOBS),
        deny_write in glob_subset_strategy(DENY_WRITE_GLOBS),
        target_path in prop::sample::select(ORDINARY_PATHS.to_vec()),
        is_write in any::<bool>(),
        via_shell in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut manifest = BracesManifest::default();
        let custom_policy = RoleSandboxPolicy {
            deny_read: deny_read.clone(),
            allow_read: allow_read.clone(),
            deny_write: deny_write.clone(),
            allow_network: true,
            network: None,
        };
        for role in ALL_ROLES {
            manifest.sandbox.roles.insert(role, custom_policy.clone());
        }

        let payload = build_pretool_payload(target_path, is_write, via_shell);
        let ctx = HookEvalContext {
            repo_root: tmp.path(),
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "claude-code",
            role_opt,
            payload_json: &payload,
        };

        let decision = evaluate_hook_event(&ctx)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let decision_repeat = evaluate_hook_event(&ctx)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(&decision, &decision_repeat);

        let expected_outcome = if role_opt.is_none() {
            HookOutcome::Allow
        } else if is_write {
            let deny_write_set = compile_glob_set(&deny_write)?;
            if matches_path_or_dir(&deny_write_set, target_path) {
                HookOutcome::Block
            } else {
                HookOutcome::Allow
            }
        } else {
            let deny_read_set = compile_glob_set(&deny_read)?;
            let allow_read_set = compile_glob_set(&allow_read)?;
            let denied = matches_path_or_dir(&deny_read_set, target_path)
                && !allow_read_set.is_match(target_path);
            if denied {
                HookOutcome::Block
            } else {
                HookOutcome::Allow
            }
        };

        prop_assert_eq!(decision.outcome, expected_outcome);
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB013_0001_0001_0002))]

    #[test]
    fn pbt_13_control_plane_and_l1_guards_hold_independent_of_role_presence(
        role_opt in prop::option::of(sandbox_role_strategy()),
        check_l1 in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut manifest = BracesManifest::default();
        manifest
            .attestation
            .l1_paths
            .push("docs/architecture/specs/**".to_string());
        let path = if check_l1 {
            "docs/architecture/specs/design.md"
        } else {
            "braces.toml"
        };
        let payload = build_pretool_payload(path, true, false);
        let ctx = HookEvalContext {
            repo_root: tmp.path(),
            manifest: &manifest,
            phase: HookPhase::PreTool,
            agent: "claude-code",
            role_opt,
            payload_json: &payload,
        };

        let decision = evaluate_hook_event(&ctx)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected = if check_l1 {
            if matches!(role_opt, Some(Principal::Implementer | Principal::BlindTester)) {
                HookOutcome::Block
            } else {
                HookOutcome::ForceAsk
            }
        } else {
            HookOutcome::Block
        };
        prop_assert_eq!(decision.outcome, expected);
    }
}
