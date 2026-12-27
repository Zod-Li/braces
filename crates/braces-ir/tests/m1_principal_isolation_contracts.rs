use std::fs;
use std::str::FromStr;

use braces_ir::{
    AgentExecutionReceipt, BracesManifest, InlineTestMarker, IsolationLevel, MAX_MANIFEST_BYTES,
    Principal, ProfileKind, TestOwnership, classify_test_ownership,
    detect_inline_test_marker, generate_manifest_json_schema,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

#[test]
fn principal_and_sandbox_role_bidirectional_alias_compatibility() -> TestResult {
    for (raw, expected_principal) in [
        ("orchestrator", Principal::Orchestrator),
        ("architect", Principal::Orchestrator),
        ("contract", Principal::Orchestrator),
        ("verifier", Principal::Orchestrator),
        ("implementer", Principal::Implementer),
        ("worker", Principal::Implementer),
        ("blind-tester", Principal::BlindTester),
        ("blind_tester", Principal::BlindTester),
        ("blindtester", Principal::BlindTester),
        ("blind-tdd", Principal::BlindTester),
        ("blind_tdd", Principal::BlindTester),
        ("blindtdd", Principal::BlindTester),
    ] {
        let parsed = Principal::from_str(raw)?;
        assert_eq!(parsed, expected_principal, "FromStr failed for `{raw}`");
        let via_json: Principal = serde_json::from_str(&format!("\"{raw}\""))?;
        assert_eq!(via_json, expected_principal, "serde alias failed for `{raw}`");
    }

    for principal in [
        Principal::Orchestrator,
        Principal::Implementer,
        Principal::BlindTester,
    ] {
        assert_eq!(principal.principal(), principal);
        assert_eq!(Principal::from_str(principal.as_str())?, principal);
        assert_eq!(principal.to_string(), principal.as_str());
    }

    // Legacy and principal-aliased `[sandbox.roles.<alias>]` keys parse cleanly.
    let toml_cfg = r#"
schema_version = "2.0"

[project]
profiles = ["blind-tdd"]

[sandbox.roles.implementer]
deny_read = ["tests/**"]

[sandbox.roles.blind-tester]
deny_write = ["src/**"]
"#;
    let manifest = BracesManifest::parse_toml(toml_cfg)?.resolved();
    assert_eq!(
        manifest.sandbox.effective_min_isolation_level(&manifest.project.profiles),
        IsolationLevel::I2
    );
    let impl_policy = manifest.sandbox.policy_for_principal(Principal::Implementer);
    assert!(impl_policy.deny_read.iter().any(|g| g == "tests/**"));
    let tester_policy = manifest.sandbox.policy_for_principal(Principal::BlindTester);
    assert!(tester_policy.deny_write.iter().any(|g| g == "src/**"));

    Ok(())
}

#[test]
fn inline_test_markers_and_ownership_classify_whitebox_vs_blind_oracle() {
    assert_eq!(
        detect_inline_test_marker("#[cfg(test)]\nmod tests {}"),
        Some(InlineTestMarker::RustCfgTest)
    );
    assert_eq!(
        detect_inline_test_marker("if (import.meta.vitest) { it('ok', () => {}); }"),
        Some(InlineTestMarker::VitestInline)
    );
    assert_eq!(
        detect_inline_test_marker("test \"zig inline\" {}"),
        Some(InlineTestMarker::ZigInlineTest)
    );
    assert_eq!(
        detect_inline_test_marker("/// ```rust\n/// assert_eq!(1, 1);\n/// ```"),
        Some(InlineTestMarker::Doctest)
    );
    assert_eq!(detect_inline_test_marker("pub fn pure_code() -> i32 { 42 }"), None);

    let whitebox = classify_test_ownership("crates/foo/src/lib.rs", true);
    assert_eq!(whitebox, Some(TestOwnership::ImplementerWhitebox));
    assert_eq!(
        whitebox.map(TestOwnership::owner),
        Some(Principal::Implementer)
    );

    let oracle = classify_test_ownership("crates/foo/tests/contracts.rs", false);
    assert_eq!(oracle, Some(TestOwnership::BlindOracle));
    assert_eq!(oracle.map(TestOwnership::owner), Some(Principal::BlindTester));

    assert_eq!(classify_test_ownership("crates/foo/src/lib.rs", false), None);
}

#[test]
fn manifest_load_file_valid_and_schema_includes_m1_types() -> TestResult {
    let tmp = TempDir::new()?;
    let path = tmp.path().join("braces.toml");
    fs::write(
        &path,
        "schema_version = \"2.0\"\n[sandbox]\nmin_isolation_level = \"I2\"\n",
    )?;
    let loaded = BracesManifest::load_file(&path)?;
    assert_eq!(loaded.sandbox.min_isolation_level, Some(IsolationLevel::I2));

    let schema_raw = generate_manifest_json_schema()?;
    assert!(
        schema_raw.contains("IsolationLevel"),
        "generated manifest schema must include IsolationLevel"
    );
    Ok(())
}

fn arb_isolation_level() -> impl Strategy<Value = IsolationLevel> {
    prop::sample::select(vec![
        IsolationLevel::I0,
        IsolationLevel::I1,
        IsolationLevel::I2,
        IsolationLevel::I3,
    ])
}

proptest! {
    #![proptest_config(det_cfg(48, 0x0000_2026_1001))]

    #[test]
    fn prop_isolation_level_total_order_and_receipt_policy(
        actual in arb_isolation_level(),
        required in arb_isolation_level(),
        audit_passed in any::<bool>(),
        canary_verified in any::<bool>(),
        blind_profile in any::<bool>(),
        configured_min in prop::option::of(arb_isolation_level()),
    ) {
        // Total ordering & satisfies() monotonicity: I0 < I1 < I2 < I3.
        let rank = |lvl: IsolationLevel| match lvl {
            IsolationLevel::I0 => 0u8,
            IsolationLevel::I1 => 1u8,
            IsolationLevel::I2 => 2u8,
            IsolationLevel::I3 => 3u8,
        };
        prop_assert_eq!(actual.cmp(&required), rank(actual).cmp(&rank(required)));
        prop_assert_eq!(actual.satisfies(required), rank(actual) >= rank(required));
        prop_assert_eq!(
            IsolationLevel::from_str(actual.as_str()).ok(),
            Some(actual)
        );

        let mut manifest = BracesManifest::default();
        if blind_profile {
            manifest.project.profiles = vec![ProfileKind::BlindTdd];
        }
        manifest.sandbox.min_isolation_level = configured_min;
        let resolved = manifest.resolved();
        let eff = resolved
            .sandbox
            .effective_min_isolation_level(&resolved.project.profiles);
        let expected_eff = match configured_min {
            Some(lvl) => lvl,
            None if blind_profile => IsolationLevel::I2,
            None => IsolationLevel::I0,
        };
        prop_assert_eq!(eff, expected_eff);

        let receipt = AgentExecutionReceipt {
            principal: Principal::BlindTester,
            agent: "claude-acp".to_owned(),
            isolation_level: actual,
            min_required_isolation: required,
            canary_verified,
            network_residual_risk: true,
            view_root: "/tmp/braces-views/test/tx1".to_owned(),
            modified_paths: vec!["tests/a.rs".to_owned()],
            audit_passed,
            rejection_reason: None,
        };
        prop_assert_eq!(
            receipt.meets_isolation_policy(),
            actual.satisfies(required) && audit_passed
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_1002))]

    #[test]
    fn prop_manifest_symlink_and_oversized_rejected(
        extra_bytes in 1usize..=8192usize,
        use_outside_symlink in any::<bool>(),
        use_dir_instead_of_file in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Oversized regular file (> MAX_MANIFEST_BYTES = 1 MiB) MUST Fail-Closed.
        let oversized_path = tmp.path().join("oversized.toml");
        let target_len = usize::try_from(MAX_MANIFEST_BYTES)
            .unwrap_or(1024 * 1024)
            .saturating_add(extra_bytes);
        let mut buf = b"schema_version = \"2.0\"\n# ".to_vec();
        buf.resize(target_len, b'a');
        fs::write(&oversized_path, &buf).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            BracesManifest::load_file(&oversized_path).is_err(),
            "manifest larger than MAX_MANIFEST_BYTES ({target_len} bytes) must fail closed"
        );

        // 2. Non-regular directory path MUST Fail-Closed.
        if use_dir_instead_of_file {
            let dir_path = tmp.path().join("manifest_dir");
            fs::create_dir_all(&dir_path).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                BracesManifest::load_file(&dir_path).is_err(),
                "directory passed as manifest path must fail closed"
            );
        }

        // 3. Symlinked braces.toml MUST Fail-Closed without following target.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real_target = if use_outside_symlink {
                let outside = tmp.path().join("outside");
                fs::create_dir_all(&outside).map_err(|e| TestCaseError::fail(e.to_string()))?;
                let p = outside.join("valid.toml");
                fs::write(&p, "schema_version = \"2.0\"\n")
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                p
            } else {
                let p = tmp.path().join("local_valid.toml");
                fs::write(&p, "schema_version = \"2.0\"\n")
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                p
            };

            let link_path = tmp.path().join("braces.toml");
            symlink(&real_target, &link_path)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                BracesManifest::load_file(&link_path).is_err(),
                "symlinked braces.toml must be rejected fail-closed"
            );
        }
    }
}
