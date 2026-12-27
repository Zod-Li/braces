use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr as _;

use braces_ir::{
    ApprovedExternalBody, AssuranceLevel, BracesManifest, FormalAssurancePolicy,
    FormalProofReceipt, generate_manifest_json_schema, insert_sarif_assurance_level,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

const ORDERED_LEVELS: [AssuranceLevel; 5] = [
    AssuranceLevel::Unverified,
    AssuranceLevel::SpecModelChecked,
    AssuranceLevel::SpecProvedUnbounded,
    AssuranceLevel::CodeBoundedChecked,
    AssuranceLevel::CodeProved,
];

fn arb_bad_sha256() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("deadbeef".to_owned()),
        Just("g".repeat(64)),
        Just("a".repeat(63)),
        Just("a".repeat(65)),
    ]
}

fn arb_bad_policy_glob() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("../outside/*.rs".to_owned()),
        Just("src/../../etc/passwd".to_owned()),
        Just("/etc/passwd".to_owned()),
        Just("[unclosed".to_owned()),
    ]
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_7001))]

    /// M7 `AssuranceLevel` total order, serde/FromStr roundtrip, SARIF helper, and
    /// `FormalConfig` manifest validation invariants.
    #[test]
    fn prop_assurance_level_total_order_serde_and_manifest_policy_validation(
        idx_a in 0usize..5usize,
        idx_b in 0usize..5usize,
        bad_sha in arb_bad_sha256(),
        bad_glob in arb_bad_policy_glob(),
    ) {
        let a = ORDERED_LEVELS[idx_a];
        let b = ORDERED_LEVELS[idx_b];
        prop_assert_eq!(a.cmp(&b), idx_a.cmp(&idx_b));
        prop_assert_eq!(AssuranceLevel::default(), AssuranceLevel::Unverified);

        // Serde snake_case + FromStr (snake_case and kebab-case) roundtrip.
        let json = serde_json::to_string(&a)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected_json = format!("\"{}\"", a.as_str());
        prop_assert_eq!(json, expected_json);
        let parsed_snake = AssuranceLevel::from_str(a.as_str())
            .map_err(TestCaseError::fail)?;
        prop_assert_eq!(parsed_snake, a);
        let kebab = a.as_str().replace('_', "-");
        let parsed_kebab = AssuranceLevel::from_str(&kebab)
            .map_err(TestCaseError::fail)?;
        prop_assert_eq!(parsed_kebab, a);

        // SARIF PropertyBag helper inserts canonical snake_case string.
        let mut props = BTreeMap::new();
        insert_sarif_assurance_level(&mut props, a);
        prop_assert_eq!(
            props.get("assurance_level").and_then(serde_json::Value::as_str),
            Some(a.as_str())
        );

        // FormalProofReceipt serde roundtrip using valid status/assurance pairs.
        let receipt_status = if a == AssuranceLevel::Unverified {
            "unavailable"
        } else {
            "verified"
        };
        let receipt = FormalProofReceipt {
            driver: "kani".to_owned(),
            target_path: "src/lib.rs".to_owned(),
            source_sha256: "a".repeat(64),
            toolchain_sha256: if a == AssuranceLevel::Unverified {
                None
            } else {
                Some("b".repeat(64))
            },
            status: receipt_status.to_owned(),
            granted_assurance: a,
            rejection_reasons: Vec::new(),
        };
        let receipt_json = serde_json::to_string(&receipt)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let receipt_back: FormalProofReceipt = serde_json::from_str(&receipt_json)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(receipt_back.granted_assurance, a);

        // Invalid toolchain SHA-256 MUST fail manifest validation.
        let mut m_sha = BracesManifest::default().resolved();
        m_sha.formal.toolchains.insert("kani".to_owned(), bad_sha.clone());
        prop_assert!(
            m_sha.validate().is_err(),
            "invalid toolchain sha256 `{}` must fail validation",
            bad_sha
        );

        // Invalid policy path_glob MUST fail manifest validation.
        let mut m_glob = BracesManifest::default().resolved();
        m_glob.formal.policies.push(FormalAssurancePolicy {
            path_glob: bad_glob.clone(),
            min_assurance: a,
            driver: Some("kani".to_owned()),
        });
        prop_assert!(
            m_glob.validate().is_err(),
            "invalid policy path_glob `{}` must fail validation",
            bad_glob
        );

        // Empty approved_external_bodies fields MUST fail validation.
        let mut m_ext = BracesManifest::default().resolved();
        m_ext.formal.approved_external_bodies.push(ApprovedExternalBody {
            symbol: String::new(),
            waiver_id: "W-1".to_owned(),
        });
        prop_assert!(m_ext.validate().is_err());

        // Valid M7 FormalConfig passes validation cleanly.
        let mut m_ok = BracesManifest::default().resolved();
        m_ok.formal.toolchains.insert("kani".to_owned(), "0123456789abcdef".repeat(4));
        m_ok.formal.approved_external_bodies.push(ApprovedExternalBody {
            symbol: "trusted_ffi".to_owned(),
            waiver_id: "W-VERUS-1".to_owned(),
        });
        m_ok.formal.policies.push(FormalAssurancePolicy {
            path_glob: "src/critical/**".to_owned(),
            min_assurance: a,
            driver: Some("kani".to_owned()),
        });
        prop_assert!(m_ok.validate().is_ok());
    }
}

#[test]
fn m7_committed_schema_matches_generated_and_contains_assurance_level()
-> Result<(), Box<dyn std::error::Error>> {
    let generated = generate_manifest_json_schema()?;
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot resolve workspace root")?
        .join("schema/braces.schema.json");
    let committed = std::fs::read_to_string(&schema_path)?;
    let committed_val: serde_json::Value = serde_json::from_str(&committed)?;
    let generated_val: serde_json::Value = serde_json::from_str(&generated)?;
    assert_eq!(
        committed_val,
        generated_val,
        "schema/braces.schema.json must match generate_manifest_json_schema() after M7 changes"
    );
    assert!(committed.contains("AssuranceLevel"));
    assert!(committed.contains("FormalAssurancePolicy"));
    assert!(committed.contains("code_proved"));
    Ok(())
}
