use braces_ir::{AssuranceLevel, FormalProofReceipt};

#[test]
fn e20_formal_proof_receipt_accepts_invalid_proof_artifact_only_with_unverified() {
    let sha = "a".repeat(64);
    let ok_receipt = FormalProofReceipt {
        driver: "aeneas-lean4".to_owned(),
        target_path: "src/lib.rs".to_owned(),
        source_sha256: sha.clone(),
        toolchain_sha256: None,
        status: "invalid_proof_artifact".to_owned(),
        granted_assurance: AssuranceLevel::Unverified,
        rejection_reasons: vec!["imported local module contains sorry".to_owned()],
    };
    assert!(
        ok_receipt.validate().is_ok(),
        "invalid_proof_artifact paired with Unverified must be accepted"
    );

    for bad_level in [
        AssuranceLevel::CodeProved,
        AssuranceLevel::CodeBoundedChecked,
        AssuranceLevel::SpecProvedUnbounded,
        AssuranceLevel::SpecModelChecked,
    ] {
        let bad = FormalProofReceipt {
            granted_assurance: bad_level,
            ..ok_receipt.clone()
        };
        assert!(
            bad.validate().is_err(),
            "invalid_proof_artifact with {bad_level:?} must be rejected"
        );
    }
}
