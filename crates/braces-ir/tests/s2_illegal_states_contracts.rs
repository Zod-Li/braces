use braces_ir::{
    AgentExecutionReceipt, AssuranceLevel, BracesManifest, FormalProofReceipt, IsolationLevel,
    Principal, SourceSpan,
};

#[test]
fn e02_source_span_rejects_zero_and_inverted_bounds_in_ctor_and_serde() {
    assert!(SourceSpan::new(1, 1, 1, 1).is_ok());
    assert!(SourceSpan::new(2, 4, 5, 1).is_ok());

    for (sl, sc, el, ec) in [
        (0, 1, 1, 1),
        (1, 0, 1, 1),
        (1, 1, 0, 1),
        (1, 1, 1, 0),
        (3, 1, 2, 10),
        (2, 5, 2, 4),
    ] {
        assert!(
            SourceSpan::new(sl, sc, el, ec).is_err(),
            "SourceSpan::new({sl}, {sc}, {el}, {ec}) must reject illegal span"
        );
        let json = serde_json::json!({
            "start_line": sl,
            "start_col": sc,
            "end_line": el,
            "end_col": ec,
        })
        .to_string();
        assert!(
            serde_json::from_str::<SourceSpan>(&json).is_err(),
            "SourceSpan serde must reject illegal span {json}"
        );
    }
}

#[test]
fn e02_formal_proof_receipt_rejects_illegal_status_assurance_and_fields() {
    let valid_sha = "a".repeat(64);
    let valid_verified = FormalProofReceipt {
        driver: "aeneas-lean4".to_owned(),
        target_path: "src/lib.rs".to_owned(),
        source_sha256: valid_sha.clone(),
        toolchain_sha256: Some("b".repeat(64)),
        status: "verified".to_owned(),
        granted_assurance: AssuranceLevel::CodeProved,
        rejection_reasons: Vec::new(),
    };
    assert!(valid_verified.validate().is_ok());

    let valid_passed = FormalProofReceipt {
        status: "passed".to_owned(),
        ..valid_verified.clone()
    };
    assert!(valid_passed.validate().is_ok());

    for fail_status in [
        "rejected",
        "failed",
        "unavailable",
        "error",
        "unverified",
        "invalid_proof_artifact",
    ] {
        let ok_fail = FormalProofReceipt {
            status: fail_status.to_owned(),
            granted_assurance: AssuranceLevel::Unverified,
            ..valid_verified.clone()
        };
        assert!(
            ok_fail.validate().is_ok(),
            "valid fail status `{fail_status}` must pass"
        );
        let bad_fail_assurance = FormalProofReceipt {
            status: fail_status.to_owned(),
            granted_assurance: AssuranceLevel::CodeProved,
            ..valid_verified.clone()
        };
        assert!(bad_fail_assurance.validate().is_err());
    }

    for bad in [
        // verified + unverified
        FormalProofReceipt {
            status: "verified".to_owned(),
            granted_assurance: AssuranceLevel::Unverified,
            ..valid_verified.clone()
        },
        // verified + non-empty rejection_reasons
        FormalProofReceipt {
            rejection_reasons: vec!["stale reason".to_owned()],
            ..valid_verified.clone()
        },
        // unknown status
        FormalProofReceipt {
            status: "skipped".to_owned(),
            granted_assurance: AssuranceLevel::Unverified,
            ..valid_verified.clone()
        },
        // empty driver
        FormalProofReceipt {
            driver: "  ".to_owned(),
            ..valid_verified.clone()
        },
        // empty target_path
        FormalProofReceipt {
            target_path: String::new(),
            ..valid_verified.clone()
        },
        // traversal target_path
        FormalProofReceipt {
            target_path: "../escape.rs".to_owned(),
            ..valid_verified.clone()
        },
        // short source_sha256
        FormalProofReceipt {
            source_sha256: "deadbeef".to_owned(),
            ..valid_verified.clone()
        },
        // non-hex toolchain_sha256
        FormalProofReceipt {
            toolchain_sha256: Some("z".repeat(64)),
            ..valid_verified.clone()
        },
    ] {
        assert!(
            bad.validate().is_err(),
            "illegal FormalProofReceipt must be rejected: {bad:?}"
        );
    }

    let unknown_field_json = serde_json::json!({
        "driver": "kani",
        "target_path": "src/lib.rs",
        "source_sha256": valid_sha,
        "status": "failed",
        "granted_assurance": "unverified",
        "rejection_reasons": [],
        "extra_field": true,
    })
    .to_string();
    assert!(
        serde_json::from_str::<FormalProofReceipt>(&unknown_field_json).is_err(),
        "FormalProofReceipt must reject unknown fields"
    );
}

#[test]
fn s5_formal_proof_receipt_requires_toolchain_sha256_for_passing() {
    for status in ["verified", "passed"] {
        let receipt = FormalProofReceipt {
            driver: "kani".to_owned(),
            target_path: "src/lib.rs".to_owned(),
            source_sha256: "a".repeat(64),
            toolchain_sha256: None,
            status: status.to_owned(),
            granted_assurance: AssuranceLevel::CodeBoundedChecked,
            rejection_reasons: Vec::new(),
        };
        assert!(
            receipt.validate().is_err(),
            "passing status `{status}` without toolchain_sha256 must be rejected"
        );
    }
}

#[test]
fn e02_agent_execution_receipt_rejects_illegal_isolation_and_fields() {
    let valid_i2 = AgentExecutionReceipt {
        principal: Principal::BlindTester,
        agent: "acp".to_owned(),
        isolation_level: IsolationLevel::I2,
        min_required_isolation: IsolationLevel::I2,
        canary_verified: true,
        network_residual_risk: true,
        view_root: "/tmp/view".to_owned(),
        modified_paths: vec!["tests/a.rs".to_owned()],
        audit_passed: true,
        rejection_reason: None,
    };
    assert!(valid_i2.validate().is_ok());

    let valid_i3 = AgentExecutionReceipt {
        isolation_level: IsolationLevel::I3,
        network_residual_risk: false,
        ..valid_i2.clone()
    };
    assert!(valid_i3.validate().is_ok());

    for bad in [
        // audit_passed with isolation < min_required
        AgentExecutionReceipt {
            isolation_level: IsolationLevel::I1,
            min_required_isolation: IsolationLevel::I2,
            audit_passed: true,
            ..valid_i2.clone()
        },
        // < I2 claiming canary_verified under min_required >= I2
        AgentExecutionReceipt {
            isolation_level: IsolationLevel::I1,
            min_required_isolation: IsolationLevel::I2,
            canary_verified: true,
            audit_passed: false,
            rejection_reason: Some("insufficient isolation".to_owned()),
            ..valid_i2.clone()
        },
        // I0 claiming canary_verified under min_required >= I2
        AgentExecutionReceipt {
            isolation_level: IsolationLevel::I0,
            min_required_isolation: IsolationLevel::I2,
            canary_verified: true,
            audit_passed: false,
            rejection_reason: Some("insufficient isolation".to_owned()),
            ..valid_i2.clone()
        },
        // < I3 with network_residual_risk = false
        AgentExecutionReceipt {
            isolation_level: IsolationLevel::I2,
            network_residual_risk: false,
            ..valid_i2.clone()
        },
        // audit_passed = false with blank rejection_reason
        AgentExecutionReceipt {
            audit_passed: false,
            rejection_reason: Some("   ".to_owned()),
            ..valid_i2
        },
    ] {
        assert!(
            bad.validate().is_err(),
            "illegal AgentExecutionReceipt must be rejected: {bad:?}"
        );
    }

    let unknown_json = serde_json::json!({
        "principal": "blind-tester",
        "agent": "acp",
        "isolation_level": "I2",
        "min_required_isolation": "I2",
        "canary_verified": true,
        "network_residual_risk": true,
        "view_root": "/tmp/view",
        "modified_paths": [],
        "audit_passed": true,
        "forged": 1,
    })
    .to_string();
    assert!(
        serde_json::from_str::<AgentExecutionReceipt>(&unknown_json).is_err(),
        "AgentExecutionReceipt must reject unknown fields"
    );
}

#[test]
fn manifest_rejects_duplicate_sandbox_role_aliases_for_same_principal() {
    for dup_toml in [
        "schema_version = \"2.0\"\n[sandbox.roles.orchestrator]\nallow_network = false\n[sandbox.roles.architect]\nallow_network = true\n",
        "schema_version = \"2.0\"\n[sandbox.roles.implementer]\ndeny_read = [\"tests/**\"]\n[sandbox.roles.worker]\ndeny_read = []\n",
        "schema_version = \"2.0\"\n[sandbox.roles.blind-tester]\ndeny_write = [\"src/**\"]\n[sandbox.roles.blind-tdd]\ndeny_write = []\n",
    ] {
        assert!(
            BracesManifest::parse_toml(dup_toml).is_err(),
            "duplicate sandbox.roles alias for same Principal must be rejected: {dup_toml}"
        );
    }
}
