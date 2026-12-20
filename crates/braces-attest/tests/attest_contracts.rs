use std::collections::BTreeMap;

use braces_attest::{
    AttestError, BlastRadiusInput, BracesAttestationPredicate, HumanAcceptSpec, InTotoStatement,
    InTotoSubject, RoutingTrack, classify_blast_radius, compute_diff_sha256,
    lock_stage2_contracts, record_human_accept, sha256_bytes, verify_attestation,
    verify_stage3_integrity,
};
use braces_ir::BracesManifest;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn blast_radius_router_classifies_fast_zen_and_l1_tracks() -> TestResult {
    let manifest = BracesManifest::parse_toml(
        r#"schema_version = "2.0"

[project]
name = "attest-test"

[attestation]
l1_paths = ["crates/risk/**", "migrations/**"]
zen_loc_threshold = 200
zen_domain_threshold = 3
"#,
    )?
    .resolved();

    // 1. Small single-domain edit -> FastTrack
    let fast = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["crates/app/src/helper.rs".to_owned()],
            estimated_loc_delta: 25,
            domains_touched: vec!["app".to_owned()],
            test_assertion_drop: 0,
        },
        &manifest,
    )?;
    assert_eq!(fast.track, RoutingTrack::FastTrack);

    // 2. Touching public seam (`contracts`) or >=3 domains or >=200 LOC -> ZenContractFirst
    let zen_by_domains = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["crates/a/src/f.rs".to_owned()],
            estimated_loc_delta: 40,
            domains_touched: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            test_assertion_drop: 0,
        },
        &manifest,
    )?;
    assert_eq!(zen_by_domains.track, RoutingTrack::ZenContractFirst);

    let zen_by_seam = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["crates/a/src/contracts.rs".to_owned()],
            estimated_loc_delta: 10,
            domains_touched: vec!["a".to_owned()],
            test_assertion_drop: 0,
        },
        &manifest,
    )?;
    assert_eq!(zen_by_seam.track, RoutingTrack::ZenContractFirst);
    assert!(zen_by_seam.touches_public_seam);

    let zen_by_loc = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["crates/a/src/big.rs".to_owned()],
            estimated_loc_delta: 220,
            domains_touched: vec!["a".to_owned()],
            test_assertion_drop: 0,
        },
        &manifest,
    )?;
    assert_eq!(zen_by_loc.track, RoutingTrack::ZenContractFirst);

    // 3. Touching `l1_paths` or negative `test_assertion_drop` -> HumanL1Required
    let l1_path = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["crates/risk/limits.rs".to_owned()],
            estimated_loc_delta: 5,
            domains_touched: vec!["risk".to_owned()],
            test_assertion_drop: 0,
        },
        &manifest,
    )?;
    assert_eq!(l1_path.track, RoutingTrack::HumanL1Required);
    assert!(l1_path.touches_l1_path);

    let l1_assertion_drop = classify_blast_radius(
        &BlastRadiusInput {
            changed_files: vec!["tests/test_app.rs".to_owned()],
            estimated_loc_delta: 5,
            domains_touched: vec!["app".to_owned()],
            test_assertion_drop: -1,
        },
        &manifest,
    )?;
    assert_eq!(l1_assertion_drop.track, RoutingTrack::HumanL1Required);
    assert!(l1_assertion_drop.assertion_drop_escalated);

    Ok(())
}

fn setup_ephemeral_ssh_signer(
    root: &std::path::Path,
    spec_rel: &std::path::Path,
    principal: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root.join("config"))?;
    let key_path = root.join("architect_ed25519");
    let keygen = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", principal, "-f"])
        .arg(&key_path)
        .output()?;
    assert!(
        keygen.status.success(),
        "ssh-keygen key creation failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let pub_key = std::fs::read_to_string(root.join("architect_ed25519.pub"))?;
    let pub_parts: Vec<&str> = pub_key.split_whitespace().collect();
    std::fs::write(
        root.join("config/allowed_signers"),
        format!("{principal} {} {}\n", pub_parts[0], pub_parts[1]),
    )?;
    let sign = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-n", "braces-l1-accept", "-f"])
        .arg(&key_path)
        .arg(root.join(spec_rel))
        .output()?;
    assert!(
        sign.status.success(),
        "ssh-keygen -Y sign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let sig_rel = std::path::PathBuf::from(format!("{}.sig", spec_rel.display()));
    assert!(root.join(&sig_rel).is_file());
    Ok(sig_rel)
}

#[test]
fn human_accept_blocks_banned_handles_and_verifies_openssh_signature() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let spec_rel = std::path::Path::new("docs/spec.md");
    std::fs::create_dir_all(root.join("docs"))?;
    let spec_bytes = b"# Order Engine Spec\nInvariant: qty > 0\n";
    std::fs::write(root.join(spec_rel), spec_bytes)?;

    let sig_rel = setup_ephemeral_ssh_signer(root, spec_rel, "boyuli")?;
    let manifest = BracesManifest::default().resolved();
    let cfg = &manifest.attestation;

    // Banned handles (`claude`, `bot`) must be rejected before signature check.
    for bad_handle in ["claude-code", "review-bot"] {
        let req = HumanAcceptSpec {
            spec_path: spec_rel,
            approver: bad_handle,
            rationale: "looks good",
            sig_path: &sig_rel,
            allowed_signers_opt: None,
        };
        let err = record_human_accept(root, &req, cfg)
            .err()
            .ok_or("expected banned approver handle to be rejected")?;
        assert!(
            matches!(err, AttestError::BannedApproverHandle(_, _)),
            "expected BannedApproverHandle for {bad_handle}, got {err:?}"
        );
    }

    // Missing, forged, or unlisted principal signatures must fail closed.
    let forged_rel = std::path::Path::new("docs/forged.sig");
    std::fs::write(
        root.join(forged_rel),
        "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    )?;
    for (approver, sig) in [
        ("boyuli", std::path::Path::new("docs/does_not_exist.sig")),
        ("boyuli", forged_rel),
        ("eve", sig_rel.as_path()),
    ] {
        let req = HumanAcceptSpec {
            spec_path: spec_rel,
            approver,
            rationale: "reject",
            sig_path: sig,
            allowed_signers_opt: None,
        };
        let err = record_human_accept(root, &req, cfg)
            .err()
            .ok_or("expected invalid signature/principal to fail")?;
        assert!(matches!(err, AttestError::SignatureVerificationFailed(_)));
    }

    // Valid human approver with real OpenSSH signature produces a SHA-256 pinned receipt.
    let valid_req = HumanAcceptSpec {
        spec_path: spec_rel,
        approver: "boyuli",
        rationale: "reviewed architecture spec",
        sig_path: &sig_rel,
        allowed_signers_opt: None,
    };
    let (receipt, receipt_path) = record_human_accept(root, &valid_req, cfg)?;
    assert_eq!(receipt.approver, "boyuli");
    assert_eq!(receipt.spec_sha256, sha256_bytes(spec_bytes));
    assert_eq!(receipt.signers_file, "config/allowed_signers");
    assert_ne!(receipt.sig_sha256, "");
    assert!(receipt_path.exists());

    // Tampering with spec after signing must fail verification.
    std::fs::write(root.join(spec_rel), b"# Tampered Spec\n")?;
    let tampered_req = HumanAcceptSpec {
        spec_path: spec_rel,
        approver: "boyuli",
        rationale: "tampered",
        sig_path: &sig_rel,
        allowed_signers_opt: None,
    };
    let tampered_err = record_human_accept(root, &tampered_req, cfg)
        .err()
        .ok_or("expected tampered spec to fail signature verification")?;
    assert!(matches!(
        tampered_err,
        AttestError::SignatureVerificationFailed(_)
    ));

    Ok(())
}

#[test]
fn stage2_contract_lock_and_stage3_integrity_detect_tampering() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("crates/ir/src"))?;
    std::fs::write(
        root.join("crates/ir/src/contracts.rs"),
        "pub struct Order { pub id: u64 }\n",
    )?;
    let lock_path = root.join(".braces/stage2_lock.json");
    let locked = lock_stage2_contracts(
        root,
        &["crates/ir/src/contracts.rs".to_owned()],
        &lock_path,
    )?;
    assert_eq!(locked.contracts.len(), 1);

    // Unmodified contract passes Stage 3 verification.
    let verified = verify_stage3_integrity(root, &lock_path)?;
    assert_eq!(verified.contracts, locked.contracts);

    // Modify 1 byte in locked contract -> ContractTampered.
    std::fs::write(
        root.join("crates/ir/src/contracts.rs"),
        "pub struct Order { pub id: i64 }\n",
    )?;
    let err = verify_stage3_integrity(root, &lock_path)
        .err()
        .ok_or("expected ContractTampered after modifying contract")?;
    assert!(matches!(err, AttestError::ContractTampered { .. }));

    Ok(())
}

#[test]
fn intoto_attestation_verify_rejects_diff_mismatch() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    let diff_bytes = b"diff --git a/src/lib.rs b/src/lib.rs\n+pub fn x() {}\n";
    let diff_sha256 = compute_diff_sha256(diff_bytes);

    let statement = InTotoStatement {
        statement_type: "https://in-toto.io/Statement/v1".to_owned(),
        subject: vec![InTotoSubject {
            name: "git-diff".to_owned(),
            digest: BTreeMap::from([("sha256".to_owned(), diff_sha256.clone())]),
        }],
        predicate_type: "https://braces.dev/attestation/v1".to_owned(),
        predicate: BracesAttestationPredicate {
            diff_sha256: diff_sha256.clone(),
            role: "verifier".to_owned(),
            ratchet_passed: true,
            escape_hatch_count: 0,
            contract_check_passed: true,
            mutation_kill_ratio: Some(1.0),
            builder_id: "braces-ci".to_owned(),
            created_unix_secs: 1_700_000_000,
        },
    };
    let att_path = root.join("attestation.intoto.json");
    std::fs::write(&att_path, serde_json::to_string_pretty(&statement)?)?;

    let verified = verify_attestation(&att_path, &diff_sha256)?;
    assert_eq!(verified.statement_type, "https://in-toto.io/Statement/v1");
    assert_eq!(verified.predicate.diff_sha256, diff_sha256);

    // Mismatched diff_sha256 must fail verification.
    let wrong_sha = compute_diff_sha256(b"tampered diff");
    let err = verify_attestation(&att_path, &wrong_sha)
        .err()
        .ok_or("expected AttestationTampered on diff_sha256 mismatch")?;
    assert!(matches!(err, AttestError::AttestationTampered(_)));

    Ok(())
}
