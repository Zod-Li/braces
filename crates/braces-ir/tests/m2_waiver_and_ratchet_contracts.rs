use std::fs;

use braces_ir::{BracesManifest, MAX_MANIFEST_BYTES, WaiverFile, is_valid_iso_date};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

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

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_2001))]

    #[test]
    fn prop_waiver_file_toml_validation_dates_and_symlink_safety(
        id in "[a-z][a-z0-9-]{2,12}",
        owner in "@[a-z]{3,10}",
        year in 2024u32..=2035u32,
        month in 1u32..=12u32,
        day in 1u32..=28u32,
        bad_month in 13u32..=99u32,
    ) {
        let valid_date = format!("{year:04}-{month:02}-{day:02}");
        prop_assert!(is_valid_iso_date(&valid_date));

        let invalid_date = format!("{year:04}-{bad_month:02}-{day:02}");
        prop_assert!(!is_valid_iso_date(&invalid_date));

        let valid_toml = format!(
            concat!(
                "[[waivers]]\n",
                "id = \"{id}\"\n",
                "rule = \"no-float-eq\"\n",
                "path_glob = \"crates/**\"\n",
                "owner = \"{owner}\"\n",
                "expires = \"{valid_date}\"\n",
                "reason = \"legacy migration\"\n",
            ),
            id = id,
            owner = owner,
            valid_date = valid_date,
        );
        let parsed = WaiverFile::parse_toml(&valid_toml)
            .map_err(|e| TestCaseError::fail(format!("valid WaiverFile TOML failed: {e}")))?;
        prop_assert_eq!(parsed.waivers.len(), 1);
        prop_assert_eq!(parsed.waivers[0].id.as_str(), id.as_str());
        prop_assert_eq!(parsed.waivers[0].expires.as_str(), valid_date.as_str());

        let bad_date_toml = valid_toml.replace(&valid_date, &invalid_date);
        prop_assert!(
            WaiverFile::parse_toml(&bad_date_toml).is_err(),
            "invalid expires date `{invalid_date}` must fail closed"
        );

        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let good_path = tmp.path().join("braces_waivers.toml");
        fs::write(&good_path, &valid_toml).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let loaded = WaiverFile::load(&good_path)
            .map_err(|e| TestCaseError::fail(format!("WaiverFile::load failed: {e}")))?;
        prop_assert_eq!(loaded.waivers.len(), 1);

        // Oversized waiver file (> 1 MiB) fails closed.
        let big_path = tmp.path().join("big_waivers.toml");
        let mut big = valid_toml.into_bytes();
        big.resize(
            usize::try_from(MAX_MANIFEST_BYTES).unwrap_or(1024 * 1024) + 128,
            b' ',
        );
        fs::write(&big_path, &big).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(WaiverFile::load(&big_path).is_err());

        // Symlinked waiver file fails closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = tmp.path().join("link_waivers.toml");
            symlink(&good_path, &link_path).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                WaiverFile::load(&link_path).is_err(),
                "symlinked WaiverFile must fail closed"
            );
        }
    }
}

#[test]
fn ratchet_config_m2_defaults_and_path_traversal_rejection() {
    let manifest = BracesManifest::default().resolved();
    assert_eq!(manifest.ratchet.sharded_baseline_dir, ".braces/baseline");
    assert_eq!(manifest.ratchet.waivers_file, "config/braces_waivers.toml");
    assert!(!manifest.ratchet.require_waiver_ids);

    for bad_toml in [
        "schema_version = \"2.0\"\n[ratchet]\nsharded_baseline_dir = \"../escape\"\n",
        "schema_version = \"2.0\"\n[ratchet]\nwaivers_file = \"../../etc/passwd\"\n",
    ] {
        assert!(
            BracesManifest::parse_toml(bad_toml).is_err(),
            "path traversal in ratchet config must fail closed: {bad_toml}"
        );
    }

    assert!(
        manifest
            .sandbox
            .control_plane_paths
            .iter()
            .any(|p| p == ".braces/baseline/**"),
        "default control_plane_paths must protect .braces/baseline/**"
    );
    assert!(
        manifest
            .sandbox
            .control_plane_paths
            .iter()
            .any(|p| p.contains("braces_waivers.toml")),
        "default control_plane_paths must protect braces_waivers.toml"
    );
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_2005))]

    #[test]
    fn prop_waiver_file_rejects_duplicate_ids(
        dup_id in "[a-z][a-z0-9-]{2,12}",
        owner in "@[a-z]{3,8}",
    ) {
        let dup_toml = format!(
            concat!(
                "[[waivers]]\n",
                "id = \"{id}\"\n",
                "rule = \"dead_code\"\n",
                "path_glob = \"src/**\"\n",
                "owner = \"{owner}\"\n",
                "expires = \"2020-01-01\"\n",
                "reason = \"expired first entry\"\n\n",
                "[[waivers]]\n",
                "id = \"{id}\"\n",
                "rule = \"dead_code\"\n",
                "path_glob = \"src/**\"\n",
                "owner = \"{owner}\"\n",
                "expires = \"2099-12-31\"\n",
                "reason = \"shadowing second entry\"\n",
            ),
            id = dup_id,
            owner = owner,
        );
        prop_assert!(
            WaiverFile::parse_toml(&dup_toml).is_err(),
            "duplicate waiver id `{dup_id}` must fail closed instead of silently overriding"
        );
    }
}
