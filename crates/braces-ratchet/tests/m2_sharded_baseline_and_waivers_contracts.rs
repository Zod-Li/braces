use std::collections::BTreeSet;
use std::fs;

use braces_ir::{
    DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint, WaiverFile,
    WaiverRecord,
};
use braces_ratchet::{
    SHARDED_BASELINE_SCHEMA_V2, ShardedRuleQuota, ShardedSuppressionBaseline, SuppressionShard,
    evaluate_sharded_suppressions, extract_waiver_id, is_unsuppressible_rule,
    prune_sharded_suppressions, scan_inline_suppressions, shard_name_for_path,
    suppress_all_sharded, today_iso_date, validate_inline_waivers,
};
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

fn make_finding(pkg: &str, file_stem: &str, rule: &str, line: u32) -> DiagnosticFinding {
    let file_path = format!("crates/{pkg}/src/{file_stem}.rs");
    DiagnosticFinding {
        tool: "braces-m2-pbt".to_owned(),
        rule_id: rule.to_owned(),
        category: FindingCategory::RuleViolation,
        severity: Severity::Error,
        message: format!("finding {rule} at {file_path}:{line}"),
        file_path: file_path.clone(),
        span: SourceSpan {
            start_line: line,
            start_col: 1,
            end_line: line,
            end_col: 8,
        },
        fingerprint: StableFingerprint::compute(
            "braces-m2-pbt",
            rule,
            &format!("{pkg}::{file_stem}"),
            &format!("ast-{line}"),
        ),
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_2002))]

    #[test]
    fn prop_sharded_suppressions_idempotent_sorted_and_zero_pruned(
        specs in prop::collection::vec(
            (
                prop::sample::select(vec!["alpha", "beta", "gamma"]),
                prop::sample::select(vec!["mod_a", "mod_b"]),
                prop::sample::select(vec!["rule-one", "rule-two", "rule-three"]),
                1u8..=4u8,
            ),
            1..=10,
        ),
        keep_fraction_mod in 2usize..=4usize,
    ) {
        let mut findings = Vec::new();
        for (idx, (pkg, stem, rule, count)) in specs.iter().enumerate() {
            for k in 0..*count {
                let line = u32::try_from(idx * 10 + usize::from(k) + 1).unwrap_or(1);
                findings.push(make_finding(pkg, stem, rule, line));
            }
        }

        // 1. suppress_all_sharded is deterministic, sorted, zero-free, and idempotent.
        let base_a = suppress_all_sharded(&findings);
        let base_b = suppress_all_sharded(&findings);
        prop_assert_eq!(&base_a, &base_b);
        for shard in base_a.shards.values() {
            prop_assert_eq!(shard.schema_version.as_str(), SHARDED_BASELINE_SCHEMA_V2);
            for syms in shard.files.values() {
                prop_assert!(!syms.is_empty());
                for rule_counts in syms.values() {
                    prop_assert!(!rule_counts.is_empty());
                    for quota in rule_counts.values() {
                        prop_assert!(quota.count > 0, "zero-debt entries must never be persisted");
                    }
                }
            }
        }

        // 2. save_dir -> load_dir roundtrip is lossless and deterministic JSON.
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let dir = tmp.path().join(".braces/baseline");
        base_a
            .save_dir(&dir)
            .map_err(|e| TestCaseError::fail(format!("save_dir failed: {e}")))?;
        let loaded = ShardedSuppressionBaseline::load_dir(&dir)
            .map_err(|e| TestCaseError::fail(format!("load_dir failed: {e}")))?;
        prop_assert_eq!(&base_a, &loaded);

        // 3. Evaluating same findings passes; adding one new finding fails.
        let ok_viols = evaluate_sharded_suppressions(&loaded, &findings, &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            ok_viols.is_empty(),
            "baselined findings must have 0 violations: {ok_viols:?}"
        );

        let mut with_extra = findings.clone();
        with_extra.push(make_finding("delta", "new_mod", "rule-new", 999));
        let extra_viols = evaluate_sharded_suppressions(&loaded, &with_extra, &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !extra_viols.is_empty(),
            "new unbaselined finding must produce RatchetViolation"
        );

        // 4. Pruning after fixing a subset monotonically tightens counts and deletes empty shard files.
        let reduced: Vec<DiagnosticFinding> = findings
            .iter()
            .enumerate()
            .filter(|(i, _)| i % keep_fraction_mod == 0)
            .map(|(_, f)| f.clone())
            .collect();
        let (pruned, summary) = prune_sharded_suppressions(&loaded, &reduced);
        prop_assert!(summary.entries_after <= summary.entries_before);
        prop_assert!(summary.shards_after <= summary.shards_before);
        for f in &findings {
            let before_c = loaded.allowed_count(&f.file_path, &f.rule_id);
            let after_c = pruned.allowed_count(&f.file_path, &f.rule_id);
            prop_assert!(
                after_c <= before_c,
                "prune must be monotonic: {} -> {} for {} {}",
                before_c,
                after_c,
                f.file_path,
                f.rule_id
            );
        }

        // Second prune on same reduced set is idempotent (0 further reduction).
        let (pruned_again, summary2) = prune_sharded_suppressions(&pruned, &reduced);
        prop_assert_eq!(&pruned, &pruned_again);
        prop_assert_eq!(summary2.counts_reduced, 0);

        // Saving pruned baseline deletes stale empty shard files from disk.
        pruned
            .save_dir(&dir)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let reloaded_pruned = ShardedSuppressionBaseline::load_dir(&dir)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(&pruned, &reloaded_pruned);
        let on_disk_shards: BTreeSet<String> = fs::read_dir(&dir)
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .filter_map(Result::ok)
            .filter_map(|e| e.path().file_stem().map(|s| s.to_string_lossy().into_owned()))
            .collect();
        let expected_shards: BTreeSet<String> = pruned.shards.keys().cloned().collect();
        prop_assert_eq!(on_disk_shards, expected_shards);

        // 5. Two-branch disjoint package shard merge is conflict-free and commutative.
        let branch_a = suppress_all_sharded(&[make_finding("pkg_left", "a", "rule-one", 1)]);
        let branch_b = suppress_all_sharded(&[make_finding("pkg_right", "b", "rule-two", 2)]);
        let mut m1 = branch_a.clone();
        m1.merge(&branch_b);
        let mut m2 = branch_b;
        m2.merge(&branch_a);
        prop_assert_eq!(m1, m2);
        prop_assert_eq!(shard_name_for_path("crates/pkg_left/src/a.rs"), "crates__pkg_left");
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_2003))]

    #[test]
    fn prop_toml_waiver_expiry_unknown_id_and_glob_matching(
        wid in "[a-z]{3,8}-[0-9]{2,4}",
        lang_kind in 0u8..4u8,
        scenario in 0u8..6u8,
    ) {
        let today = "2026-06-15";
        prop_assert_eq!(today_iso_date().len(), 10);

        let (file_path, expected_rule, comment_with_id, comment_without_id) = match lang_kind {
            0 => (
                "crates/core/src/lib.rs",
                "clippy::too_many_arguments",
                format!("#[allow(clippy::too_many_arguments)] // waiver:{wid}\npub fn f() {{}}\n"),
                "#[allow(clippy::too_many_arguments)]\npub fn f() {}\n".to_owned(),
            ),
            1 => (
                "pkg/svc/main.go",
                "errcheck",
                format!("// nolint:errcheck waiver:{wid}\nfunc f() {{}}\n"),
                "// nolint:errcheck\nfunc f() {}\n".to_owned(),
            ),
            2 => (
                "web/src/app.ts",
                "escape-suppression-ts",
                format!("// @ts-ignore waiver:{wid}\nconst x: number = 1;\n"),
                "// @ts-ignore\nconst x: number = 1;\n".to_owned(),
            ),
            _ => (
                "py/app.py",
                "F401",
                format!("import os  # noqa: F401 waiver:{wid}\n"),
                "import os  # noqa: F401\n".to_owned(),
            ),
        };

        let extracted_id = extract_waiver_id(&comment_with_id);
        prop_assert_eq!(extracted_id.as_deref(), Some(wid.as_str()));
        prop_assert_eq!(extract_waiver_id(&comment_without_id), None);

        let valid_waiver = WaiverRecord {
            id: wid.clone(),
            rule: expected_rule.to_owned(),
            path_glob: "**".to_owned(),
            owner: "@platform".to_owned(),
            expires: "2026-12-31".to_owned(),
            reason: "tracked migration".to_owned(),
        };

        match scenario {
            0 => {
                // Valid, unexpired, matching rule & path -> ZERO findings.
                let wf = WaiverFile { waivers: vec![valid_waiver] };
                let sups = scan_inline_suppressions(file_path, &comment_with_id);
                prop_assert!(!sups.is_empty());
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.is_empty(),
                    "valid waiver must allow inline suppression: {findings:?}"
                );
            }
            1 => {
                // Missing waiver:<id> -> waiver-missing-id.
                let wf = WaiverFile { waivers: vec![valid_waiver] };
                let sups = scan_inline_suppressions(file_path, &comment_without_id);
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.iter().any(|f| f.rule_id == "waiver-missing-id"),
                    "missing waiver:<id> must report waiver-missing-id: {findings:?}"
                );
            }
            2 => {
                // Unknown waiver id -> waiver-unknown-id.
                let wf = WaiverFile { waivers: Vec::new() };
                let sups = scan_inline_suppressions(file_path, &comment_with_id);
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.iter().any(|f| f.rule_id == "waiver-unknown-id"),
                    "unknown waiver id must report waiver-unknown-id: {findings:?}"
                );
            }
            3 => {
                // Expired waiver (expires < today) -> waiver-expired.
                let mut expired = valid_waiver;
                expired.expires = "2026-01-01".to_owned();
                let wf = WaiverFile { waivers: vec![expired] };
                let sups = scan_inline_suppressions(file_path, &comment_with_id);
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.iter().any(|f| f.rule_id == "waiver-expired"),
                    "expired waiver must report waiver-expired: {findings:?}"
                );
            }
            4 => {
                // Rule mismatch -> waiver-rule-mismatch.
                let mut wrong_rule = valid_waiver;
                wrong_rule.rule = "totally-different-rule".to_owned();
                let wf = WaiverFile { waivers: vec![wrong_rule] };
                let sups = scan_inline_suppressions(file_path, &comment_with_id);
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.iter().any(|f| f.rule_id == "waiver-rule-mismatch"),
                    "rule mismatch must report waiver-rule-mismatch: {findings:?}"
                );
            }
            _ => {
                // Path glob mismatch -> waiver-path-mismatch.
                let mut wrong_path = valid_waiver;
                wrong_path.path_glob = "unrelated_dir/**".to_owned();
                let wf = WaiverFile { waivers: vec![wrong_path] };
                let sups = scan_inline_suppressions(file_path, &comment_with_id);
                let findings = validate_inline_waivers(&wf, &sups, today);
                prop_assert!(
                    findings.iter().any(|f| f.rule_id == "waiver-path-mismatch"),
                    "path mismatch must report waiver-path-mismatch: {findings:?}"
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_2006))]

    #[test]
    fn prop_sharded_path_traversal_and_cross_shard_spoofing_rejected(
        evil_shard in prop::sample::select(vec![
            "../../../evil",
            "../../pwned_outside_baseline",
            "nested/escape",
            "other_pkg",
        ]),
        rule in prop::sample::select(vec!["rule-one", "escape-rs-unwrap"]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let dir = tmp.path().join(".braces/baseline");
        fs::create_dir_all(&dir).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Forged JSON with traversal or mismatched `shard` name MUST fail closed on load_dir.
        let bad_json = serde_json::json!({
            "schema_version": SHARDED_BASELINE_SCHEMA_V2,
            "shard": evil_shard,
            "files": {
                "src/lib.rs": { "<module>": { rule: { "count": 99 } } }
            }
        });
        fs::write(dir.join("legit.json"), bad_json.to_string())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            ShardedSuppressionBaseline::load_dir(&dir).is_err(),
            "shard JSON with mismatched/traversal shard `{evil_shard}` must fail closed on load_dir"
        );
        let _ = fs::remove_file(dir.join("legit.json"));

        // 2. Symlinked shard JSON MUST fail closed on load_dir.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.path().join("outside.json");
            fs::write(
                &outside,
                serde_json::json!({
                    "schema_version": SHARDED_BASELINE_SCHEMA_V2,
                    "shard": "sym",
                    "files": {}
                })
                .to_string(),
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            symlink(&outside, dir.join("sym.json"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                ShardedSuppressionBaseline::load_dir(&dir).is_err(),
                "symlinked shard JSON must fail closed on load_dir"
            );
            let _ = fs::remove_file(dir.join("sym.json"));
        }

        // 3. Cross-shard spoofing (`src/lib.rs` stuffed inside `docs.json`) MUST NOT grant quota.
        let mut baseline = ShardedSuppressionBaseline::default();
        let mut docs_shard = SuppressionShard::new("docs");
        docs_shard
            .files
            .entry("src/lib.rs".to_owned())
            .or_default()
            .entry("src::lib".to_owned())
            .or_default()
            .insert(
                rule.to_owned(),
                ShardedRuleQuota {
                    count: 99,
                    relocation_hashes: Vec::new(),
                },
            );
        baseline.shards.insert("docs".to_owned(), docs_shard);
        prop_assert_eq!(
            baseline.allowed_count("src/lib.rs", rule),
            0,
            "cross-shard spoofing in `docs` shard must grant 0 quota for `src/lib.rs`"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_2007))]

    #[test]
    fn prop_suppress_all_never_launders_unsuppressible_rules_or_cycles(
        (rule_id, category) in prop::sample::select(vec![
            ("dag-cycle-detected", FindingCategory::ArchitectureDag),
            ("waiver-expired", FindingCategory::EscapeHatch),
            ("escape-test-focus-hijack", FindingCategory::EscapeHatch),
            ("escape-test-disabled", FindingCategory::EscapeHatch),
            ("escape-test-source-embed", FindingCategory::EscapeHatch),
            ("escape-test-source-introspection", FindingCategory::EscapeHatch),
            ("escape-test-skip-without-reason", FindingCategory::EscapeHatch),
            ("escape-test-assertion-drop", FindingCategory::EscapeHatch),
            ("dead-unwired-public-symbol", FindingCategory::DeadSymbol),
        ]),
        pkg in "[a-z]{3,6}",
    ) {
        prop_assert!(
            is_unsuppressible_rule(rule_id, category),
            "{rule_id} ({category:?}) must be classified as unsuppressible"
        );

        let mut finding = make_finding(&pkg, "lib", rule_id, 10);
        finding.category = category;

        // 1. suppress_all_sharded MUST NOT persist unsuppressible rules.
        let baseline = suppress_all_sharded(std::slice::from_ref(&finding));
        prop_assert_eq!(
            baseline.allowed_count(&finding.file_path, rule_id),
            0,
            "suppress_all_sharded must never persist unsuppressible rule `{}`",
            rule_id
        );

        // 2. Even if manually forged into a shard JSON, evaluate_sharded_suppressions MUST reject it.
        let shard_name = shard_name_for_path(&finding.file_path);
        let mut forged = ShardedSuppressionBaseline::default();
        let mut shard = SuppressionShard::new(&shard_name);
        shard
            .files
            .entry(finding.file_path.clone())
            .or_default()
            .entry(finding.fingerprint.symbol_qualname.clone())
            .or_default()
            .insert(
                rule_id.to_owned(),
                ShardedRuleQuota {
                    count: 999,
                    relocation_hashes: Vec::new(),
                },
            );
        forged.shards.insert(shard_name, shard);

        let viols = evaluate_sharded_suppressions(&forged, std::slice::from_ref(&finding), &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !viols.is_empty(),
            "forged shard quota must NEVER launder unsuppressible rule `{rule_id}`"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_2008))]

    #[test]
    fn prop_waiver_docs_strings_no_fp_and_comment_rule_spoofing_rejected(
        wid in "[a-z]{3,8}-[0-9]{2,4}",
        spoof_variant in 0u8..2u8,
    ) {
        let today = "2026-06-15";

        // 1. Doc comments (`///`, `//!`) and string literals mentioning `#[allow(...)]` MUST NOT false-positive.
        let benign_src = concat!(
            "//! Never write #[allow(dead_code)] in module docs\n",
            "/// Do not use #[allow(clippy::all)] or // nolint:errcheck\n",
            "pub const MSG: &str = \"avoid #[allow(unused)] and // @ts-ignore\";\n",
            "pub fn ok() -> i32 { 1 }\n",
        );
        let fp_sups = scan_inline_suppressions("crates/core/src/lib.rs", benign_src);
        prop_assert!(
            fp_sups.is_empty(),
            "doc comments and string literals must produce 0 inline suppressions: {fp_sups:?}"
        );

        // 2. Comment-spoofed rule name or multi-lint partial coverage MUST fail with `waiver-rule-mismatch`.
        let wf = WaiverFile {
            waivers: vec![WaiverRecord {
                id: wid.clone(),
                rule: "dead_code".to_owned(),
                path_glob: "crates/**".to_owned(),
                owner: "@sec".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "only dead_code waived".to_owned(),
            }],
        };
        let spoof_src = if spoof_variant == 0 {
            format!("#[allow(clippy::all)] // waiver:{wid} dead_code\npub fn f() {{}}\n")
        } else {
            format!("#[allow(clippy::all, dead_code)] // waiver:{wid}\npub fn f() {{}}\n")
        };
        let sups = scan_inline_suppressions("crates/core/src/lib.rs", &spoof_src);
        prop_assert!(!sups.is_empty());
        let findings = validate_inline_waivers(&wf, &sups, today);
        prop_assert!(
            findings.iter().any(|f| f.rule_id == "waiver-rule-mismatch"),
            "comment-spoofed / partial multi-lint waiver bypass MUST report waiver-rule-mismatch: src=`{spoof_src}` findings={findings:?}"
        );
    }
}
