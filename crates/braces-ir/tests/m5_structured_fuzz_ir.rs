use braces_ir::{
    BracesManifest, ScanReport, WaiverFile, classify_workspace_path, extract_tuple_element_types,
    from_sarif_json, is_valid_iso_date, normalize_workspace_rel, parse_qualified_type_ref,
    split_top_level_type_args, to_sarif_json, unwrap_map_kv_types, unwrap_sequence_elem_type,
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

fn arb_structured_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // Arbitrary raw bytes (including invalid UTF-8 and NULs).
        prop::collection::vec(any::<u8>(), 0..=512),
        // Deeply nested JSON / SARIF-like payloads.
        (1usize..=96usize, prop_oneof![Just(("{", "}")), Just(("[", "]"))]).prop_map(
            |(depth, (open, close))| {
                let mut s = String::from("{\"runs\":");
                for _ in 0..depth {
                    s.push_str(open);
                }
                if open == "{" {
                    s.push_str("\"a\":1");
                } else {
                    s.push('1');
                }
                for _ in 0..depth {
                    s.push_str(close);
                }
                s.push('}');
                s.into_bytes()
            }
        ),
        // Deeply nested / malformed TOML manifest & waiver fragments.
        prop::collection::vec(
            prop_oneof![
                Just("schema_version = \"2.0\"\n".to_owned()),
                Just("[project]\nname = \"x\"\n".to_owned()),
                Just("[[waivers]]\nid = \"W1\"\nexpires = \"2099-01-01\"\n".to_owned()),
                Just("[a.b.c.d.e.f]\nx = [[[[1]]]]\n".to_owned()),
                Just("foo = \"\"\"unterminated".to_owned()),
                ".{0,48}",
            ],
            1..=16
        )
        .prop_map(|parts| parts.concat().into_bytes()),
        // Malformed generic type strings & path strings.
        ".{0,256}".prop_map(String::into_bytes),
    ]
}

proptest! {
    #![proptest_config(det_cfg(128, 0x0000_2026_5102))]

    /// Structured Fuzz Target 2:
    /// Random bytes, deeply nested JSON/SARIF, TOML Manifest/Waiver codecs, and type/path
    /// parsers must never panic or OOM.
    #[test]
    fn prop_fuzz_ir_codecs_manifest_sarif_waiver_never_panic_or_oom(
        raw_bytes in arb_structured_payload(),
    ) {
        let text = String::from_utf8_lossy(&raw_bytes);

        if let Ok(manifest) = toml::from_str::<BracesManifest>(&text) {
            let resolved = manifest.resolved();
            let _ = resolved.validate();
        }

        let _ = toml::from_str::<WaiverFile>(&text);
        let _ = from_sarif_json(&text);

        if let Ok(report) = serde_json::from_str::<ScanReport>(&text)
            && let Ok(sarif) = to_sarif_json(&report)
        {
            let _ = from_sarif_json(&sarif);
        }

        let norm = normalize_workspace_rel(&text);
        prop_assert!(!norm.contains('\\'));
        let _ = classify_workspace_path(&norm);
        let _ = is_valid_iso_date(&text);
        let _ = parse_qualified_type_ref(&text);
        let _ = split_top_level_type_args(&text);
        let _ = unwrap_map_kv_types(&text);
        let _ = unwrap_sequence_elem_type(&text);
        let _ = extract_tuple_element_types(&text);
    }

    /// M5-fix1 Gregorian calendar invariant:
    /// `is_valid_iso_date` must reject non-existent calendar dates (e.g. `2099-02-31`,
    /// `2025-02-29`, `2100-02-29`, `2025-04-31`), signed years, and non-ASCII digits,
    /// while accepting all real Gregorian calendar dates (including leap-year Feb 29).
    #[test]
    fn prop_iso_date_rejects_invalid_gregorian_calendar_and_non_ascii(
        year in 1970u32..=2400u32,
        month in 1u32..=12u32,
        day in 1u32..=35u32,
    ) {
        let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100))
            || year.is_multiple_of(400);
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => if is_leap { 29 } else { 28 },
            _ => 0,
        };
        let formatted = format!("{year:04}-{month:02}-{day:02}");
        let expected_valid = day >= 1 && day <= max_day;
        prop_assert_eq!(
            is_valid_iso_date(&formatted),
            expected_valid,
            "is_valid_iso_date({}) mismatch (expected {})",
            formatted,
            expected_valid
        );

        // Explicit M5 regression vectors: Feb 31, non-leap Feb 29, Apr 31, signed prefix, non-ASCII.
        prop_assert!(!is_valid_iso_date("2099-02-31"));
        prop_assert!(!is_valid_iso_date("2025-02-29"));
        prop_assert!(!is_valid_iso_date("2100-02-29"));
        prop_assert!(!is_valid_iso_date("2025-04-31"));
        prop_assert!(!is_valid_iso_date("+026-01-01"));
        let non_ascii_date = "2026-01-0\u{0661}";
        prop_assert!(!is_valid_iso_date(non_ascii_date));
        prop_assert!(is_valid_iso_date("2024-02-29"));
        prop_assert!(is_valid_iso_date("2000-02-29"));
    }
}
