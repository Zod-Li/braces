use braces_ir::{WaiverFile, is_valid_iso_date};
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

fn waiver_toml(
    id: &str,
    rule: &str,
    path_glob: &str,
    owner: &str,
    expires: &str,
    reason: &str,
) -> String {
    format!(
        concat!(
            "[[waivers]]\n",
            "id = {id:?}\n",
            "rule = {rule:?}\n",
            "path_glob = {path_glob:?}\n",
            "owner = {owner:?}\n",
            "expires = {expires:?}\n",
            "reason = {reason:?}\n",
        ),
        id = id,
        rule = rule,
        path_glob = path_glob,
        owner = owner,
        expires = expires,
        reason = reason,
    )
}

#[test]
fn waiver_file_rejects_empty_and_whitespace_fields() {
    let cases = [
        ("", "dead_code", "src/**", "@sec", "2027-01-01", "valid"),
        ("   ", "dead_code", "src/**", "@sec", "2027-01-01", "valid"),
        ("w-1", "", "src/**", "@sec", "2027-01-01", "valid"),
        ("w-1", "\t\n ", "src/**", "@sec", "2027-01-01", "valid"),
        ("w-1", "dead_code", "", "@sec", "2027-01-01", "valid"),
        ("w-1", "dead_code", "   ", "@sec", "2027-01-01", "valid"),
        ("w-1", "dead_code", "src/**", "", "2027-01-01", "valid"),
        ("w-1", "dead_code", "src/**", "  \t", "2027-01-01", "valid"),
        ("w-1", "dead_code", "src/**", "@sec", "2027-01-01", ""),
        ("w-1", "dead_code", "src/**", "@sec", "2027-01-01", " \n "),
    ];
    for (idx, (id, rule, glob, owner, expires, reason)) in cases.into_iter().enumerate() {
        let raw = waiver_toml(id, rule, glob, owner, expires, reason);
        assert!(
            WaiverFile::parse_toml(&raw).is_err(),
            "case {idx} must fail closed on empty/whitespace waiver field"
        );
    }
}

#[test]
fn waiver_file_rejects_invalid_globs_and_invalid_calendar_dates() {
    for bad_glob in ["[unclosed", "src/{a,b", "src/[z-a]/*.rs"] {
        let raw = waiver_toml("w-glob", "dead_code", bad_glob, "@sec", "2027-01-01", "ok");
        assert!(
            WaiverFile::parse_toml(&raw).is_err(),
            "invalid glob `{bad_glob}` must fail closed"
        );
    }
    for bad_date in [
        "2026-02-29",
        "2026-02-30",
        "2026-04-31",
        "2026-13-01",
        "2026-00-10",
        "2026-01-00",
        "2026/01/01",
        "2026-1-1",
        "",
    ] {
        assert!(!is_valid_iso_date(bad_date), "bad date `{bad_date}` accepted");
        let raw = waiver_toml("w-date", "dead_code", "src/**", "@sec", bad_date, "ok");
        assert!(
            WaiverFile::parse_toml(&raw).is_err(),
            "invalid calendar date `{bad_date}` must fail closed"
        );
    }
    assert!(is_valid_iso_date("2024-02-29"));
    assert!(is_valid_iso_date("2028-02-29"));
    let leap = waiver_toml("w-leap", "dead_code", "src/**", "@sec", "2024-02-29", "ok");
    assert!(WaiverFile::parse_toml(&leap).is_ok());
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_5101))]

    #[test]
    fn prop_waiver_whitespace_only_field_always_rejected(
        field_idx in 0u8..5u8,
        ws in "[ \t\r\n]{0,8}",
    ) {
        let mut fields = ["w-ok", "dead_code", "src/**", "@owner", "reason"];
        fields[usize::from(field_idx)] = ws.as_str();
        let raw = waiver_toml(
            fields[0],
            fields[1],
            fields[2],
            fields[3],
            "2027-06-15",
            fields[4],
        );
        prop_assert!(
            WaiverFile::parse_toml(&raw).is_err(),
            "field_idx={field_idx} with whitespace must be rejected"
        );
    }
}

#[test]
fn waiver_file_rejects_unknown_keys_and_trims_id_and_expires() -> Result<(), braces_ir::IrError> {
    let with_unknown = concat!(
        "[[waivers]]\n",
        "id = \"w-unk\"\n",
        "rule = \"dead_code\"\n",
        "path_glob = \"src/**\"\n",
        "owner = \"@sec\"\n",
        "expires = \"2027-01-01\"\n",
        "reason = \"ok\"\n",
        "extra_field = true\n",
    );
    assert!(
        WaiverFile::parse_toml(with_unknown).is_err(),
        "unknown key in waiver entry must be rejected by deny_unknown_fields"
    );

    let with_ws = waiver_toml(
        "  w-trim  ",
        "  dead_code  ",
        "  src/**  ",
        "  @sec  ",
        "  2027-06-15  ",
        "  trimmed ok  ",
    );
    let parsed = WaiverFile::parse_toml(&with_ws)?;
    assert_eq!(parsed.waivers.len(), 1);
    assert_eq!(parsed.waivers[0].id, "w-trim");
    assert_eq!(parsed.waivers[0].expires, "2027-06-15");
    Ok(())
}
