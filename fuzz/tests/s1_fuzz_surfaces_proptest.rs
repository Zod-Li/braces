use braces_fuzz::{
    fuzz_surface_codecs, fuzz_surface_external_and_oracle, fuzz_surface_source_scanners,
    fuzz_surface_tla_and_traces, fuzz_surface_wasm_host,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

const FUZZ_CASES_PER_SURFACE: u32 = 2_000;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 16,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn adversarial_corpus() -> Vec<Vec<u8>> {
    vec![
        b"".to_vec(),
        b"\0\x01\xff\xfe\xfd\x80".to_vec(),
        b"\x00asm\x01\x00\x00\x00".to_vec(),
        b"\x00asm\x01\x00\x00\x00\x01\x7f\x7f\x7f".to_vec(),
        "⟨⟩∀∃→≤≥λαβ 中文 🚀".as_bytes().to_vec(),
        "#[allow(dead_code)] #[allow(clippy::all)] // waiver:W1".as_bytes().to_vec(),
        "#[allow(dead_code, reason = \"waiver:W1\")] fn f<'a>(x: &'a str) -> &'a str { x }"
            .as_bytes()
            .to_vec(),
        "/- nested ⟨/- unclosed \"str⟨⟩".as_bytes().to_vec(),
        "@[extern \"c\"] attribute [implemented_by x] theorem t := by sorry"
            .as_bytes()
            .to_vec(),
        "(* (* TLA+ ⟨x, y⟩ *)\n---- MODULE M ----\nNext == x' = x".as_bytes().to_vec(),
        "[[waivers]]\nid = \" \"\nrule = \"\"\npath_glob = \"[bad\"\nexpires = \"2026-02-29\"\n"
            .as_bytes()
            .to_vec(),
        "{\"version\":\"2.1.0\",\"runs\":[{\"results\":[{\"locations\":[{}]}]}]}"
            .as_bytes()
            .to_vec(),
        "[{\"Funcs\":[{\"Name\":\"f\",\"Position\":{\"Filename\":\"a.go\",\"Line\":999999999999}}]}]"
            .as_bytes()
            .to_vec(),
        "cargo-machete\nCargo.toml:\n    -- dep\n    \"quoted\n".as_bytes().to_vec(),
        "{\"summary\":{\"violations\":[{\"from\":\"a\",\"to\":\"b\",\"rule\":{\"name\":\"r\"}}]}}"
            .as_bytes()
            .to_vec(),
        "{\"Payload\":{\"ArchWarningsDeps\":[{\"FileRelativePath\":\"x.go\",\"Line\":1}]}}"
            .as_bytes()
            .to_vec(),
        "assert_eq!(x, 42); // expected: 42".as_bytes().to_vec(),
        "{}".repeat(64).into_bytes(),
        "[".repeat(128).into_bytes(),
        "\"\\'".repeat(64).into_bytes(),
    ]
}

fn arb_fuzz_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 0..=160),
        3 => "[⟨⟩∀∃→≤≥λαβ中文#'\"`\\/@\\[\\](){}<>:;,._\\-=+ \t\n]{0,120}".prop_map(String::into_bytes),
        1 => prop::sample::select(adversarial_corpus()),
    ]
}

#[test]
fn adversarial_corpus_zero_panic_all_5_surfaces() {
    for sample in adversarial_corpus() {
        fuzz_surface_source_scanners(&sample);
        fuzz_surface_codecs(&sample);
        fuzz_surface_external_and_oracle(&sample);
        fuzz_surface_tla_and_traces(&sample);
        fuzz_surface_wasm_host(&sample);
    }
}

proptest! {
    #![proptest_config(det_cfg(FUZZ_CASES_PER_SURFACE, 0x0000_2026_F001))]

    #[test]
    fn prop_fuzz_surface_source_scanners_2000(data in arb_fuzz_bytes()) {
        fuzz_surface_source_scanners(&data);
    }
}

proptest! {
    #![proptest_config(det_cfg(FUZZ_CASES_PER_SURFACE, 0x0000_2026_F002))]

    #[test]
    fn prop_fuzz_surface_codecs_2000(data in arb_fuzz_bytes()) {
        fuzz_surface_codecs(&data);
    }
}

proptest! {
    #![proptest_config(det_cfg(FUZZ_CASES_PER_SURFACE, 0x0000_2026_F003))]

    #[test]
    fn prop_fuzz_surface_external_and_oracle_2000(data in arb_fuzz_bytes()) {
        fuzz_surface_external_and_oracle(&data);
    }
}

proptest! {
    #![proptest_config(det_cfg(FUZZ_CASES_PER_SURFACE, 0x0000_2026_F004))]

    #[test]
    fn prop_fuzz_surface_tla_and_traces_2000(data in arb_fuzz_bytes()) {
        fuzz_surface_tla_and_traces(&data);
    }
}

proptest! {
    #![proptest_config(det_cfg(FUZZ_CASES_PER_SURFACE, 0x0000_2026_F005))]

    #[test]
    fn prop_fuzz_surface_wasm_host_2000(data in arb_fuzz_bytes()) {
        fuzz_surface_wasm_host(&data);
    }
}
