use std::fs;

use braces_formal::{parse_cfg_metadata, parse_tla_module, scan_spec_closure};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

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

fn arb_tla_module() -> impl Strategy<Value = String> {
    let chunk = prop_oneof![
        Just("---- MODULE FuzzSpec ----\n".to_owned()),
        Just("EXTENDS Naturals, Sequences\n".to_owned()),
        Just("CONSTANTS N, MaxVal\n".to_owned()),
        Just("VARIABLES state, balance\n".to_owned()),
        Just("(* nested (* block *) comment *)\n".to_owned()),
        Just("\\* single line comment\n".to_owned()),
        Just("Init == state = 0 /\\ balance = 0\n".to_owned()),
        Just("Next == state' = state + 1 /\\ UNCHANGED balance\n".to_owned()),
        Just("INSTANCE Helper WITH x <- state\n".to_owned()),
        Just("====\n".to_owned()),
        Just("(* unterminated comment \"str".to_owned()),
        ".{0,48}",
    ];
    prop_oneof![
        prop::collection::vec(chunk, 1..=16).prop_map(|v| v.concat()),
        ".{0,256}",
    ]
}

fn arb_cfg_text() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        Just("SPECIFICATION Spec\n".to_owned()),
        Just("INIT Init\nNEXT Next\n".to_owned()),
        Just("INVARIANT TypeOK\n".to_owned()),
        Just("PROPERTY Liveness\n".to_owned()),
        Just("CONSTANT N = 3\n".to_owned()),
        Just("\\* @braces expect=PASS\n".to_owned()),
        Just("\\* @braces expect=INVALID_MODE\n".to_owned()),
        ".{0,48}",
    ];
    prop_oneof![
        prop::collection::vec(line, 1..=10).prop_map(|v| v.concat()),
        ".{0,256}",
    ]
}

fn arb_ndjson_trace() -> impl Strategy<Value = String> {
    let line = prop_oneof![
        Just(r#"{"step":0,"state":{"balance":100,"status":"OPEN"}}"#.to_owned()),
        Just(r#"{"step":1,"action":"Withdraw","state":{"balance":50}}"#.to_owned()),
        Just(r#"{"nested":[[[[1,2,3]]]]}"#.to_owned()),
        Just("{truncated".to_owned()),
        ".{0,64}",
    ];
    prop::collection::vec(line, 0..=12).prop_map(|lines| lines.join("\n"))
}

proptest! {
    #![proptest_config(det_cfg(128, 0x0000_2026_5104))]

    /// Structured Fuzz Target 4:
    /// Random / malformed TLA+ modules, .cfg metadata files, spec closure scans,
    /// and NDJSON trace inputs must never panic.
    #[test]
    fn prop_fuzz_tla_module_cfg_and_ndjson_trace_never_panic(
        tla_src in arb_tla_module(),
        cfg_src in arb_cfg_text(),
        ndjson_trace in arb_ndjson_trace(),
    ) {
        let _ = parse_tla_module(&tla_src);
        let _ = parse_cfg_metadata(&cfg_src);

        // NDJSON trace parsing resilience check (zero panic on any line).
        for line in ndjson_trace.lines() {
            let _ = serde_json::from_str::<serde_json::Value>(line);
        }

        // Spec closure scan on a temporary TLA+ module with arbitrary EXTENDS/INSTANCE lines.
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let spec_path = dir.path().join("FuzzSpec.tla");
        fs::write(&spec_path, &tla_src).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let _ = scan_spec_closure(&spec_path, &[dir.path().to_path_buf()]);
    }
}
