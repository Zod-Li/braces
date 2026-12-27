use std::fs;

use braces_wasm_host::execute_wasm_plugin;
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

fn arb_wasm_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // Completely arbitrary byte streams.
        prop::collection::vec(any::<u8>(), 0..=512),
        // Valid WASM magic + version header followed by random section payload bytes.
        prop::collection::vec(any::<u8>(), 0..=256).prop_map(|mut tail| {
            let mut out = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
            out.append(&mut tail);
            out
        }),
    ]
}

fn arb_adversarial_wat() -> impl Strategy<Value = String> {
    prop_oneof![
        // Infinite loop must exhaust fuel cleanly without hanging or panicking.
        Just(
            r#"(module
  (memory (export "memory") 1)
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (loop $inf (br $inf))
    (i64.const 0)
  )
)"#
            .to_owned()
        ),
        // Unreachable trap.
        Just(
            r#"(module
  (memory (export "memory") 1)
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (unreachable)
  )
)"#
            .to_owned()
        ),
        // Returns arbitrary in-bounds garbage bytes (not valid JSON) at random offset/len.
        (0u32..4096u32, 1u32..512u32).prop_map(|(ptr, len)| {
            let packed = (u64::from(ptr) << 32) | u64::from(len);
            let signed = packed.cast_signed();
            format!(
                "(module\n\
                   (memory (export \"memory\") 1)\n\
                   (func (export \"braces_analyze\") (param i32 i32) (result i64)\n\
                     (i64.const {signed})\n\
                   )\n\
                 )\n"
            )
        }),
    ]
}

proptest! {
    #![proptest_config(det_cfg(128, 0x0000_2026_5105))]

    /// Structured Fuzz Target 5a:
    /// Arbitrary random bytecode and malformed WASM section payloads passed to
    /// `execute_wasm_plugin` must never panic or OOM.
    #[test]
    fn prop_fuzz_wasm_random_bytecode_never_panics_or_ooms(
        wasm_bytes in arb_wasm_bytes(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let plugin_path = dir.path().join("fuzz_plugin.wasm");
        fs::write(&plugin_path, &wasm_bytes).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let res = execute_wasm_plugin(
            &plugin_path,
            &[("src/lib.rs", "rust", "pub fn ok() -> i32 { 1 }\n")],
            50_000,
        );
        // Arbitrary bytes without valid braces_analyze JSON export must return Err cleanly.
        prop_assert!(
            res.is_err() || res.as_ref().is_ok_and(|r| r.findings.len() < 1024),
            "unexpected result for random wasm bytes: {:?}",
            res
        );
    }

    /// Structured Fuzz Target 5b:
    /// Adversarial WAT plugins (infinite loops, traps, invalid output memory ranges)
    /// must terminate deterministically within fuel budget with clean Err.
    #[test]
    fn prop_fuzz_wasm_adversarial_wat_never_panics_or_hangs(
        wat_src in arb_adversarial_wat(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let plugin_path = dir.path().join("adversarial.wat");
        fs::write(&plugin_path, &wat_src).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let res = execute_wasm_plugin(
            &plugin_path,
            &[("src/lib.rs", "rust", "pub fn ok() -> i32 { 1 }\n")],
            20_000,
        );
        prop_assert!(res.is_err(), "adversarial WAT must fail closed: {:?}", res);
    }
}
