use braces_wasm_host::execute_wasm_plugin;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

const MAX_PLUGIN_OUTPUT_BYTES: u32 = 4 * 1024 * 1024;
const ONE_PAGE_BYTES: u32 = 65_536;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 128,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn arb_oob_or_oversized_bounds() -> impl Strategy<Value = (u32, u32)> {
    prop_oneof![
        // Output length exceeds 4MiB cap (including up to u32::MAX / 4GiB).
        (0u32..ONE_PAGE_BYTES, (MAX_PLUGIN_OUTPUT_BYTES + 1)..=u32::MAX),
        // `out_ptr + out_len` overflows u32.
        ((u32::MAX - 4096)..=u32::MAX, 4097u32..=65_536),
        // `out_ptr + out_len` exceeds 1-page (64KiB) linear memory without overflowing.
        (0u32..=ONE_PAGE_BYTES, 1u32..=MAX_PLUGIN_OUTPUT_BYTES)
            .prop_filter("must exceed 1-page memory", |(ptr, len)| {
                ptr.saturating_add(*len) > ONE_PAGE_BYTES
            }),
        // Extreme adversarial constants.
        Just((0u32, u32::MAX)),
        Just((4096u32, u32::MAX - 4096)),
        Just((u32::MAX, 1u32)),
        Just((ONE_PAGE_BYTES, 1u32)),
    ]
}

fn build_bounds_wat(out_ptr: u32, out_len: u32) -> String {
    let packed = (u64::from(out_ptr) << 32) | u64::from(out_len);
    let signed = packed.cast_signed();
    format!(
        "(module\n\
           (memory (export \"memory\") 1)\n\
           (func (export \"braces_analyze\") (param i32 i32) (result i64)\n\
             (i64.const {signed})\n\
           )\n\
         )\n"
    )
}

proptest! {
    #![proptest_config(det_cfg(64, 0x0000_2026_0004))]

    #[test]
    fn prop_wasm_host_arbitrary_output_bounds_no_oom(
        (out_ptr, out_len) in arb_oob_or_oversized_bounds()
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let plugin_path = dir.path().join("oob_plugin.wat");
        let wat = build_bounds_wat(out_ptr, out_len);
        std::fs::write(&plugin_path, wat).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let result = execute_wasm_plugin(
            &plugin_path,
            &[("src/lib.rs", "rust", "pub fn ok() -> i32 { 1 }\n")],
            50_000,
        );
        prop_assert!(
            result.is_err(),
            "arbitrary OOB/oversized (out_ptr={out_ptr}, out_len={out_len}) must return clean Err without OOM/panic"
        );
    }
}

#[test]
fn wasm_host_memory_grow_bomb_is_bounded_by_store_limits() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let plugin_path = dir.path().join("grow_bomb.wat");
    let wat = r#"(module
  (memory (export "memory") 1)
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (drop (memory.grow (i32.const 60000)))
    (i64.const 0)
  )
)"#;
    std::fs::write(&plugin_path, wat)?;
    let res = execute_wasm_plugin(
        &plugin_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        50_000,
    );
    // Either memory.grow fails gracefully (returning -1) and empty output errors,
    // or StoreLimits rejects instantiation/growth cleanly without OOM.
    assert!(
        res.is_err() || res.as_ref().is_ok_and(|r| r.findings.is_empty()),
        "memory.grow bomb must never OOM or panic: {res:?}"
    );
    Ok(())
}
