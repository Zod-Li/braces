use std::fmt::Write as _;
use std::fs;

use ast_grep_core::AstGrep;
use braces_ir::{EntropyLimits, FunctionEntropyMetric, ShapePolicy};
use braces_syntax::codemod::{
    count_tree_sitter_comments, load_codemod_spec_yaml, plan_codemod_on_repo,
    write_plan_to_overlay,
};
use braces_syntax::entropy::{analyze_file_entropy, detect_passthrough_chains};
use braces_syntax::shape::control_bits::{compute_product_bits, compute_sum_bits};
use braces_syntax::shape::newtype_bypass::scan_leaky_unvalidated_newtypes;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env};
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
    #![proptest_config(det_cfg(16, 0x0000_2026_4001))]

    /// M4 Codemod invariants:
    /// 1. Specs missing `fix:` are rejected Fail-Closed; valid specs with `fix:` load cleanly.
    /// 2. Comment-loss gate rejects any rewrite that reduces Tree-sitter comment count into `rejections`.
    /// 3. `postcondition_rule_absent: true` rejects non-converging rewrites where rule still matches.
    /// 4. Control-plane files, test files, and symlinks are NEVER rewritten; overlay writes stay isolated.
    #[test]
    fn prop_codemod_comment_conservation_postcondition_and_security_boundaries(
        fn_stem in "[a-z][a-z0-9_]{2,7}",
        val in 1u32..999u32,
    ) {
        // 1. Spec without `fix:` MUST be rejected Fail-Closed.
        let no_fix_yaml = r"id: missing-fix
language: rust
rule:
  pattern: legacy_call($X)
";
        prop_assert!(
            load_codemod_spec_yaml(no_fix_yaml).is_err(),
            "codemod spec without `fix:` must fail closed"
        );

        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        fs::create_dir_all(repo.join("codemods")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("tests")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("config")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Valid converging codemod preserving comments.
        let good_spec_path = repo.join("codemods/migrate.yml");
        let good_yaml = r"id: migrate-legacy-call
language: rust
postcondition_rule_absent: true
rule:
  pattern: legacy_call($X)
fix: modern_call($X)
";
        fs::write(&good_spec_path, good_yaml).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let loaded = load_codemod_spec_yaml(good_yaml)
            .map_err(|e| TestCaseError::fail(format!("valid codemod spec failed: {e}")))?;
        prop_assert_eq!(loaded.len(), 1);
        prop_assert!(loaded[0].postcondition_rule_absent);

        // Clean production file with comment outside matched call -> MUST rewrite & preserve comments.
        let clean_src = format!(
            "// keep this header comment\npub fn {fn_stem}() -> u32 {{\n    legacy_call({val})\n}}\n"
        );
        fs::write(repo.join("src/clean.rs"), &clean_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // File with comment INSIDE matched span that `fix: modern_call($X)` drops -> MUST be rejected!
        let comment_drop_src = format!(
            "pub fn drop_{fn_stem}() -> u32 {{\n    legacy_call(/* dropped comment */ {val})\n}}\n"
        );
        fs::write(repo.join("src/comment_drop.rs"), &comment_drop_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Test file & control-plane file containing `legacy_call` -> MUST NEVER appear in edits!
        fs::write(
            repo.join("tests/blind_test.rs"),
            format!("fn t() {{ let _ = legacy_call({val}); }}\n"),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(
            repo.join("config/protected.rs"),
            format!("fn cp() {{ let _ = legacy_call({val}); }}\n"),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Symlink inside `src/` pointing outside repo -> MUST NOT be edited!
        #[cfg(unix)]
        let _outside = {
            let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let ext_file = outside.path().join("external.rs");
            fs::write(&ext_file, format!("pub fn ext() {{ legacy_call({val}); }}\n"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            std::os::unix::fs::symlink(&ext_file, repo.join("src/sym_ext.rs"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            outside
        };

        let plan = plan_codemod_on_repo(
            repo,
            &good_spec_path,
            &["config/**".to_owned()],
            &[],
        )
        .map_err(|e| TestCaseError::fail(format!("plan_codemod_on_repo failed: {e}")))?;

        let clean_edit = plan
            .edits
            .iter()
            .find(|e| e.file_path == "src/clean.rs")
            .ok_or_else(|| TestCaseError::fail(format!("expected src/clean.rs edit: {plan:?}")))?;
        let expected_call = format!("modern_call({val})");
        prop_assert!(clean_edit.rewritten_source.contains(&expected_call));
        prop_assert!(!clean_edit.rewritten_source.contains("legacy_call"));
        prop_assert_eq!(
            count_tree_sitter_comments(BracesLang::Rust, &clean_edit.original_source),
            count_tree_sitter_comments(BracesLang::Rust, &clean_edit.rewritten_source),
            "clean edit must conserve Tree-sitter comment count"
        );

        // `src/comment_drop.rs` MUST NOT be in `plan.edits` and MUST be rejected if comment dropped.
        prop_assert!(
            !plan.edits.iter().any(|e| e.file_path == "src/comment_drop.rs"),
            "comment-dropping edit must NOT be accepted into plan.edits: {:?}",
            plan.edits
        );
        prop_assert!(
            plan.rejections.iter().any(|r| r.file_path == "src/comment_drop.rs"),
            "comment-dropping edit must be recorded in plan.rejections: {:?}",
            plan.rejections
        );

        // Test file, control-plane file, and symlink MUST NEVER be in `plan.edits`.
        for forbidden in ["tests/blind_test.rs", "config/protected.rs", "src/sym_ext.rs"] {
            prop_assert!(
                !plan.edits.iter().any(|e| e.file_path == forbidden),
                "forbidden target `{}` must never appear in plan.edits: {:?}",
                forbidden,
                plan.edits
            );
        }

        // Source repo MUST remain completely untouched after planning + writing to overlay!
        let overlay = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_plan_to_overlay(overlay.path(), &plan)
            .map_err(|e| TestCaseError::fail(format!("write_plan_to_overlay failed: {e}")))?;
        let repo_after = fs::read_to_string(repo.join("src/clean.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(repo_after, clean_src);
        let overlay_written = fs::read_to_string(overlay.path().join("src/clean.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(overlay_written.contains(&expected_call));

        // 3. Non-converging spec with `postcondition_rule_absent: true` MUST reject the file!
        let non_converging_path = repo.join("codemods/non_converging.yml");
        fs::write(
            &non_converging_path,
            r"id: non-converging
language: rust
postcondition_rule_absent: true
rule:
  pattern: legacy_call($X)
fix: legacy_call($X + 1)
",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let nc_plan = plan_codemod_on_repo(repo, &non_converging_path, &[], &[])
            .map_err(|e| TestCaseError::fail(format!("non-converging plan failed: {e}")))?;
        prop_assert!(
            !nc_plan.edits.iter().any(|e| e.file_path == "src/clean.rs")
                && nc_plan.rejections.iter().any(|r| r.file_path == "src/clean.rs"),
            "non-converging codemod must be rejected by postcondition_rule_absent: edits={:?}, rejections={:?}",
            nc_plan.edits,
            nc_plan.rejections
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(16, 0x0000_2026_4002))]

    /// M4 Shape v2: All intra-module refined newtype bypass paths MUST trigger
    /// `shape-leaky-unvalidated-newtype`, while guarded/frozen/TryFrom controls MUST stay 0 FP.
    #[test]
    fn prop_shape_v2_newtype_bypass_free_fn_default_inverted_guard_py_ts(
        ty_suffix in "[A-Z][a-z]{2,6}",
        fn_suffix in "[a-z]{2,6}",
    ) {
        let nt = format!("Qty{ty_suffix}");
        let fn_name = format!("bypass_{fn_suffix}");

        // 1. Rust free-function direct construction bypass: `pub fn bypass(raw: i64) -> Qty { Qty(raw) }`
        let rs_free_fn = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw < 0 {{ return Err(\"neg\"); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
                "pub fn {fn_name}(raw: i64) -> {nt} {{ {nt}(raw) }}\n",
            ),
            nt = nt,
            fn_name = fn_name,
        );
        let root_free = AstGrep::new(&rs_free_fn, BracesLang::Rust);
        let env_free = ScopedTypeEnv::build(BracesLang::Rust, &root_free);
        let hits_free = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/domain.rs",
            lang: BracesLang::Rust,
            source: &rs_free_fn,
            root: &root_free,
            type_env: &env_free,
        });
        prop_assert!(
            hits_free
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "free-function direct ctor `{}(raw)` must trigger shape-leaky-unvalidated-newtype: {:?}",
            nt,
            hits_free
        );

        // 2. Rust unvalidated `impl Default` bypass on private refined newtype
        let rs_default = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw <= 0 {{ return Err(\"non-positive\"); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
                "impl Default for {nt} {{\n",
                "    fn default() -> Self {{ Self(0) }}\n",
                "}}\n",
            ),
            nt = nt,
        );
        let root_def = AstGrep::new(&rs_default, BracesLang::Rust);
        let env_def = ScopedTypeEnv::build(BracesLang::Rust, &root_def);
        let hits_def = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/domain.rs",
            lang: BracesLang::Rust,
            source: &rs_default,
            root: &root_def,
            type_env: &env_def,
        });
        prop_assert!(
            hits_def
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "unvalidated `impl Default for {}` must trigger shape-leaky-unvalidated-newtype: {:?}",
            nt,
            hits_def
        );

        // 3. Rust inverted guard bypass: `if raw < 0 { return Self(raw); }`
        let rs_inverted = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw < 0 {{ return Ok(Self(raw)); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
            ),
            nt = nt,
        );
        let root_inv = AstGrep::new(&rs_inverted, BracesLang::Rust);
        let env_inv = ScopedTypeEnv::build(BracesLang::Rust, &root_inv);
        let hits_inv = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/domain.rs",
            lang: BracesLang::Rust,
            source: &rs_inverted,
            root: &root_inv,
            type_env: &env_inv,
        });
        prop_assert!(
            hits_inv
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "inverted guard `if raw < 0 {{ return Self(raw); }}` must trigger shape-leaky-unvalidated-newtype: {:?}",
            hits_inv
        );

        // 4. Rust valid guarded control (`try_new` only) -> 0 findings!
        let rs_clean = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw < 0 {{ return Err(\"neg\"); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
            ),
            nt = nt,
        );
        let root_clean = AstGrep::new(&rs_clean, BracesLang::Rust);
        let env_clean = ScopedTypeEnv::build(BracesLang::Rust, &root_clean);
        let hits_clean = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/domain.rs",
            lang: BracesLang::Rust,
            source: &rs_clean,
            root: &root_clean,
            type_env: &env_clean,
        });
        prop_assert!(
            hits_clean.is_empty(),
            "properly validated newtype `{}` must produce 0 findings, got {:?}",
            nt,
            hits_clean
        );

        // 5. Python non-frozen `@dataclass` with `__post_init__` -> mutable post-construction bypass!
        let py_mut = format!(
            concat!(
                "from dataclasses import dataclass\n\n",
                "@dataclass\n",
                "class {nt}:\n",
                "    value: int\n",
                "    def __post_init__(self) -> None:\n",
                "        if self.value < 0:\n",
                "            raise ValueError(\"neg\")\n",
            ),
            nt = nt,
        );
        let py_root = AstGrep::new(&py_mut, BracesLang::Python);
        let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
        let py_hits = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "app/domain.py",
            lang: BracesLang::Python,
            source: &py_mut,
            root: &py_root,
            type_env: &py_env,
        });
        prop_assert!(
            py_hits
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "non-frozen Python @dataclass `{}` with __post_init__ must trigger shape-leaky-unvalidated-newtype: {:?}",
            nt,
            py_hits
        );

        // Python `@dataclass(frozen=True)` control -> 0 findings!
        let py_frozen = py_mut.replace("@dataclass\n", "@dataclass(frozen=True)\n");
        let py_froot = AstGrep::new(&py_frozen, BracesLang::Python);
        let py_fenv = ScopedTypeEnv::build(BracesLang::Python, &py_froot);
        let py_fhits = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "app/domain.py",
            lang: BracesLang::Python,
            source: &py_frozen,
            root: &py_froot,
            type_env: &py_fenv,
        });
        prop_assert!(
            py_fhits.is_empty(),
            "frozen Python @dataclass(frozen=True) must produce 0 findings: {:?}",
            py_fhits
        );

        // 6. TypeScript unguarded `as Brand` cast -> MUST trigger!
        let ts_cast = format!(
            concat!(
                "export type {nt} = number & {{ readonly __brand: \"{nt}\" }};\n",
                "export function {fn_name}(raw: number): {nt} {{ return raw as {nt}; }}\n",
            ),
            nt = nt,
            fn_name = fn_name,
        );
        let ts_root = AstGrep::new(&ts_cast, BracesLang::TypeScript);
        let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
        let ts_hits = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/domain.ts",
            lang: BracesLang::TypeScript,
            source: &ts_cast,
            root: &ts_root,
            type_env: &ts_env,
        });
        prop_assert!(
            ts_hits
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "TS unguarded `raw as {}` cast must trigger shape-leaky-unvalidated-newtype: {:?}",
            nt,
            ts_hits
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_4003))]

    /// M4 Shape v2 Control-State Bits `B(T)`:
    /// 1. Mathematical monotonicity: for >= 2 non-trivial components, `B(Sum) < B(Product)`.
    /// 2. Nested sub-struct boolean/option arbitrage (`Parent { s1: SubA, s2: SubB, ... }` hiding
    ///    >= 7 boolean/optional control bits across nested sub-structs) MUST trigger
    ///    `shape-control-state-bits`, while a compact tagged enum MUST NOT.
    #[test]
    fn prop_shape_v2_control_state_bits_sum_lt_product_and_nested_bool_arbitrage(
        k in 2usize..=6usize,
        per_field_bits in 1.0f64..=3.0f64,
        ty_suffix in "[A-Z][a-z]{2,5}",
    ) {
        let bits = vec![per_field_bits; k];
        let prod_bits = compute_product_bits(&bits);
        let sum_bits = compute_sum_bits(&bits);
        prop_assert!(
            sum_bits < prod_bits,
            "B(Sum)={} must be strictly less than B(Product)={} for k={} bits={}",
            sum_bits,
            prod_bits,
            k,
            per_field_bits
        );

        // Arbitrage struct splitting 2 bools each into 4 nested sub-structs (total 8 bool bits > threshold),
        // keeping every individual struct under `max_bool_fields_per_type = 3`.
        let sub_a = format!("SubA{ty_suffix}");
        let sub_b = format!("SubB{ty_suffix}");
        let sub_c = format!("SubC{ty_suffix}");
        let sub_d = format!("SubD{ty_suffix}");
        let parent = format!("OrderMachine{ty_suffix}");
        let split_src = format!(
            concat!(
                "pub struct {a} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct {b} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct {c} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct {d} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct {p} {{ pub s1: {a}, pub s2: {b}, pub s3: {c}, pub s4: {d} }}\n",
            ),
            a = sub_a,
            b = sub_b,
            c = sub_c,
            d = sub_d,
            p = parent,
        );
        let root = AstGrep::new(&split_src, BracesLang::Rust);
        let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
        let unit = ParsedSourceUnit {
            rel_path: "src/order_state.rs",
            lang: BracesLang::Rust,
            source: &split_src,
            root: &root,
            type_env: &env,
        };
        let shape_hits = scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &[]);
        prop_assert!(
            shape_hits
                .iter()
                .any(|f| f.rule_id == "shape-control-state-bits" && f.message.contains(&parent)),
            "nested boolean arbitrage struct `{}` must trigger shape-control-state-bits: {:?}",
            parent,
            shape_hits
        );

        // Compact sum type control (4 mutually exclusive variants = log2(4) = 2.0 bits) -> 0 findings!
        let sum_src = format!(
            "pub enum CleanState{ty_suffix} {{ Draft, Open, Filled, Cancelled }}\n"
        );
        let sum_root = AstGrep::new(&sum_src, BracesLang::Rust);
        let sum_env = ScopedTypeEnv::build(BracesLang::Rust, &sum_root);
        let sum_unit = ParsedSourceUnit {
            rel_path: "src/clean_state.rs",
            lang: BracesLang::Rust,
            source: &sum_src,
            root: &sum_root,
            type_env: &sum_env,
        };
        let sum_hits = scan_codebase_shape_with_env(&sum_unit, &ShapePolicy::default(), &[]);
        prop_assert!(
            !sum_hits.iter().any(|f| f.rule_id == "shape-control-state-bits"),
            "compact tagged enum must produce 0 shape-control-state-bits: {:?}",
            sum_hits
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(20, 0x0000_2026_4004))]

    /// M4 Entropy v2:
    /// 1. Moving `branches` `if` statements into an unescaped local closure (Rust `|...| { ... }`
    ///    and TS `(...) => { ... }`) MUST preserve host function cyclomatic complexity (`CC >= 1 + branches`).
    /// 2. `detect_passthrough_chains` MUST detect >= 2-hop shallow passthrough chains (`a -> b -> c`).
    #[test]
    fn prop_entropy_v2_local_closure_cc_conservation_and_multihop_passthrough_chains(
        branches in 2u32..=6u32,
        hops in 2usize..=5usize,
    ) {
        let limits = EntropyLimits::default();

        // Rust local closure branch folding
        let mut rs_src = String::from("pub fn host_rs(x: i32) -> i32 {\n    let f = |v: i32| {\n        let mut acc = v;\n");
        for i in 0..branches {
            let _ = writeln!(rs_src, "        if acc > {i} {{ acc += 1; }}");
        }
        rs_src.push_str("        acc\n    };\n    f(x)\n}\n");

        let rs_root = AstGrep::new(&rs_src, BracesLang::Rust);
        let rs_ent = analyze_file_entropy("src/closure.rs", BracesLang::Rust, &rs_src, &rs_root, &limits)
            .ok_or_else(|| TestCaseError::fail("missing Rust entropy report"))?;
        let rs_host = rs_ent
            .functions
            .iter()
            .find(|f| f.qualname == "host_rs")
            .ok_or_else(|| TestCaseError::fail("missing host_rs metric"))?;
        prop_assert!(
            rs_host.cyclomatic > branches,
            "Rust local closure with {} branches must fold into host CC > {}, got {}",
            branches,
            branches,
            rs_host.cyclomatic
        );

        // TypeScript local arrow closure branch folding
        let mut ts_src = String::from("export function hostTs(x: number): number {\n  const f = (v: number) => {\n    let acc = v;\n");
        for i in 0..branches {
            let _ = writeln!(ts_src, "    if (acc > {i}) {{ acc += 1; }}");
        }
        ts_src.push_str("    return acc;\n  };\n  return f(x);\n}\n");

        let ts_root = AstGrep::new(&ts_src, BracesLang::TypeScript);
        let ts_ent = analyze_file_entropy(
            "src/closure.ts",
            BracesLang::TypeScript,
            &ts_src,
            &ts_root,
            &limits,
        )
        .ok_or_else(|| TestCaseError::fail("missing TS entropy report"))?;
        let ts_host = ts_ent
            .functions
            .iter()
            .find(|f| f.qualname == "hostTs")
            .ok_or_else(|| TestCaseError::fail("missing hostTs metric"))?;
        prop_assert!(
            ts_host.cyclomatic > branches,
            "TS local closure with {} branches must fold into host CC > {}, got {}",
            branches,
            branches,
            ts_host.cyclomatic
        );

        // Multi-hop shallow passthrough chain (`hops >= 2` means `node_count = hops + 1 >= 3` nodes:
        // `hop_0 -> hop_1 -> ... -> hop_{hops}`).
        let node_count = hops + 1;
        let metrics: Vec<FunctionEntropyMetric> = (0..node_count)
            .map(|i| FunctionEntropyMetric {
                qualname: format!("hop_{i}"),
                start_line: u32::try_from(i + 1).unwrap_or(1),
                loc: 3,
                cyclomatic: 1,
                cognitive: 0,
                params: 2,
                has_boolean_trap: false,
                is_shallow_wrapper: true,
            })
            .collect();
        let edges: Vec<(String, String)> = (0..hops)
            .map(|i| (format!("hop_{i}"), format!("hop_{}", i + 1)))
            .collect();
        let chains = detect_passthrough_chains(&metrics, &edges);
        prop_assert!(
            chains.iter().any(|c| c.len() >= node_count),
            "expected {}-hop passthrough chain ({} nodes), got {:?}",
            hops,
            node_count,
            chains
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(12, 0x0000_2026_4005))]

    /// M4-fix1 (#170/#171): `postcondition_rule_absent: false` MUST fail closed, and `spec_path`
    /// escaping `repo_root` or traversing an ancestor symlink MUST be rejected Fail-Closed.
    #[test]
    fn prop_m4_fix1_codemod_postcondition_false_and_spec_escape_rejected(
        spec_stem in "[a-z][a-z0-9_]{2,7}",
    ) {
        let false_yaml = format!(
            "id: bad-{spec_stem}\nlanguage: rust\npostcondition_rule_absent: false\nrule:\n  pattern: old($X)\nfix: old($X)\n"
        );
        prop_assert!(
            load_codemod_spec_yaml(&false_yaml).is_err(),
            "postcondition_rule_absent: false must fail closed"
        );

        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ext_spec = outside.path().join(format!("{spec_stem}.yml"));
        fs::write(
            &ext_spec,
            "id: ok\nlanguage: rust\npostcondition_rule_absent: true\nrule:\n  pattern: old($X)\nfix: new($X)\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Outside-repo absolute path MUST fail closed.
        prop_assert!(
            plan_codemod_on_repo(repo, &ext_spec, &[], &[]).is_err(),
            "outside-repo spec_path must fail closed"
        );

        // Parent/ancestor symlink inside repo MUST fail closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), repo.join("linkdir"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let sym_spec = repo.join(format!("linkdir/{spec_stem}.yml"));
            prop_assert!(
                plan_codemod_on_repo(repo, &sym_spec, &[], &[]).is_err(),
                "ancestor symlink spec_path must fail closed"
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(12, 0x0000_2026_4006))]

    /// M4-fix1 (#170 M4-B1b + #171 PoC8 + Gate 4):
    /// - All 4 AST comment/inverted-guard evasion vectors MUST be caught 4/4;
    /// - Ordinary non-refined wrappers (`CommandError` with `impl From`, plain TS type alias) MUST be 0 FP.
    #[test]
    fn prop_m4_fix1_newtype_bypass_ast_comment_evasion_caught_and_ordinary_wrappers_zero_fp(
        suffix in "[A-Z][a-z]{2,5}",
    ) {
        let nt = format!("Qty{suffix}");

        // 1. Rust free-fn with decoy comment `/* if fake */`
        let rs_decoy = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw < 0 {{ return Err(\"neg\"); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
                "pub fn bypass(raw: i64) -> {nt} {{ /* if raw < 0 */ {nt}(raw) }}\n",
            ),
            nt = nt
        );
        let r1 = AstGrep::new(&rs_decoy, BracesLang::Rust);
        let e1 = ScopedTypeEnv::build(BracesLang::Rust, &r1);
        let h1 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/dom.rs",
            lang: BracesLang::Rust,
            source: &rs_decoy,
            root: &r1,
            type_env: &e1,
        });
        prop_assert!(
            h1.iter().any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "decoy comment `/* if raw < 0 */` must NOT suppress free-fn bypass: {:?}",
            h1
        );

        // 2. Rust inverted guard returning `Ok(Qty(raw))` AND tail expr `Self(raw)`
        let rs_inv_ok = format!(
            concat!(
                "pub struct {nt}(i64);\n",
                "impl {nt} {{\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {{\n",
                "        if raw < 0 {{ return Ok({nt}(raw)); }}\n",
                "        Ok(Self(raw))\n",
                "    }}\n",
                "}}\n",
            ),
            nt = nt
        );
        let r2 = AstGrep::new(&rs_inv_ok, BracesLang::Rust);
        let e2 = ScopedTypeEnv::build(BracesLang::Rust, &r2);
        let h2 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/dom.rs",
            lang: BracesLang::Rust,
            source: &rs_inv_ok,
            root: &r2,
            type_env: &e2,
        });
        prop_assert!(
            h2.iter().any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "inverted guard `if raw < 0 {{ return Ok(Qty(raw)); }}` must be caught: {:?}",
            h2
        );

        // 3. Python `@dataclass` with comment `# frozen=True` decoy
        let py_decoy = format!(
            concat!(
                "from dataclasses import dataclass\n\n",
                "@dataclass  # frozen=True\n",
                "class {nt}:\n",
                "    value: int\n",
                "    def __post_init__(self) -> None:\n",
                "        if self.value < 0:\n",
                "            raise ValueError(\"neg\")\n",
            ),
            nt = nt
        );
        let r3 = AstGrep::new(&py_decoy, BracesLang::Python);
        let e3 = ScopedTypeEnv::build(BracesLang::Python, &r3);
        let h3 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "app/dom.py",
            lang: BracesLang::Python,
            source: &py_decoy,
            root: &r3,
            type_env: &e3,
        });
        prop_assert!(
            h3.iter().any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "Python `# frozen=True` comment decoy must NOT suppress non-frozen @dataclass: {:?}",
            h3
        );

        // 4. TS `/* if (ok) */ return s as Brand;` decoy comment
        let ts_decoy = format!(
            concat!(
                "export type {nt} = string & {{ readonly __brand: \"{nt}\" }};\n",
                "export function mk(s: string): {nt} {{ /* if (s.length > 0) */ return s as {nt}; }}\n",
            ),
            nt = nt
        );
        let r4 = AstGrep::new(&ts_decoy, BracesLang::TypeScript);
        let e4 = ScopedTypeEnv::build(BracesLang::TypeScript, &r4);
        let h4 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/dom.ts",
            lang: BracesLang::TypeScript,
            source: &ts_decoy,
            root: &r4,
            type_env: &e4,
        });
        prop_assert!(
            h4.iter().any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
            "TS `/* if (s.length > 0) */` decoy comment must NOT suppress unguarded cast: {:?}",
            h4
        );

        // 5. Ordinary non-refined Rust wrapper (`CommandError` without fallible ctor) & plain TS alias -> 0 FP!
        let rs_ord = format!(
            concat!(
                "pub struct ErrWrap{suffix}(String);\n",
                "impl From<String> for ErrWrap{suffix} {{\n",
                "    fn from(s: String) -> Self {{ Self(s) }}\n",
                "}}\n",
            ),
            suffix = suffix
        );
        let r5 = AstGrep::new(&rs_ord, BracesLang::Rust);
        let e5 = ScopedTypeEnv::build(BracesLang::Rust, &r5);
        let h5 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/err.rs",
            lang: BracesLang::Rust,
            source: &rs_ord,
            root: &r5,
            type_env: &e5,
        });
        prop_assert!(
            h5.is_empty(),
            "ordinary non-refined error wrapper must produce 0 FPs: {:?}",
            h5
        );

        let ts_ord = format!(
            concat!(
                "export type PlainMap{suffix} = Record<string, string>;\n",
                "export function wrap(x: unknown): PlainMap{suffix} {{ return x as PlainMap{suffix}; }}\n",
            ),
            suffix = suffix
        );
        let r6 = AstGrep::new(&ts_ord, BracesLang::TypeScript);
        let e6 = ScopedTypeEnv::build(BracesLang::TypeScript, &r6);
        let h6 = scan_leaky_unvalidated_newtypes(&ParsedSourceUnit {
            rel_path: "src/plain.ts",
            lang: BracesLang::TypeScript,
            source: &ts_ord,
            root: &r6,
            type_env: &e6,
        });
        prop_assert!(
            h6.is_empty(),
            "ordinary non-branded TS type alias cast must produce 0 FPs: {:?}",
            h6
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(12, 0x0000_2026_4007))]

    /// M4-fix1 (#170 M4-B2b/B3b + #171 PoC6 + Gate 4):
    /// - Renaming nested bool-splitting struct to `*Flags` MUST STILL trigger `shape-control-state-bits`;
    /// - `.d.ts` declaration files and `Option<NonControlData>` MUST produce 0 `shape-control-state-bits` FPs;
    /// - Live 3-hop passthrough chain `hop1 -> hop2 -> hop3` MUST set `is_shallow_module = true`.
    #[test]
    fn prop_m4_fix1_control_bits_flags_suffix_caught_dts_zero_fp_and_3hop_chain_wired(
        suffix in "[A-Z][a-z]{2,5}",
    ) {
        let flags_name = format!("OrderState{suffix}Flags");
        let split_flags_src = format!(
            concat!(
                "pub struct SubA{s} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct SubB{s} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct SubC{s} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct SubD{s} {{ pub b1: bool, pub b2: bool }}\n",
                "pub struct {p} {{ pub a: SubA{s}, pub b: SubB{s}, pub c: SubC{s}, pub d: SubD{s} }}\n",
            ),
            s = suffix,
            p = flags_name
        );
        let r_flags = AstGrep::new(&split_flags_src, BracesLang::Rust);
        let e_flags = ScopedTypeEnv::build(BracesLang::Rust, &r_flags);
        let hits_flags = scan_codebase_shape_with_env(
            &ParsedSourceUnit {
                rel_path: "src/state.rs",
                lang: BracesLang::Rust,
                source: &split_flags_src,
                root: &r_flags,
                type_env: &e_flags,
            },
            &ShapePolicy::default(),
            &[],
        );
        prop_assert!(
            hits_flags
                .iter()
                .any(|f| f.rule_id == "shape-control-state-bits" && f.message.contains(&flags_name)),
            "`*Flags` suffix must NOT bypass shape-control-state-bits on nested bool split: {:?}",
            hits_flags
        );

        // `.d.ts` declaration file -> 0 `shape-control-state-bits` FPs.
        let dts_src = concat!(
            "export interface SubA { b1: boolean; b2: boolean; }\n",
            "export interface SubB { b1: boolean; b2: boolean; }\n",
            "export interface ExternalResponse { a: SubA; b: SubB; }\n",
        );
        let r_dts = AstGrep::new(dts_src, BracesLang::TypeScript);
        let e_dts = ScopedTypeEnv::build(BracesLang::TypeScript, &r_dts);
        let hits_dts = scan_codebase_shape_with_env(
            &ParsedSourceUnit {
                rel_path: "types/axios.d.ts",
                lang: BracesLang::TypeScript,
                source: dts_src,
                root: &r_dts,
                type_env: &e_dts,
            },
            &ShapePolicy::default(),
            &[],
        );
        prop_assert!(
            !hits_dts.iter().any(|f| f.rule_id == "shape-control-state-bits"),
            ".d.ts declaration file must produce 0 shape-control-state-bits FPs: {:?}",
            hits_dts
        );

        // Live 3-hop passthrough chain `hop1 -> hop2 -> hop3` wired into `analyze_file_entropy`.
        let chain_src = concat!(
            "pub fn hop1(a: i32, b: i32) -> i32 { hop2(a, b) }\n",
            "pub fn hop2(a: i32, b: i32) -> i32 { hop3(a, b) }\n",
            "pub fn hop3(a: i32, b: i32) -> i32 { core_work(a, b) }\n",
            "pub fn substantive(x: i32) -> i32 {\n",
            "    let mut total = 0;\n",
            "    for i in 0..x { if i % 2 == 0 { total += i; } }\n",
            "    total\n",
            "}\n",
            "pub fn substantive2(x: i32) -> i32 {\n",
            "    let mut total = 1;\n",
            "    for i in 0..x { if i % 3 == 0 { total += i; } }\n",
            "    total\n",
            "}\n",
        );
        let r_chain = AstGrep::new(chain_src, BracesLang::Rust);
        let rep = analyze_file_entropy(
            "src/facade.rs",
            BracesLang::Rust,
            chain_src,
            &r_chain,
            &EntropyLimits::default(),
        )
        .ok_or_else(|| TestCaseError::fail("missing entropy report for chain"))?;
        prop_assert!(
            rep.is_shallow_module,
            "3-hop passthrough chain hop1 -> hop2 -> hop3 must trigger is_shallow_module = true: {:?}",
            rep
        );
    }
}
