use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use braces_formal::{
    ApalacheCheckSpec, DiscoveredSpec, FormalError, FormalToolStatus, SpecClosure, TlcExecCtx,
    TlcToolchain, check_apalache_type_annotations, discover_spec_suite,
    generate_refinement_harnesses, parse_cfg_metadata, parse_jsonl_frames, parse_tla_module,
    render_auto_trace_tla, render_unified_trace_data_tla, run_apalache_inductive_check,
    run_sany_check, scan_tla_module, validate_and_normalize_trace_frames, verify_spec_trace,
};
use braces_ir::{DaemonConfig, FormalConfig, FormalProfile};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn arb_tla_ident() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{2,7}".prop_filter("avoid TLA keywords", |s| {
        !matches!(
            s.as_str(),
            "let" | "in" | "if" | "then" | "else" | "case" | "other" | "with" | "qed" | "by"
        )
    })
}

fn arb_pascal_ident() -> impl Strategy<Value = String> {
    "[A-Z][a-z]{3,8}[A-Z][a-z]{2,6}"
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_6001))]

    /// M6-1: Scope-aware TLA+ scanner invariants:
    /// - Nested TLAPS proof steps (`<1>1. ASSUME NEW CONSTANT/VARIABLE ... QED`),
    ///   `PROOF ... QED`, `LOCAL` declarations, deeply nested `(* (* ... *) *)` block comments,
    ///   and `\*` line comments MUST NEVER pollute top-level `constants` or `variables`.
    /// - Unclosed nested block comments and missing `====` terminators MUST fail closed.
    #[test]
    fn prop_tla_scanner_ignores_tlaps_proof_blocks_and_nested_comments(
        top_var in arb_tla_ident(),
        top_const in "[A-Z][A-Z0-9]{2,6}",
        ghost_var in arb_tla_ident(),
        ghost_const in "[A-Z][A-Z0-9]{2,6}",
        local_var in arb_tla_ident(),
        nest_depth in 1usize..=4usize,
    ) {
        prop_assume!(top_var != ghost_var && top_var != local_var && ghost_var != local_var);
        prop_assume!(top_const != ghost_const);

        let open_comments = "(* ".repeat(nest_depth);
        let close_comments = " *)".repeat(nest_depth);

        let tla_src = format!(
            concat!(
                "---- MODULE LedgerProof ----\n",
                "EXTENDS Integers, TLAPS\n",
                "{open} VARIABLES {ghost_var}\nCONSTANTS {ghost_const} {close}\n",
                "\\* VARIABLES {ghost_var}\n",
                "CONSTANTS {top_const}\n",
                "VARIABLES {top_var}\n",
                "LOCAL {local_var} == 0\n",
                "Init == {top_var} = 0\n",
                "Next == {top_var}' = {top_var} + 1\n",
                "THEOREM Safety == Init => ({top_var} >= 0)\n",
                "PROOF\n",
                "  <1>1. ASSUME NEW CONSTANT {ghost_const}, NEW VARIABLE {ghost_var}\n",
                "        PROVE TRUE\n",
                "    <2>1. OBVIOUS\n",
                "    <2>2. QED BY <2>1\n",
                "  <1>2. QED BY <1>1 DEF Init\n",
                "====\n"
            ),
            open = open_comments,
            close = close_comments,
            ghost_var = ghost_var,
            ghost_const = ghost_const,
            top_const = top_const,
            top_var = top_var,
            local_var = local_var
        );

        let parsed = parse_tla_module(&tla_src)
            .map_err(|e| TestCaseError::fail(format!("valid TLA+ with TLAPS failed: {e}")))?;
        let scanned = scan_tla_module(&tla_src)
            .map_err(|e| TestCaseError::fail(format!("scan_tla_module failed: {e}")))?;

        prop_assert_eq!(parsed.module_name.as_str(), "LedgerProof");
        prop_assert_eq!(parsed.variables.clone(), scanned.variables);
        prop_assert!(
            parsed.variables.contains(&top_var),
            "top-level variable `{}` missing: {:?}",
            top_var,
            parsed.variables
        );
        prop_assert!(
            !parsed.variables.contains(&ghost_var),
            "TLAPS/comment ghost variable `{}` leaked into top-level variables: {:?}",
            ghost_var,
            parsed.variables
        );
        prop_assert!(
            !parsed.variables.contains(&local_var),
            "LOCAL def `{}` leaked into top-level variables: {:?}",
            local_var,
            parsed.variables
        );

        let const_names: Vec<&str> = parsed.constants.iter().map(|c| c.name.as_str()).collect();
        prop_assert!(
            const_names.contains(&top_const.as_str()),
            "top-level constant `{}` missing: {:?}",
            top_const,
            const_names
        );
        prop_assert!(
            !const_names.contains(&ghost_const.as_str()),
            "TLAPS/comment ghost constant `{}` leaked into top-level constants: {:?}",
            ghost_const,
            const_names
        );

        // Unclosed nested block comment MUST fail closed with SpecSyntax.
        let unclosed = format!(
            "---- MODULE Broken ----\n{open} still open *)\nVARIABLES x\n====\n",
            open = "(* ".repeat(nest_depth + 1)
        );
        prop_assert!(
            matches!(parse_tla_module(&unclosed), Err(FormalError::SpecSyntax(_))),
            "unclosed nested comment must fail closed"
        );

        // Missing `====` terminator MUST fail closed with SpecSyntax.
        let no_footer = format!("---- MODULE NoEnd ----\nVARIABLES {top_var}\nInit == {top_var} = 0\n");
        prop_assert!(
            matches!(parse_tla_module(&no_footer), Err(FormalError::SpecSyntax(_))),
            "missing ==== terminator must fail closed"
        );
    }

    /// M6-2: Unified `Json.tla` trace refinement invariants:
    /// - Any NDJSON frame missing >= 1 declared `VARIABLE` MUST fail closed with `TraceRefinementFailed`.
    /// - Complete frames (raw or `turmoil`/`madsim`/`shuttle`/`loom` `{ "state": {...} }` wrapped) succeed.
    /// - JSON `null` vs string `"null"` remain strictly distinct (zero collision).
    /// - Unified trace data TLA+ always uses `ndJsonDeserialize` (no <=500 literal encoder split),
    ///   and generated `BracesAutoTrace.tla` binds every declared `VARIABLE` with `DOMAIN` check.
    #[test]
    fn prop_tla_trace_forbids_missing_variables_and_distinguishes_null_literal(
        var_count in 2usize..=5usize,
        omit_idx_raw in 0usize..10usize,
        wrap_state in any::<bool>(),
        step_val in 0i64..1000i64,
    ) {
        let vars: Vec<String> = (0..var_count).map(|i| format!("var_{i}")).collect();
        let omit_idx = omit_idx_raw % var_count;

        // 1. Frame missing `vars[omit_idx]` MUST fail closed.
        let mut incomplete_map = serde_json::Map::new();
        for (idx, v) in vars.iter().enumerate() {
            if idx != omit_idx {
                let offset = i64::try_from(idx).unwrap_or(0);
                incomplete_map.insert(v.clone(), serde_json::json!(step_val + offset));
            }
        }
        let incomplete_frame = if wrap_state {
            serde_json::json!({ "step": 0, "state": incomplete_map })
        } else {
            serde_json::Value::Object(incomplete_map)
        };
        let incomplete_line = format!("{incomplete_frame}\n{incomplete_frame}\n");
        let parsed_incomplete = parse_jsonl_frames(incomplete_line.as_bytes())
            .map_err(|e| TestCaseError::fail(format!("parse_jsonl_frames failed: {e}")))?;
        let missing_res = validate_and_normalize_trace_frames(&parsed_incomplete, &vars);
        prop_assert!(
            matches!(missing_res, Err(FormalError::TraceRefinementFailed(_))),
            "omitting declared variable `{}` must fail closed, got: {:?}",
            vars[omit_idx],
            missing_res
        );

        // 2. Complete frames with `null` vs `"null"` MUST both succeed AND stay strictly distinct.
        let mut null_map = serde_json::Map::new();
        let mut str_null_map = serde_json::Map::new();
        for (idx, v) in vars.iter().enumerate() {
            if idx == 0 {
                null_map.insert(v.clone(), serde_json::Value::Null);
                str_null_map.insert(v.clone(), serde_json::Value::String("null".to_owned()));
            } else {
                null_map.insert(v.clone(), serde_json::json!(step_val));
                str_null_map.insert(v.clone(), serde_json::json!(step_val));
            }
        }
        let f_null = if wrap_state {
            serde_json::json!({ "step": 0, "state": null_map })
        } else {
            serde_json::Value::Object(null_map)
        };
        let f_str = if wrap_state {
            serde_json::json!({ "step": 1, "state": str_null_map })
        } else {
            serde_json::Value::Object(str_null_map)
        };
        let full_ndjson = format!("{f_null}\n{f_str}\n");
        let parsed_full = parse_jsonl_frames(full_ndjson.as_bytes())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let normalized = validate_and_normalize_trace_frames(&parsed_full, &vars)
            .map_err(|e| TestCaseError::fail(format!("valid full-variable frames failed: {e}")))?;
        prop_assert_eq!(normalized.len(), 2);
        prop_assert_ne!(
            normalized[0].get(&vars[0]),
            normalized[1].get(&vars[0]),
            "JSON `null` and string `\"null\"` must never collide in normalized frames: {:?}",
            normalized
        );

        // 3. Unified trace TLA+ uses `ndJsonDeserialize` and enforces `DOMAIN` & full variable binding.
        let data_tla = render_unified_trace_data_tla();
        prop_assert!(
            data_tla.contains("ndJsonDeserialize"),
            "unified trace data TLA+ must use Json.tla ndJsonDeserialize: {}",
            data_tla
        );
        let closure = SpecClosure {
            root_module: "DemoSpec".to_owned(),
            root_path: PathBuf::from("specs/DemoSpec.tla"),
            closure_files: BTreeMap::new(),
            closure_blake3: "deadbeef".to_owned(),
            variables: vars.clone(),
            constants: Vec::new(),
        };
        let cfg_meta = parse_cfg_metadata("INIT Init\nNEXT Next\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let auto_tla = render_auto_trace_tla(&closure, &cfg_meta)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            auto_tla.contains("DOMAIN __braces_frame"),
            "BracesAutoTrace.tla must check DOMAIN __braces_frame: {}",
            auto_tla
        );
        for v in &vars {
            prop_assert!(
                auto_tla.contains(v),
                "BracesAutoTrace.tla must explicitly bind variable `{}`: {}",
                v,
                auto_tla
            );
        }
    }

    /// M6-3: Apalache inductive driver invariants:
    /// - `check_apalache_type_annotations` accurately detects `@type:` presence vs absence.
    /// - When `apalache-mc` is absent on host, `run_apalache_inductive_check` honestly returns
    ///   `FormalToolStatus::Unavailable` (never fakes `Passed`).
    /// - Missing spec file always returns `Err`.
    #[test]
    fn prop_apalache_driver_honest_unavailable_and_type_annotation_check(
        has_type_ann in any::<bool>(),
        var_name in arb_tla_ident(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let type_line = if has_type_ann {
            "\\* @type: Int;\n"
        } else {
            ""
        };
        let src = format!(
            "---- MODULE ApalacheDemo ----\n\
             EXTENDS Integers\n\
             {type_line}\
             VARIABLE {var_name}\n\
             Init == {var_name} = 0\n\
             Next == {var_name}' = {var_name} + 1\n\
             IndInv == {var_name} >= 0\n\
             ====\n"
        );
        prop_assert_eq!(check_apalache_type_annotations(&src), has_type_ann);

        let spec_path = dir.path().join("ApalacheDemo.tla");
        fs::write(&spec_path, &src).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let sany_report = run_sany_check(&spec_path, &[dir.path().to_path_buf()], None, 10);
        prop_assert_eq!(sany_report.status, FormalToolStatus::Unavailable);

        let check_spec = ApalacheCheckSpec {
            spec_path: &spec_path,
            init: "Init",
            next: "Next",
            ind_inv: "IndInv",
            expected_sha256: None,
            timeout_secs: 10,
        };
        let report = run_apalache_inductive_check(&check_spec)
            .map_err(|e| TestCaseError::fail(format!("apalache driver failed: {e}")))?;
        prop_assert_eq!(report.has_type_annotations, has_type_ann);
        if !has_type_ann {
            prop_assert!(
                report.status != FormalToolStatus::Passed,
                "spec missing @type: annotations must never pass Apalache: {:?}",
                report
            );
        }
        // Without apalache-mc installed, status MUST be Unavailable (or Failed if missing @type:).
        prop_assert!(
            matches!(
                report.status,
                FormalToolStatus::Unavailable | FormalToolStatus::Failed
            ) || has_type_ann,
            "unexpected Apalache status: {:?}",
            report
        );

        // Nonexistent spec path must fail closed.
        let missing_path = dir.path().join("DoesNotExist.tla");
        let missing_spec = ApalacheCheckSpec {
            spec_path: &missing_path,
            init: "Init",
            next: "Next",
            ind_inv: "IndInv",
            expected_sha256: None,
            timeout_secs: 10,
        };
        prop_assert!(run_apalache_inductive_check(&missing_spec).is_err());
    }

    /// M6-4: `braces formal gen-harness` invariants for Rust Kani & Python CrossHair:
    /// - Scans encapsulated Rust newtypes and emits `#[kani::proof]` + `kani::any()` +
    ///   bit-precise boundary coverage (`MIN`/`MAX`) + postcondition check.
    /// - Scans frozen Python `@dataclass(frozen=True)` with `__post_init__` and emits
    ///   CrossHair / `deal` postcondition harness.
    /// - Refuses writing outside `repo_root` (`../outside`) Fail-Closed.
    #[test]
    fn prop_formal_gen_harness_rust_kani_and_python_crosshair(
        rs_type in arb_pascal_ident(),
        py_type in arb_pascal_ident(),
        inner_ty in prop_oneof![Just("i64"), Just("i32"), Just("u64")],
    ) {
        prop_assume!(rs_type != py_type);
        let outer = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let rs_src = format!(
            "pub struct {rs_type}({inner_ty});\n\
             impl {rs_type} {{\n\
                 pub fn try_new(val: {inner_ty}) -> Result<Self, &'static str> {{\n\
                     if val == 0 {{ return Err(\"non-zero\"); }}\n\
                     Ok(Self(val))\n\
                 }}\n\
                 pub fn get(&self) -> {inner_ty} {{ self.0 }}\n\
             }}\n"
        );
        fs::write(repo.join("src/domain.rs"), rs_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let py_src = format!(
            "from dataclasses import dataclass\n\n\
             @dataclass(frozen=True)\n\
             class {py_type}:\n\
                 amount: int\n\n\
                 def __post_init__(self) -> None:\n\
                     if self.amount <= 0:\n\
                         raise ValueError('positive required')\n"
        );
        fs::write(repo.join("src/models.py"), py_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. In-memory / stdout mode (`out_dir = None`).
        let report = generate_refinement_harnesses(&repo, None)
            .map_err(|e| TestCaseError::fail(format!("generate_refinement_harnesses failed: {e}")))?;
        prop_assert!(report.written_files.is_empty());

        let rs_harness = report
            .generated
            .iter()
            .find(|h| h.target_lang == "rust" && h.type_name == rs_type);
        prop_assert!(
            rs_harness.is_some(),
            "expected Rust Kani harness for `{}` in {:?}",
            rs_type,
            report.generated
        );
        if let Some(h) = rs_harness {
            prop_assert!(
                h.content.contains("#[kani::proof]"),
                "Rust harness missing #[kani::proof]:\n{}",
                h.content
            );
            prop_assert!(
                h.content.contains("kani::any"),
                "Rust harness missing kani::any():\n{}",
                h.content
            );
            prop_assert!(
                h.content.contains("MIN") && h.content.contains("MAX"),
                "Rust harness missing bit-precise MIN/MAX boundary coverage:\n{}",
                h.content
            );
        }

        let py_harness = report
            .generated
            .iter()
            .find(|h| h.target_lang == "python" && h.type_name == py_type);
        prop_assert!(
            py_harness.is_some(),
            "expected Python CrossHair harness for `{}` in {:?}",
            py_type,
            report.generated
        );
        if let Some(h) = py_harness {
            let has_post = h.content.contains("post:") || h.content.contains("deal.post") || h.content.contains("assert");
            prop_assert!(
                has_post,
                "Python CrossHair harness missing postcondition check:\n{}",
                h.content
            );
        }

        // 2. Writing to an in-repo directory writes all harness files cleanly.
        let out_in_repo = repo.join("formal/harnesses");
        let write_rep = generate_refinement_harnesses(&repo, Some(&out_in_repo))
            .map_err(|e| TestCaseError::fail(format!("in-repo harness write failed: {e}")))?;
        let unique_written: BTreeSet<&String> = write_rep.written_files.iter().collect();
        prop_assert!(unique_written.len() >= 2);

        // 3. Writing outside `repo_root` MUST fail closed with zero files written outside.
        let outside_dir = outer.path().join("escaped_out");
        let escape_res = generate_refinement_harnesses(&repo, Some(&outside_dir));
        prop_assert!(
            escape_res.is_err(),
            "out_dir outside repo_root must fail closed: {:?}",
            escape_res
        );
        prop_assert!(!outside_dir.exists());
    }
}

#[cfg(unix)]
#[test]
fn m6_gen_harness_and_trace_refinement_reject_symlinks_escaping_repo() -> TestResult {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("src/domain.rs"),
        "pub struct SafePort(u16);\nimpl SafePort {\n    pub fn try_new(v: u16) -> Result<Self, &'static str> {\n        if v == 0 { return Err(\"zero\"); }\n        Ok(Self(v))\n    }\n}\n",
    )?;

    // Symlinked out_dir inside repo pointing outside MUST fail closed.
    let sym_out = repo.join("linked_out");
    symlink(&outside, &sym_out)?;
    let res = generate_refinement_harnesses(&repo, Some(&sym_out));
    assert!(
        res.is_err(),
        "symlinked harness out_dir pointing outside repo must fail closed: {res:?}"
    );
    assert!(
        fs::read_dir(&outside)?.next().is_none(),
        "must not write any harness through symlinked out_dir"
    );

    // Symlinked trace `.jsonl` file pointing outside repo MUST fail closed before invoking TLC.
    fs::create_dir_all(repo.join("specs/traces"))?;
    let tla_path = repo.join("specs/Mini.tla");
    let cfg_path = repo.join("specs/Mini.cfg");
    fs::write(
        &tla_path,
        "---- MODULE Mini ----\nEXTENDS Integers\nVARIABLES x\nInit == x = 0\nNext == x' = x + 1\n====\n",
    )?;
    fs::write(&cfg_path, "INIT Init\nNEXT Next\n")?;
    let outside_trace = outside.join("ext_trace.jsonl");
    fs::write(&outside_trace, "{\"x\":0}\n")?;
    let sym_trace = repo.join("specs/traces/Mini_sym.jsonl");
    symlink(&outside_trace, &sym_trace)?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: false,
        cache_dir: None,
    };
    let dummy_tc = TlcToolchain {
        java_bin: PathBuf::from("java"),
        tlc_jar: repo.join("nonexistent-tla2tools.jar"),
        community_jar: None,
        toolchain_blake3: "dummy".to_owned(),
    };
    let spec = DiscoveredSpec {
        module_name: "Mini".to_owned(),
        tla_path,
        smoke_cfg: Some(cfg_path),
        deep_cfg: None,
        test_cfgs: Vec::new(),
        trace_files: vec![sym_trace.clone()],
        custom_trace_tla: None,
    };
    let search_dirs = vec![repo.join("specs")];
    let ctx = TlcExecCtx {
        repo_root: &repo,
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &dummy_tc,
        search_dirs: &search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };
    let trace_res = verify_spec_trace(&ctx, &spec, &sym_trace);
    assert!(
        trace_res.is_err(),
        "symlinked trace file must fail closed before TLC execution: {trace_res:?}"
    );

    // Symlinked `.cfg` pointing to a 256 MiB sparse file must fail closed immediately without OOM.
    let sparse_cfg = outside.join("huge_sparse.cfg");
    let f = fs::File::create(&sparse_cfg)?;
    f.set_len(256 * 1024 * 1024)?;
    drop(f);
    fs::create_dir_all(repo.join("specs/tests"))?;
    symlink(&sparse_cfg, repo.join("specs/tests/huge.cfg"))?;
    let t0 = std::time::Instant::now();
    let disc_res = discover_spec_suite(&repo, &formal_cfg);
    assert!(
        disc_res.is_err(),
        "symlinked 256 MiB sparse .cfg must fail closed: {disc_res:?}"
    );
    assert!(
        t0.elapsed().as_secs() < 5,
        "symlinked sparse .cfg rejection must be instant, took {:?}",
        t0.elapsed()
    );

    // Invalid UTF-8 bytes in JSONL trace must fail closed strictly.
    let bad_utf8: &[u8] = b"{\"x\": \"\xff\"}\n";
    assert!(
        parse_jsonl_frames(bad_utf8).is_err(),
        "invalid UTF-8 trace bytes must fail closed"
    );
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_6201))]

    /// M6-fix1 tree-sitter-tlaplus scanner invariants:
    /// - Multi-line TLAPS `<1>1. ASSUME\n CONSTANT ...\n VARIABLE ...` and nested `<1>2. QED` /
    ///   `MyQEDHelper` inside `PROOF ... QED` MUST NEVER leak into top-level `constants`/`variables`.
    /// - Multi-line unterminated strings and raw syntax garbage (`Init == ))) @@@ {{{`) MUST return `SpecSyntax`.
    #[test]
    fn prop_tla_scanner_blocks_multiline_tlaps_nested_qed_multiline_str_and_syntax_garbage(
        top_var in arb_tla_ident(),
        ghost_var in arb_tla_ident(),
        ghost_const in "[A-Z][A-Z0-9]{2,6}",
    ) {
        prop_assume!(top_var != ghost_var);

        let multiline_tlaps = format!(
            concat!(
                "---- MODULE MultiTlaps ----\n",
                "EXTENDS Integers, TLAPS\n",
                "VARIABLES {top_var}\n",
                "Init == {top_var} = 0\n",
                "Next == {top_var}' = {top_var} + 1\n",
                "THEOREM Safe == TRUE\n",
                "PROOF\n",
                "  <1>1. ASSUME\n",
                "          NEW CONSTANT {ghost_const},\n",
                "          NEW VARIABLE {ghost_var}\n",
                "        PROVE TRUE\n",
                "    <2>1. DEFINE MyQEDHelper == TRUE\n",
                "    <2>2. QED BY <2>1\n",
                "  <1>2. QED BY <1>1\n",
                "====\n"
            ),
            top_var = top_var,
            ghost_const = ghost_const,
            ghost_var = ghost_var
        );
        let parsed = parse_tla_module(&multiline_tlaps)
            .map_err(|e| TestCaseError::fail(format!("valid multiline TLAPS failed: {e}")))?;
        prop_assert_eq!(parsed.variables, vec![top_var.clone()]);
        prop_assert!(
            parsed.constants.iter().all(|c| c.name != ghost_const),
            "multiline TLAPS constant `{}` leaked: {:?}",
            ghost_const,
            parsed.constants
        );

        // Multi-line string literal (illegal in TLA+) MUST fail closed.
        let multiline_str = format!(
            "---- MODULE BadStr ----\nVARIABLES {top_var}\nA == \"unterminated line 1\nVARIABLE swallowed_v\nB == \"close\"\n====\n"
        );
        prop_assert!(
            matches!(parse_tla_module(&multiline_str), Err(FormalError::SpecSyntax(_))),
            "multiline string literal must fail closed with SpecSyntax"
        );

        // Raw syntax garbage MUST fail closed even without SANY/TLC.
        let garbage = format!(
            "---- MODULE Garbage ----\nVARIABLES {top_var}\nInit == ))) @@@ {{{{{{\n====\n"
        );
        prop_assert!(
            matches!(parse_tla_module(&garbage), Err(FormalError::SpecSyntax(_))),
            "raw syntax garbage must fail closed with SpecSyntax"
        );
    }

    /// M6-fix1 Apalache `@type:` AST comment precheck:
    /// - String literal `"not an annotation @type: Int"` and empty `\* @type:` MUST return `false`.
    /// - Real line/block comment with non-empty Snowcat type expression MUST return `true`.
    #[test]
    fn prop_apalache_rejects_string_literal_and_empty_type_annotation(
        ty_expr in prop_oneof![Just("Int;"), Just("Str;"), Just("Set(Int);"), Just("Bool;")],
    ) {
        let spoof_str = format!(
            "---- MODULE Spoof ----\nS == \"not an annotation @type: {ty_expr}\"\n====\n"
        );
        prop_assert!(
            !check_apalache_type_annotations(&spoof_str),
            "string literal containing @type: must NOT fool precheck"
        );

        let empty_ann = "---- MODULE EmptyAnn ----\n\\* @type:   \nVARIABLE x\n====\n";
        prop_assert!(
            !check_apalache_type_annotations(empty_ann),
            "empty @type: comment must return false"
        );

        let valid_line = format!(
            "---- MODULE ValidLine ----\n\\* @type: {ty_expr}\nVARIABLE x\n====\n"
        );
        prop_assert!(check_apalache_type_annotations(&valid_line));

        let valid_block = format!(
            "---- MODULE ValidBlock ----\n(* @type: {ty_expr} *)\nVARIABLE x\n====\n"
        );
        prop_assert!(check_apalache_type_annotations(&valid_block));
    }

    /// M6-fix1 `gen-harness` Tree-sitter AST precision, valid Python indentation (`py_compile`),
    /// unique cross-file path slugs, and create-new non-overwrite guarantee.
    #[test]
    fn prop_gen_harness_tree_sitter_precision_valid_python_syntax_unique_slugs_and_no_overwrite(
        type_name in arb_pascal_ident(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Two distinct Rust files with identical newtype name + raw string decoy.
        let rs_a = format!(
            "const DECOY: &str = r#\"\npub struct FakeInsideRaw(i64);\n\"#;\n\
             pub struct {type_name}(i64);\n\
             impl {type_name} {{ pub fn try_new(v: i64) -> Result<Self, &'static str> {{ if v <= 0 {{ return Err(\"bad\"); }} Ok(Self(v)) }} }}\n"
        );
        let rs_b = format!(
            "pub struct {type_name}(u64);\n\
             impl {type_name} {{ pub fn try_new(v: u64) -> Result<Self, &'static str> {{ if v == 0 {{ return Err(\"bad\"); }} Ok(Self(v)) }} }}\n"
        );
        fs::write(repo.join("src/mod_a.rs"), rs_a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join("src/mod_b.rs"), rs_b).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 2. Python multiline reordered `@dataclass(eq=True, frozen = True)` + mutable comment spoof decoy.
        let py_src = format!(
            "from dataclasses import dataclass\n\n\
             @dataclass  # frozen=True\n\
             class MutableDecoy:\n\
                 x: int\n\n\
             @dataclass(\n\
                 eq=True,\n\
                 frozen = True,\n\
             )\n\
             class {type_name}:\n\
                 amount: int\n\n\
                 def __post_init__(self) -> None:\n\
                     if self.amount <= 0:\n\
                         raise ValueError('bad')\n"
        );
        fs::write(repo.join("src/models.py"), py_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let out_dir = repo.join("harnesses");
        let rep = generate_refinement_harnesses(repo, Some(&out_dir))
            .map_err(|e| TestCaseError::fail(format!("gen-harness failed: {e}")))?;

        // Decoys MUST NOT generate harnesses.
        prop_assert!(
            rep.generated.iter().all(|h| h.type_name != "FakeInsideRaw" && h.type_name != "MutableDecoy"),
            "raw string or comment spoof decoy must never produce harness: {:?}",
            rep.generated
        );

        // Two same-named Rust newtypes in mod_a.rs and mod_b.rs MUST have distinct filenames.
        let rs_names: BTreeSet<&str> = rep
            .generated
            .iter()
            .filter(|h| h.target_lang == "rust" && h.type_name == type_name)
            .map(|h| h.suggested_filename.as_str())
            .collect();
        prop_assert_eq!(
            rs_names.len(),
            2,
            "same-named Rust newtypes across files must produce distinct slugged filenames: {:?}",
            rs_names
        );

        // Rust Kani harness must NOT emit tautological `assert_eq!(validated, validated)`.
        for h in rep.generated.iter().filter(|h| h.target_lang == "rust") {
            prop_assert!(
                !h.content.contains("assert_eq!(validated, validated)"),
                "Kani harness must not emit tautological self-equality assert:\n{}",
                h.content
            );
        }

        // Python CrossHair harness MUST be generated for multiline frozen dataclass AND pass `python3 -m py_compile`.
        let py_harnesses: Vec<_> = rep
            .generated
            .iter()
            .filter(|h| h.target_lang == "python" && h.type_name == type_name)
            .collect();
        prop_assert_eq!(
            py_harnesses.len(),
            1,
            "multiline @dataclass(eq=True, frozen = True) must generate Python CrossHair harness"
        );
        let py_file = out_dir.join(&py_harnesses[0].suggested_filename);
        let py_compile = std::process::Command::new("python3")
            .args(["-m", "py_compile"])
            .arg(&py_file)
            .output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            py_compile.status.success(),
            "generated Python CrossHair harness failed py_compile: {}\ncontent:\n{}",
            String::from_utf8_lossy(&py_compile.stderr),
            py_harnesses[0].content
        );

        // Re-running write to same `out_dir` MUST fail closed (never silently overwrite existing files).
        let overwrite_res = generate_refinement_harnesses(repo, Some(&out_dir));
        prop_assert!(
            overwrite_res.is_err(),
            "re-running gen-harness on existing files must fail closed without overwriting: {:?}",
            overwrite_res
        );
    }
}
