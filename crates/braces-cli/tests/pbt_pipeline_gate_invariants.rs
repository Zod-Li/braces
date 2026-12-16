use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use braces_ir::ScanReport;
use proptest::collection::vec as prop_vec;
use proptest::prelude::{
    Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
};
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::{Value, json};
use tempfile::TempDir;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), TestCaseError> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
    fs::write(&full, content).map_err(|e| TestCaseError::fail(e.to_string()))
}

fn run_braces(args: &[&str]) -> Result<Output, TestCaseError> {
    Command::new(BRACES_BIN)
        .args(args)
        .output()
        .map_err(|e| TestCaseError::fail(format!("failed to invoke braces: {e}")))
}

fn parse_scan_report(out: &Output) -> Result<ScanReport, TestCaseError> {
    if !out.status.success() {
        return Err(TestCaseError::fail(format!(
            "braces scan failed (status={:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| {
        TestCaseError::fail(format!(
            "failed to parse ScanReport JSON: {e}; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        ))
    })
}

fn capitalize_ascii(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

// ============================================================================
// PBT-14: Sliced Stage-2 Cache Locality vs 2-Hop Transitive Type Soundness
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutTarget {
    Core,
    EngA,
    EngB,
    App,
}

#[derive(Debug, Clone)]
struct DagCacheCase {
    mut_target: MutTarget,
    suffix: String,
    extra_files: [bool; 4],
}

fn arb_dag_cache_case() -> impl Strategy<Value = DagCacheCase> {
    let target_strat = prop_oneof![
        proptest::strategy::Just(MutTarget::Core),
        proptest::strategy::Just(MutTarget::EngA),
        proptest::strategy::Just(MutTarget::EngB),
        proptest::strategy::Just(MutTarget::App),
    ];
    (
        target_strat,
        "[a-z]{2,4}",
        any::<[bool; 4]>(),
    )
        .prop_map(|(mut_target, suffix, extra_files)| DagCacheCase {
            mut_target,
            suffix,
            extra_files,
        })
}

impl DagCacheCase {
    fn core_pkg(&self) -> String {
        format!("prop-core-{}", self.suffix)
    }

    fn alpha_pkg(&self) -> String {
        format!("prop-enga-{}", self.suffix)
    }

    fn beta_pkg(&self) -> String {
        format!("prop-engb-{}", self.suffix)
    }

    fn app_pkg(&self) -> String {
        format!("prop-app-{}", self.suffix)
    }

    fn non_dependent_file_count(&self) -> u64 {
        let core_cnt = 1 + u64::from(self.extra_files[0]);
        let alpha_cnt = 1 + u64::from(self.extra_files[1]);
        let beta_cnt = 1 + u64::from(self.extra_files[2]);
        match self.mut_target {
            MutTarget::Core => 0,
            MutTarget::EngA => core_cnt + beta_cnt,
            MutTarget::EngB => core_cnt + alpha_cnt,
            MutTarget::App => core_cnt + alpha_cnt + beta_cnt,
        }
    }
}

fn write_pbt14_manifests(root: &Path, case: &DagCacheCase) -> Result<(), TestCaseError> {
    let core_pkg = case.core_pkg();
    let alpha_pkg = case.alpha_pkg();
    let beta_pkg = case.beta_pkg();
    let app_pkg = case.app_pkg();

    let braces_toml = format!(
        "schema_version = \"2.0\"\n\
         [project]\nname = \"pbt14\"\n\
         [rules]\nuse_builtin_packs = true\n\
         [daemon]\nenabled = true\n\
         [architecture.dag]\nenabled = true\n\
         [[architecture.dag.layers]]\nname = \"core\"\nrank = 0\npackages = [\"{core_pkg}\"]\n\
         [[architecture.dag.layers]]\nname = \"eng\"\nrank = 1\npackages = [\"{alpha_pkg}\", \"{beta_pkg}\"]\n\
         [[architecture.dag.layers]]\nname = \"app\"\nrank = 2\npackages = [\"{app_pkg}\"]\n"
    );
    write_rel(root, "braces.toml", &braces_toml)?;
    write_rel(
        root,
        &format!("crates/{core_pkg}/Cargo.toml"),
        &format!("[package]\nname = \"{core_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )?;
    write_rel(
        root,
        &format!("crates/{alpha_pkg}/Cargo.toml"),
        &format!(
            "[package]\nname = \"{alpha_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{core_pkg} = {{ path = \"../{core_pkg}\" }}\n"
        ),
    )?;
    write_rel(
        root,
        &format!("crates/{beta_pkg}/Cargo.toml"),
        &format!(
            "[package]\nname = \"{beta_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{core_pkg} = {{ path = \"../{core_pkg}\" }}\n"
        ),
    )?;
    write_rel(
        root,
        &format!("crates/{app_pkg}/Cargo.toml"),
        &format!(
            "[package]\nname = \"{app_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{alpha_pkg} = {{ path = \"../{alpha_pkg}\" }}\n{beta_pkg} = {{ path = \"../{beta_pkg}\" }}\n"
        ),
    )
}

fn sig_type_and_lit(mutated: Option<MutTarget>, target: MutTarget, int_lit: &str, flt_lit: &str) -> (&'static str, String) {
    if mutated == Some(target) {
        ("f64", flt_lit.to_string())
    } else {
        ("i64", int_lit.to_string())
    }
}

fn write_pbt14_workspace(
    root: &Path,
    case: &DagCacheCase,
    mutated: Option<MutTarget>,
) -> Result<(), TestCaseError> {
    write_pbt14_manifests(root, case)?;
    let core_pkg = case.core_pkg();
    let alpha_pkg = case.alpha_pkg();
    let beta_pkg = case.beta_pkg();
    let app_pkg = case.app_pkg();
    let core_us = core_pkg.replace('-', "_");
    let alpha_us = alpha_pkg.replace('-', "_");
    let beta_us = beta_pkg.replace('-', "_");

    let (core_ty, core_lit) = sig_type_and_lit(mutated, MutTarget::Core, "1", "1.0");
    let (alpha_ty, alpha_lit) = sig_type_and_lit(mutated, MutTarget::EngA, "2", "2.0");
    let (beta_ty, beta_lit) = sig_type_and_lit(mutated, MutTarget::EngB, "3", "3.0");
    let (app_ty, app_lit) = sig_type_and_lit(mutated, MutTarget::App, "4", "4.0");

    write_rel(
        root,
        &format!("crates/{core_pkg}/src/lib.rs"),
        &format!(
            "pub type PropCoreNum = {core_ty};\n\
             pub fn prop_core_val() -> PropCoreNum {{\n    let base = {core_lit};\n    base\n}}\n"
        ),
    )?;
    write_rel(
        root,
        &format!("crates/{alpha_pkg}/src/lib.rs"),
        &format!(
            "use {core_us}::{{PropCoreNum, prop_core_val}};\n\
             pub fn prop_enga_fwd() -> PropCoreNum {{\n    let v = prop_core_val();\n    v\n}}\n\
             pub fn prop_enga_own() -> {alpha_ty} {{\n    let v = {alpha_lit};\n    v\n}}\n\
             pub fn prop_enga_cmp() -> bool {{\n    let a = prop_core_val();\n    let b = prop_core_val();\n    a == b\n}}\n"
        ),
    )?;
    write_rel(
        root,
        &format!("crates/{beta_pkg}/src/lib.rs"),
        &format!(
            "use {core_us}::prop_core_val;\n\
             pub fn prop_engb_own() -> {beta_ty} {{\n    let v = {beta_lit};\n    v\n}}\n\
             pub fn prop_engb_cmp() -> bool {{\n    let a = prop_core_val();\n    let b = prop_core_val();\n    a == b\n}}\n"
        ),
    )?;
    write_rel(
        root,
        &format!("crates/{app_pkg}/src/lib.rs"),
        &format!(
            "use {alpha_us}::{{prop_enga_fwd, prop_enga_own}};\n\
             use {beta_us}::prop_engb_own;\n\
             pub fn prop_app_own() -> {app_ty} {{\n    let v = {app_lit};\n    v\n}}\n\
             pub fn prop_app_cmp() -> bool {{\n\
                 let c1 = prop_enga_fwd();\n    let c2 = prop_enga_fwd();\n\
                 let a1 = prop_enga_own();\n    let a2 = prop_enga_own();\n\
                 let b1 = prop_engb_own();\n    let b2 = prop_engb_own();\n\
                 let d1 = prop_app_own();\n    let d2 = prop_app_own();\n\
                 (c1 == c2) && (a1 == a2) && (b1 == b2) && (d1 == d2)\n\
             }}\n"
        ),
    )?;

    let extras = [
        (case.extra_files[0], core_pkg.as_str(), "core"),
        (case.extra_files[1], alpha_pkg.as_str(), "enga"),
        (case.extra_files[2], beta_pkg.as_str(), "engb"),
        (case.extra_files[3], app_pkg.as_str(), "app"),
    ];
    for (enabled, pkg, tag) in extras {
        if enabled {
            write_rel(
                root,
                &format!("crates/{pkg}/src/extra.rs"),
                &format!(
                    "pub fn prop_extra_{tag}(x: i64) -> i64 {{\n    let shifted = x + 3;\n    shifted * 2\n}}\n"
                ),
            )?;
        }
    }
    Ok(())
}

// ============================================================================
// PBT-15: Toolchain Merkle Cache Accuracy & Never-Cache-Failure State Machine
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum TcOp {
    RunPass,
    RunFail,
    EditSource { pass: bool },
    EditManifest { pass: bool },
}

fn arb_tc_ops() -> impl Strategy<Value = Vec<TcOp>> {
    let op = prop_oneof![
        proptest::strategy::Just(TcOp::RunPass),
        proptest::strategy::Just(TcOp::RunFail),
        any::<bool>().prop_map(|pass| TcOp::EditSource { pass }),
        any::<bool>().prop_map(|pass| TcOp::EditManifest { pass }),
    ];
    prop_vec(op, 4..=8)
}

fn read_counter(path: &Path) -> Result<u64, TestCaseError> {
    let raw = fs::read_to_string(path).map_err(|e| TestCaseError::fail(e.to_string()))?;
    raw.trim()
        .parse::<u64>()
        .map_err(|e| TestCaseError::fail(format!("invalid counter `{raw}`: {e}")))
}

fn setup_pbt15_workspace(
    repo_root: &Path,
    state_root: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf), TestCaseError> {
    let counter_path = state_root.join("counter.txt");
    let mode_path = state_root.join("mode.txt");
    let script_path = state_root.join("tc_counter.sh");

    fs::write(&counter_path, "0\n").map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(&mode_path, "pass\n").map_err(|e| TestCaseError::fail(e.to_string()))?;

    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         c=$(cat \"{}\")\n\
         c=$((c + 1))\n\
         printf '%s\\n' \"$c\" > \"{}\"\n\
         mode=$(cat \"{}\")\n\
         if [ \"$mode\" = \"pass\" ]; then\n\
             exit 0\n\
         fi\n\
         echo \"src/lib.rs:1:1: error[E0308]: synthetic pbt15 typecheck failure\" >&2\n\
         exit 1\n",
        counter_path.display(),
        counter_path.display(),
        mode_path.display(),
    );
    fs::write(&script_path, script).map_err(|e| TestCaseError::fail(e.to_string()))?;

    let braces_toml = format!(
        "schema_version = \"2.0\"\n\
         [project]\nname = \"pbt15\"\n\
         [rules]\nuse_builtin_packs = false\n\
         [daemon]\nenabled = true\n\
         [architecture.dag]\nenabled = false\n\
         [toolchain]\n\
         typecheck_commands = [[\"/bin/sh\", \"{}\"]]\n\
         format_check_commands = [[\"/bin/sh\", \"-c\", \"exit 0\"]]\n",
        script_path.display()
    );
    write_rel(repo_root, "braces.toml", &braces_toml)?;
    write_rel(
        repo_root,
        "Cargo.toml",
        "[package]\nname = \"prop-tc-pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_rel(
        repo_root,
        "src/lib.rs",
        "pub fn prop_tc_rev() -> i64 {\n    let base = 10;\n    base + 0\n}\n",
    )?;
    Ok((counter_path, mode_path))
}

// ============================================================================
// PBT-16: PostTool DeadSymbol Exemption + Bidirectional Anchor Contract Block
// ============================================================================

#[derive(Debug, Clone)]
struct HookContractCase {
    endpoint_count: usize,
    drift_idx: usize,
    suffix: String,
}

fn arb_hook_contract_case() -> impl Strategy<Value = HookContractCase> {
    (2usize..=3usize, "[a-z]{2,4}").prop_flat_map(|(endpoint_count, suffix)| {
        (0usize..endpoint_count).prop_map(move |drift_idx| HookContractCase {
            endpoint_count,
            drift_idx,
            suffix: suffix.clone(),
        })
    })
}

struct HookWorkspacePaths {
    contract_name: String,
    unwired_rel: String,
    orphan_fn: String,
    source_paths: Vec<String>,
}

fn write_pbt16_config(
    root: &Path,
    case: &HookContractCase,
    contract_name: &str,
    sym_name: &str,
) -> Result<Vec<String>, TestCaseError> {
    let rust_path = "crates/prop-contracts/src/contracts.rs".to_string();
    let ts_path = "packages/prop-web/src/contracts.ts".to_string();
    let py_path = "services/prop_py/contracts.py".to_string();

    let mut source_paths = vec![rust_path.clone(), ts_path.clone()];
    let mut binding_sources = format!(
        "[[contracts.bindings.sources]]\nlang = \"rust\"\npath = \"{rust_path}\"\nsymbol = \"{sym_name}\"\n\
         [[contracts.bindings.sources]]\nlang = \"typescript\"\npath = \"{ts_path}\"\nsymbol = \"{sym_name}\"\n"
    );
    if case.endpoint_count == 3 {
        source_paths.push(py_path.clone());
        let _ = writeln!(
            binding_sources,
            "[[contracts.bindings.sources]]\nlang = \"python\"\npath = \"{py_path}\"\nsymbol = \"{sym_name}\""
        );
    }

    let braces_toml = format!(
        "schema_version = \"2.0\"\n\
         [project]\nname = \"pbt16\"\n\
         [rules]\nuse_builtin_packs = false\n\
         [daemon]\nenabled = true\n\
         [architecture.dag]\nenabled = true\nenforce_entrypoint_reachability = true\nentrypoints = [\"**/main.rs\"]\n\
         [[architecture.dag.layers]]\nname = \"contracts\"\nrank = 0\npackages = [\"prop-contracts\", \"prop-web\", \"prop-py\"]\n\
         [[architecture.dag.layers]]\nname = \"app\"\nrank = 1\npackages = [\"prop-app\"]\n\
         [[contracts.bindings]]\nname = \"{contract_name}\"\ninvariants = [\"complete_fields\"]\n\
         {binding_sources}"
    );
    write_rel(root, "braces.toml", &braces_toml)?;
    Ok(source_paths)
}

fn write_pbt16_contract_files(
    root: &Path,
    case: &HookContractCase,
    sym_name: &str,
    extra_field: &str,
    source_paths: &[String],
) -> Result<(), TestCaseError> {
    write_rel(
        root,
        "crates/prop-contracts/Cargo.toml",
        "[package]\nname = \"prop-contracts\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_rel(root, "crates/prop-contracts/src/lib.rs", "pub mod contracts;\n")?;
    let rust_extra = if case.drift_idx == 0 {
        String::new()
    } else {
        format!("    pub {extra_field}: String,\n")
    };
    write_rel(
        root,
        &source_paths[0],
        &format!(
            "pub struct {sym_name} {{\n    pub prop_ref_id: String,\n    pub prop_title: String,\n{rust_extra}}}\n"
        ),
    )?;

    write_rel(
        root,
        "packages/prop-web/package.json",
        "{\"name\": \"prop-web\", \"version\": \"0.1.0\"}\n",
    )?;
    let ts_extra = if case.drift_idx == 1 {
        String::new()
    } else {
        format!("    {extra_field}: string;\n")
    };
    write_rel(
        root,
        &source_paths[1],
        &format!(
            "export interface {sym_name} {{\n    prop_ref_id: string;\n    prop_title: string;\n{ts_extra}}}\n"
        ),
    )?;

    if case.endpoint_count == 3 {
        write_rel(
            root,
            "services/prop_py/pyproject.toml",
            "[project]\nname = \"prop-py\"\nversion = \"0.1.0\"\n",
        )?;
        let py_extra = if case.drift_idx == 2 {
            String::new()
        } else {
            format!("    {extra_field}: str\n")
        };
        write_rel(
            root,
            &source_paths[2],
            &format!(
                "from dataclasses import dataclass\n\n@dataclass\nclass {sym_name}:\n    prop_ref_id: str\n    prop_title: str\n{py_extra}"
            ),
        )?;
    }
    Ok(())
}

fn setup_pbt16_workspace(
    root: &Path,
    case: &HookContractCase,
) -> Result<HookWorkspacePaths, TestCaseError> {
    let s = &case.suffix;
    let cap = capitalize_ascii(s);
    let contract_name = format!("prop-order-{s}");
    let sym_name = format!("PropOrder{cap}");
    let extra_field = format!("prop_extra_{s}");
    let unwired_rel = format!("crates/prop-app/src/prop_unwired_{s}.rs");
    let orphan_fn = format!("prop_orphan_{s}");

    let source_paths = write_pbt16_config(root, case, &contract_name, &sym_name)?;
    write_pbt16_contract_files(root, case, &sym_name, &extra_field, &source_paths)?;

    write_rel(
        root,
        "crates/prop-app/Cargo.toml",
        "[package]\nname = \"prop-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nprop-contracts = { path = \"../prop-contracts\" }\n",
    )?;
    write_rel(
        root,
        "crates/prop-app/src/main.rs",
        &format!(
            "use prop_contracts::contracts::{sym_name};\nfn main() {{\n    let _ = std::any::type_name::<{sym_name}>();\n}}\n"
        ),
    )?;
    write_rel(
        root,
        &unwired_rel,
        &format!(
            "pub fn {orphan_fn}(x: i64) -> i64 {{\n    let next = x + 5;\n    next * 3\n}}\n"
        ),
    )?;

    Ok(HookWorkspacePaths {
        contract_name,
        unwired_rel,
        orphan_fn,
        source_paths,
    })
}

fn invoke_post_tool(repo_root: &Path, edited_rel: &str) -> Result<(Option<i32>, Value), TestCaseError> {
    let payload = json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": edited_rel
        }
    })
    .to_string();
    let root_str = repo_root.to_string_lossy();
    let out = run_braces(&[
        "hook",
        "post-tool",
        "--agent",
        "canonical",
        "--path",
        root_str.as_ref(),
        "--payload",
        &payload,
    ])?;
    let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        TestCaseError::fail(format!(
            "invalid hook JSON output: {e}; stdout={}; stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    })?;
    Ok((out.status.code(), val))
}

proptest! {
    #![proptest_config(det_cfg(16, 0x1014_2026_0014))]

    #[test]
    fn pbt14_sliced_cache_locality_and_two_hop_soundness(case in arb_dag_cache_case()) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        let root_str = root.to_string_lossy().to_string();

        // 1. Initial warm scan with all i64 signatures -> 0 float-equality findings.
        write_pbt14_workspace(root, &case, None)?;
        let warm_out = run_braces(&["scan", "--path", &root_str, "--format", "json"])?;
        let warm = parse_scan_report(&warm_out)?;
        let warm_float_cnt = warm
            .findings
            .iter()
            .filter(|f| f.rule_id == "rs-no-float-equality")
            .count();
        prop_assert_eq!(warm_float_cnt, 0, "baseline i64 workspace should have 0 float-eq findings");

        // 2. Mutate selected package signature i64 -> f64, then compare cached vs cold scan.
        write_pbt14_workspace(root, &case, Some(case.mut_target))?;
        let cached_out = run_braces(&["scan", "--path", &root_str, "--format", "json"])?;
        let cached = parse_scan_report(&cached_out)?;
        let cold_out = run_braces(&["scan", "--path", &root_str, "--no-cache", "--format", "json"])?;
        let cold = parse_scan_report(&cold_out)?;

        // Soundness: cached findings must match cold findings exactly (Zero Stale-Pass).
        prop_assert_eq!(
            &cached.findings,
            &cold.findings,
            "cached vs cold findings diverged for {:?}: cached={:#?}, cold={:#?}",
            case,
            cached.findings,
            cold.findings
        );

        let app_lib_rel = format!("crates/{}/src/lib.rs", case.app_pkg());
        let app_has_float_eq = cached
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-float-equality" && f.file_path == app_lib_rel);
        prop_assert!(
            app_has_float_eq,
            "expected rs-no-float-equality in `{}` after mutating {:?}; findings={:#?}",
            app_lib_rel,
            case.mut_target,
            cached.findings
        );

        if case.mut_target == MutTarget::Core {
            let alpha_lib = format!("crates/{}/src/lib.rs", case.alpha_pkg());
            let beta_lib = format!("crates/{}/src/lib.rs", case.beta_pkg());
            prop_assert!(
                cached
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "rs-no-float-equality" && f.file_path == alpha_lib),
                "expected 1-hop rs-no-float-equality in `{}`",
                alpha_lib
            );
            prop_assert!(
                cached
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "rs-no-float-equality" && f.file_path == beta_lib),
                "expected 1-hop rs-no-float-equality in `{}`",
                beta_lib
            );
        }

        // Locality: all files in packages that cannot reach mut_target must hit Stage-2 cache.
        let min_expected_hits = case.non_dependent_file_count();
        prop_assert!(
            cached.cache_hits >= min_expected_hits,
            "cache avalanche on {:?}: expected cache_hits >= {}, got {} (misses={})",
            case,
            min_expected_hits,
            cached.cache_hits,
            cached.cache_misses
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(16, 0x1015_2026_0015))]

    #[test]
    fn pbt15_toolchain_merkle_cache_and_never_cache_failure(ops in arb_tc_ops()) {
        let repo_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let state_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo_root = repo_tmp.path();
        let root_str = repo_root.to_string_lossy().to_string();
        let (counter_path, mode_path) = setup_pbt15_workspace(repo_root, state_tmp.path())?;

        let mut src_rev: u32 = 0;
        let mut manifest_rev: u32 = 0;
        let mut last_passed: Option<(u32, u32)> = None;

        for (step, op) in ops.iter().enumerate() {
            let want_pass = match *op {
                TcOp::RunPass => true,
                TcOp::RunFail => false,
                TcOp::EditSource { pass } => {
                    src_rev += 1;
                    write_rel(
                        repo_root,
                        "src/lib.rs",
                        &format!(
                            "pub fn prop_tc_rev() -> i64 {{\n    let base = 10;\n    base + {src_rev}\n}}\n"
                        ),
                    )?;
                    pass
                }
                TcOp::EditManifest { pass } => {
                    manifest_rev += 1;
                    write_rel(
                        repo_root,
                        "Cargo.toml",
                        &format!(
                            "[package]\nname = \"prop-tc-pkg\"\nversion = \"0.1.{manifest_rev}\"\nedition = \"2024\"\n"
                        ),
                    )?;
                    pass
                }
            };
            fs::write(&mode_path, if want_pass { "pass\n" } else { "fail\n" })
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let before = read_counter(&counter_path)?;
            let out = run_braces(&[
                "gate",
                "--toolchain",
                "--path",
                &root_str,
                "--format",
                "json",
            ])?;
            let after = read_counter(&counter_path)?;
            let delta = after.saturating_sub(before);

            let expected_hit = last_passed == Some((src_rev, manifest_rev));
            let expected_delta = u64::from(!expected_hit);
            prop_assert_eq!(
                delta,
                expected_delta,
                "step {} ({:?}) counter delta mismatch (src_rev={}, manifest_rev={}, last_passed={:?})",
                step,
                op,
                src_rev,
                manifest_rev,
                last_passed
            );

            if expected_hit {
                prop_assert!(
                    out.status.success(),
                    "step {} cached pass should exit 0, got {:?}",
                    step,
                    out.status.code()
                );
            } else if want_pass {
                prop_assert!(
                    out.status.success(),
                    "step {} passing toolchain should exit 0, stderr={}",
                    step,
                    String::from_utf8_lossy(&out.stderr)
                );
                last_passed = Some((src_rev, manifest_rev));
            } else {
                prop_assert!(
                    !out.status.success(),
                    "step {} failing toolchain should exit non-zero",
                    step
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(16, 0x1016_2026_0016))]

    #[test]
    fn pbt16_post_tool_dead_symbol_exemption_and_bidirectional_contract_block(
        case in arb_hook_contract_case()
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        let ws = setup_pbt16_workspace(root, &case)?;

        // 1. Editing a newly created unwired module must return Allow (zero DeadSymbol deadlock).
        let (unwired_code, unwired_dec) = invoke_post_tool(root, &ws.unwired_rel)?;
        prop_assert_eq!(
            unwired_code,
            Some(0),
            "post-tool on unwired file should exit 0, got {:?}",
            unwired_dec
        );
        prop_assert_eq!(
            unwired_dec.get("outcome").and_then(Value::as_str),
            Some("allow"),
            "post-tool on unwired file must Allow (exempt DeadSymbol), got {:?}",
            unwired_dec
        );

        // 2. Editing either Anchor (sources[0]) or drifted Peer (sources[drift_idx]) must Block with ContractDrift.
        let mut check_indices = vec![0usize];
        if case.drift_idx != 0 {
            check_indices.push(case.drift_idx);
        }
        for idx in check_indices {
            let src_path = &ws.source_paths[idx];
            let (code, dec) = invoke_post_tool(root, src_path)?;
            prop_assert_eq!(
                code,
                Some(2),
                "post-tool on contract source[{}] `{}` (drift_idx={}) must exit 2 (Block), got {:?}",
                idx,
                src_path,
                case.drift_idx,
                dec
            );
            prop_assert_eq!(
                dec.get("outcome").and_then(Value::as_str),
                Some("block"),
                "post-tool on contract source[{}] `{}` must return block, got {:?}",
                idx,
                src_path,
                dec
            );
            let reason = dec.get("reason").and_then(Value::as_str).unwrap_or("");
            prop_assert!(
                reason.contains("contract-") && reason.contains(&ws.contract_name),
                "block reason for `{}` must carry contract drift violation for `{}`, got: {}",
                src_path,
                ws.contract_name,
                reason
            );
        }

        // 3. Full `braces gate` must catch BOTH DeadSymbol and ContractDrift simultaneously.
        let root_str = root.to_string_lossy().to_string();
        let gate_out = run_braces(&["gate", "--path", &root_str, "--format", "json"])?;
        prop_assert!(
            !gate_out.status.success(),
            "braces gate must fail when DeadSymbol + ContractDrift are present"
        );
        let gate_val: Value = serde_json::from_slice(&gate_out.stdout).map_err(|e| {
            TestCaseError::fail(format!(
                "invalid gate JSON: {e}; stdout={}",
                String::from_utf8_lossy(&gate_out.stdout)
            ))
        })?;
        prop_assert_eq!(gate_val.get("passed").and_then(Value::as_bool), Some(false));
        let failures: Vec<&str> = gate_val
            .get("failures")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let has_dead_symbol = failures
            .iter()
            .any(|line| line.contains("dead-unwired-public-symbol") && line.contains(&ws.orphan_fn));
        let has_contract_drift = failures
            .iter()
            .any(|line| line.contains("contract-") && line.contains(&ws.contract_name));
        prop_assert!(
            has_dead_symbol,
            "braces gate must report DeadSymbol `{}`; failures={:#?}",
            ws.orphan_fn,
            failures
        );
        prop_assert!(
            has_contract_drift,
            "braces gate must report ContractDrift `{}`; failures={:#?}",
            ws.contract_name,
            failures
        );
    }
}
