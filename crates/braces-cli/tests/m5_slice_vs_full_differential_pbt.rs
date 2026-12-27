use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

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

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn write_pkg_files(
    repo: &Path,
    pkg_names: &[String],
    edges: &[Vec<bool>],
) -> Result<(), std::io::Error> {
    let n = pkg_names.len();
    for i in 0..n {
        let pkg = &pkg_names[i];
        let deps: Vec<&String> = (0..n)
            .filter(|&j| j != i && edges[i][j])
            .map(|j| &pkg_names[j])
            .collect();

        let pkg_json = if deps.is_empty() {
            format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#)
        } else {
            let dep_entries = deps
                .iter()
                .map(|d| format!(r#""{d}":"workspace:*""#))
                .collect::<Vec<_>>()
                .join(",");
            format!(r#"{{"name":"{pkg}","version":"1.0.0","dependencies":{{{dep_entries}}}}}"#)
        };
        write_file(repo, &format!("packages/{pkg}/package.json"), &pkg_json)?;

        let mut src = String::new();
        for (k, d) in deps.iter().enumerate() {
            let _ = writeln!(src, "import {{ val as v{k} }} from \"../../{d}/src/index\";");
        }
        let sum_expr = if deps.is_empty() {
            "1".to_owned()
        } else {
            (0..deps.len())
                .map(|k| format!("v{k}"))
                .collect::<Vec<_>>()
                .join(" + ")
        };
        let _ = writeln!(src, "export const val: number = {sum_expr};");
        write_file(repo, &format!("packages/{pkg}/src/index.ts"), &src)?;
    }
    Ok(())
}

fn parse_findings_json(stdout: &[u8]) -> Result<Vec<serde_json::Value>, String> {
    let raw = String::from_utf8_lossy(stdout);
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid json output: {e}\nraw={raw}"))?;
    if let Some(arr) = val.as_array() {
        return Ok(arr.clone());
    }
    if let Some(arr) = val.get("violations").and_then(serde_json::Value::as_array) {
        return Ok(arr.clone());
    }
    if let Some(arr) = val.get("findings").and_then(serde_json::Value::as_array) {
        return Ok(arr.clone());
    }
    Err(format!("unexpected JSON shape (expected array or object with violations/findings): {raw}"))
}

fn collect_rule_ids_for_file(findings: &[serde_json::Value], rel_path: &str) -> BTreeSet<String> {
    findings
        .iter()
        .filter(|f| {
            f.get("file_path")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|p| p == rel_path)
        })
        .filter_map(|f| {
            f.get("rule_id")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect()
}

fn has_cycle_finding(findings: &[serde_json::Value]) -> bool {
    findings.iter().any(|f| {
        f.get("rule_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|r| r == "dag-cycle-detected")
    })
}

proptest! {
    #![proptest_config(det_cfg(12, 0x0000_2026_5201))]

    /// Differential PBT (`SliceLocal === FullPipeline`):
    /// Across random multi-package workspace graphs (layered + same-layer) and random
    /// single-package graph evolution steps, `braces check --slice --path <edited_file>`
    /// must match the full pipeline (`braces check` + `braces dag`) on:
    /// 1. Cross-package cycle detection (`dag-cycle-detected`),
    /// 2. Layer-violation rule findings attributed to the edited file, and
    /// 3. Clean-workspace pass parity (when full pipeline is clean, slice passes cleanly).
    #[test]
    fn prop_slice_local_equals_full_pipeline_on_random_workspace_graphs(
        pkg_count in 3usize..=4usize,
        layered_mode in any::<bool>(),
        initial_edge_bits in any::<u32>(),
        evolve_edge_bits in any::<u32>(),
        target_idx_raw in 0usize..8usize,
    ) {
        let target_idx = target_idx_raw % pkg_count;
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        write_file(repo, "pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let pkg_names: Vec<String> = (0..pkg_count).map(|i| format!("pkg{i}")).collect();
        let layers_toml = if layered_mode {
            // pkg0 in L0 (rank 0), pkg1 in L1 (rank 1), pkg2.. in L2 (rank 2).
            let l2_pkgs = pkg_names[2..]
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                concat!(
                    "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"pkg0\"]\n",
                    "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"pkg1\"]\n",
                    "[[architecture.dag.layers]]\nname = \"L2\"\nrank = 2\npackages = [{l2}]\n",
                ),
                l2 = l2_pkgs
            )
        } else {
            let all_pkgs = pkg_names
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "[[architecture.dag.layers]]\nname = \"L_all\"\nrank = 1\npackages = [{all_pkgs}]\n"
            )
        };

        let manifest = format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"diff-pbt\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = true\n",
                "{layers}"
            ),
            layers = layers_toml
        );
        write_file(repo, "braces.toml", &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Build initial random directed graph.
        let mut edges = vec![vec![false; pkg_count]; pkg_count];
        let mut bit = 0u32;
        for (i, row) in edges.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                if i != j {
                    *cell = ((initial_edge_bits >> (bit % 32)) & 1) == 1;
                    bit += 1;
                }
            }
        }
        write_pkg_files(repo, &pkg_names, &edges)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Evolve graph by mutating outgoing imports of `target_idx`.
        for (j, slot) in edges[target_idx].iter_mut().enumerate() {
            if j != target_idx {
                let shift = u32::try_from(j).unwrap_or(0);
                *slot = ((evolve_edge_bits >> shift) & 1) == 1;
            }
        }
        write_pkg_files(repo, &pkg_names, &edges)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let target_rel = format!("packages/{}/src/index.ts", pkg_names[target_idx]);

        // 1. Full pipeline: `braces check --format json --no-cache` and `braces dag --format json`.
        let full_check_out = run_braces(repo, &["check", "--format", "json", "--no-cache"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let full_check_findings = parse_findings_json(&full_check_out.stdout)
            .map_err(TestCaseError::fail)?;

        let full_dag_out = run_braces(repo, &["dag", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let full_dag_findings = parse_findings_json(&full_dag_out.stdout)
            .map_err(TestCaseError::fail)?;

        // 2. Single-file slice: `braces check --slice --path <target_rel> --format json --no-cache`.
        let slice_out = run_braces(
            repo,
            &[
                "check",
                "--slice",
                "--path",
                &target_rel,
                "--format",
                "json",
                "--no-cache",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let slice_findings = parse_findings_json(&slice_out.stdout)
            .map_err(TestCaseError::fail)?;

        // Differential invariant A: Cycle detection parity across the workspace graph.
        let full_has_cycle =
            has_cycle_finding(&full_dag_findings) || has_cycle_finding(&full_check_findings);
        let slice_has_cycle = has_cycle_finding(&slice_findings);
        prop_assert_eq!(
            slice_has_cycle,
            full_has_cycle,
            "SliceLocal vs FullPipeline cycle parity mismatch on {}: full_dag={:?}, slice={:?}",
            target_rel,
            full_dag_findings,
            slice_findings
        );

        // Differential invariant B: Edited-file DAG/rule finding parity (`rule_id` set on target_rel).
        let mut full_rules_on_target = collect_rule_ids_for_file(&full_check_findings, &target_rel);
        full_rules_on_target.extend(collect_rule_ids_for_file(&full_dag_findings, &target_rel));
        let slice_rules_on_target = collect_rule_ids_for_file(&slice_findings, &target_rel);

        let full_layer_violation = full_rules_on_target.contains("dag-layer-violation");
        let slice_layer_violation = slice_rules_on_target.contains("dag-layer-violation");
        prop_assert_eq!(
            slice_layer_violation,
            full_layer_violation,
            "SliceLocal vs FullPipeline layer-violation parity mismatch on {}: full={:?}, slice={:?}",
            target_rel,
            full_rules_on_target,
            slice_rules_on_target
        );

        // Differential invariant C: When full pipeline has 0 findings, slice MUST pass with exit 0.
        if full_check_findings.is_empty() && full_dag_findings.is_empty() {
            prop_assert!(
                slice_findings.is_empty() && slice_out.status.success(),
                "clean full workspace must produce clean slice pass: status={:?}, slice={:?}",
                slice_out.status.code(),
                slice_findings
            );
        }
    }
}
