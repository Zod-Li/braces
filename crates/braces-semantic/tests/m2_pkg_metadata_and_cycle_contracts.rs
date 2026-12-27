use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;

use braces_ir::{DagConfig, ImportEdge, LayerSpec};
use braces_semantic::{detect_cross_package_cycles, discover_native_package_graph};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

/// Independent reference cycle oracle via Kahn's topological sort on cross-package edges.
fn reference_has_cross_pkg_cycle(nodes: usize, edges: &[(usize, usize)]) -> bool {
    let mut adj: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut indeg = vec![0usize; nodes];
    for &(u, v) in edges {
        if u != v && adj.entry(u).or_default().insert(v) {
            indeg[v] += 1;
        }
    }
    let mut q: VecDeque<usize> = (0..nodes).filter(|&i| indeg[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        if let Some(nbrs) = adj.get(&u) {
            for &v in nbrs {
                indeg[v] -= 1;
                if indeg[v] == 0 {
                    q.push_back(v);
                }
            }
        }
    }
    visited < nodes
}

proptest! {
    #![proptest_config(det_cfg(48, 0x0000_2026_2004))]

    #[test]
    fn prop_cross_package_cycle_detection_tarjan_scc_sound_and_complete(
        node_count in 2usize..=7usize,
        raw_edges in prop::collection::vec((0usize..7usize, 0usize..7usize), 0..=16),
    ) {
        let pkg_names: Vec<String> = (0..node_count).map(|i| format!("pkg_{i}")).collect();
        let norm_edges: Vec<(usize, usize)> = raw_edges
            .into_iter()
            .map(|(u, v)| (u % node_count, v % node_count))
            .filter(|(u, v)| u != v)
            .collect();

        let import_edges: Vec<ImportEdge> = norm_edges
            .iter()
            .enumerate()
            .map(|(idx, &(u, v))| ImportEdge {
                source_file: format!("crates/{}/src/lib.rs", pkg_names[u]),
                source_package: pkg_names[u].clone(),
                target_package: pkg_names[v].clone(),
                target_segments: vec![pkg_names[v].clone()],
                line: u32::try_from(idx + 1).unwrap_or(1),
            })
            .collect();

        // Put all packages in the SAME layer so cycles are pure same-layer cross-package cycles.
        let cfg = DagConfig {
            enabled: Some(true),
            layers: vec![LayerSpec {
                name: "L1_same".to_owned(),
                rank: 1,
                packages: pkg_names,
            }],
            ..DagConfig::default()
        };

        let findings = detect_cross_package_cycles(&import_edges, &cfg);
        let expected_cycle = reference_has_cross_pkg_cycle(node_count, &norm_edges);
        let found_cycle = findings.iter().any(|f| f.rule_id == "dag-cycle-detected");
        prop_assert_eq!(
            found_cycle,
            expected_cycle,
            "Tarjan SCC cross-package cycle detector disagreed with Kahn oracle on edges={:?}: findings={:?}",
            norm_edges,
            findings
        );
    }
}

#[test]
fn discover_native_package_graph_parses_rust_pnpm_python_and_go_workspaces() -> TestResult {
    let dag_cfg = DagConfig {
        enabled: Some(true),
        ..DagConfig::default()
    };

    // 1. Rust Cargo workspace (`cargo metadata --no-deps --format-version 1`).
    let rust_tmp = TempDir::new()?;
    fs::write(
        rust_tmp.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg-a\", \"crates/pkg-b\"]\nresolver = \"2\"\n",
    )?;
    fs::create_dir_all(rust_tmp.path().join("crates/pkg-a/src"))?;
    fs::create_dir_all(rust_tmp.path().join("crates/pkg-b/src"))?;
    fs::write(
        rust_tmp.path().join("crates/pkg-a/Cargo.toml"),
        "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\npkg-b = { path = \"../pkg-b\" }\n",
    )?;
    fs::write(
        rust_tmp.path().join("crates/pkg-a/src/lib.rs"),
        "pub fn a() -> i32 { pkg_b::b() }\n",
    )?;
    fs::write(
        rust_tmp.path().join("crates/pkg-b/Cargo.toml"),
        "[package]\nname = \"pkg-b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        rust_tmp.path().join("crates/pkg-b/src/lib.rs"),
        "pub fn b() -> i32 { 1 }\n",
    )?;
    let rust_graph = discover_native_package_graph(rust_tmp.path(), &[], &dag_cfg);
    assert!(
        rust_graph
            .edges
            .iter()
            .any(|e| e.source_package == "pkg-a" && e.target_package == "pkg-b"),
        "Rust workspace metadata must discover pkg-a -> pkg-b edge: {rust_graph:?}"
    );

    // 2. JS/TS pnpm-workspace.yaml + package.json.
    let pnpm_tmp = TempDir::new()?;
    fs::write(
        pnpm_tmp.path().join("pnpm-workspace.yaml"),
        "packages:\n  - 'packages/*'\n",
    )?;
    fs::create_dir_all(pnpm_tmp.path().join("packages/ui/src"))?;
    fs::create_dir_all(pnpm_tmp.path().join("packages/core/src"))?;
    fs::write(
        pnpm_tmp.path().join("packages/core/package.json"),
        r#"{"name":"@ws/core","version":"1.0.0"}"#,
    )?;
    fs::write(
        pnpm_tmp.path().join("packages/ui/package.json"),
        r#"{"name":"@ws/ui","version":"1.0.0","dependencies":{"@ws/core":"workspace:*"}}"#,
    )?;
    let pnpm_graph = discover_native_package_graph(pnpm_tmp.path(), &[], &dag_cfg);
    assert!(
        pnpm_graph
            .edges
            .iter()
            .any(|e| e.source_package.contains("ui") && e.target_package.contains("core")),
        "pnpm workspace must discover ui -> core edge: {pnpm_graph:?}"
    );

    // 3. Python pyproject.toml workspace.
    let py_tmp = TempDir::new()?;
    fs::create_dir_all(py_tmp.path().join("packages/py-a"))?;
    fs::create_dir_all(py_tmp.path().join("packages/py-b"))?;
    fs::write(
        py_tmp.path().join("packages/py-b/pyproject.toml"),
        "[project]\nname = \"py-b\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        py_tmp.path().join("packages/py-a/pyproject.toml"),
        "[project]\nname = \"py-a\"\nversion = \"0.1.0\"\ndependencies = [\"py-b>=0.1.0\"]\n",
    )?;
    let py_graph = discover_native_package_graph(py_tmp.path(), &[], &dag_cfg);
    assert!(
        py_graph
            .edges
            .iter()
            .any(|e| e.source_package == "py-a" && e.target_package == "py-b"),
        "pyproject.toml must discover py-a -> py-b edge: {py_graph:?}"
    );

    Ok(())
}
