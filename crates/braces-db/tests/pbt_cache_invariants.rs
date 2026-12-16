use std::collections::{BTreeMap, BTreeSet};

use braces_db::ContentCache;
use braces_ir::{CachedFileUnit, FileEntropyReport, FileSemanticFacts, FileSigSummary};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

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

#[derive(Debug, Clone)]
enum CacheOp {
    PutSig {
        path_idx: usize,
        key_id: u8,
        rev: u16,
    },
    GetSig {
        path_idx: usize,
        key_id: u8,
        use_current_key: bool,
    },
    PutUnit {
        path_idx: usize,
        key_id: u8,
        loc: u32,
    },
    GetUnit {
        path_idx: usize,
        key_id: u8,
        use_current_key: bool,
    },
    Prune {
        active_mask: u16,
    },
    PruneNoStale,
    RecordToolchainPass {
        cmd_idx: u8,
        key_id: u8,
    },
    CheckToolchainPass {
        cmd_idx: u8,
        key_id: u8,
        use_current_key: bool,
    },
    Reopen,
}

#[derive(Default)]
struct CacheOracle {
    sigs: BTreeMap<String, (String, FileSigSummary)>,
    units: BTreeMap<String, (String, CachedFileUnit)>,
    toolchain: BTreeMap<String, String>,
}

impl CacheOracle {
    fn active_union(&self) -> BTreeSet<String> {
        self.sigs
            .keys()
            .chain(self.units.keys())
            .cloned()
            .collect()
    }

    fn total_slot_entries(&self) -> u64 {
        u64::try_from(self.sigs.len().saturating_add(self.units.len())).unwrap_or(u64::MAX)
    }

    fn prune_expected(&mut self, active: &BTreeSet<String>) -> usize {
        let mut removed = BTreeSet::new();
        for key in self.sigs.keys().chain(self.units.keys()) {
            if !active.contains(key) {
                removed.insert(key.clone());
            }
        }
        self.sigs.retain(|k, _| active.contains(k));
        self.units.retain(|k, _| active.contains(k));
        removed.len()
    }
}

fn cache_op_strategy() -> impl Strategy<Value = CacheOp> {
    prop_oneof![
        4 => (0usize..10, any::<u8>(), any::<u16>()).prop_map(|(path_idx, key_id, rev)| {
            CacheOp::PutSig { path_idx, key_id, rev }
        }),
        3 => (0usize..10, any::<u8>(), any::<bool>()).prop_map(|(path_idx, key_id, use_current_key)| {
            CacheOp::GetSig { path_idx, key_id, use_current_key }
        }),
        4 => (0usize..10, any::<u8>(), 1u32..500).prop_map(|(path_idx, key_id, loc)| {
            CacheOp::PutUnit { path_idx, key_id, loc }
        }),
        3 => (0usize..10, any::<u8>(), any::<bool>()).prop_map(|(path_idx, key_id, use_current_key)| {
            CacheOp::GetUnit { path_idx, key_id, use_current_key }
        }),
        2 => any::<u16>().prop_map(|active_mask| CacheOp::Prune { active_mask }),
        2 => Just(CacheOp::PruneNoStale),
        2 => (0u8..4, any::<u8>()).prop_map(|(cmd_idx, key_id)| {
            CacheOp::RecordToolchainPass { cmd_idx, key_id }
        }),
        2 => (0u8..4, any::<u8>(), any::<bool>()).prop_map(|(cmd_idx, key_id, use_current_key)| {
            CacheOp::CheckToolchainPass { cmd_idx, key_id, use_current_key }
        }),
        3 => Just(CacheOp::Reopen),
    ]
}

fn make_key(tag: &str, key_id: u8) -> String {
    format!("{tag}:k{key_id:02x}")
}

fn make_sig(path: &str, rev: u16) -> FileSigSummary {
    FileSigSummary {
        file_path: path.to_string(),
        package: "pkg_alpha".to_string(),
        declared_types: vec![format!("TypeRev{rev}")],
        ..FileSigSummary::default()
    }
}

fn make_unit(path: &str, loc: u32) -> CachedFileUnit {
    CachedFileUnit {
        findings: Vec::new(),
        entropy: Some(FileEntropyReport {
            file_path: path.to_string(),
            language: "rust".to_string(),
            code_loc: loc,
            functions: Vec::new(),
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }),
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: path.to_string(),
            language: "rust".to_string(),
            package: "pkg_alpha".to_string(),
            ..FileSemanticFacts::default()
        },
    }
}

fn mask_to_active_set(paths: &[String], mask: u16) -> BTreeSet<String> {
    paths
        .iter()
        .enumerate()
        .filter(|(idx, _)| (mask & (1u16 << idx)) != 0)
        .map(|(_, p)| p.clone())
        .collect()
}

fn exec_sig_op(
    op: &CacheOp,
    paths: &[String],
    cache: &ContentCache,
    oracle: &mut CacheOracle,
) -> Result<(), TestCaseError> {
    match op {
        CacheOp::PutSig {
            path_idx,
            key_id,
            rev,
        } => {
            let path = &paths[path_idx % paths.len()];
            let key = make_key("sig", *key_id);
            let summary = make_sig(path, *rev);
            cache
                .put_sig_slots(&[(path.clone(), key.clone(), summary.clone())])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            oracle.sigs.insert(path.clone(), (key, summary));
        }
        CacheOp::GetSig {
            path_idx,
            key_id,
            use_current_key,
        } => {
            let path = &paths[path_idx % paths.len()];
            let query_key = if *use_current_key {
                oracle
                    .sigs
                    .get(path)
                    .map_or_else(|| make_key("sig", *key_id), |(k, _)| k.clone())
            } else {
                make_key("sig-miss", *key_id)
            };
            let actual = cache
                .get_sig_slots(&[(path.clone(), query_key.clone())])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let expected: BTreeMap<String, FileSigSummary> = oracle
                .sigs
                .get(path)
                .filter(|(k, _)| k == &query_key)
                .map(|(_, v)| (path.clone(), v.clone()))
                .into_iter()
                .collect();
            prop_assert_eq!(actual, expected);
        }
        _ => {}
    }
    Ok(())
}

fn exec_unit_op(
    op: &CacheOp,
    paths: &[String],
    cache: &ContentCache,
    oracle: &mut CacheOracle,
) -> Result<(), TestCaseError> {
    match op {
        CacheOp::PutUnit {
            path_idx,
            key_id,
            loc,
        } => {
            let path = &paths[path_idx % paths.len()];
            let key = make_key("unit", *key_id);
            let unit = make_unit(path, *loc);
            cache
                .put_unit_slots(&[(path.clone(), key.clone(), unit.clone())])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            oracle.units.insert(path.clone(), (key, unit));
        }
        CacheOp::GetUnit {
            path_idx,
            key_id,
            use_current_key,
        } => {
            let path = &paths[path_idx % paths.len()];
            let query_key = if *use_current_key {
                oracle
                    .units
                    .get(path)
                    .map_or_else(|| make_key("unit", *key_id), |(k, _)| k.clone())
            } else {
                make_key("unit-miss", *key_id)
            };
            let actual = cache
                .get_unit_slots(&[(path.clone(), query_key.clone())])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let expected: BTreeMap<String, CachedFileUnit> = oracle
                .units
                .get(path)
                .filter(|(k, _)| k == &query_key)
                .map(|(_, v)| (path.clone(), v.clone()))
                .into_iter()
                .collect();
            prop_assert_eq!(actual, expected);
        }
        _ => {}
    }
    Ok(())
}

fn exec_prune_or_toolchain_op(
    op: &CacheOp,
    paths: &[String],
    cache: &ContentCache,
    oracle: &mut CacheOracle,
) -> Result<(), TestCaseError> {
    match op {
        CacheOp::Prune { active_mask } => {
            let active = mask_to_active_set(paths, *active_mask);
            let removed = cache
                .prune_stale_paths(&active)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let expected_removed = oracle.prune_expected(&active);
            prop_assert_eq!(removed, expected_removed);

            let stats = cache
                .stats()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(stats.entries, oracle.total_slot_entries());
            let active_bound = u64::try_from(active.len()).unwrap_or(u64::MAX);
            prop_assert!(stats.entries <= active_bound.saturating_mul(2));
        }
        CacheOp::PruneNoStale => {
            let active = oracle.active_union();
            let removed = cache
                .prune_stale_paths(&active)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(removed, 0);
        }
        CacheOp::RecordToolchainPass { cmd_idx, key_id } => {
            let cmd = format!("tc_cmd_{cmd_idx}");
            let merkle = make_key("tc", *key_id);
            cache
                .record_toolchain_pass(&cmd, &merkle)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            oracle.toolchain.insert(cmd, merkle);
        }
        CacheOp::CheckToolchainPass {
            cmd_idx,
            key_id,
            use_current_key,
        } => {
            let cmd = format!("tc_cmd_{cmd_idx}");
            let query_key = if *use_current_key {
                oracle
                    .toolchain
                    .get(&cmd)
                    .cloned()
                    .unwrap_or_else(|| make_key("tc", *key_id))
            } else {
                make_key("tc-miss", *key_id)
            };
            let actual = cache
                .check_toolchain_pass(&cmd, &query_key)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let expected = oracle.toolchain.get(&cmd).is_some_and(|k| k == &query_key);
            prop_assert_eq!(actual, expected);
        }
        _ => {}
    }
    Ok(())
}

fn execute_op(
    op: &CacheOp,
    paths: &[String],
    cache: &ContentCache,
    oracle: &mut CacheOracle,
) -> Result<(), TestCaseError> {
    match op {
        CacheOp::PutSig { .. } | CacheOp::GetSig { .. } => {
            exec_sig_op(op, paths, cache, oracle)
        }
        CacheOp::PutUnit { .. } | CacheOp::GetUnit { .. } => {
            exec_unit_op(op, paths, cache, oracle)
        }
        CacheOp::Prune { .. }
        | CacheOp::PruneNoStale
        | CacheOp::RecordToolchainPass { .. }
        | CacheOp::CheckToolchainPass { .. } => {
            exec_prune_or_toolchain_op(op, paths, cache, oracle)
        }
        CacheOp::Reopen => Ok(()),
    }
}

proptest! {
    #![proptest_config(det_cfg(28, 0xB003_0003_0003_0001))]

    #[test]
    fn pbt_03_cache_state_machine_matches_oracle_and_lazy_rw_upgrade(
        pool_len in 1usize..=10,
        ops in prop::collection::vec(cache_op_strategy(), 12..=32),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cache_dir = tmp.path().join("cache");
        let cache_dir_str = cache_dir.to_string_lossy().to_string();
        let paths: Vec<String> = (0..pool_len)
            .map(|i| format!("src/mod_{i}.rs"))
            .collect();

        let mut cache = ContentCache::open(tmp.path(), Some(&cache_dir_str))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut oracle = CacheOracle::default();

        for op in &ops {
            if matches!(op, CacheOp::Reopen) {
                drop(cache);
                cache = ContentCache::open(tmp.path(), Some(&cache_dir_str))
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                continue;
            }
            execute_op(op, &paths, &cache, &mut oracle)?;
        }

        // Explicit ReadOnly open -> read-only query -> zero-stale prune -> lazy RW upgrade.
        drop(cache);
        let ro_cache = ContentCache::open(tmp.path(), Some(&cache_dir_str))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let stats = ro_cache
            .stats()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(stats.entries, oracle.total_slot_entries());

        let active_all = oracle.active_union();
        let zero_removed = ro_cache
            .prune_stale_paths(&active_all)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(zero_removed, 0);

        let upgrade_path = paths[0].clone();
        let upgrade_key = "sig:lazy-upgrade-v3".to_string();
        let upgrade_sig = make_sig(&upgrade_path, 9999);
        ro_cache
            .put_sig_slots(&[(upgrade_path.clone(), upgrade_key.clone(), upgrade_sig.clone())])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let fetched = ro_cache
            .get_sig_slots(&[(upgrade_path.clone(), upgrade_key)])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(fetched.get(&upgrade_path), Some(&upgrade_sig));
    }
}

proptest! {
    #![proptest_config(det_cfg(28, 0xB003_0003_0003_0002))]

    #[test]
    fn pbt_03_single_table_overwrites_stay_bounded_by_active_file_count(
        pool_len in 1usize..=10,
        writes in prop::collection::vec((0usize..10, any::<u8>(), any::<u16>()), 12..=32),
        active_mask in any::<u16>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cache_dir = tmp.path().join("cache_sig");
        let cache_dir_str = cache_dir.to_string_lossy().to_string();
        let paths: Vec<String> = (0..pool_len)
            .map(|i| format!("crates/m/src/f_{i}.rs"))
            .collect();

        let cache = ContentCache::open(tmp.path(), Some(&cache_dir_str))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut oracle = BTreeMap::new();

        for (idx, key_id, rev) in &writes {
            let path = &paths[idx % paths.len()];
            let key = make_key("sig", *key_id);
            let sig = make_sig(path, *rev);
            cache
                .put_sig_slots(&[(path.clone(), key.clone(), sig.clone())])
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            oracle.insert(path.clone(), (key, sig));
        }

        let active = mask_to_active_set(&paths, active_mask);
        let removed = cache
            .prune_stale_paths(&active)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected_removed = oracle.keys().filter(|k| !active.contains(*k)).count();
        prop_assert_eq!(removed, expected_removed);

        oracle.retain(|k, _| active.contains(k));
        let stats = cache
            .stats()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let active_len = u64::try_from(active.len()).unwrap_or(u64::MAX);
        let oracle_len = u64::try_from(oracle.len()).unwrap_or(u64::MAX);
        prop_assert_eq!(stats.entries, oracle_len);
        prop_assert!(stats.entries <= active_len);
    }
}
