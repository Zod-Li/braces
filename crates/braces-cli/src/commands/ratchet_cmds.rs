use std::path::Path;

use braces_db::SlotCache;
use braces_ir::BracesManifest;
use braces_ratchet::{
    ShardedCeilings, ShardedSuppressionBaseline, init_baseline, prune_sharded_suppressions,
    suppress_all_sharded, suppress_all_sharded_with_zero_tol, tighten_baseline,
};

use crate::cli_args::RatchetAction;
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok, load_or_empty_baseline,
    resolve_baseline_path, resolve_sharded_baseline_dir,
};
use crate::pipeline::run_full_pipeline;

/// Executes `braces ratchet` subcommands (`stats`, `init`, `tighten`, `suppress-all`, `prune-suppressions`).
pub fn cmd_ratchet(
    action: RatchetAction,
    repo_root: &Path,
    config_opt: Option<&Path>,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    let sharded_dir = resolve_sharded_baseline_dir(&base_dir, &manifest);
    match action {
        RatchetAction::Stats => print_baseline_stats(repo_root, &manifest, &baseline_path),
        RatchetAction::Init => run_ratchet_init(repo_root, &manifest, &baseline_path, use_cache),
        RatchetAction::Tighten => {
            run_ratchet_tighten(repo_root, &manifest, &baseline_path, use_cache)
        }
        RatchetAction::SuppressAll => {
            run_ratchet_suppress_all(repo_root, &manifest, &sharded_dir, use_cache)
        }
        RatchetAction::PruneSuppressions => {
            run_ratchet_prune_suppressions(repo_root, &manifest, &sharded_dir, use_cache)
        }
    }
}

fn run_ratchet_suppress_all(
    repo_root: &Path,
    manifest: &BracesManifest,
    sharded_dir: &Path,
    use_cache: bool,
) -> u8 {
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    let existing = match ShardedSuppressionBaseline::load_dir(sharded_dir) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("[braces] failed to load existing sharded baseline: {err}");
            return EXIT_ERROR;
        }
    };
    let mut sharded = ShardedSuppressionBaseline::default();
    let fresh = if manifest.ratchet.escape_hatches.zero_tolerance_in.is_empty() {
        suppress_all_sharded(&report.findings)
    } else {
        match suppress_all_sharded_with_zero_tol(
            &report.findings,
            &manifest.ratchet.escape_hatches.zero_tolerance_in,
        ) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("[braces] invalid zero_tolerance_in glob: {err}");
                return EXIT_ERROR;
            }
        }
    };
    sharded.merge(&fresh);
    let fresh_ceilings = ShardedCeilings::from_scan_report(&report, &manifest.ratchet.entropy);
    sharded.ceilings = Some(if let Some(mut prev) = existing.ceilings {
        prev.merge_monotonic(&fresh_ceilings);
        prev
    } else {
        fresh_ceilings
    });
    if let Err(err) = sharded.save_dir(sharded_dir) {
        eprintln!("[braces] failed to save sharded baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] wrote sharded suppression baseline `{}`: shards={}, entries={}",
        sharded_dir.display(),
        sharded.shards.len(),
        sharded.total_entries()
    );
    EXIT_OK
}

fn run_ratchet_prune_suppressions(
    repo_root: &Path,
    manifest: &BracesManifest,
    sharded_dir: &Path,
    use_cache: bool,
) -> u8 {
    let Ok(old) = ShardedSuppressionBaseline::load_dir(sharded_dir)
        .map_err(|e| eprintln!("[braces] failed to load sharded baseline: {e}"))
    else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    let (next, sum) = prune_sharded_suppressions(&old, &report.findings);
    if let Err(err) = next.save_dir(sharded_dir) {
        eprintln!("[braces] failed to save pruned sharded baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] pruned sharded baseline `{}`: shards {} -> {}, entries {} -> {}, counts_reduced={}",
        sharded_dir.display(),
        sum.shards_before,
        sum.shards_after,
        sum.entries_before,
        sum.entries_after,
        sum.counts_reduced
    );
    EXIT_OK
}

fn run_ratchet_init(
    repo_root: &Path,
    manifest: &BracesManifest,
    baseline_path: &Path,
    use_cache: bool,
) -> u8 {
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    let baseline = init_baseline(&report, &manifest.ratchet.entropy);
    if let Err(err) = baseline.save(baseline_path) {
        eprintln!("[braces] failed to save baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] initialized baseline `{}`: fingerprints={}, file_outliers={}, func_outliers={}, test_assertions={}",
        baseline_path.display(),
        baseline.fingerprints.len(),
        baseline.file_loc_ceilings.len(),
        baseline.function_entropy_ceilings.len(),
        baseline.total_test_assertions
    );
    EXIT_OK
}

fn run_ratchet_tighten(
    repo_root: &Path,
    manifest: &BracesManifest,
    baseline_path: &Path,
    use_cache: bool,
) -> u8 {
    let Ok(old) = load_or_empty_baseline(baseline_path).map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    match tighten_baseline(&old, &report, &manifest.ratchet) {
        Ok((next, sum)) => {
            if let Err(err) = next.save(baseline_path) {
                eprintln!("[braces] failed to save tightened baseline: {err}");
                return EXIT_ERROR;
            }
            println!(
                "[braces] tightened `{}`: fingerprints {} -> {}, file_outliers {} -> {}, func_outliers {} -> {}, test_assertions={}",
                baseline_path.display(),
                sum.fingerprints_before,
                sum.fingerprints_after,
                sum.file_outliers_before,
                sum.file_outliers_after,
                sum.func_outliers_before,
                sum.func_outliers_after,
                sum.total_test_assertions
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] tighten refused: {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn print_baseline_stats(
    repo_root: &Path,
    manifest: &BracesManifest,
    baseline_path: &Path,
) -> u8 {
    let cache_stats = SlotCache::open_lossy(repo_root, manifest.daemon.cache_dir.as_deref()).stats();
    match load_or_empty_baseline(baseline_path)
        .and_then(|b| serde_json::to_string_pretty(&b).map_err(|e| e.to_string()))
    {
        Ok(json) => {
            println!("{json}");
            eprintln!(
                "[braces] cache ({}): entries={}",
                cache_stats.db_path.display(),
                cache_stats.entries
            );
            EXIT_OK
        }
        Err(msg) => {
            eprintln!("[braces] {msg}");
            EXIT_ERROR
        }
    }
}
