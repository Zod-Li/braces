use std::collections::BTreeSet;

use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{CachedFileUnit, FileSemanticFacts, FileSigSummary};
use redb::{Database, TableDefinition};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SIG_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sig_slots_v3");
const UNIT_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("unit_slots_v3");

// ============================================================================
// S1 — SlotCache self-heals on corrupt JSON slots (framed & unframed)
// ============================================================================

fn inject_corrupt_slots(db_path: &std::path::Path) -> TestResult {
    let db = Database::open(db_path)?;
    let txn = db.begin_write()?;
    {
        let mut sig_tbl = txn.open_table(SIG_SLOTS_TABLE)?;
        sig_tbl.insert(
            "src/corrupt_framed.rs",
            b"\x1ekey-framed\0{\"broken\":".as_slice(),
        )?;
        sig_tbl.insert("src/corrupt_legacy.rs", b"{not valid json".as_slice())?;
        let mut unit_tbl = txn.open_table(UNIT_SLOTS_TABLE)?;
        unit_tbl.insert(
            "src/corrupt_unit.rs",
            b"\x1ekey-unit\0{truncated".as_slice(),
        )?;
    }
    txn.commit()?;
    Ok(())
}

#[test]
fn round20_s1_slot_cache_self_heals_corrupt_slot_json() -> TestResult {
    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join("cache");
    let mut tel = CacheTelemetry::default();
    let good_sig = FileSigSummary {
        file_path: "src/good.rs".to_string(),
        package: "app".to_string(),
        ..FileSigSummary::default()
    };
    let db_path = {
        let cache = SlotCache::open_lossy(tmp.path(), cache_dir.to_str());
        cache.try_put_sig_slots(
            &[(
                "src/good.rs".to_string(),
                "key-good".to_string(),
                good_sig.clone(),
            )],
            &mut tel,
        );
        assert!(!tel.write_skipped_contention);
        cache.db_path().to_path_buf()
    };

    inject_corrupt_slots(&db_path)?;

    let cache = SlotCache::open_lossy(tmp.path(), cache_dir.to_str());
    let sig_hits = cache.get_sig_slots(&[
        ("src/corrupt_framed.rs".to_string(), "key-framed".to_string()),
        ("src/corrupt_legacy.rs".to_string(), "key-legacy".to_string()),
        ("src/good.rs".to_string(), "key-good".to_string()),
    ]);
    assert!(
        !sig_hits.contains_key("src/corrupt_framed.rs"),
        "corrupt framed sig slot must self-heal as cache miss"
    );
    assert!(
        !sig_hits.contains_key("src/corrupt_legacy.rs"),
        "corrupt legacy sig slot must self-heal as cache miss"
    );
    assert_eq!(
        sig_hits.get("src/good.rs"),
        Some(&good_sig),
        "valid sibling sig slot must remain readable alongside corrupt slots"
    );

    // `get_any_sig_slots` and `list_all_sig_slots` must also filter out corrupt slots cleanly.
    let any_hits = cache.get_any_sig_slots(&[
        "src/corrupt_framed.rs".to_string(),
        "src/corrupt_legacy.rs".to_string(),
        "src/good.rs".to_string(),
    ]);
    assert_eq!(any_hits.len(), 1);
    assert_eq!(any_hits.get("src/good.rs"), Some(&good_sig));

    let all_sigs = cache.list_all_sig_slots();
    assert_eq!(all_sigs.len(), 1);
    assert_eq!(all_sigs.get("src/good.rs"), Some(&good_sig));

    let unit_hits = cache.get_unit_slots(&[(
        "src/corrupt_unit.rs".to_string(),
        "key-unit".to_string(),
    )]);
    assert_eq!(
        unit_hits.len(),
        0,
        "corrupt unit slot must self-heal as empty result rather than hard error"
    );

    // Overwriting the corrupt slot with a valid entry must recover cleanly.
    let recovered = CachedFileUnit {
        findings: Vec::new(),
        entropy: None,
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: "src/corrupt_unit.rs".to_string(),
            language: "rust".to_string(),
            package: "app".to_string(),
            ..FileSemanticFacts::default()
        },
    };
    cache.try_put_unit_slots(
        &[(
            "src/corrupt_unit.rs".to_string(),
            "key-unit".to_string(),
            recovered.clone(),
        )],
        &mut tel,
    );
    assert!(!tel.write_skipped_contention);
    let re_read = cache.get_unit_slots(&[(
        "src/corrupt_unit.rs".to_string(),
        "key-unit".to_string(),
    )]);
    assert_eq!(re_read.get("src/corrupt_unit.rs"), Some(&recovered));

    // Pruning stale corrupt slots removes them cleanly without error.
    let active = BTreeSet::from(["src/good.rs".to_string(), "src/corrupt_unit.rs".to_string()]);
    let pruned = cache.try_prune_stale_paths(&active, &mut tel);
    assert_eq!(pruned, 2);
    assert_eq!(cache.stats().entries, 2);

    Ok(())
}
