use std::collections::BTreeSet;

use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{CachedFileUnit, FileSemanticFacts};
use redb::{Database, TableDefinition};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const UNIT_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("unit_slots_v4");

fn inject_corrupt_slots(db_path: &std::path::Path) -> TestResult {
    let db = Database::open(db_path)?;
    let txn = db.begin_write()?;
    {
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
    let good_unit = CachedFileUnit {
        findings: Vec::new(),
        entropy: None,
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: "src/good.rs".to_string(),
            language: "rust".to_string(),
            package: "app".to_string(),
            ..FileSemanticFacts::default()
        },
    };
    let db_path = {
        let cache = SlotCache::open_lossy(tmp.path(), cache_dir.to_str());
        cache.try_put_unit_slots(
            &[(
                "src/good.rs".to_string(),
                "key-good".to_string(),
                good_unit,
            )],
            &mut tel,
        );
        assert!(!tel.write_skipped_contention);
        cache.db_path().to_path_buf()
    };

    inject_corrupt_slots(&db_path)?;

    let cache = SlotCache::open_lossy(tmp.path(), cache_dir.to_str());
    let unit_hits = cache.get_unit_slots(&[
        ("src/corrupt_unit.rs".to_string(), "key-unit".to_string()),
        ("src/good.rs".to_string(), "key-good".to_string()),
    ]);
    assert!(
        !unit_hits.contains_key("src/corrupt_unit.rs"),
        "corrupt unit slot must self-heal as cache miss"
    );
    assert!(
        unit_hits.contains_key("src/good.rs"),
        "valid sibling unit slot must remain readable alongside corrupt slots"
    );
    assert_eq!(cache.try_prune_stale_paths(&BTreeSet::from(["src/good.rs".to_string()]), &mut tel), 1);
    Ok(())
}
