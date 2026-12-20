use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{CachedFileUnit, FileSemanticFacts, FileSigSummary};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// P2-1 — SlotCache::open_lossy degrades losslessly on corrupt non-redb header
// without deleting the file or failing any public API call.
// ============================================================================

#[test]
fn round21_p2_1_slot_cache_degrades_gracefully_on_corrupt_redb_header() -> TestResult {
    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join(".braces_cache");
    std::fs::create_dir_all(&cache_dir)?;
    let db_path = cache_dir.join("cache_v3.redb");

    // Seed cache_v3.redb with non-redb garbage bytes (invalid magic header).
    let garbage = b"CORRUPT_GARBAGE_NOT_A_REDB_FILE_0123456789";
    std::fs::write(&db_path, garbage)?;

    let cache = SlotCache::open_lossy(tmp.path(), cache_dir.to_str());
    assert_eq!(cache.db_path(), db_path);
    assert_eq!(
        std::fs::read(&db_path)?,
        garbage,
        "open_lossy must never delete the database file"
    );

    let sig = FileSigSummary {
        file_path: "src/lib.rs".to_string(),
        package: "app".to_string(),
        declared_types: vec!["Order".to_string()],
        ..FileSigSummary::default()
    };
    let mut tel = CacheTelemetry::default();
    cache.try_put_sig_slots(
        &[("src/lib.rs".to_string(), "k1".to_string(), sig)],
        &mut tel,
    );
    assert!(
        tel.write_skipped_contention,
        "corrupt database write must degrade by marking write_skipped_contention"
    );

    let unit = CachedFileUnit {
        findings: Vec::new(),
        entropy: None,
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: "src/lib.rs".to_string(),
            language: "rust".to_string(),
            package: "app".to_string(),
            ..FileSemanticFacts::default()
        },
    };
    let mut tel_unit = CacheTelemetry::default();
    cache.try_put_unit_slots(
        &[("src/lib.rs".to_string(), "k1".to_string(), unit)],
        &mut tel_unit,
    );
    assert!(tel_unit.write_skipped_contention);

    // Reads return empty cleanly and stats reports 0 entries without errors.
    assert!(
        cache
            .get_sig_slots(&[("src/lib.rs".to_string(), "k1".to_string())])
            .is_empty()
    );
    assert!(
        cache
            .get_unit_slots(&[("src/lib.rs".to_string(), "k1".to_string())])
            .is_empty()
    );
    assert_eq!(cache.stats().entries, 0);

    Ok(())
}
