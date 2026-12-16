use std::collections::BTreeMap;

use braces_db::ContentCache;
use braces_ir::{CachedFileUnit, FileSemanticFacts, FileSigSummary};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// P2-1 — ContentCache::open auto-recovers from corrupt non-redb garbage header
// ============================================================================

#[test]
fn round21_p2_1_content_cache_recovers_from_corrupt_redb_header() -> TestResult {
    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join(".braces_cache");
    std::fs::create_dir_all(&cache_dir)?;
    let db_path = cache_dir.join("cache_v3.redb");

    // Seed cache_v3.redb with non-redb garbage bytes (invalid magic header)
    std::fs::write(&db_path, b"CORRUPT_GARBAGE_NOT_A_REDB_FILE_0123456789")?;

    let cache = ContentCache::open(tmp.path(), cache_dir.to_str())?;
    assert_eq!(cache.db_path(), db_path);

    let sig = FileSigSummary {
        file_path: "src/lib.rs".to_string(),
        package: "app".to_string(),
        declared_types: vec!["Order".to_string()],
        exported_fn_returns: BTreeMap::new(),
        exported_type_fields: BTreeMap::new(),
        newtypes: BTreeMap::new(),
        direct_imported_pkgs: Vec::new(),
    };
    cache.put_sig_slots(&[("src/lib.rs".to_string(), "k1".to_string(), sig.clone())])?;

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
    cache.put_unit_slots(&[("src/lib.rs".to_string(), "k1".to_string(), unit.clone())])?;

    let read_sigs = cache.get_sig_slots(&[("src/lib.rs".to_string(), "k1".to_string())])?;
    assert_eq!(read_sigs.get("src/lib.rs"), Some(&sig));
    let read_units = cache.get_unit_slots(&[("src/lib.rs".to_string(), "k1".to_string())])?;
    assert_eq!(read_units.get("src/lib.rs"), Some(&unit));
    drop(cache);

    // Reopening the recovered database (read-only fast path) must read persisted entries cleanly
    let reopened = ContentCache::open(tmp.path(), cache_dir.to_str())?;
    let ro_sigs = reopened.get_sig_slots(&[("src/lib.rs".to_string(), "k1".to_string())])?;
    assert_eq!(ro_sigs.get("src/lib.rs"), Some(&sig));
    let ro_units = reopened.get_unit_slots(&[("src/lib.rs".to_string(), "k1".to_string())])?;
    assert_eq!(ro_units.get("src/lib.rs"), Some(&unit));
    Ok(())
}
