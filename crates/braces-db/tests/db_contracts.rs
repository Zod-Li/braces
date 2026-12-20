use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use braces_db::{CacheTelemetry, SlotCache, resolve_cache_dir};
use braces_ir::{
    CachedFileUnit, DiagnosticFinding, FileEntropyReport, FileSemanticFacts, FileSigSummary,
    FindingCategory, Severity, SourceSpan, StableFingerprint, TestAssertionFileCount,
};
use redb::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bdb-{prefix}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sample_cached_unit(rel_path: &str) -> CachedFileUnit {
    CachedFileUnit {
        findings: vec![DiagnosticFinding {
            tool: "ast-grep".to_owned(),
            rule_id: "py-no-wallclock-in-domain".to_owned(),
            category: FindingCategory::RuleViolation,
            severity: Severity::Warning,
            message: "Avoid datetime.now()".to_owned(),
            file_path: rel_path.to_owned(),
            span: SourceSpan {
                start_line: 3,
                start_col: 1,
                end_line: 3,
                end_col: 15,
            },
            fingerprint: StableFingerprint::compute(
                "ast-grep",
                "py-no-wallclock-in-domain",
                "work",
                "blake3hash",
            ),
            suppression_reason: None,
            description: Some(
                "Use explicit as_of timestamp instead of ambient wallclock".to_owned(),
            ),
            proof_class: None,
            shape_metric: None,
        }],
        entropy: Some(FileEntropyReport {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            code_loc: 10,
            functions: Vec::new(),
            public_functions: 0,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }),
        assertions: Some(TestAssertionFileCount {
            file_path: rel_path.to_owned(),
            assertion_count: 2,
        }),
        semantic: FileSemanticFacts {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            package: "app".to_owned(),
            ..FileSemanticFacts::default()
        },
    }
}

fn test_slot_key(cfg: &str, rel_path: &str, content: &str) -> String {
    blake3::hash(format!("{cfg}\0{rel_path}\0{content}").as_bytes())
        .to_hex()
        .to_string()
}

#[test]
fn slot_cache_put_get_stats_and_persistence() -> TestResult {
    let tmp = TempDir::new("cc")?;
    let cache_dir = tmp.path.join("cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    let key_a = test_slot_key("cfg1", "src/a.py", "def a(): pass");
    let key_b = test_slot_key("cfg1", "src/b.py", "def b(): pass");
    let unit_a = sample_cached_unit("src/a.py");
    let unit_b = sample_cached_unit("src/b.py");

    {
        let cache = SlotCache::open_lossy(&tmp.path, Some(cache_str));
        assert_eq!(cache.get_unit_slots(&[]).len(), 0);
        let empty = cache.get_unit_slots(&[("src/a.py".to_owned(), key_a.clone())]);
        assert_eq!(empty.len(), 0);

        let mut tel = CacheTelemetry::default();
        cache.try_put_unit_slots(
            &[
                ("src/a.py".to_owned(), key_a.clone(), unit_a.clone()),
                ("src/b.py".to_owned(), key_b.clone(), unit_b.clone()),
            ],
            &mut tel,
        );
        assert!(!tel.write_skipped_contention);
        let stats = cache.stats();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.db_path, cache.db_path());
        assert!(cache.db_path().exists());

        let got = cache.get_unit_slots(&[
            ("src/a.py".to_owned(), key_a.clone()),
            ("src/b.py".to_owned(), key_b.clone()),
            ("src/missing.py".to_owned(), "missing_key".to_owned()),
        ]);
        assert_eq!(got.len(), 2);
        assert!(!got.contains_key("src/missing.py"));
        assert_eq!(
            serde_json::to_string(got.get("src/a.py").ok_or("missing src/a.py")?)?,
            serde_json::to_string(&unit_a)?
        );

        // Stale key for an existing slot misses cleanly without returning old payload.
        let stale = cache.get_unit_slots(&[("src/a.py".to_owned(), "stale_key".to_owned())]);
        assert_eq!(stale.len(), 0);
    }

    // Reopen from disk and confirm persistence.
    let reopened = SlotCache::open_lossy(&tmp.path, Some(cache_str));
    let stats_reopened = reopened.stats();
    assert_eq!(stats_reopened.entries, 2);
    let got_after = reopened.get_unit_slots(&[("src/b.py".to_owned(), key_b)]);
    assert_eq!(got_after.len(), 1);
    assert_eq!(
        serde_json::to_string(got_after.values().next().ok_or("missing unit_b")?)?,
        serde_json::to_string(&unit_b)?
    );

    Ok(())
}

#[test]
fn slot_cache_sig_slots_any_list_prune_and_toolchain_pass() -> TestResult {
    let tmp = TempDir::new("sig-v3")?;
    let cache_dir = tmp.path.join("cache-v3");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    let cache = SlotCache::open_lossy(&tmp.path, Some(cache_str));
    let mut tel = CacheTelemetry::default();
    assert_eq!(cache.get_sig_slots(&[]).len(), 0);
    assert_eq!(cache.get_any_sig_slots(&[]).len(), 0);
    assert_eq!(cache.list_all_sig_slots().len(), 0);

    let sig_key_a = test_slot_key("cfg1", "src/a.rs", "pub fn a() {}");
    let sig_key_b = test_slot_key("cfg1", "src/b.rs", "pub fn b() {}");
    let sig_a = FileSigSummary {
        file_path: "src/a.rs".to_owned(),
        package: "core".to_owned(),
        ..FileSigSummary::default()
    };
    let sig_b = FileSigSummary {
        file_path: "src/b.rs".to_owned(),
        package: "core".to_owned(),
        ..FileSigSummary::default()
    };
    cache.try_put_sig_slots(
        &[
            ("src/a.rs".to_owned(), sig_key_a.clone(), sig_a.clone()),
            ("src/b.rs".to_owned(), sig_key_b.clone(), sig_b.clone()),
        ],
        &mut tel,
    );
    assert!(!tel.write_skipped_contention);

    let got_sigs = cache.get_sig_slots(&[
        ("src/a.rs".to_owned(), sig_key_a.clone()),
        ("src/b.rs".to_owned(), sig_key_b.clone()),
    ]);
    assert_eq!(got_sigs.len(), 2);
    assert_eq!(got_sigs.get("src/a.rs"), Some(&sig_a));
    assert_eq!(got_sigs.get("src/b.rs"), Some(&sig_b));

    let any_sigs = cache.get_any_sig_slots(&["src/b.rs".to_owned(), "src/none.rs".to_owned()]);
    assert_eq!(any_sigs.len(), 1);
    assert_eq!(any_sigs.get("src/b.rs"), Some(&sig_b));
    assert!(!any_sigs.contains_key("src/none.rs"));

    let all_sigs = cache.list_all_sig_slots();
    assert_eq!(all_sigs.len(), 2);

    // Pruning when all paths are active is a zero-write no-op.
    let all_active = BTreeSet::from(["src/a.rs".to_owned(), "src/b.rs".to_owned()]);
    assert_eq!(cache.try_prune_stale_paths(&all_active, &mut tel), 0);

    // Prune `src/b.rs` and verify it is removed.
    let active = BTreeSet::from(["src/a.rs".to_owned()]);
    let pruned = cache.try_prune_stale_paths(&active, &mut tel);
    assert_eq!(pruned, 1);
    let after_prune = cache.get_sig_slots(&[
        ("src/a.rs".to_owned(), sig_key_a),
        ("src/b.rs".to_owned(), sig_key_b),
    ]);
    assert_eq!(after_prune.len(), 1);
    assert!(after_prune.contains_key("src/a.rs"));
    assert!(!after_prune.contains_key("src/b.rs"));

    // Toolchain pass cache roundtrip.
    assert!(!cache.check_toolchain_pass("tc:0:cargo", "merkle-v1"));
    cache.try_record_toolchain_pass("tc:0:cargo", "merkle-v1", &mut tel);
    assert!(cache.check_toolchain_pass("tc:0:cargo", "merkle-v1"));
    assert!(!cache.check_toolchain_pass("tc:0:cargo", "merkle-v2"));
    assert!(!cache.check_toolchain_pass("tc:1:other", "merkle-v1"));

    Ok(())
}

#[test]
fn slot_cache_concurrent_readers_contention_skip_and_dir_resolution() -> TestResult {
    let tmp = TempDir::new("contention")?;
    let cache_dir = tmp.path.join("cache-lock");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?.to_owned();

    // Verify `resolve_cache_dir` honors explicit absolute/relative paths, `.git/braces`, and temp fallback.
    assert_eq!(resolve_cache_dir(&tmp.path, Some(&cache_str)), cache_dir);
    assert_eq!(
        resolve_cache_dir(&tmp.path, Some(".custom-cache")),
        tmp.path.join(".custom-cache")
    );
    let non_git_dir = resolve_cache_dir(&tmp.path, None);
    assert!(non_git_dir.starts_with(std::env::temp_dir().join("braces-cache")));

    let git_repo = TempDir::new("git-cache-dir")?;
    std::fs::create_dir_all(git_repo.path.join(".git"))?;
    let git_cache_dir = resolve_cache_dir(&git_repo.path, None);
    assert!(git_cache_dir.ends_with(".git/braces"));

    // Seed initial database.
    let seed = SlotCache::open_lossy(&tmp.path, Some(&cache_str));
    let mut seed_tel = CacheTelemetry::default();
    let key = test_slot_key("cfg1", "src/shared.rs", "pub fn shared() {}");
    let sig = FileSigSummary {
        file_path: "src/shared.rs".to_owned(),
        package: "core".to_owned(),
        ..FileSigSummary::default()
    };
    seed.try_put_sig_slots(
        &[("src/shared.rs".to_owned(), key.clone(), sig.clone())],
        &mut seed_tel,
    );
    assert!(!seed_tel.write_skipped_contention);
    let db_path = seed.db_path().to_path_buf();
    drop(seed);

    // Multiple concurrent read-only handles must read without lock errors.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let root = tmp.path.clone();
        let cdir = cache_str.clone();
        let k = key.clone();
        let expected = sig.clone();
        handles.push(thread::spawn(move || {
            let reader = SlotCache::open_lossy(&root, Some(&cdir));
            let got = reader.get_sig_slots(&[("src/shared.rs".to_owned(), k)]);
            got.get("src/shared.rs") == Some(&expected)
        }));
    }
    for h in handles {
        let ok = h.join().map_err(|_| "reader thread panicked")?;
        assert!(ok, "concurrent SlotCache reader must hit cached slot");
    }

    // Hold an exclusive redb write handle to simulate contention; SlotCache write must skip cleanly.
    let exclusive_writer = Database::open(&db_path)?;
    let contended = SlotCache::open_lossy(&tmp.path, Some(&cache_str));
    let mut tel = CacheTelemetry::default();
    contended.try_put_sig_slots(
        &[("src/other.rs".to_owned(), "k2".to_owned(), sig)],
        &mut tel,
    );
    assert!(
        tel.write_skipped_contention,
        "write under exclusive redb lock must skip in 0ms and set write_skipped_contention"
    );
    drop(exclusive_writer);

    // After exclusive writer releases lock, subsequent reads still see the original entry intact.
    let after = SlotCache::open_lossy(&tmp.path, Some(&cache_str));
    assert_eq!(after.get_sig_slots(&[("src/shared.rs".to_owned(), key)]).len(), 1);
    assert_eq!(after.stats().entries, 1);

    Ok(())
}
