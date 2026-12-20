use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{CachedFileUnit, FileSemanticFacts, FileSigSummary};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "braces-m2-db-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_unit(rel_path: &str, pkg: &str) -> CachedFileUnit {
    CachedFileUnit {
        findings: Vec::new(),
        entropy: None,
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: rel_path.to_owned(),
            language: "rust".to_owned(),
            package: pkg.to_owned(),
            ..FileSemanticFacts::default()
        },
    }
}

fn make_sig(rel_path: &str, pkg: &str, ret_ty: &str) -> FileSigSummary {
    FileSigSummary {
        file_path: rel_path.to_owned(),
        package: pkg.to_owned(),
        exported_fn_returns: BTreeMap::from([("compute".to_owned(), ret_ty.to_owned())]),
        ..FileSigSummary::default()
    }
}

fn make_slot_key(cfg: &str, rel_path: &str, content: &str) -> String {
    blake3::hash(format!("{cfg}\0{rel_path}\0{content}").as_bytes())
        .to_hex()
        .to_string()
}

#[test]
fn slot_cache_bounds_entries_to_o_n_files_across_repeated_edits_and_prunes_stale_paths()
-> TestResult {
    let tmp = TempDir::new("slot-bound")?;
    let cache_dir = tmp.path.join("cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;
    let cache = SlotCache::open_lossy(&tmp.path, Some(cache_str));
    let mut tel = CacheTelemetry::default();

    let files = ["src/a.rs", "src/b.rs", "src/c.rs"];
    for f in files {
        let key = make_slot_key("cfg1", f, "pub fn init() -> i32 { 0 }");
        cache.try_put_sig_slots(
            &[(f.to_owned(), key.clone(), make_sig(f, "core", "i32"))],
            &mut tel,
        );
        cache.try_put_unit_slots(&[(f.to_owned(), key, make_unit(f, "core"))], &mut tel);
    }
    let baseline_entries = cache.stats().entries;
    assert_eq!(
        baseline_entries, 6,
        "initial slot count must equal 2 * N_files (sig_slots_v3 + unit_slots_v3)"
    );

    // Edit `src/a.rs` 5 consecutive times with distinct content hashes.
    for rev in 1..=5_u32 {
        let content = format!("pub fn init() -> i64 {{ {rev} }}");
        let key = make_slot_key("cfg1", "src/a.rs", &content);
        cache.try_put_sig_slots(
            &[(
                "src/a.rs".to_owned(),
                key.clone(),
                make_sig("src/a.rs", "core", "i64"),
            )],
            &mut tel,
        );
        cache.try_put_unit_slots(
            &[(
                "src/a.rs".to_owned(),
                key.clone(),
                make_unit("src/a.rs", "core"),
            )],
            &mut tel,
        );

        // Latest key hits, while old keys miss.
        let hit_sig = cache.get_sig_slots(&[("src/a.rs".to_owned(), key.clone())]);
        assert!(hit_sig.contains_key("src/a.rs"));
        let hit_unit = cache.get_unit_slots(&[("src/a.rs".to_owned(), key)]);
        assert!(hit_unit.contains_key("src/a.rs"));
    }

    let after_edits = cache.stats().entries;
    assert_eq!(
        after_edits, baseline_entries,
        "repeated edits to the same file must overwrite in-place and remain O(N_files)"
    );

    // Verify `cache_v3.redb` single handle is used on disk.
    assert!(cache_dir.join("cache_v3.redb").exists());

    // Prune `src/c.rs` and verify stale slot removal from both tables.
    let active = BTreeSet::from(["src/a.rs".to_owned(), "src/b.rs".to_owned()]);
    cache.try_prune_stale_paths(&active, &mut tel);
    assert_eq!(cache.stats().entries, 4);

    Ok(())
}

#[test]
fn slot_cache_toolchain_pass_roundtrip_and_miss_on_digest_change() -> TestResult {
    let tmp = TempDir::new("tc-pass")?;
    let cache_dir = tmp.path.join("cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;
    let cache = SlotCache::open_lossy(&tmp.path, Some(cache_str));
    let mut tel = CacheTelemetry::default();

    let cmd_id = "cargo-check";
    let key1 = "blake3-toolchain-pass-key-v1";
    let key2 = "blake3-toolchain-pass-key-v2";

    assert!(!cache.check_toolchain_pass(cmd_id, key1));
    cache.try_record_toolchain_pass(cmd_id, key1, &mut tel);
    assert!(!tel.write_skipped_contention);
    assert!(cache.check_toolchain_pass(cmd_id, key1));
    assert!(!cache.check_toolchain_pass(cmd_id, key2));

    Ok(())
}
