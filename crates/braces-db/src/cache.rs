use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use braces_ir::{CachedFileUnit, FileSigSummary};
use redb::{
    Database, ReadOnlyDatabase, ReadTransaction, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, TableDefinition, WriteTransaction,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const SIG_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sig_slots_v3");
const UNIT_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("unit_slots_v3");
const TOOLCHAIN_PASS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("toolchain_pass_v3");
const FRAMED_SLOT_TAG: u8 = 0x1e;

/// Summary statistics for the content-addressed `redb` cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatsSummary {
    pub entries: u64,
    pub db_path: PathBuf,
}

/// Non-fatal cache hit and write-contention counters (never affects verdict).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheTelemetry {
    pub sig_hits: usize,
    pub sig_misses: usize,
    pub unit_hits: usize,
    pub unit_misses: usize,
    pub write_skipped_contention: bool,
}

/// Daemon-free, lock-free-read, best-effort-write `O(N_files)` path-slotted cache.
///
/// Reads use [`ReadOnlyDatabase`] for concurrent multi-process sharing. Writes acquire
/// an ephemeral read-write handle and immediately skip (`0ms` wait) on lock contention.
/// No public method returns `Err`; cache state is 100% transparent to verification verdicts.
pub struct SlotCache {
    ro: Mutex<Option<ReadOnlyDatabase>>,
    db_path: PathBuf,
}

/// Resolves the cache directory without polluting target repository working trees.
#[must_use]
pub fn resolve_cache_dir(repo_root: &Path, explicit_cache_dir: Option<&str>) -> PathBuf {
    if let Some(raw) = explicit_cache_dir {
        let p = Path::new(raw);
        return if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        };
    }
    let canonical = fs::canonicalize(repo_root).unwrap_or_else(|_| {
        std::env::current_dir()
            .map_or_else(|_| repo_root.to_path_buf(), |cwd| cwd.join(repo_root))
    });
    let git_dir = canonical.join(".git");
    if git_dir.is_dir() {
        return git_dir.join("braces");
    }
    let root_hash = blake3::hash(canonical.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    std::env::temp_dir()
        .join("braces-cache")
        .join(&root_hash[..16])
}

impl SlotCache {
    /// Opens `cache_v3.redb` in shared read-only mode; never fails or deletes the database file.
    #[must_use]
    pub fn open_lossy(repo_root: &Path, explicit_cache_dir: Option<&str>) -> Self {
        let dir = resolve_cache_dir(repo_root, explicit_cache_dir);
        let _ = fs::create_dir_all(&dir);
        let db_path = dir.join("cache_v3.redb");
        let ro = try_open_ro(&db_path).or_else(|| {
            if !db_path.exists()
                && let Ok(db) = Database::create(&db_path)
            {
                let _ = init_tables(&db);
                drop(db);
                return try_open_ro(&db_path);
            }
            None
        });
        Self {
            ro: Mutex::new(ro),
            db_path,
        }
    }

    /// Returns the filesystem path to the underlying `redb` database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Looks up cached file signature summaries matching `(rel_path, cache_key)`.
    #[must_use]
    pub fn get_sig_slots(&self, queries: &[(String, String)]) -> BTreeMap<String, FileSigSummary> {
        if queries.is_empty() {
            return BTreeMap::new();
        }
        self.get_slots(SIG_SLOTS_TABLE, queries)
    }

    /// Reads stored signature summaries for specific paths regardless of cache key.
    #[must_use]
    pub fn get_any_sig_slots(&self, paths: &[String]) -> BTreeMap<String, FileSigSummary> {
        let mut out = BTreeMap::new();
        if paths.is_empty() {
            return out;
        }
        let Ok(guard) = self.ro.lock() else {
            return out;
        };
        let Some(ro) = guard.as_ref() else {
            return out;
        };
        let Ok(read_txn) = ro.begin_read() else {
            return out;
        };
        let Ok(table) = read_txn.open_table(SIG_SLOTS_TABLE) else {
            return out;
        };
        for rel in paths {
            if let Ok(Some(val)) = table.get(rel.as_str())
                && let Some(summary) = decode_any_slot::<FileSigSummary>(val.value())
            {
                out.insert(rel.clone(), summary);
            }
        }
        out
    }

    /// Reads all stored signature summaries regardless of key (for reverse-dependency indexing).
    #[must_use]
    pub fn list_all_sig_slots(&self) -> BTreeMap<String, FileSigSummary> {
        let Ok(guard) = self.ro.lock() else {
            return BTreeMap::new();
        };
        let Some(ro) = guard.as_ref() else {
            return BTreeMap::new();
        };
        let Ok(read_txn) = ro.begin_read() else {
            return BTreeMap::new();
        };
        let Ok(table) = read_txn.open_table(SIG_SLOTS_TABLE) else {
            return BTreeMap::new();
        };
        let Ok(iter) = table.iter() else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for item in iter.flatten() {
            let (k, v) = item;
            if let Some(summary) = decode_any_slot::<FileSigSummary>(v.value()) {
                out.insert(k.value().to_string(), summary);
            }
        }
        out
    }

    /// Best-effort write of signature summary slots; skips in `0ms` on write lock contention.
    pub fn try_put_sig_slots(
        &self,
        entries: &[(String, String, FileSigSummary)],
        tel: &mut CacheTelemetry,
    ) {
        if entries.is_empty() {
            return;
        }
        self.try_put_slots(SIG_SLOTS_TABLE, entries, tel);
    }

    /// Looks up cached analysis units matching `(rel_path, cache_key)`.
    #[must_use]
    pub fn get_unit_slots(&self, queries: &[(String, String)]) -> BTreeMap<String, CachedFileUnit> {
        if queries.is_empty() {
            return BTreeMap::new();
        }
        self.get_slots(UNIT_SLOTS_TABLE, queries)
    }

    /// Best-effort write of analysis unit slots; skips in `0ms` on write lock contention.
    pub fn try_put_unit_slots(
        &self,
        entries: &[(String, String, CachedFileUnit)],
        tel: &mut CacheTelemetry,
    ) {
        if entries.is_empty() {
            return;
        }
        self.try_put_slots(UNIT_SLOTS_TABLE, entries, tel);
    }

    /// Best-effort pruning of deleted file slots; skips if no stale keys or write lock is busy.
    pub fn try_prune_stale_paths(
        &self,
        active_paths: &BTreeSet<String>,
        tel: &mut CacheTelemetry,
    ) -> usize {
        let (stale_sig, stale_unit) = self.find_all_stale_keys(active_paths);
        if stale_sig.is_empty() && stale_unit.is_empty() {
            return 0;
        }
        let mut removed_count = 0usize;
        self.try_with_writable(tel, |db| {
            let write_txn = db.begin_write().ok()?;
            let mut removed = BTreeSet::new();
            remove_keys(&write_txn, SIG_SLOTS_TABLE, &stale_sig, &mut removed)?;
            remove_keys(&write_txn, UNIT_SLOTS_TABLE, &stale_unit, &mut removed)?;
            write_txn.commit().ok()?;
            removed_count = removed.len();
            Some(())
        });
        removed_count
    }

    /// Returns `true` when `cmd_id` already passed for the exact `merkle_key`.
    #[must_use]
    pub fn check_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> bool {
        let Ok(guard) = self.ro.lock() else {
            return false;
        };
        let Some(ro) = guard.as_ref() else {
            return false;
        };
        let Ok(read_txn) = ro.begin_read() else {
            return false;
        };
        let Ok(table) = read_txn.open_table(TOOLCHAIN_PASS_TABLE) else {
            return false;
        };
        table
            .get(cmd_id)
            .ok()
            .flatten()
            .is_some_and(|g| g.value() == merkle_key)
    }

    /// Best-effort write of passing `merkle_key` for `cmd_id`; skips on contention.
    pub fn try_record_toolchain_pass(
        &self,
        cmd_id: &str,
        merkle_key: &str,
        tel: &mut CacheTelemetry,
    ) {
        self.try_with_writable(tel, |db| {
            let write_txn = db.begin_write().ok()?;
            {
                let mut table = write_txn.open_table(TOOLCHAIN_PASS_TABLE).ok()?;
                table.insert(cmd_id, merkle_key).ok()?;
            }
            write_txn.commit().ok()?;
            Some(())
        });
    }

    /// Returns cached entry count and path (returns `0` if database is unavailable).
    #[must_use]
    pub fn stats(&self) -> CacheStatsSummary {
        let entries = self.read_entry_count().unwrap_or(0);
        CacheStatsSummary {
            entries,
            db_path: self.db_path.clone(),
        }
    }

    fn read_entry_count(&self) -> Option<u64> {
        let guard = self.ro.lock().ok()?;
        let ro = guard.as_ref()?;
        let read_txn = ro.begin_read().ok()?;
        let sig_len = read_txn.open_table(SIG_SLOTS_TABLE).ok()?.len().ok()?;
        let unit_len = read_txn.open_table(UNIT_SLOTS_TABLE).ok()?.len().ok()?;
        Some(sig_len.saturating_add(unit_len))
    }

    fn find_all_stale_keys(&self, active_paths: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
        let Ok(guard) = self.ro.lock() else {
            return (Vec::new(), Vec::new());
        };
        let Some(ro) = guard.as_ref() else {
            return (Vec::new(), Vec::new());
        };
        let Ok(read_txn) = ro.begin_read() else {
            return (Vec::new(), Vec::new());
        };
        let sig = find_stale_keys(&read_txn, SIG_SLOTS_TABLE, active_paths);
        let unit = find_stale_keys(&read_txn, UNIT_SLOTS_TABLE, active_paths);
        (sig, unit)
    }

    fn get_slots<T: DeserializeOwned>(
        &self,
        def: TableDefinition<&str, &[u8]>,
        queries: &[(String, String)],
    ) -> BTreeMap<String, T> {
        let mut found = BTreeMap::new();
        let Ok(guard) = self.ro.lock() else {
            return found;
        };
        let Some(ro) = guard.as_ref() else {
            return found;
        };
        let Ok(read_txn) = ro.begin_read() else {
            return found;
        };
        let Ok(table) = read_txn.open_table(def) else {
            return found;
        };
        for (rel_path, expected_key) in queries {
            if let Ok(Some(val_guard)) = table.get(rel_path.as_str())
                && let Some(payload) = decode_matching_slot(val_guard.value(), expected_key)
            {
                found.insert(rel_path.clone(), payload);
            }
        }
        found
    }

    fn try_put_slots<T: Serialize>(
        &self,
        def: TableDefinition<&str, &[u8]>,
        entries: &[(String, String, T)],
        tel: &mut CacheTelemetry,
    ) {
        self.try_with_writable(tel, |db| {
            let write_txn = db.begin_write().ok()?;
            {
                let mut table = write_txn.open_table(def).ok()?;
                let mut buf = Vec::new();
                for (rel_path, cache_key, payload) in entries {
                    buf.clear();
                    encode_framed_slot(cache_key, payload, &mut buf)?;
                    table.insert(rel_path.as_str(), buf.as_slice()).ok()?;
                }
            }
            write_txn.commit().ok()?;
            Some(())
        });
    }

    fn try_with_writable(&self, tel: &mut CacheTelemetry, op: impl FnOnce(&Database) -> Option<()>) {
        let Ok(mut guard) = self.ro.lock() else {
            tel.write_skipped_contention = true;
            return;
        };
        let _ = guard.take();
        let db_res = if self.db_path.exists() {
            Database::open(&self.db_path)
        } else {
            Database::create(&self.db_path)
        };
        match db_res {
            Ok(db) => {
                let ready = all_tables_exist(&db) || init_tables(&db).is_ok();
                if !ready || op(&db).is_none() {
                    tel.write_skipped_contention = true;
                }
                drop(db);
            }
            Err(_) => {
                tel.write_skipped_contention = true;
            }
        }
        *guard = try_open_ro(&self.db_path);
    }
}

fn try_open_ro(db_path: &Path) -> Option<ReadOnlyDatabase> {
    let meta = db_path.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let ro = ReadOnlyDatabase::open(db_path).ok()?;
    all_tables_exist(&ro).then_some(ro)
}

fn all_tables_exist(db: &impl ReadableDatabase) -> bool {
    let Ok(read_txn) = db.begin_read() else {
        return false;
    };
    read_txn.open_table(SIG_SLOTS_TABLE).is_ok()
        && read_txn.open_table(UNIT_SLOTS_TABLE).is_ok()
        && read_txn.open_table(TOOLCHAIN_PASS_TABLE).is_ok()
}

fn init_tables(db: &Database) -> Result<(), ()> {
    let write_txn = db.begin_write().map_err(|_| ())?;
    {
        let _ = write_txn.open_table(SIG_SLOTS_TABLE).map_err(|_| ())?;
        let _ = write_txn.open_table(UNIT_SLOTS_TABLE).map_err(|_| ())?;
        let _ = write_txn.open_table(TOOLCHAIN_PASS_TABLE).map_err(|_| ())?;
    }
    write_txn.commit().map_err(|_| ())
}

fn find_stale_keys(
    read_txn: &ReadTransaction,
    def: TableDefinition<&str, &[u8]>,
    active_paths: &BTreeSet<String>,
) -> Vec<String> {
    let Ok(table) = read_txn.open_table(def) else {
        return Vec::new();
    };
    let Ok(iter) = table.iter() else {
        return Vec::new();
    };
    iter.flatten()
        .map(|(k, _)| k.value().to_string())
        .filter(|k| !active_paths.contains(k))
        .collect()
}

fn remove_keys(
    write_txn: &WriteTransaction,
    def: TableDefinition<&str, &[u8]>,
    keys: &[String],
    removed: &mut BTreeSet<String>,
) -> Option<()> {
    let mut table = write_txn.open_table(def).ok()?;
    for key in keys {
        table.remove(key.as_str()).ok()?;
        removed.insert(key.clone());
    }
    Some(())
}

fn encode_framed_slot<T: Serialize>(
    cache_key: &str,
    payload: &T,
    out: &mut Vec<u8>,
) -> Option<()> {
    out.push(FRAMED_SLOT_TAG);
    out.extend_from_slice(cache_key.as_bytes());
    out.push(0);
    serde_json::to_writer(out, payload).ok()
}

fn decode_matching_slot<T: DeserializeOwned>(raw: &[u8], expected_key: &str) -> Option<T> {
    let rest = raw.strip_prefix(&[FRAMED_SLOT_TAG])?;
    let sep = rest.iter().position(|&b| b == 0)?;
    if &rest[..sep] != expected_key.as_bytes() {
        return None;
    }
    serde_json::from_slice(&rest[sep + 1..]).ok()
}

fn decode_any_slot<T: DeserializeOwned>(raw: &[u8]) -> Option<T> {
    let rest = raw.strip_prefix(&[FRAMED_SLOT_TAG])?;
    let sep = rest.iter().position(|&b| b == 0)?;
    serde_json::from_slice(&rest[sep + 1..]).ok()
}
