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

use crate::DbError;

const SIG_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sig_slots_v3");
const UNIT_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("unit_slots_v3");
const TOOLCHAIN_PASS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("toolchain_pass_v3");
const FRAMED_SLOT_TAG: u8 = 0x1e;

enum CacheHandle {
    ReadOnly(ReadOnlyDatabase),
    ReadWrite(Database),
    Closed,
}

/// Path-slotted cache entry holding the content-addressed key alongside the cached payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SlottedRecord<T> {
    pub cache_key: String,
    pub payload: T,
}

/// Summary statistics for the content-addressed `redb` cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatsSummary {
    pub entries: u64,
    pub db_path: PathBuf,
}

/// Content-addressed `redb` persistent cache with `O(N_files)` path-slotted tables.
///
/// Opens existing databases via [`ReadOnlyDatabase`] so read-only hot scans incur zero
/// `F_FULLFSYNC` overhead on open or drop, upgrading lazily to [`Database`] on first write.
pub struct ContentCache {
    handle: Mutex<CacheHandle>,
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

impl ContentCache {
    /// Opens or initializes `cache_v3.redb` inside the resolved cache directory.
    ///
    /// Uses [`ReadOnlyDatabase`] when the file and all required tables already exist,
    /// deferring read-write open until the first mutation.
    pub fn open(repo_root: &Path, explicit_cache_dir: Option<&str>) -> Result<Self, DbError> {
        let dir = resolve_cache_dir(repo_root, explicit_cache_dir);
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
        let db_path = dir.join("cache_v3.redb");
        let has_existing_db = db_path
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
        if has_existing_db
            && let Ok(ro) = ReadOnlyDatabase::open(&db_path)
            && all_tables_exist(&ro)
        {
            return Ok(Self {
                handle: Mutex::new(CacheHandle::ReadOnly(ro)),
                db_path,
            });
        }
        let db = open_or_create_rw(&db_path)?;
        if !all_tables_exist(&db) {
            init_tables(&db)?;
        }
        Ok(Self {
            handle: Mutex::new(CacheHandle::ReadWrite(db)),
            db_path,
        })
    }

    /// Returns the filesystem path to the underlying `redb` database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Looks up cached file signature summaries matching `(rel_path, cache_key)`.
    pub fn get_sig_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, FileSigSummary>, DbError> {
        if queries.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.get_slots(SIG_SLOTS_TABLE, queries)
    }

    /// Overwrites signature summary slots for `(rel_path, cache_key, summary)` in one transaction.
    pub fn put_sig_slots(
        &self,
        entries: &[(String, String, FileSigSummary)],
    ) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.put_slots(SIG_SLOTS_TABLE, entries)
    }

    /// Looks up cached analysis units matching `(rel_path, cache_key)`.
    pub fn get_unit_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        if queries.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.get_slots(UNIT_SLOTS_TABLE, queries)
    }

    /// Overwrites analysis unit slots for `(rel_path, cache_key, unit)` in one transaction.
    pub fn put_unit_slots(
        &self,
        entries: &[(String, String, CachedFileUnit)],
    ) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.put_slots(UNIT_SLOTS_TABLE, entries)
    }

    /// Removes slotted signature and unit entries whose paths are not in `active_paths`.
    ///
    /// Inspects keys in a read-only transaction first and skips upgrading to read-write
    /// when no stale paths are present.
    pub fn prune_stale_paths(&self, active_paths: &BTreeSet<String>) -> Result<usize, DbError> {
        let mut guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let (stale_sig, stale_unit) = {
            let read_txn = begin_read_locked(&guard)?;
            let sig = find_stale_keys(&read_txn, SIG_SLOTS_TABLE, active_paths)?;
            let unit = find_stale_keys(&read_txn, UNIT_SLOTS_TABLE, active_paths)?;
            (sig, unit)
        };
        if stale_sig.is_empty() && stale_unit.is_empty() {
            return Ok(0);
        }
        let db = ensure_writable(&mut guard, &self.db_path)?;
        let write_txn = db.begin_write().map_err(Box::new)?;
        let mut removed = BTreeSet::new();
        remove_keys(&write_txn, SIG_SLOTS_TABLE, &stale_sig, &mut removed)?;
        remove_keys(&write_txn, UNIT_SLOTS_TABLE, &stale_unit, &mut removed)?;
        write_txn.commit().map_err(Box::new)?;
        Ok(removed.len())
    }

    /// Returns `true` when `cmd_id` already passed for the exact `merkle_key`.
    pub fn check_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<bool, DbError> {
        let guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let read_txn = begin_read_locked(&guard)?;
        let table = read_txn.open_table(TOOLCHAIN_PASS_TABLE).map_err(Box::new)?;
        let matched = table
            .get(cmd_id)
            .map_err(Box::new)?
            .is_some_and(|g| g.value() == merkle_key);
        Ok(matched)
    }

    /// Persists the passing `merkle_key` for `cmd_id` in `TOOLCHAIN_PASS_TABLE`.
    pub fn record_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<(), DbError> {
        let mut guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let db = ensure_writable(&mut guard, &self.db_path)?;
        let write_txn = db.begin_write().map_err(Box::new)?;
        {
            let mut table = write_txn
                .open_table(TOOLCHAIN_PASS_TABLE)
                .map_err(Box::new)?;
            table.insert(cmd_id, merkle_key).map_err(Box::new)?;
        }
        write_txn.commit().map_err(Box::new)?;
        Ok(())
    }

    /// Returns total cached entries across active slot tables and the database path.
    pub fn stats(&self) -> Result<CacheStatsSummary, DbError> {
        let guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let read_txn = begin_read_locked(&guard)?;
        let sig_len = read_txn
            .open_table(SIG_SLOTS_TABLE)
            .map_err(Box::new)?
            .len()
            .map_err(Box::new)?;
        let unit_len = read_txn
            .open_table(UNIT_SLOTS_TABLE)
            .map_err(Box::new)?
            .len()
            .map_err(Box::new)?;
        Ok(CacheStatsSummary {
            entries: sig_len.saturating_add(unit_len),
            db_path: self.db_path.clone(),
        })
    }

    fn get_slots<T: DeserializeOwned>(
        &self,
        def: TableDefinition<&str, &[u8]>,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, T>, DbError> {
        let guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let read_txn = begin_read_locked(&guard)?;
        let table = read_txn.open_table(def).map_err(Box::new)?;
        let mut found = BTreeMap::new();
        for (rel_path, expected_key) in queries {
            if let Some(val_guard) = table.get(rel_path.as_str()).map_err(Box::new)?
                && let Some(payload) = decode_matching_slot(val_guard.value(), expected_key)
            {
                found.insert(rel_path.clone(), payload);
            }
        }
        Ok(found)
    }

    fn put_slots<T: Serialize>(
        &self,
        def: TableDefinition<&str, &[u8]>,
        entries: &[(String, String, T)],
    ) -> Result<(), DbError> {
        let mut guard = self.handle.lock().map_err(|_| lock_poisoned_err())?;
        let db = ensure_writable(&mut guard, &self.db_path)?;
        let write_txn = db.begin_write().map_err(Box::new)?;
        {
            let mut table = write_txn.open_table(def).map_err(Box::new)?;
            let mut buf = Vec::new();
            for (rel_path, cache_key, payload) in entries {
                buf.clear();
                encode_framed_slot(cache_key, payload, &mut buf)?;
                table
                    .insert(rel_path.as_str(), buf.as_slice())
                    .map_err(Box::new)?;
            }
        }
        write_txn.commit().map_err(Box::new)?;
        Ok(())
    }
}

fn open_or_create_rw(db_path: &Path) -> Result<Database, DbError> {
    let has_existing_db = db_path
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0);
    if has_existing_db {
        match Database::open(db_path) {
            Ok(db) => return Ok(db),
            Err(err @ redb::DatabaseError::DatabaseAlreadyOpen) => {
                return Err(DbError::from(Box::new(err)));
            }
            Err(_) => {
                let _ = fs::remove_file(db_path);
            }
        }
    }
    Database::create(db_path)
        .map_err(Box::new)
        .map_err(DbError::from)
}

fn begin_read_locked(handle: &CacheHandle) -> Result<ReadTransaction, DbError> {
    match handle {
        CacheHandle::ReadOnly(ro) => ro.begin_read().map_err(Box::new).map_err(DbError::from),
        CacheHandle::ReadWrite(rw) => rw.begin_read().map_err(Box::new).map_err(DbError::from),
        CacheHandle::Closed => Err(DbError::DaemonRemote("cache handle is closed".into())),
    }
}

fn ensure_writable<'a>(
    handle: &'a mut CacheHandle,
    db_path: &Path,
) -> Result<&'a Database, DbError> {
    if !matches!(handle, CacheHandle::ReadWrite(_)) {
        *handle = CacheHandle::Closed;
        let db = open_or_create_rw(db_path)?;
        if !all_tables_exist(&db) {
            init_tables(&db)?;
        }
        *handle = CacheHandle::ReadWrite(db);
    }
    match handle {
        CacheHandle::ReadWrite(db) => Ok(db),
        CacheHandle::ReadOnly(_) | CacheHandle::Closed => {
            Err(DbError::DaemonRemote("cache handle upgrade failed".into()))
        }
    }
}

fn lock_poisoned_err() -> DbError {
    DbError::DaemonRemote("cache handle mutex poisoned".into())
}

fn all_tables_exist<D: ReadableDatabase>(db: &D) -> bool {
    let Ok(read_txn) = db.begin_read() else {
        return false;
    };
    read_txn.open_table(SIG_SLOTS_TABLE).is_ok()
        && read_txn.open_table(UNIT_SLOTS_TABLE).is_ok()
        && read_txn.open_table(TOOLCHAIN_PASS_TABLE).is_ok()
}

fn init_tables(db: &Database) -> Result<(), DbError> {
    let txn = db.begin_write().map_err(Box::new)?;
    {
        let _sig = txn.open_table(SIG_SLOTS_TABLE).map_err(Box::new)?;
        let _unit = txn.open_table(UNIT_SLOTS_TABLE).map_err(Box::new)?;
        let _tc = txn.open_table(TOOLCHAIN_PASS_TABLE).map_err(Box::new)?;
    }
    txn.commit().map_err(Box::new)?;
    Ok(())
}

fn encode_framed_slot<T: Serialize>(
    cache_key: &str,
    payload: &T,
    buf: &mut Vec<u8>,
) -> Result<(), DbError> {
    buf.push(FRAMED_SLOT_TAG);
    buf.extend_from_slice(cache_key.as_bytes());
    buf.push(FRAMED_SLOT_TAG);
    serde_json::to_writer(buf, payload)?;
    Ok(())
}

fn decode_matching_slot<T: DeserializeOwned>(raw: &[u8], expected_key: &str) -> Option<T> {
    if let Some(rest) = raw.strip_prefix(&[FRAMED_SLOT_TAG])
        && let Some(sep) = rest.iter().position(|&b| b == FRAMED_SLOT_TAG)
    {
        if &rest[..sep] != expected_key.as_bytes() {
            return None;
        }
        return serde_json::from_slice(&rest[sep + 1..]).ok();
    }
    let rec = serde_json::from_slice::<SlottedRecord<T>>(raw).ok()?;
    (rec.cache_key == expected_key).then_some(rec.payload)
}

fn find_stale_keys(
    read_txn: &ReadTransaction,
    def: TableDefinition<&str, &[u8]>,
    active_paths: &BTreeSet<String>,
) -> Result<Vec<String>, DbError> {
    let table = read_txn.open_table(def).map_err(Box::new)?;
    let mut stale = Vec::new();
    for entry in table.iter().map_err(Box::new)? {
        let (key_guard, _) = entry.map_err(Box::new)?;
        let key = key_guard.value();
        if !active_paths.contains(key) {
            stale.push(key.to_string());
        }
    }
    Ok(stale)
}

fn remove_keys(
    write_txn: &WriteTransaction,
    def: TableDefinition<&str, &[u8]>,
    stale_keys: &[String],
    removed: &mut BTreeSet<String>,
) -> Result<(), DbError> {
    if stale_keys.is_empty() {
        return Ok(());
    }
    let mut table = write_txn.open_table(def).map_err(Box::new)?;
    for key in stale_keys {
        table.remove(key.as_str()).map_err(Box::new)?;
        removed.insert(key.clone());
    }
    Ok(())
}
