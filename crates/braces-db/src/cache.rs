use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::CachedFileUnit;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::DbError;

const UNITS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("cached_file_units_v2");

/// Summary statistics for the content-addressed `redb` cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatsSummary {
    pub entries: u64,
    pub db_path: PathBuf,
}

/// Content-addressed `redb` persistent cache for parsed file analysis units.
pub struct ContentCache {
    db: Database,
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
    let git_dir = repo_root.join(".git");
    if git_dir.is_dir() {
        return git_dir.join("braces");
    }
    let root_hash = blake3::hash(repo_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    std::env::temp_dir()
        .join("braces-cache")
        .join(&root_hash[..16])
}

/// Computes a deterministic `BLAKE3` key binding config, repo-relative path, and file content.
#[must_use]
pub fn compute_unit_cache_key(config_hash: &str, rel_path: &str, content: &str) -> String {
    let content_hash = blake3::hash(content.as_bytes()).to_hex().to_string();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:unit:v2\0");
    hasher.update(config_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(content_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

impl ContentCache {
    /// Opens or initializes `cache_v2.redb` inside the resolved cache directory.
    pub fn open(repo_root: &Path, explicit_cache_dir: Option<&str>) -> Result<Self, DbError> {
        let dir = resolve_cache_dir(repo_root, explicit_cache_dir);
        fs::create_dir_all(&dir)?;
        let db_path = dir.join("cache_v2.redb");
        let db = Database::create(&db_path).map_err(Box::new)?;
        let txn = db.begin_write().map_err(Box::new)?;
        {
            let _table = txn.open_table(UNITS_TABLE).map_err(Box::new)?;
        }
        txn.commit().map_err(Box::new)?;
        Ok(Self { db, db_path })
    }

    /// Returns the filesystem path to the underlying `redb` database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Looks up cached file units for `keys` in a single read transaction.
    pub fn get_many(&self, keys: &[String]) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        let read_txn = self.db.begin_read().map_err(Box::new)?;
        let table = read_txn.open_table(UNITS_TABLE).map_err(Box::new)?;
        let mut found = BTreeMap::new();
        for key in keys {
            if let Some(guard) = table.get(key.as_str()).map_err(Box::new)? {
                let unit: CachedFileUnit = serde_json::from_slice(guard.value())?;
                found.insert(key.clone(), unit);
            }
        }
        Ok(found)
    }

    /// Inserts or updates cached file units in a single ACID write transaction.
    pub fn put_many(&self, entries: &[(String, CachedFileUnit)]) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }
        let write_txn = self.db.begin_write().map_err(Box::new)?;
        {
            let mut table = write_txn.open_table(UNITS_TABLE).map_err(Box::new)?;
            for (key, unit) in entries {
                let bytes = serde_json::to_vec(unit)?;
                table.insert(key.as_str(), bytes.as_slice()).map_err(Box::new)?;
            }
        }
        write_txn.commit().map_err(Box::new)?;
        Ok(())
    }

    /// Returns total cached entries and database path.
    pub fn stats(&self) -> Result<CacheStatsSummary, DbError> {
        let read_txn = self.db.begin_read().map_err(Box::new)?;
        let table = read_txn.open_table(UNITS_TABLE).map_err(Box::new)?;
        let entries = table.len().map_err(Box::new)?;
        Ok(CacheStatsSummary {
            entries,
            db_path: self.db_path.clone(),
        })
    }
}
