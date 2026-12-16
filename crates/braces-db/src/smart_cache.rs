use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use braces_ir::{CachedFileUnit, DaemonConfig, FileSigSummary};

use crate::daemon_rpc::DaemonClient;
use crate::{ContentCache, DbError};

/// Dual-mode cache facade: prefers live `bracesd` daemon, transparently falling back to `redb`.
pub enum SmartCache {
    Daemon(DaemonClient),
    Embedded(ContentCache),
}

impl SmartCache {
    /// Connects to `bracesd` when available, otherwise opens local `ContentCache`.
    pub fn open(repo_root: &Path, cfg: &DaemonConfig) -> Result<Self, DbError> {
        if cfg.enabled
            && let Some(client) = DaemonClient::try_connect(repo_root, cfg.cache_dir.as_deref())
        {
            return Ok(Self::Daemon(client));
        }
        Ok(Self::Embedded(ContentCache::open(
            repo_root,
            cfg.cache_dir.as_deref(),
        )?))
    }

    /// Reads cached signature summary slots from daemon or `redb`.
    pub fn get_sig_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, FileSigSummary>, DbError> {
        match self {
            Self::Daemon(client) => client.get_sig_slots(queries),
            Self::Embedded(cache) => cache.get_sig_slots(queries),
        }
    }

    /// Stores signature summary slots to daemon or `redb`.
    pub fn put_sig_slots(
        &self,
        entries: &[(String, String, FileSigSummary)],
    ) -> Result<(), DbError> {
        match self {
            Self::Daemon(client) => client.put_sig_slots(entries),
            Self::Embedded(cache) => cache.put_sig_slots(entries),
        }
    }

    /// Reads cached analysis unit slots from daemon or `redb`.
    pub fn get_unit_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        match self {
            Self::Daemon(client) => client.get_unit_slots(queries),
            Self::Embedded(cache) => cache.get_unit_slots(queries),
        }
    }

    /// Stores analysis unit slots to daemon or `redb`.
    pub fn put_unit_slots(
        &self,
        entries: &[(String, String, CachedFileUnit)],
    ) -> Result<(), DbError> {
        match self {
            Self::Daemon(client) => client.put_unit_slots(entries),
            Self::Embedded(cache) => cache.put_unit_slots(entries),
        }
    }

    /// Prunes deleted file slots from daemon memory and `redb`.
    pub fn prune_stale_paths(&self, active_paths: &BTreeSet<String>) -> Result<usize, DbError> {
        match self {
            Self::Daemon(client) => client.prune_stale_paths(active_paths),
            Self::Embedded(cache) => cache.prune_stale_paths(active_paths),
        }
    }

    /// Checks whether `cmd_id` already passed for `merkle_key`.
    pub fn check_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<bool, DbError> {
        match self {
            Self::Daemon(client) => client.check_toolchain_pass(cmd_id, merkle_key),
            Self::Embedded(cache) => cache.check_toolchain_pass(cmd_id, merkle_key),
        }
    }

    /// Persists a passing `merkle_key` for `cmd_id`.
    pub fn record_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<(), DbError> {
        match self {
            Self::Daemon(client) => client.record_toolchain_pass(cmd_id, merkle_key),
            Self::Embedded(cache) => cache.record_toolchain_pass(cmd_id, merkle_key),
        }
    }
}
