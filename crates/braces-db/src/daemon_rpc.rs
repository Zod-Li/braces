use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use braces_ir::{CachedFileUnit, FileSigSummary};
use serde::{Deserialize, Serialize};

use crate::DbError;
use crate::cache::resolve_cache_dir;

/// Protocol version negotiated via `Ping`/`Pong` to reject stale `bracesd` daemons across upgrades.
pub const DAEMON_PROTOCOL_VERSION: u32 = 2;

/// IPC request protocol exchanged with `bracesd` over a Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    Shutdown,
    GetSigSlots {
        queries: Vec<(String, String)>,
    },
    PutSigSlots {
        entries: Vec<(String, String, FileSigSummary)>,
    },
    GetUnitSlots {
        queries: Vec<(String, String)>,
    },
    PutUnitSlots {
        entries: Vec<(String, String, CachedFileUnit)>,
    },
    PruneStalePaths {
        active_paths: BTreeSet<String>,
    },
    CheckToolchainPass {
        cmd_id: String,
        merkle_key: String,
    },
    RecordToolchainPass {
        cmd_id: String,
        merkle_key: String,
    },
}

/// Live status payload returned by `bracesd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub entries: u64,
    pub in_memory_items: usize,
    pub socket_path: PathBuf,
    pub db_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum DaemonResponse {
    Pong {
        #[serde(default)]
        protocol_version: u32,
    },
    Status {
        entries: u64,
        in_memory_items: usize,
        db_path: String,
    },
    Stopped,
    Units {
        units: BTreeMap<String, CachedFileUnit>,
    },
    SigSlots {
        slots: BTreeMap<String, FileSigSummary>,
    },
    Pruned {
        count: usize,
    },
    PassHit {
        matched: bool,
    },
    Ack,
    Error {
        message: String,
    },
}

/// Resolves the `bracesd` Unix domain socket path for `repo_root`.
#[must_use]
pub fn resolve_socket_path(repo_root: &Path, explicit_cache_dir: Option<&str>) -> PathBuf {
    resolve_cache_dir(repo_root, explicit_cache_dir).join("bracesd.sock")
}

/// Thin IPC client connecting to an active `bracesd` Unix socket.
pub struct DaemonClient {
    socket_path: PathBuf,
}

impl DaemonClient {
    /// Connects to `bracesd` if a responsive socket exists, returning `None` otherwise.
    #[must_use]
    pub fn try_connect(repo_root: &Path, explicit_cache_dir: Option<&str>) -> Option<Self> {
        let socket_path = resolve_socket_path(repo_root, explicit_cache_dir);
        if !socket_path.exists() {
            return None;
        }
        let client = Self { socket_path };
        match client.send(&DaemonRequest::Ping) {
            Ok(DaemonResponse::Pong { protocol_version })
                if protocol_version == DAEMON_PROTOCOL_VERSION =>
            {
                Some(client)
            }
            Ok(DaemonResponse::Pong { .. }) => {
                let _ = client.send(&DaemonRequest::Shutdown);
                None
            }
            _ => None,
        }
    }

    /// Queries live daemon cache counts.
    pub fn status(&self) -> Result<DaemonStatus, DbError> {
        match self.send(&DaemonRequest::Status)? {
            DaemonResponse::Status {
                entries,
                in_memory_items,
                db_path,
            } => Ok(DaemonStatus {
                running: true,
                entries,
                in_memory_items,
                socket_path: self.socket_path.clone(),
                db_path: PathBuf::from(db_path),
            }),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote("unexpected response to status".into())),
        }
    }

    /// Sends a graceful shutdown signal to `bracesd`.
    pub fn shutdown(&self) -> Result<(), DbError> {
        match self.send(&DaemonRequest::Shutdown)? {
            DaemonResponse::Stopped => Ok(()),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote("unexpected response to shutdown".into())),
        }
    }

    /// Reads cached signature summaries matching `(rel_path, cache_key)`.
    pub fn get_sig_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, FileSigSummary>, DbError> {
        let req = DaemonRequest::GetSigSlots {
            queries: queries.to_vec(),
        };
        match self.send(&req)? {
            DaemonResponse::SigSlots { slots } => Ok(slots),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote(
                "unexpected response to get_sig_slots".into(),
            )),
        }
    }

    /// Persists signature summary slots into `bracesd` L1 + `redb` L2.
    pub fn put_sig_slots(
        &self,
        entries: &[(String, String, FileSigSummary)],
    ) -> Result<(), DbError> {
        let req = DaemonRequest::PutSigSlots {
            entries: entries.to_vec(),
        };
        self.expect_ack(&req, "put_sig_slots")
    }

    /// Reads cached analysis unit slots matching `(rel_path, cache_key)`.
    pub fn get_unit_slots(
        &self,
        queries: &[(String, String)],
    ) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        let req = DaemonRequest::GetUnitSlots {
            queries: queries.to_vec(),
        };
        match self.send(&req)? {
            DaemonResponse::Units { units } => Ok(units),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote(
                "unexpected response to get_unit_slots".into(),
            )),
        }
    }

    /// Persists analysis unit slots into `bracesd` L1 + `redb` L2.
    pub fn put_unit_slots(
        &self,
        entries: &[(String, String, CachedFileUnit)],
    ) -> Result<(), DbError> {
        let req = DaemonRequest::PutUnitSlots {
            entries: entries.to_vec(),
        };
        self.expect_ack(&req, "put_unit_slots")
    }

    /// Prunes stale paths from both `bracesd` memory and `redb`.
    pub fn prune_stale_paths(&self, active_paths: &BTreeSet<String>) -> Result<usize, DbError> {
        let req = DaemonRequest::PruneStalePaths {
            active_paths: active_paths.clone(),
        };
        match self.send(&req)? {
            DaemonResponse::Pruned { count } => Ok(count),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote(
                "unexpected response to prune_stale_paths".into(),
            )),
        }
    }

    /// Checks whether `cmd_id` has a matching Merkle pass key in `bracesd`.
    pub fn check_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<bool, DbError> {
        let req = DaemonRequest::CheckToolchainPass {
            cmd_id: cmd_id.to_string(),
            merkle_key: merkle_key.to_string(),
        };
        match self.send(&req)? {
            DaemonResponse::PassHit { matched } => Ok(matched),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote(
                "unexpected response to check_toolchain_pass".into(),
            )),
        }
    }

    /// Records a passing Merkle key for `cmd_id` in `bracesd`.
    pub fn record_toolchain_pass(&self, cmd_id: &str, merkle_key: &str) -> Result<(), DbError> {
        let req = DaemonRequest::RecordToolchainPass {
            cmd_id: cmd_id.to_string(),
            merkle_key: merkle_key.to_string(),
        };
        self.expect_ack(&req, "record_toolchain_pass")
    }

    fn expect_ack(&self, req: &DaemonRequest, op: &str) -> Result<(), DbError> {
        match self.send(req)? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote(format!("unexpected response to {op}"))),
        }
    }

    fn send(&self, req: &DaemonRequest) -> Result<DaemonResponse, DbError> {
        let mut stream = UnixStream::connect(&self.socket_path)?;
        let line = serde_json::to_string(req)?;
        stream.write_all(line.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line)?;
        Ok(serde_json::from_str(&resp_line)?)
    }
}
