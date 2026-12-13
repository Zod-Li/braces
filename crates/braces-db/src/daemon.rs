use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use braces_ir::{CachedFileUnit, DaemonConfig};
use serde::{Deserialize, Serialize};

use crate::cache::resolve_cache_dir;
use crate::{ContentCache, DbError};

/// IPC request protocol exchanged with `bracesd` over a Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    Shutdown,
    GetMany { keys: Vec<String> },
    PutMany { entries: Vec<(String, CachedFileUnit)> },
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
enum DaemonResponse {
    Pong,
    Status {
        entries: u64,
        in_memory_items: usize,
        db_path: String,
    },
    Stopped,
    Units {
        units: BTreeMap<String, CachedFileUnit>,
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

/// Starts the blocking `bracesd` Unix-socket server with idle timeout graceful exit.
pub fn serve_daemon(repo_root: &Path, cfg: &DaemonConfig) -> Result<(), DbError> {
    let cache = ContentCache::open(repo_root, cfg.cache_dir.as_deref())?;
    let sock_path = resolve_socket_path(repo_root, cfg.cache_dir.as_deref());
    if sock_path.exists() {
        if UnixStream::connect(&sock_path).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    let state = Arc::new(DaemonState::new(cache));
    let watchdog = Arc::clone(&state);
    let timeout = Duration::from_secs(cfg.idle_timeout_secs.max(1));
    let sock_for_watchdog = sock_path.clone();

    let handle = std::thread::spawn(move || run_idle_watchdog(&watchdog, &sock_for_watchdog, timeout));
    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else {
            break;
        };
        if handle_client(stream, &state) {
            break;
        }
    }
    state.signal_stop();
    let _ = handle.join();
    let _ = fs::remove_file(&sock_path);
    Ok(())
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
        matches!(client.send(&DaemonRequest::Ping), Ok(DaemonResponse::Pong)).then_some(client)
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

    /// Reads cached file units through `bracesd` in-memory L1 + `redb` L2.
    pub fn get_many(&self, keys: &[String]) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        let req = DaemonRequest::GetMany {
            keys: keys.to_vec(),
        };
        match self.send(&req)? {
            DaemonResponse::Units { units } => Ok(units),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote("unexpected response to get_many".into())),
        }
    }

    /// Persists file units into `bracesd` L1 + `redb` L2.
    pub fn put_many(&self, entries: &[(String, CachedFileUnit)]) -> Result<(), DbError> {
        let req = DaemonRequest::PutMany {
            entries: entries.to_vec(),
        };
        match self.send(&req)? {
            DaemonResponse::Ack => Ok(()),
            DaemonResponse::Error { message } => Err(DbError::DaemonRemote(message)),
            _ => Err(DbError::DaemonRemote("unexpected response to put_many".into())),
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

    /// Reads cached units from daemon or `redb`.
    pub fn get_many(&self, keys: &[String]) -> Result<BTreeMap<String, CachedFileUnit>, DbError> {
        match self {
            Self::Daemon(client) => client.get_many(keys),
            Self::Embedded(cache) => cache.get_many(keys),
        }
    }

    /// Stores computed units to daemon or `redb`.
    pub fn put_many(&self, entries: &[(String, CachedFileUnit)]) -> Result<(), DbError> {
        match self {
            Self::Daemon(client) => client.put_many(entries),
            Self::Embedded(cache) => cache.put_many(entries),
        }
    }
}

struct DaemonInner {
    cache: ContentCache,
    mem: HashMap<String, CachedFileUnit>,
    last_activity: Instant,
    stopping: bool,
}

struct DaemonState {
    mu: Mutex<DaemonInner>,
    cv: Condvar,
}

impl DaemonState {
    fn new(cache: ContentCache) -> Self {
        Self {
            mu: Mutex::new(DaemonInner {
                cache,
                mem: HashMap::new(),
                last_activity: Instant::now(),
                stopping: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn signal_stop(&self) {
        if let Ok(mut guard) = self.mu.lock() {
            guard.stopping = true;
            self.cv.notify_all();
        }
    }
}

fn run_idle_watchdog(state: &DaemonState, sock_path: &Path, timeout: Duration) {
    let Ok(mut guard) = state.mu.lock() else {
        return;
    };
    while !guard.stopping {
        let elapsed = guard.last_activity.elapsed();
        if elapsed >= timeout {
            drop(guard);
            send_shutdown_pulse(sock_path);
            return;
        }
        let remaining = timeout.saturating_sub(elapsed);
        let Ok((next_guard, _)) = state.cv.wait_timeout(guard, remaining) else {
            return;
        };
        guard = next_guard;
    }
}

fn send_shutdown_pulse(sock_path: &Path) {
    if let Ok(mut stream) = UnixStream::connect(sock_path)
        && let Ok(payload) = serde_json::to_string(&DaemonRequest::Shutdown)
    {
        let _ = stream.write_all(payload.as_bytes());
        let _ = stream.write_all(b"\n");
    }
}

fn handle_client(mut stream: UnixStream, state: &DaemonState) -> bool {
    let mut line = String::new();
    let Ok(mut reader) = stream.try_clone().map(BufReader::new) else {
        return false;
    };
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return false;
    }
    let (resp, should_stop) = dispatch_request(&line, state);
    if let Ok(out) = serde_json::to_string(&resp) {
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.write_all(b"\n");
        let _ = stream.flush();
    }
    should_stop
}

fn dispatch_request(raw: &str, state: &DaemonState) -> (DaemonResponse, bool) {
    let req: DaemonRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(err) => {
            return (
                DaemonResponse::Error {
                    message: err.to_string(),
                },
                false,
            );
        }
    };
    let Ok(mut guard) = state.mu.lock() else {
        return (
            DaemonResponse::Error {
                message: "daemon state lock poisoned".into(),
            },
            true,
        );
    };
    guard.last_activity = Instant::now();
    match req {
        DaemonRequest::Ping => (DaemonResponse::Pong, false),
        DaemonRequest::Shutdown => (DaemonResponse::Stopped, true),
        DaemonRequest::Status => build_status_response(&guard),
        DaemonRequest::GetMany { keys } => handle_get_many(&mut guard, &keys),
        DaemonRequest::PutMany { entries } => handle_put_many(&mut guard, &entries),
    }
}

fn build_status_response(guard: &DaemonInner) -> (DaemonResponse, bool) {
    match guard.cache.stats() {
        Ok(st) => (
            DaemonResponse::Status {
                entries: st.entries,
                in_memory_items: guard.mem.len(),
                db_path: st.db_path.to_string_lossy().to_string(),
            },
            false,
        ),
        Err(err) => (
            DaemonResponse::Error {
                message: err.to_string(),
            },
            false,
        ),
    }
}

fn handle_get_many(guard: &mut DaemonInner, keys: &[String]) -> (DaemonResponse, bool) {
    let mut out = BTreeMap::new();
    let mut missing = Vec::new();
    for key in keys {
        if let Some(unit) = guard.mem.get(key) {
            out.insert(key.clone(), unit.clone());
        } else {
            missing.push(key.clone());
        }
    }
    if !missing.is_empty() {
        match guard.cache.get_many(&missing) {
            Ok(loaded) => {
                for (k, v) in loaded {
                    guard.mem.insert(k.clone(), v.clone());
                    out.insert(k, v);
                }
            }
            Err(err) => {
                return (
                    DaemonResponse::Error {
                        message: err.to_string(),
                    },
                    false,
                );
            }
        }
    }
    (DaemonResponse::Units { units: out }, false)
}

fn handle_put_many(
    guard: &mut DaemonInner,
    entries: &[(String, CachedFileUnit)],
) -> (DaemonResponse, bool) {
    if let Err(err) = guard.cache.put_many(entries) {
        return (
            DaemonResponse::Error {
                message: err.to_string(),
            },
            false,
        );
    }
    for (k, v) in entries {
        guard.mem.insert(k.clone(), v.clone());
    }
    (DaemonResponse::Ack, false)
}
