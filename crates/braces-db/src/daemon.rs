use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use braces_ir::{CachedFileUnit, DaemonConfig, FileSigSummary};

use crate::cache::SlottedRecord;
use crate::daemon_rpc::DaemonResponse;
pub use crate::daemon_rpc::{DaemonClient, DaemonRequest, DaemonStatus, resolve_socket_path};
pub use crate::smart_cache::SmartCache;
use crate::{ContentCache, DbError};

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

    let handle =
        std::thread::spawn(move || run_idle_watchdog(&watchdog, &sock_for_watchdog, timeout));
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

struct DaemonInner {
    cache: ContentCache,
    sig_slots: HashMap<String, SlottedRecord<FileSigSummary>>,
    unit_slots: HashMap<String, SlottedRecord<CachedFileUnit>>,
    toolchain_pass: HashMap<String, String>,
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
                sig_slots: HashMap::new(),
                unit_slots: HashMap::new(),
                toolchain_pass: HashMap::new(),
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
        Err(err) => return (err_resp(err), false),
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
    dispatch_locked(req, &mut guard)
}

fn dispatch_locked(req: DaemonRequest, guard: &mut DaemonInner) -> (DaemonResponse, bool) {
    match req {
        DaemonRequest::Ping => (
            DaemonResponse::Pong {
                protocol_version: crate::daemon_rpc::DAEMON_PROTOCOL_VERSION,
            },
            false,
        ),
        DaemonRequest::Shutdown => (DaemonResponse::Stopped, true),
        DaemonRequest::Status => (build_status_response(guard), false),
        other => (dispatch_cache_request(other, guard), false),
    }
}

fn dispatch_cache_request(req: DaemonRequest, guard: &mut DaemonInner) -> DaemonResponse {
    match req {
        DaemonRequest::GetSigSlots { queries } => handle_get_sig_slots(guard, &queries),
        DaemonRequest::PutSigSlots { entries } => handle_put_sig_slots(guard, &entries),
        DaemonRequest::GetUnitSlots { queries } => handle_get_unit_slots(guard, &queries),
        DaemonRequest::PutUnitSlots { entries } => handle_put_unit_slots(guard, &entries),
        DaemonRequest::PruneStalePaths { active_paths } => handle_prune_stale(guard, &active_paths),
        DaemonRequest::CheckToolchainPass { cmd_id, merkle_key } => {
            handle_check_toolchain_pass(guard, &cmd_id, &merkle_key)
        }
        DaemonRequest::RecordToolchainPass { cmd_id, merkle_key } => {
            handle_record_toolchain_pass(guard, &cmd_id, &merkle_key)
        }
        DaemonRequest::Ping | DaemonRequest::Status | DaemonRequest::Shutdown => {
            DaemonResponse::Error {
                message: "control request routed to cache dispatcher".into(),
            }
        }
    }
}

fn build_status_response(guard: &DaemonInner) -> DaemonResponse {
    let in_memory_items = guard.sig_slots.len() + guard.unit_slots.len();
    match guard.cache.stats() {
        Ok(st) => DaemonResponse::Status {
            entries: st.entries,
            in_memory_items,
            db_path: st.db_path.to_string_lossy().to_string(),
        },
        Err(err) => err_resp(err),
    }
}

fn handle_get_sig_slots(
    guard: &mut DaemonInner,
    queries: &[(String, String)],
) -> DaemonResponse {
    match load_slotted(&mut guard.sig_slots, queries, |missing| {
        guard.cache.get_sig_slots(missing)
    }) {
        Ok(slots) => DaemonResponse::SigSlots { slots },
        Err(err) => err_resp(err),
    }
}

fn handle_put_sig_slots(
    guard: &mut DaemonInner,
    entries: &[(String, String, FileSigSummary)],
) -> DaemonResponse {
    if let Err(err) = guard.cache.put_sig_slots(entries) {
        return err_resp(err);
    }
    insert_slotted(&mut guard.sig_slots, entries);
    DaemonResponse::Ack
}

fn handle_get_unit_slots(
    guard: &mut DaemonInner,
    queries: &[(String, String)],
) -> DaemonResponse {
    match load_slotted(&mut guard.unit_slots, queries, |missing| {
        guard.cache.get_unit_slots(missing)
    }) {
        Ok(units) => DaemonResponse::Units { units },
        Err(err) => err_resp(err),
    }
}

fn handle_put_unit_slots(
    guard: &mut DaemonInner,
    entries: &[(String, String, CachedFileUnit)],
) -> DaemonResponse {
    if let Err(err) = guard.cache.put_unit_slots(entries) {
        return err_resp(err);
    }
    insert_slotted(&mut guard.unit_slots, entries);
    DaemonResponse::Ack
}

fn load_slotted<T, F>(
    mem: &mut HashMap<String, SlottedRecord<T>>,
    queries: &[(String, String)],
    load_disk: F,
) -> Result<BTreeMap<String, T>, DbError>
where
    T: Clone,
    F: FnOnce(&[(String, String)]) -> Result<BTreeMap<String, T>, DbError>,
{
    let mut out = BTreeMap::new();
    let mut missing = Vec::new();
    for (rel_path, key) in queries {
        if let Some(rec) = mem.get(rel_path)
            && rec.cache_key == *key
        {
            out.insert(rel_path.clone(), rec.payload.clone());
        } else {
            missing.push((rel_path.clone(), key.clone()));
        }
    }
    if !missing.is_empty() {
        let key_map: HashMap<&str, &str> = missing
            .iter()
            .map(|(p, k)| (p.as_str(), k.as_str()))
            .collect();
        for (path, payload) in load_disk(&missing)? {
            if let Some(&cache_key) = key_map.get(path.as_str()) {
                mem.insert(
                    path.clone(),
                    SlottedRecord {
                        cache_key: cache_key.to_string(),
                        payload: payload.clone(),
                    },
                );
            }
            out.insert(path, payload);
        }
    }
    Ok(out)
}

fn insert_slotted<T: Clone>(
    mem: &mut HashMap<String, SlottedRecord<T>>,
    entries: &[(String, String, T)],
) {
    for (rel_path, cache_key, payload) in entries {
        mem.insert(
            rel_path.clone(),
            SlottedRecord {
                cache_key: cache_key.clone(),
                payload: payload.clone(),
            },
        );
    }
}

fn handle_prune_stale(guard: &mut DaemonInner, active_paths: &BTreeSet<String>) -> DaemonResponse {
    guard.sig_slots.retain(|path, _| active_paths.contains(path));
    guard.unit_slots.retain(|path, _| active_paths.contains(path));
    match guard.cache.prune_stale_paths(active_paths) {
        Ok(count) => DaemonResponse::Pruned { count },
        Err(err) => err_resp(err),
    }
}

fn handle_check_toolchain_pass(
    guard: &mut DaemonInner,
    cmd_id: &str,
    merkle_key: &str,
) -> DaemonResponse {
    if let Some(cached) = guard.toolchain_pass.get(cmd_id) {
        return DaemonResponse::PassHit {
            matched: cached == merkle_key,
        };
    }
    match guard.cache.check_toolchain_pass(cmd_id, merkle_key) {
        Ok(matched) => {
            if matched {
                guard
                    .toolchain_pass
                    .insert(cmd_id.to_string(), merkle_key.to_string());
            }
            DaemonResponse::PassHit { matched }
        }
        Err(err) => err_resp(err),
    }
}

fn handle_record_toolchain_pass(
    guard: &mut DaemonInner,
    cmd_id: &str,
    merkle_key: &str,
) -> DaemonResponse {
    if let Err(err) = guard.cache.record_toolchain_pass(cmd_id, merkle_key) {
        return err_resp(err);
    }
    guard
        .toolchain_pass
        .insert(cmd_id.to_string(), merkle_key.to_string());
    DaemonResponse::Ack
}

fn err_resp(err: impl std::fmt::Display) -> DaemonResponse {
    DaemonResponse::Error {
        message: err.to_string(),
    }
}
