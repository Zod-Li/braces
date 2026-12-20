use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// Controls whether a `Stop` hook invocation should run deterministic gates or honor host termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopLoopAction {
    EvaluateGates,
    BypassNonNormalTermination,
}

/// Inspects host `Stop` payload metadata to avoid trapping canceled, errored, or budget-exhausted sessions.
#[must_use]
pub fn classify_stop_payload(payload_json: &str) -> StopLoopAction {
    let Ok(payload) = serde_json::from_str::<Value>(payload_json) else {
        return StopLoopAction::EvaluateGates;
    };
    if payload.get("fullyIdle").and_then(Value::as_bool) == Some(false) {
        return StopLoopAction::BypassNonNormalTermination;
    }
    if let Some(reason) = payload.get("terminationReason").and_then(Value::as_str)
        && !reason.trim().is_empty()
        && reason != "NO_TOOL_CALL"
    {
        return StopLoopAction::BypassNonNormalTermination;
    }
    if let Some(status) = payload.get("status").and_then(Value::as_str)
        && !status.trim().is_empty()
        && status != "completed"
    {
        return StopLoopAction::BypassNonNormalTermination;
    }
    StopLoopAction::EvaluateGates
}

/// Records a failed `Stop` gate attempt and returns `true` while retries remain within `max_retries`.
#[must_use]
pub fn check_and_record_stop_failure(
    repo_root: &Path,
    payload_json: &str,
    max_retries: u32,
) -> bool {
    if max_retries == 0 {
        return false;
    }
    let payload: Value = serde_json::from_str(payload_json)
        .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    if let Some(loop_count) = payload.get("loop_count").and_then(Value::as_u64) {
        return loop_count < u64::from(max_retries);
    }
    if let Some(exec_num) = payload.get("executionNum").and_then(Value::as_u64) {
        return exec_num <= u64::from(max_retries);
    }
    record_stateful_retry(repo_root, &payload, max_retries)
}

/// Clears any persisted consecutive `Stop` retry counter once all deterministic gates pass.
pub fn clear_stop_failure_state(repo_root: &Path, payload_json: &str) {
    let payload: Value = serde_json::from_str(payload_json)
        .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    let state_path = resolve_state_file(repo_root);
    let session_key = extract_session_key(&payload);
    let mut map = load_retry_map(&state_path);
    if map.remove(&session_key).is_some() {
        save_retry_map(&state_path, &map);
    }
}

fn record_stateful_retry(repo_root: &Path, payload: &Value, max_retries: u32) -> bool {
    let state_path = resolve_state_file(repo_root);
    let session_key = extract_session_key(payload);
    let active = payload
        .get("stop_hook_active")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut map = load_retry_map(&state_path);
    let prev = if active {
        map.get(&session_key).copied().unwrap_or(0)
    } else {
        0
    };
    let next = prev.saturating_add(1);
    map.insert(session_key, next);
    save_retry_map(&state_path, &map);
    next <= max_retries
}

fn extract_session_key(payload: &Value) -> String {
    for key in [
        "session_id",
        "conversationId",
        "conversation_id",
        "transcript_path",
        "transcriptPath",
    ] {
        if let Some(val) = payload.get(key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return val.trim().to_string();
        }
    }
    "default".to_string()
}

fn resolve_state_file(repo_root: &Path) -> PathBuf {
    let git_dir = repo_root.join(".git");
    if git_dir.is_dir() {
        return git_dir.join("braces").join("runtime").join("stop_retries.json");
    }
    let canon = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let hash = blake3::hash(canon.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    std::env::temp_dir()
        .join("braces_runtime")
        .join(format!("stop_retries_{}.json", &hash[..16]))
}

fn load_retry_map(path: &Path) -> BTreeMap<String, u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_retry_map(path: &Path, map: &BTreeMap<String, u32>) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(map) {
        let _ = fs::write(path, format!("{json}\n"));
    }
}
