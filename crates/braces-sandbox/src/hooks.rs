use braces_ir::{BracesManifest, SandboxRole};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SandboxError;
use crate::witness::build_glob_set;

/// Lifecycle hook phase invoked by coding agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookPhase {
    PreTool,
    PostTool,
    Stop,
}

/// Deterministic decision emitted by `braces hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcome {
    Allow,
    Block,
    ForceAsk,
}

/// JSON response payload returned to coding-agent hooks (`< 15ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDecision {
    pub outcome: HookOutcome,
    pub reason: String,
    pub agent: String,
    pub phase: HookPhase,
}

/// Evaluates an agent tool/stop hook payload against sandbox and L1 governance rules.
pub fn evaluate_hook_event(
    manifest: &BracesManifest,
    phase: HookPhase,
    agent: &str,
    role_opt: Option<SandboxRole>,
    payload_json: &str,
) -> Result<HookDecision, SandboxError> {
    let payload: Value = if payload_json.trim().is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(payload_json)?
    };
    let tool_name = extract_string(&payload, &["tool_name", "tool", "name"]).unwrap_or_default();
    let command = extract_string(&payload, &["command", "cmd", "CommandLine"]).unwrap_or_default();
    let target_path = extract_path(&payload);

    if let Some(reason) = detect_bypass_attempt(&command) {
        return Ok(HookDecision {
            outcome: HookOutcome::Block,
            reason,
            agent: agent.to_string(),
            phase,
        });
    }

    if let Some(role) = role_opt
        && let Some(path) = target_path.as_deref()
        && let Some(block_reason) = check_role_path_access(manifest, role, &tool_name, path)?
    {
        return Ok(HookDecision {
            outcome: HookOutcome::Block,
            reason: block_reason,
            agent: agent.to_string(),
            phase,
        });
    }

    if is_write_tool(&tool_name)
        && let Some(path) = target_path.as_deref()
        && build_glob_set(&manifest.attestation.l1_paths)?.is_match(path)
    {
        return Ok(HookDecision {
            outcome: HookOutcome::ForceAsk,
            reason: format!("写入受 L1 人类门禁保护的关键路径 `{path}`，需确认 `force_ask`"),
            agent: agent.to_string(),
            phase,
        });
    }

    Ok(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_string(),
        agent: agent.to_string(),
        phase,
    })
}

fn detect_bypass_attempt(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    if lower.contains("--no-verify") || lower.contains("--no-gpg-sign") || lower.contains("braces_skip=1") {
        return Some("禁止通过 `--no-verify` 或跳过开关绕过确定性门禁".to_string());
    }
    None
}

fn check_role_path_access(
    manifest: &BracesManifest,
    role: SandboxRole,
    tool_name: &str,
    path: &str,
) -> Result<Option<String>, SandboxError> {
    let policy = manifest.sandbox.policy_for_role(role);
    let norm = normalize_rel_path(path);
    if is_write_tool(tool_name) {
        let deny_write = build_glob_set(&policy.deny_write)?;
        if deny_write.is_match(&norm) {
            return Ok(Some(format!(
                "角色 `{role:?}` 禁止修改受保护路径 `{norm}`"
            )));
        }
        return Ok(None);
    }

    let deny_read = build_glob_set(&policy.deny_read)?;
    let allow_read: GlobSet = build_glob_set(&policy.allow_read)?;
    if deny_read.is_match(&norm) && !allow_read.is_match(&norm) {
        return Ok(Some(format!(
            "双盲隔离生效：角色 `{role:?}` 禁止读取 `{norm}`"
        )));
    }
    Ok(None)
}

fn is_write_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "write" | "edit" | "multiedit" | "write_file" | "edit_file" | "replace_file_content"
    )
}

fn extract_path(payload: &Value) -> Option<String> {
    if let Some(p) = extract_string(payload, &["file_path", "path", "Path", "target_file"]) {
        return Some(p);
    }
    payload
        .get("tool_input")
        .or_else(|| payload.get("arguments"))
        .and_then(|sub| extract_string(sub, &["file_path", "path", "Path", "target_file"]))
}

fn extract_string(val: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = val.get(*key).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    if let Some(sub) = val.get("tool_input").or_else(|| val.get("arguments")) {
        for key in keys {
            if let Some(s) = sub.get(*key).and_then(Value::as_str) {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn normalize_rel_path(raw: &str) -> String {
    raw.trim().replace('\\', "/").trim_start_matches("./").to_string()
}
