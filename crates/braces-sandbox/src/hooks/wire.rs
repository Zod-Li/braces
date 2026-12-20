use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hooks::{HookDecision, HookOutcome, HookPhase};

const EXIT_ALLOW: u8 = 0;
const EXIT_BLOCK: u8 = 2;

/// Native wire protocol dialect spoken to a host coding agent's hook runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookWireFormat {
    ClaudeCode,
    Antigravity,
    Cursor,
    Canonical,
}

impl HookWireFormat {
    /// Resolves the host wire protocol from an `--agent` identifier.
    #[must_use]
    pub fn from_agent_name(agent: &str) -> Self {
        match agent.trim().to_ascii_lowercase().as_str() {
            "claude-code" | "claude" => Self::ClaudeCode,
            "antigravity" | "agy" => Self::Antigravity,
            "cursor" => Self::Cursor,
            _ => Self::Canonical,
        }
    }
}

/// Complete process-level response (`stdout` JSON, optional `stderr` text, and exit code) for `braces hook`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookWireResponse {
    pub decision: HookDecision,
    pub stdout_json: String,
    pub stderr_message: Option<String>,
    pub exit_code: u8,
}

/// Translates a canonical [`HookDecision`] into the host agent's exact wire protocol and exit code.
#[must_use]
pub fn render_hook_wire_response(decision: HookDecision) -> HookWireResponse {
    let format = HookWireFormat::from_agent_name(&decision.agent);
    match format {
        HookWireFormat::Antigravity => render_antigravity(decision),
        HookWireFormat::ClaudeCode => render_claude_code(decision),
        HookWireFormat::Cursor => render_cursor(decision),
        HookWireFormat::Canonical => render_canonical(decision),
    }
}

fn render_antigravity(decision: HookDecision) -> HookWireResponse {
    // Antigravity workspace hooks fail open on any non-zero exit code and require strict protojson.
    let body: Value = match (decision.phase, decision.outcome) {
        (HookPhase::PreTool, HookOutcome::Allow) => {
            if let Some(cmd) = &decision.overwrite_command {
                json!({ "decision": "allow", "overwrite": { "CommandLine": cmd } })
            } else {
                json!({ "decision": "allow" })
            }
        }
        (HookPhase::Stop, HookOutcome::Allow) => {
            json!({ "decision": "allow" })
        }
        (HookPhase::PreTool, HookOutcome::Block) => {
            json!({ "decision": "deny", "reason": decision.reason })
        }
        (HookPhase::PreTool, HookOutcome::ForceAsk) => {
            json!({ "decision": "force_ask", "reason": decision.reason })
        }
        (HookPhase::PostTool, HookOutcome::Allow) => json!({}),
        (HookPhase::PostTool, HookOutcome::Block | HookOutcome::ForceAsk) => {
            json!({ "overwriteResult": decision.reason })
        }
        (HookPhase::Stop, HookOutcome::Block | HookOutcome::ForceAsk) => {
            json!({ "decision": "continue", "reason": decision.reason })
        }
    };
    HookWireResponse {
        decision,
        stdout_json: compact_json(&body),
        stderr_message: None,
        exit_code: EXIT_ALLOW,
    }
}

fn render_claude_code(decision: HookDecision) -> HookWireResponse {
    match (decision.phase, decision.outcome) {
        (HookPhase::PreTool, HookOutcome::Allow) if decision.overwrite_command.is_some() => {
            let cmd = decision.overwrite_command.as_deref().unwrap_or_default();
            let body = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": { "command": cmd },
                }
            });
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: None,
                exit_code: EXIT_ALLOW,
            }
        }
        (_, HookOutcome::Allow) => HookWireResponse {
            decision,
            stdout_json: "{}".to_string(),
            stderr_message: None,
            exit_code: EXIT_ALLOW,
        },
        (HookPhase::PreTool, HookOutcome::ForceAsk) => {
            let body = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": decision.reason,
                }
            });
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: None,
                exit_code: EXIT_ALLOW,
            }
        }
        (HookPhase::PreTool, HookOutcome::Block) => {
            let body = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": decision.reason,
                }
            });
            let stderr = Some(format!("[braces] {}", decision.reason));
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: stderr,
                exit_code: EXIT_BLOCK,
            }
        }
        (HookPhase::PostTool, HookOutcome::Block | HookOutcome::ForceAsk) => {
            let body = json!({ "decision": "block", "reason": decision.reason });
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: None,
                exit_code: EXIT_ALLOW,
            }
        }
        (HookPhase::Stop, HookOutcome::Block | HookOutcome::ForceAsk) => {
            let body = json!({ "decision": "block", "reason": decision.reason });
            let stderr = Some(format!("[braces] {}", decision.reason));
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: stderr,
                exit_code: EXIT_BLOCK,
            }
        }
    }
}

fn render_cursor(decision: HookDecision) -> HookWireResponse {
    match (decision.phase, decision.outcome) {
        (HookPhase::PreTool, HookOutcome::Allow) => {
            wire_ok(decision, r#"{"permission":"allow"}"#.to_string(), None)
        }
        (HookPhase::PreTool, HookOutcome::ForceAsk) => {
            let body = json!({
                "permission": "ask",
                "user_message": "[braces] L1 human confirmation required",
                "agent_message": decision.reason,
            });
            wire_ok(decision, compact_json(&body), None)
        }
        (HookPhase::PreTool, HookOutcome::Block) => {
            let body = json!({
                "permission": "deny",
                "user_message": "[braces] Blocked by deterministic policy",
                "agent_message": decision.reason,
            });
            let stderr = Some(format!("[braces] {}", decision.reason));
            HookWireResponse {
                decision,
                stdout_json: compact_json(&body),
                stderr_message: stderr,
                exit_code: EXIT_BLOCK,
            }
        }
        (HookPhase::PostTool | HookPhase::Stop, HookOutcome::Allow) => {
            wire_ok(decision, "{}".to_string(), None)
        }
        (HookPhase::PostTool, HookOutcome::Block | HookOutcome::ForceAsk) => {
            let stderr = Some(format!("[braces] {}", decision.reason));
            wire_ok(decision, "{}".to_string(), stderr)
        }
        (HookPhase::Stop, HookOutcome::Block | HookOutcome::ForceAsk) => {
            let body = json!({ "followup_message": decision.reason });
            wire_ok(decision, compact_json(&body), None)
        }
    }
}

fn wire_ok(
    decision: HookDecision,
    stdout_json: String,
    stderr_message: Option<String>,
) -> HookWireResponse {
    HookWireResponse {
        decision,
        stdout_json,
        stderr_message,
        exit_code: EXIT_ALLOW,
    }
}

fn render_canonical(decision: HookDecision) -> HookWireResponse {
    let stdout_json = serde_json::to_string(&decision).unwrap_or_else(|_| "{}".to_string());
    let (exit_code, stderr_message) = match decision.outcome {
        HookOutcome::Allow => (EXIT_ALLOW, None),
        HookOutcome::Block | HookOutcome::ForceAsk => {
            (EXIT_BLOCK, Some(format!("[braces] {}", decision.reason)))
        }
    };
    HookWireResponse {
        decision,
        stdout_json,
        stderr_message,
        exit_code,
    }
}

fn compact_json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string())
}
