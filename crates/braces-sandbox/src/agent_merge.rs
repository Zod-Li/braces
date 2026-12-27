use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::SandboxError;

/// Generated native hook, MCP, skill, or Git hook artifact for a coding agent runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedAgentFile {
    pub agent: String,
    pub rel_path: String,
    pub content: String,
    #[serde(default)]
    pub executable: bool,
}

/// Merges a generated agent artifact with any existing on-disk file to avoid clobbering sibling hooks, MCP servers, or custom skills.
pub(crate) fn reconcile_with_existing(
    repo_root: &Path,
    mut item: GeneratedAgentFile,
) -> Result<Option<GeneratedAgentFile>, SandboxError> {
    let target = repo_root.join(&item.rel_path);
    if !target.is_file() {
        return Ok(Some(item));
    }
    if item.rel_path.ends_with("/SKILL.md") {
        return reconcile_skill_file(&target, item);
    }
    if is_mergeable_json_config(&item.rel_path) {
        item.content = merge_json_config_file(&target, &item.rel_path, &item.content)?;
    }
    Ok(Some(item))
}

fn is_mergeable_json_config(rel_path: &str) -> bool {
    matches!(
        rel_path,
        ".agents/hooks.json"
            | ".claude/settings.json"
            | ".cursor/mcp.json"
            | ".agents/plugins/braces/mcp_config.json"
            | "opencode.json"
    )
}

fn reconcile_skill_file(
    target: &Path,
    item: GeneratedAgentFile,
) -> Result<Option<GeneratedAgentFile>, SandboxError> {
    let existing = fs::read_to_string(target)?;
    if existing.trim_end() == item.content.trim_end() || is_braces_managed_skill(&existing) {
        return Ok(Some(item));
    }
    Ok(None)
}

fn is_braces_managed_skill(raw: &str) -> bool {
    raw.lines().take(12).any(|line| {
        let trimmed = line.trim();
        trimmed == "<!-- Managed by braces -->" || trimmed.starts_with("name: braces-")
    })
}

fn merge_json_config_file(
    target: &Path,
    rel_path: &str,
    generated_raw: &str,
) -> Result<String, SandboxError> {
    let Ok(existing_raw) = fs::read_to_string(target) else {
        return Ok(generated_raw.to_string());
    };
    let Ok(Value::Object(mut existing_map)) = serde_json::from_str::<Value>(&existing_raw) else {
        return Ok(generated_raw.to_string());
    };
    let Value::Object(gen_map) = serde_json::from_str::<Value>(generated_raw)? else {
        return Ok(generated_raw.to_string());
    };
    match rel_path {
        ".agents/hooks.json" => merge_top_level_key(&mut existing_map, &gen_map, "braces"),
        ".cursor/mcp.json" | ".agents/plugins/braces/mcp_config.json" => {
            merge_nested_braces_key(&mut existing_map, &gen_map, "mcpServers");
        }
        "opencode.json" => {
            merge_nested_braces_key(&mut existing_map, &gen_map, "mcp");
            merge_opencode_instructions(&mut existing_map, &gen_map);
        }
        ".claude/settings.json" => {
            merge_nested_braces_key(&mut existing_map, &gen_map, "mcpServers");
            merge_top_level_key(&mut existing_map, &gen_map, "hooks");
        }
        _ => {}
    }
    Ok(serde_json::to_string_pretty(&Value::Object(existing_map))?)
}

fn merge_top_level_key(
    existing: &mut Map<String, Value>,
    generated: &Map<String, Value>,
    key: &str,
) {
    if let Some(val) = generated.get(key) {
        existing.insert(key.to_string(), val.clone());
    }
}

fn merge_nested_braces_key(
    existing: &mut Map<String, Value>,
    generated: &Map<String, Value>,
    section: &str,
) {
    let Some(gen_braces) = generated.get(section).and_then(|v| v.get("braces")) else {
        return;
    };
    let entry = existing
        .entry(section.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Value::Object(map) = entry {
        map.insert("braces".to_string(), gen_braces.clone());
    }
}

fn merge_opencode_instructions(
    existing: &mut Map<String, Value>,
    generated: &Map<String, Value>,
) {
    if existing.contains_key("instructions") {
        return;
    }
    if let Some(val) = generated.get("instructions") {
        existing.insert("instructions".to_string(), val.clone());
    }
}
