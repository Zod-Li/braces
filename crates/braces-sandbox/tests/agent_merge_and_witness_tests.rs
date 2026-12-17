use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::{AgentKind, BracesManifest};
use braces_sandbox::{MerkleWitness, SyncWriteMode, sync_agent_configs};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-sandbox-merge-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }

    fn read(&self, rel: &str) -> Result<String, std::io::Error> {
        std::fs::read_to_string(self.path.join(rel))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn manifest_for_agents(agents: Vec<AgentKind>) -> BracesManifest {
    let mut manifest = BracesManifest::default().resolved();
    manifest.project.agents = agents;
    manifest
}

#[test]
fn merkle_witness_capture_honors_negated_ignore_reinclusion() -> TestResult {
    let tmp = TempDir::new("witness-neg")?;
    tmp.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;
    tmp.write("opensource/upstream.rs", "pub fn upstream() -> i32 { 2 }\n")?;
    tmp.write("opensource/custom/mod.rs", "pub fn custom() -> i32 { 3 }\n")?;

    let ignores = vec![
        "opensource/**".to_owned(),
        "!opensource/custom/**".to_owned(),
    ];
    let first = MerkleWitness::capture(&tmp.path, &ignores)?;
    assert!(first.files.contains_key("src/lib.rs"));
    assert!(first.files.contains_key("opensource/custom/mod.rs"));
    assert!(!first.files.contains_key("opensource/upstream.rs"));

    // Mutating an ignored file leaves the witness digest unchanged.
    tmp.write("opensource/upstream.rs", "pub fn upstream() -> i32 { 99 }\n")?;
    let after_ignored = MerkleWitness::capture(&tmp.path, &ignores)?;
    assert_eq!(first.root_blake3, after_ignored.root_blake3);

    // Mutating a re-included file updates the witness digest.
    tmp.write("opensource/custom/mod.rs", "pub fn custom() -> i32 { 42 }\n")?;
    let after_reincluded = MerkleWitness::capture(&tmp.path, &ignores)?;
    assert_ne!(first.root_blake3, after_reincluded.root_blake3);
    Ok(())
}

#[test]
fn sync_agent_configs_antigravity_merges_hooks_preserving_siblings() -> TestResult {
    let tmp = TempDir::new("antigravity-hooks")?;
    tmp.write(
        ".agents/hooks.json",
        r#"{
  "quant_flywheel_gate": {
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "echo keep"}]}]
  }
}
"#,
    )?;

    let manifest = manifest_for_agents(vec![AgentKind::Antigravity]);
    sync_agent_configs(&tmp.path, &manifest, SyncWriteMode::Apply)?;

    let hooks: Value = serde_json::from_str(&tmp.read(".agents/hooks.json")?)?;
    assert!(hooks.get("quant_flywheel_gate").is_some());
    assert!(hooks.get("braces").is_some());
    Ok(())
}

#[test]
fn sync_agent_configs_preserves_sibling_mcp_servers_across_agents() -> TestResult {
    let tmp = TempDir::new("sibling-mcp")?;
    tmp.write(
        ".cursor/mcp.json",
        r#"{"mcpServers": {"postgres": {"command": "pg-mcp", "args": []}}}"#,
    )?;
    tmp.write(
        ".claude/settings.json",
        r#"{"mcpServers": {"linear": {"command": "linear-mcp"}}, "theme": "dark"}"#,
    )?;
    tmp.write(
        "opencode.json",
        r#"{"mcp": {"custom_tool": {"type": "local", "command": ["custom"]}}, "instructions": ["CUSTOM.md"]}"#,
    )?;

    let manifest = manifest_for_agents(vec![
        AgentKind::Cursor,
        AgentKind::ClaudeCode,
        AgentKind::OpenCode,
    ]);
    sync_agent_configs(&tmp.path, &manifest, SyncWriteMode::Apply)?;

    let cursor: Value = serde_json::from_str(&tmp.read(".cursor/mcp.json")?)?;
    assert!(cursor["mcpServers"].get("postgres").is_some());
    assert!(cursor["mcpServers"].get("braces").is_some());

    let claude: Value = serde_json::from_str(&tmp.read(".claude/settings.json")?)?;
    assert!(claude["mcpServers"].get("linear").is_some());
    assert!(claude["mcpServers"].get("braces").is_some());
    assert_eq!(claude.get("theme").and_then(Value::as_str), Some("dark"));

    let opencode: Value = serde_json::from_str(&tmp.read("opencode.json")?)?;
    assert!(opencode["mcp"].get("custom_tool").is_some());
    assert!(opencode["mcp"].get("braces").is_some());
    Ok(())
}

#[test]
fn sync_agent_configs_preserves_custom_skill_while_updating_braces_skills() -> TestResult {
    let tmp = TempDir::new("custom-skill")?;
    let custom_skill = "---\nname: zen-architecture\ndescription: Custom local workflow\n---\n# Custom Zen\n";
    tmp.write(".agents/skills/zen-architecture/SKILL.md", custom_skill)?;

    let outdated_braces_skill = "---\nname: braces-blind-tdd\ndescription: Old version\n---\n# Outdated\n";
    tmp.write(".agents/skills/blind-tdd/SKILL.md", outdated_braces_skill)?;

    let manifest = manifest_for_agents(vec![AgentKind::Antigravity]);
    sync_agent_configs(&tmp.path, &manifest, SyncWriteMode::Apply)?;

    let preserved = tmp.read(".agents/skills/zen-architecture/SKILL.md")?;
    assert_eq!(preserved, custom_skill);

    let updated = tmp.read(".agents/skills/blind-tdd/SKILL.md")?;
    assert_ne!(updated.trim(), outdated_braces_skill.trim());
    assert!(updated.contains("braces"));

    let created = tmp.read(".agents/skills/code-review/SKILL.md")?;
    assert_ne!(created.trim(), "");
    Ok(())
}
