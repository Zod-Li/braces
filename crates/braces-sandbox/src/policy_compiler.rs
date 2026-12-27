use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use braces_ir::{BracesManifest, IsolationLevel, Principal};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::SandboxError;
use crate::seatbelt::role_label;

/// Supported coding agent runtimes for native policy compilation and headless dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeAgentTarget {
    ClaudeCode,
    Codex,
    GeminiCli,
    Antigravity,
    OpenCode,
    CopilotCli,
    Custom,
}

impl NativeAgentTarget {
    /// Canonical kebab-case identifier for this agent target.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini",
            Self::Antigravity => "antigravity",
            Self::OpenCode => "opencode",
            Self::CopilotCli => "copilot",
            Self::Custom => "custom",
        }
    }

    /// Maximum honest isolation level achievable natively by this agent on the current OS.
    #[must_use]
    pub const fn native_isolation_level(self) -> IsolationLevel {
        match self {
            Self::ClaudeCode | Self::Codex => {
                if cfg!(any(target_os = "macos", target_os = "linux")) {
                    IsolationLevel::I2
                } else {
                    IsolationLevel::I1
                }
            }
            Self::GeminiCli => {
                if cfg!(target_os = "macos") {
                    IsolationLevel::I2
                } else {
                    IsolationLevel::I1
                }
            }
            Self::Antigravity | Self::OpenCode => IsolationLevel::I1,
            Self::CopilotCli | Self::Custom => IsolationLevel::I0,
        }
    }
}

impl FromStr for NativeAgentTarget {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude-acp" => Ok(Self::ClaudeCode),
            "codex" | "codex-acp" => Ok(Self::Codex),
            "gemini" | "gemini-cli" => Ok(Self::GeminiCli),
            "antigravity" | "antigravity-acp" | "agy" => Ok(Self::Antigravity),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            "copilot" | "copilot-cli" | "github-copilot-cli" => Ok(Self::CopilotCli),
            "custom" => Ok(Self::Custom),
            other => Err(format!("unsupported agent target `{other}`")),
        }
    }
}

/// Generated native policy file to be placed inside the ephemeral projected view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedPolicyFile {
    pub rel_path: String,
    pub content: String,
}

/// Additive native sandbox/permission policy compiled for a single headless agent invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNativePolicy {
    pub agent: NativeAgentTarget,
    pub role: Principal,
    pub principal: Principal,
    pub achieved_isolation: IsolationLevel,
    pub config_files: Vec<GeneratedPolicyFile>,
    pub cli_args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub deny_read_paths: Vec<String>,
    pub deny_write_paths: Vec<String>,
}

/// Result of deterministic canary self-verification for a compiled native sandbox policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryCheckReport {
    pub passed: bool,
    pub verified_live: bool,
    pub tested_mechanism: String,
    pub achieved_isolation: IsolationLevel,
    pub detail: String,
}

/// Compiles additive agent-native sandbox & permission constraints for `view_root`
/// while keeping the agent's own built-in sandbox enabled (`ADR-0003`).
pub fn compile_native_agent_policy(
    agent: NativeAgentTarget,
    repo_root: &Path,
    view_root: &Path,
    role: Principal,
    manifest: &BracesManifest,
) -> Result<CompiledNativePolicy, SandboxError> {
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let canon_view = fs::canonicalize(view_root).unwrap_or_else(|_| view_root.to_path_buf());
    let deny_read = build_deny_read_list(&canon_repo, manifest);
    let mut deny_write = manifest.sandbox.control_plane_paths.clone();
    deny_write.extend(manifest.sandbox.policy_for_principal(role).deny_write);
    deny_write.extend(manifest.attestation.l1_paths.iter().cloned());
    deny_write.sort();
    deny_write.dedup();
    let (config_files, cli_args, env_vars) = match agent {
        NativeAgentTarget::ClaudeCode => {
            compile_claude_policy(&canon_view, role, &deny_read, &deny_write)?
        }
        NativeAgentTarget::Codex => {
            compile_codex_policy(role, &deny_read, &deny_write)
        }
        NativeAgentTarget::GeminiCli => {
            compile_gemini_policy(&canon_repo, &canon_view, &deny_read, &deny_write, manifest)
        }
        NativeAgentTarget::Antigravity => {
            compile_antigravity_policy(&canon_view, &deny_read, &deny_write)?
        }
        NativeAgentTarget::OpenCode => compile_opencode_policy(role)?,
        NativeAgentTarget::CopilotCli => compile_copilot_policy(&canon_view, role)?,
        NativeAgentTarget::Custom => compile_generic_mcp_policy(role)?,
    };

    Ok(CompiledNativePolicy {
        agent,
        role,
        principal: role.principal(),
        achieved_isolation: agent.native_isolation_level(),
        config_files,
        cli_args,
        env_vars,
        deny_read_paths: deny_read,
        deny_write_paths: deny_write,
    })
}

/// Writes compiled native policy files into `view_root`.
pub fn write_compiled_policy_files(
    view_root: &Path,
    policy: &CompiledNativePolicy,
) -> Result<(), SandboxError> {
    for file in &policy.config_files {
        let target = view_root.join(&file.rel_path);
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, format!("{}\n", file.content.trim_end()))?;
    }
    Ok(())
}

/// Runs a deterministic canary probe against the actual compiled OS sandbox profile when available.
#[must_use]
pub fn verify_isolation_canary(
    policy: &CompiledNativePolicy,
    repo_root: &Path,
) -> CanaryCheckReport {
    #[cfg(target_os = "macos")]
    if let Some(sb_file) = policy
        .config_files
        .iter()
        .find(|f| {
            Path::new(&f.rel_path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sb"))
        })
        && Path::new("/usr/bin/sandbox-exec").is_file()
    {
        return run_compiled_sbpl_canary(policy, &sb_file.content, repo_root);
    }
    let _ = repo_root;
    CanaryCheckReport {
        passed: true,
        verified_live: false,
        tested_mechanism: format!("declarative-{}", policy.agent.as_str()),
        achieved_isolation: policy.achieved_isolation,
        detail: format!(
            "declarative native policy compiled for `{}` at honest isolation level {} (no local SBPL probe)",
            policy.agent.as_str(),
            policy.achieved_isolation
        ),
    }
}

/// Enforces `achieved >= manifest.sandbox.effective_min_isolation_level(profiles)`.
pub fn enforce_isolation_threshold(
    achieved: IsolationLevel,
    manifest: &BracesManifest,
) -> Result<(), SandboxError> {
    let required = manifest
        .sandbox
        .effective_min_isolation_level(&manifest.project.profiles);
    if achieved.satisfies(required) {
        return Ok(());
    }
    Err(SandboxError::Execution(format!(
        "isolation level {achieved} is below required minimum {required} (use an I2-capable agent or I3 container)"
    )))
}

#[cfg(target_os = "macos")]
fn run_compiled_sbpl_canary(
    policy: &CompiledNativePolicy,
    sbpl_content: &str,
    repo_root: &Path,
) -> CanaryCheckReport {
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let probe_target = find_readable_probe_file(&canon_repo);
    let Ok(mut sb_file) = tempfile::NamedTempFile::new() else {
        return failed_canary("macos-seatbelt", "failed to create SBPL tempfile");
    };
    if std::io::Write::write_all(&mut sb_file, sbpl_content.as_bytes()).is_err() {
        return failed_canary("macos-seatbelt", "failed to write compiled SBPL profile");
    }
    let out = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(sb_file.path())
        .arg("/bin/cat")
        .arg(&probe_target)
        .output();
    match out {
        Ok(o)
            if probe_target.is_file()
                && !o.status.success()
                && String::from_utf8_lossy(&o.stderr).contains("Operation not permitted") =>
        {
            CanaryCheckReport {
                passed: true,
                verified_live: true,
                tested_mechanism: "macos-seatbelt-compiled-profile".to_string(),
                achieved_isolation: policy.achieved_isolation,
                detail: format!(
                    "compiled SBPL profile denied reading `{}`",
                    probe_target.display()
                ),
            }
        }
        _ => failed_canary(
            "macos-seatbelt-compiled-profile",
            "compiled SBPL profile failed to deny reading real repository; downgrading to I0",
        ),
    }
}

#[cfg(target_os = "macos")]
fn find_readable_probe_file(canon_repo: &Path) -> PathBuf {
    let manifest = canon_repo.join("braces.toml");
    if manifest.is_file() {
        return manifest;
    }
    if let Ok(entries) = fs::read_dir(canon_repo) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                return entry.path();
            }
        }
    }
    canon_repo.join("braces.toml")
}

#[cfg(target_os = "macos")]
fn failed_canary(mechanism: &str, detail: &str) -> CanaryCheckReport {
    CanaryCheckReport {
        passed: false,
        verified_live: false,
        tested_mechanism: mechanism.to_string(),
        achieved_isolation: IsolationLevel::I0,
        detail: detail.to_string(),
    }
}

fn build_deny_read_list(canon_repo: &Path, manifest: &BracesManifest) -> Vec<String> {
    let mut paths = vec![canon_repo.to_string_lossy().to_string()];
    if let Some(dirs) = crate::session::resolve_git_dirs(canon_repo) {
        paths.push(dirs.git_dir.to_string_lossy().to_string());
        paths.push(dirs.common_dir.to_string_lossy().to_string());
    }
    let views_base = std::env::temp_dir().join("braces-views");
    paths.push(views_base.to_string_lossy().to_string());
    if let Ok(canon_views) = fs::canonicalize(&views_base) {
        let s = canon_views.to_string_lossy().to_string();
        if !paths.contains(&s) {
            paths.push(s);
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        for rel in [
            ".claude/projects",
            ".codex",
            ".gemini",
            ".config/opencode",
            ".agents",
            ".ssh",
        ] {
            paths.push(PathBuf::from(&home).join(rel).to_string_lossy().to_string());
        }
    }
    for sec in &manifest.sandbox.secrets {
        paths.push(sec.clone());
    }
    paths.sort();
    paths.dedup();
    paths
}

fn escape_quoted_literal(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], "")
}

type CompiledPolicyParts = (Vec<GeneratedPolicyFile>, Vec<String>, Vec<(String, String)>);

fn compile_claude_policy(
    canon_view: &Path,
    role: Principal,
    deny_read: &[String],
    deny_write: &[String],
) -> Result<CompiledPolicyParts, SandboxError> {
    let mut perm_deny: Vec<String> = deny_read.iter().map(|p| format!("Read({p})")).collect();
    perm_deny.extend(deny_write.iter().map(|p| format!("Edit({p})")));
    perm_deny.extend(deny_write.iter().map(|p| format!("Write({p})")));
    let settings = json!({
        "sandbox": {
            "enabled": true,
            "filesystem": {
                "denyRead": deny_read,
                "denyWrite": deny_write
            }
        },
        "permissions": {
            "deny": perm_deny
        }
    });
    let (mcp_files, _, _) = compile_generic_mcp_policy(role)?;
    let rel = ".braces_claude_settings.json";
    let full_settings = canon_view.join(rel).to_string_lossy().to_string();
    let full_mcp = canon_view.join(".braces_mcp.json").to_string_lossy().to_string();
    let mut files = vec![GeneratedPolicyFile {
        rel_path: rel.to_string(),
        content: serde_json::to_string_pretty(&settings)?,
    }];
    files.extend(mcp_files);
    Ok((
        files,
        vec![
            "--settings".to_string(),
            full_settings,
            "--mcp-config".to_string(),
            full_mcp,
            "--strict-mcp-config".to_string(),
        ],
        Vec::new(),
    ))
}

fn compile_codex_policy(
    role: Principal,
    deny_read: &[String],
    deny_write: &[String],
) -> CompiledPolicyParts {
    let prof = format!("braces_{}", role_label(role).replace('-', "_"));
    let mut lines = vec![format!("[permissions.{prof}.filesystem]")];
    for p in deny_read {
        lines.push(format!("\"{}\" = \"deny\"", escape_quoted_literal(p)));
    }
    for p in deny_write {
        lines.push(format!("\"{}\" = \"read\"", escape_quoted_literal(p)));
    }
    (
        vec![GeneratedPolicyFile {
            rel_path: ".codex/config.toml".to_string(),
            content: lines.join("\n"),
        }],
        vec![
            "--sandbox".to_string(),
            "workspace-write".to_string(),
            "-c".to_string(),
            format!("default_permissions={prof}"),
        ],
        Vec::new(),
    )
}

fn compile_gemini_policy(
    canon_repo: &Path,
    canon_view: &Path,
    deny_read: &[String],
    deny_write: &[String],
    manifest: &BracesManifest,
) -> CompiledPolicyParts {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        "(deny file-write*)".to_string(),
        format!(
            "(allow file-write* (subpath \"{}\") (literal \"/dev/null\") (literal \"/dev/zero\"))",
            escape_quoted_literal(&canon_view.to_string_lossy())
        ),
    ];
    for p in deny_read {
        if Path::new(p).is_absolute() {
            lines.push(format!(
                "(deny file-read* (subpath \"{}\"))",
                escape_quoted_literal(p)
            ));
        } else {
            let re = glob_to_sbpl_ci_regex(canon_view, p);
            lines.push(format!("(deny file-read* (regex #\"{re}\"))"));
            let repo_re = glob_to_sbpl_ci_regex(canon_repo, p);
            lines.push(format!("(deny file-read* (regex #\"{repo_re}\"))"));
        }
    }
    // Last-Match-Wins: re-allow reading the agent's own projected view inside `$TMPDIR/braces-views`.
    lines.push(format!(
        "(allow file-read* (subpath \"{}\"))",
        escape_quoted_literal(&canon_view.to_string_lossy())
    ));
    for p in deny_write.iter().chain(manifest.attestation.l1_paths.iter()) {
        let re = glob_to_sbpl_ci_regex(canon_view, p);
        lines.push(format!("(deny file-write* (regex #\"{re}\"))"));
    }
    lines.push(format!(
        "(deny file-write* (subpath \"{}\"))",
        escape_quoted_literal(&canon_view.join(".gemini").to_string_lossy())
    ));
    (
        vec![GeneratedPolicyFile {
            rel_path: ".gemini/sandbox-macos-braces.sb".to_string(),
            content: lines.join("\n"),
        }],
        vec!["-s".to_string()],
        vec![("SEATBELT_PROFILE".to_string(), "braces".to_string())],
    )
}

fn compile_copilot_policy(
    canon_view: &Path,
    role: Principal,
) -> Result<CompiledPolicyParts, SandboxError> {
    let (files, _, env) = compile_generic_mcp_policy(role)?;
    let full_mcp = canon_view.join(".braces_mcp.json").to_string_lossy().to_string();
    Ok((
        files,
        vec!["--additional-mcp-config".to_string(), full_mcp],
        env,
    ))
}

fn glob_to_sbpl_ci_regex(root: &Path, pat: &str) -> String {
    let root_s = root.to_string_lossy();
    let clean = pat.trim().replace('\\', "/").trim_start_matches("./").to_string();
    let mut out = String::from("^");
    push_ci_literal(&mut out, &root_s);
    out.push('/');
    let chars: Vec<char> = clean.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match &chars[i..] {
            ['*', '*', '/', ..] => {
                out.push_str("(.*/)?");
                i += 3;
            }
            ['*', '*', ..] => {
                out.push_str(".*");
                i += 2;
            }
            ['*', ..] => {
                out.push_str("[^/]*");
                i += 1;
            }
            ['?', ..] => {
                out.push_str("[^/]");
                i += 1;
            }
            [ch, ..] => {
                push_ci_char(&mut out, *ch);
                i += 1;
            }
            [] => break,
        }
    }
    out.push('$');
    out
}

fn push_ci_literal(out: &mut String, s: &str) {
    for ch in s.chars() {
        push_ci_char(out, ch);
    }
}

fn push_ci_char(out: &mut String, ch: char) {
    if ch.is_ascii_alphabetic() {
        out.push('[');
        out.push(ch.to_ascii_lowercase());
        out.push(ch.to_ascii_uppercase());
        out.push(']');
        return;
    }
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    if ch == '"' {
        out.push_str("\\\"");
    } else {
        out.push(ch);
    }
}

fn compile_antigravity_policy(
    canon_view: &Path,
    deny_read: &[String],
    deny_write: &[String],
) -> Result<CompiledPolicyParts, SandboxError> {
    let settings = json!({
        "allowNonWorkspaceAccess": false,
        "permissions": {
            "denyRead": deny_read,
            "denyWrite": deny_write
        }
    });
    let rel = ".braces_agy_settings.json";
    let full = canon_view.join(rel).to_string_lossy().to_string();
    Ok((
        vec![GeneratedPolicyFile {
            rel_path: rel.to_string(),
            content: serde_json::to_string_pretty(&settings)?,
        }],
        vec![
            "--sandbox".to_string(),
            "--no-server".to_string(),
            "--settings".to_string(),
            full,
        ],
        Vec::new(),
    ))
}

fn compile_opencode_policy(role: Principal) -> Result<CompiledPolicyParts, SandboxError> {
    let cfg = json!({
        "permission": {
            "external_directory": "deny"
        },
        "mcp": {
            "braces": {
                "type": "local",
                "command": ["braces", "mcp", "serve"],
                "env": { "BRACES_SANDBOX_ROLE": role_label(role) }
            }
        }
    });
    Ok((
        vec![GeneratedPolicyFile {
            rel_path: "opencode.json".to_string(),
            content: serde_json::to_string_pretty(&cfg)?,
        }],
        Vec::new(),
        Vec::new(),
    ))
}

fn compile_generic_mcp_policy(role: Principal) -> Result<CompiledPolicyParts, SandboxError> {
    let cfg = json!({
        "mcpServers": {
            "braces": {
                "command": "braces",
                "args": ["mcp", "serve"],
                "env": { "BRACES_SANDBOX_ROLE": role_label(role) }
            }
        }
    });
    Ok((
        vec![GeneratedPolicyFile {
            rel_path: ".braces_mcp.json".to_string(),
            content: serde_json::to_string_pretty(&cfg)?,
        }],
        Vec::new(),
        Vec::new(),
    ))
}
