pub mod cache;
pub mod detect;
pub mod parse;

use std::path::Path;
use std::process::Command;

use braces_db::SmartCache;
use braces_ir::{DiagnosticFinding, StableFingerprint, ToolchainConfig};

pub use self::cache::ToolchainCacheCtx;
use self::cache::{
    ToolchainKeySpec, check_cached_pass, compute_toolchain_cmd_id, compute_toolchain_merkle_key,
    compute_workspace_assets_merkle, open_toolchain_cache, probe_tool_version, record_cached_pass,
};
use self::detect::{ToolchainCmd, resolve_workspace_commands};
use self::parse::{ToolchainGateMeta, parse_toolchain_diagnostics};

/// Executes configured or auto-detected external typechecker and formatter gates with Merkle pass caching.
pub fn run_toolchain_gates_cached(
    repo_root: &Path,
    cfg: &ToolchainConfig,
    enabled: bool,
    cache_ctx: &ToolchainCacheCtx<'_>,
) -> Result<Vec<DiagnosticFinding>, String> {
    if !enabled {
        return Ok(Vec::new());
    }
    let type_cmds = resolve_workspace_commands(
        repo_root,
        &cfg.typecheck_commands,
        true,
        cache_ctx.scanned_rel_paths,
    );
    let fmt_cmds = resolve_workspace_commands(
        repo_root,
        &cfg.format_check_commands,
        false,
        cache_ctx.scanned_rel_paths,
    );
    if type_cmds.is_empty() && fmt_cmds.is_empty() {
        return Ok(Vec::new());
    }
    let cache = open_toolchain_cache(repo_root, cache_ctx)?;
    let effective_merkle = if cache.is_some() {
        let assets = compute_workspace_assets_merkle(
            repo_root,
            cache_ctx.daemon.cache_dir.as_deref(),
            cache_ctx.ignores,
        );
        format!("{}:{assets}", cache_ctx.sources_merkle)
    } else {
        cache_ctx.sources_merkle.to_string()
    };
    let mut findings = Vec::new();
    let type_spec = BatchRunSpec {
        tool: "braces-typecheck",
        rule_id: "toolchain-typecheck-failed",
        cache: cache.as_ref(),
        ctx: cache_ctx,
        effective_merkle: &effective_merkle,
    };
    run_command_batch(repo_root, &type_cmds, &type_spec, &mut findings)?;
    let fmt_spec = BatchRunSpec {
        tool: "braces-fmt",
        rule_id: "toolchain-format-failed",
        cache: cache.as_ref(),
        ctx: cache_ctx,
        effective_merkle: &effective_merkle,
    };
    run_command_batch(repo_root, &fmt_cmds, &fmt_spec, &mut findings)?;
    Ok(findings)
}

struct BatchRunSpec<'a> {
    tool: &'a str,
    rule_id: &'a str,
    cache: Option<&'a SmartCache>,
    ctx: &'a ToolchainCacheCtx<'a>,
    effective_merkle: &'a str,
}

fn run_command_batch(
    repo_root: &Path,
    cmds: &[ToolchainCmd],
    spec: &BatchRunSpec<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) -> Result<(), String> {
    for (idx, cmd) in cmds.iter().enumerate() {
        let rel_dir = relative_dir_label(repo_root, &cmd.working_dir);
        let cache_probe = spec.cache.map(|cache| {
            let cmd_id = compute_toolchain_cmd_id(spec.rule_id, idx, &rel_dir, &cmd.argv);
            let version = probe_tool_version(&cmd.working_dir, &cmd.argv);
            let pre_key = compute_toolchain_merkle_key(&ToolchainKeySpec {
                working_dir: &cmd.working_dir,
                rel_dir: &rel_dir,
                cmd: &cmd.argv,
                version_probe: &version,
                manifest_digest: spec.ctx.manifest_digest,
                sources_merkle: spec.effective_merkle,
            });
            (cache, cmd_id, version, pre_key)
        });
        if let Some((cache, ref cmd_id, _, ref pre_key)) = cache_probe
            && check_cached_pass(Some(cache), cmd_id, pre_key)?
        {
            continue;
        }
        let batch_findings = execute_gate_command(repo_root, cmd, spec.tool, spec.rule_id)?;
        if !batch_findings.is_empty() {
            findings.extend(batch_findings);
            continue;
        }
        if let Some((cache, cmd_id, version, _)) = cache_probe {
            let post_key =
                compute_post_pass_merkle_key(repo_root, cmd, &rel_dir, &version, spec);
            record_cached_pass(Some(cache), &cmd_id, &post_key)?;
        }
    }
    Ok(())
}

fn compute_post_pass_merkle_key(
    repo_root: &Path,
    cmd: &ToolchainCmd,
    rel_dir: &str,
    version_probe: &str,
    spec: &BatchRunSpec<'_>,
) -> String {
    let assets = compute_workspace_assets_merkle(
        repo_root,
        spec.ctx.daemon.cache_dir.as_deref(),
        spec.ctx.ignores,
    );
    let effective = format!("{}:{assets}", spec.ctx.sources_merkle);
    compute_toolchain_merkle_key(&ToolchainKeySpec {
        working_dir: &cmd.working_dir,
        rel_dir,
        cmd: &cmd.argv,
        version_probe,
        manifest_digest: spec.ctx.manifest_digest,
        sources_merkle: &effective,
    })
}

fn execute_gate_command(
    repo_root: &Path,
    cmd: &ToolchainCmd,
    tool: &str,
    rule_id: &str,
) -> Result<Vec<DiagnosticFinding>, String> {
    let Some(program) = cmd.argv.first() else {
        return Ok(Vec::new());
    };
    let output = Command::new(program)
        .args(&cmd.argv[1..])
        .current_dir(&cmd.working_dir)
        .output()
        .map_err(|e| format!("failed to run `{}`: {e}", cmd.argv.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let gofmt_dirty = program == "gofmt" && !stdout.is_empty();
    let shfmt_dirty = program == "shfmt" && !stdout.is_empty();
    if output.status.success() && !gofmt_dirty && !shfmt_dirty {
        return Ok(Vec::new());
    }
    let combined = combine_streams(stdout, stderr);
    let rel_dir = relative_dir_label(repo_root, &cmd.working_dir);
    let label = if rel_dir.is_empty() {
        cmd.argv.join(" ")
    } else {
        format!("(in {rel_dir}) {}", cmd.argv.join(" "))
    };
    let meta = ToolchainGateMeta {
        program,
        cmd_label: &label,
        tool,
        rule_id,
    };
    let mut parsed = parse_toolchain_diagnostics(&cmd.working_dir, &meta, &combined);
    rebase_finding_paths(&mut parsed, &rel_dir);
    Ok(parsed)
}

fn rebase_finding_paths(parsed: &mut [DiagnosticFinding], rel_dir: &str) {
    if rel_dir.is_empty() {
        return;
    }
    let prefix = format!("{rel_dir}/");
    for finding in parsed {
        if finding.file_path != "<toolchain>" && !finding.file_path.starts_with(&prefix) {
            finding.file_path = format!("{prefix}{}", finding.file_path);
            let ast_hash = blake3::hash(
                format!(
                    "{}:{}:{}:{}",
                    finding.tool, finding.rule_id, finding.file_path, finding.message
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string();
            finding.fingerprint = StableFingerprint::compute(
                &finding.tool,
                &finding.rule_id,
                &finding.file_path,
                &ast_hash,
            );
        }
    }
}

fn relative_dir_label(repo_root: &Path, working_dir: &Path) -> String {
    working_dir
        .strip_prefix(repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

fn combine_streams(stdout: String, stderr: String) -> String {
    if stderr.is_empty() {
        stdout
    } else if stdout.is_empty() {
        stderr
    } else {
        format!("{stderr}\n{stdout}")
    }
}
