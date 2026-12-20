pub mod attest_cmds;
pub mod core_cmds;
pub mod daemon_ratchet_cmds;
pub mod gate_cmds;
pub mod learn_plugin_cmds;
pub mod mutate_formal_cmds;
pub mod pack_cmds;
pub mod sandbox_cmds;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use braces_ir::BracesManifest;
use braces_ratchet::RatchetBaseline;

pub const EXIT_OK: u8 = 0;
pub const EXIT_GATE_VIOLATION: u8 = 1;
pub const EXIT_CONFIG_ERROR: u8 = 2;
pub const EXIT_ERROR: u8 = EXIT_CONFIG_ERROR;
pub const EXIT_INDETERMINATE: u8 = 3;

pub fn load_manifest_and_base(
    repo_root: &Path,
    config_opt: Option<&Path>,
) -> Result<(BracesManifest, PathBuf), String> {
    let cfg_path = config_opt.map_or_else(|| repo_root.join("braces.toml"), Path::to_path_buf);
    if cfg_path.is_file() {
        let raw = fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
        let manifest = BracesManifest::parse_toml(&raw)
            .map_err(|e| format!("invalid {}: {e}", cfg_path.display()))?;
        let base_dir = cfg_path.parent().unwrap_or(repo_root).to_path_buf();
        return Ok((manifest, base_dir));
    }
    if config_opt.is_some() {
        return Err(format!("config file not found: {}", cfg_path.display()));
    }
    Ok((BracesManifest::default().resolved(), repo_root.to_path_buf()))
}

pub fn load_manifest_ok(repo_root: &Path, config_opt: Option<&Path>) -> Result<(BracesManifest, PathBuf), u8> {
    load_manifest_and_base(repo_root, config_opt).map_err(|msg| {
        eprintln!("[braces] {msg}");
        EXIT_ERROR
    })
}

pub fn resolve_baseline_path(base_dir: &Path, manifest: &BracesManifest) -> PathBuf {
    let raw = Path::new(&manifest.ratchet.baseline_file);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    }
}

pub fn load_or_empty_baseline(path: &Path) -> Result<RatchetBaseline, String> {
    if !path.is_file() {
        return Ok(RatchetBaseline::default());
    }
    RatchetBaseline::load(path).map_err(|err| format!("failed to load baseline {}: {err}", path.display()))
}

pub fn to_exit_code(code: u8) -> ExitCode {
    ExitCode::from(code)
}
