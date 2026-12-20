pub mod attest_cmds;
pub mod core_cmds;
pub mod daemon_ratchet_cmds;
pub mod gate_cmds;
pub mod learn_plugin_cmds;
pub mod mutate_formal_cmds;
pub mod pack_cmds;
pub mod sandbox_cmds;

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
    let ws = crate::workspace_root::resolve_workspace(None, &[repo_root.to_path_buf()], config_opt)?;
    Ok((ws.manifest, ws.root))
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
