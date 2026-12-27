use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ast_grep_core::tree_sitter::LanguageExt;
use ast_grep_language::SupportLang;
use braces_ir::{
    AssuranceLevel, FormalProofReceipt, WaiverFile, is_valid_iso_date, read_bounded_regular_file,
};
use globset::Glob;
use sha2::{Digest, Sha256};
use tree_sitter::{Parser, Tree};

use crate::FormalError;

pub(crate) fn parse_rust_tree(source: &str) -> Result<Tree, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&SupportLang::Rust.get_ts_language())
        .map_err(|_| "failed to initialize tree-sitter Rust parser".to_string())?;
    parser
        .parse(source, None)
        .ok_or_else(|| "failed to parse Rust source".to_string())
}

pub(crate) const MAX_PROOF_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TOOL_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const UNSAFE_BIN_PREFIXES: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/var/folders",
    "/private/var/folders",
];

/// Resolves `raw` inside `repo_root`, rejecting outside paths, `..` traversal, symlinks, and non-regular files.
pub(crate) fn resolve_contained_regular_file(
    repo_root: &Path,
    raw: &Path,
    label: &str,
) -> Result<PathBuf, FormalError> {
    let repo_canon = fs::canonicalize(repo_root)?;
    let rel = extract_contained_rel(repo_root, &repo_canon, raw, label)?;
    let mut cur = repo_root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur).map_err(|e| {
                FormalError::SpecSyntax(format!("cannot stat {label} `{}`: {e}", cur.display()))
            })?;
            if meta.file_type().is_symlink() {
                return Err(FormalError::SpecSyntax(format!(
                    "refusing symlink component `{}` in {label}",
                    cur.display()
                )));
            }
        }
    }
    let meta = fs::symlink_metadata(&cur)?;
    if !meta.is_file() {
        return Err(FormalError::SpecSyntax(format!(
            "{label} `{}` is not a regular file",
            cur.display()
        )));
    }
    let canon = fs::canonicalize(&cur)?;
    if !canon.starts_with(&repo_canon) {
        return Err(FormalError::SpecSyntax(format!(
            "{label} `{}` escapes repository root",
            raw.display()
        )));
    }
    Ok(cur)
}

fn extract_contained_rel(
    repo_root: &Path,
    repo_canon: &Path,
    raw: &Path,
    label: &str,
) -> Result<PathBuf, FormalError> {
    let rel = if raw.is_absolute() {
        raw.strip_prefix(repo_root)
            .or_else(|_| raw.strip_prefix(repo_canon))
            .map(Path::to_path_buf)
            .map_err(|_| {
                FormalError::SpecSyntax(format!(
                    "refusing {label} `{}` outside repository root",
                    raw.display()
                ))
            })?
    } else {
        raw.to_path_buf()
    };
    if rel.as_os_str().is_empty()
        || !rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(FormalError::SpecSyntax(format!(
            "refusing {label} `{}` with forbidden traversal component",
            raw.display()
        )));
    }
    Ok(rel)
}

/// Reads a contained regular non-symlink file and returns `(path, text, sha256_hex)`.
pub(crate) fn read_contained_source(
    repo_root: &Path,
    raw: &Path,
    label: &str,
) -> Result<(PathBuf, String, String), FormalError> {
    let resolved = resolve_contained_regular_file(repo_root, raw, label)?;
    let src = read_bounded_regular_file(&resolved, MAX_PROOF_SOURCE_BYTES, label)
        .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
    let sha = compute_bytes_sha256(src.as_bytes());
    Ok((resolved, src, sha))
}

/// Discovers a prover binary via `env_var` or `PATH` (canonicalizing before unsafe-dir checks),
/// rejecting symlinks, unpinned temp/world-writable paths, and SHA-256 mismatches.
pub(crate) fn discover_and_verify_tool(
    bin_name: &str,
    env_var: &str,
    expected_sha256: Option<&str>,
) -> Result<Option<(PathBuf, String)>, FormalError> {
    let has_sha = expected_sha256.is_some();
    let candidate = if let Ok(explicit) = std::env::var(env_var) {
        if explicit.trim().is_empty() {
            return Err(FormalError::ToolchainMissing(format!(
                "{env_var} is set to an empty path"
            )));
        }
        Some(validate_explicit_tool_path(Path::new(&explicit), env_var, has_sha)?)
    } else {
        find_tool_on_path(bin_name, has_sha)
    };
    let Some(bin) = candidate else {
        return Ok(None);
    };
    let sha = compute_file_sha256(&bin)?;
    if let Some(expected) = expected_sha256
        && !sha.eq_ignore_ascii_case(expected.trim())
    {
        return Err(FormalError::ToolchainMissing(format!(
            "`{bin_name}` SHA-256 mismatch: expected `{expected}`, got `{sha}`"
        )));
    }
    Ok(Some((bin, sha)))
}

fn validate_explicit_tool_path(
    p: &Path,
    env_var: &str,
    has_sha: bool,
) -> Result<PathBuf, FormalError> {
    let meta = fs::symlink_metadata(p).map_err(|_| {
        FormalError::ToolchainMissing(format!("{env_var} `{}` does not exist", p.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FormalError::ToolchainMissing(format!(
            "refusing symlink or non-regular {env_var} `{}`",
            p.display()
        )));
    }
    let canon = fs::canonicalize(p)?;
    if !has_sha && is_unsafe_binary_dir(&canon) {
        return Err(FormalError::ToolchainMissing(format!(
            "refusing unpinned {env_var} `{}` in temporary/world-writable dir without SHA-256 pin",
            canon.display()
        )));
    }
    Ok(canon)
}

fn find_tool_on_path(bin_name: &str, has_sha: bool) -> Option<PathBuf> {
    let raw_path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&raw_path) {
        let cand = dir.join(bin_name);
        if fs::symlink_metadata(&cand).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            && let Ok(canon) = fs::canonicalize(&cand)
            && (has_sha || !is_unsafe_binary_dir(&canon))
        {
            return Some(canon);
        }
    }
    None
}

pub(crate) fn is_unsafe_binary_dir(path: &Path) -> bool {
    let temp_dir = std::env::temp_dir();
    if path.starts_with(&temp_dir)
        || fs::canonicalize(&temp_dir).is_ok_and(|c| path.starts_with(&c))
    {
        return true;
    }
    let s = path.to_string_lossy();
    if UNSAFE_BIN_PREFIXES
        .iter()
        .any(|p| s.starts_with(&format!("{p}/")))
    {
        return true;
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(meta) = fs::metadata(parent)
    {
        use std::os::unix::fs::PermissionsExt;
        return (meta.permissions().mode() & 0o002) != 0;
    }
    false
}

pub(crate) fn compute_bytes_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub(crate) fn compute_file_sha256(path: &Path) -> Result<String, FormalError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FormalError::ToolchainMissing(format!(
            "refusing symlink or non-regular binary `{}`",
            path.display()
        )));
    }
    if meta.len() > MAX_TOOL_BINARY_BYTES {
        return Err(FormalError::ToolchainMissing(format!(
            "binary `{}` size {} exceeds {MAX_TOOL_BINARY_BYTES}-byte limit",
            path.display(),
            meta.len()
        )));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > MAX_TOOL_BINARY_BYTES {
            return Err(FormalError::ToolchainMissing(format!(
                "binary `{}` exceeded {MAX_TOOL_BINARY_BYTES}-byte limit while hashing",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

pub(crate) fn load_repo_waivers_opt(repo_root: &Path) -> Result<Option<WaiverFile>, FormalError> {
    let path = repo_root.join("config").join("braces_waivers.toml");
    if !path.exists() && fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let wf = WaiverFile::load(&path)
        .map_err(|e| FormalError::ConfigPragma(format!("invalid waivers file: {e}")))?;
    Ok(Some(wf))
}

const VERUS_WAIVER_RULES: &[&str] = &[
    "formal-verus-external-body",
    "verus-external-body",
    "formal-external-body",
];

pub(crate) fn is_waiver_active(
    waivers: Option<&WaiverFile>,
    waiver_id: &str,
    today: &str,
    target_rel: &str,
) -> bool {
    let Some(wf) = waivers else {
        return false;
    };
    wf.waivers.iter().any(|r| {
        r.id == waiver_id
            && VERUS_WAIVER_RULES.contains(&r.rule.as_str())
            && !r.reason.trim().is_empty()
            && is_valid_iso_date(r.expires.trim())
            && r.expires.trim() >= today
            && waiver_glob_matches(&r.path_glob, target_rel)
    })
}

fn waiver_glob_matches(path_glob: &str, target_rel: &str) -> bool {
    let glob = path_glob.trim();
    if glob.is_empty() {
        return false;
    }
    if glob == "*" || glob == "**" {
        return true;
    }
    let Ok(compiled) = Glob::new(glob) else {
        return false;
    };
    let norm = target_rel
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    compiled.compile_matcher().is_match(&norm)
}

pub(crate) fn today_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

pub(crate) fn sanitize_prover_env(cmd: &mut std::process::Command) {
    for var in [
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "LEAN_PATH",
        "COQPATH",
        "ROCQPATH",
        "OCAMLPATH",
        "COQFLAGS",
        "ROCQFLAGS",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "KANI_ARGS",
    ] {
        cmd.env_remove(var);
    }
}

pub(crate) fn rel_display(repo_root: &Path, path: &Path) -> String {
    path.strip_prefix(repo_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Named outcome payload for [`make_receipt`] (avoids anonymous tuple packing).
pub(crate) struct ReceiptOutcome<'a> {
    pub status: &'a str,
    pub assurance: AssuranceLevel,
    pub reasons: Vec<String>,
}

pub(crate) fn make_receipt(
    driver: &str,
    target_path: String,
    source_sha256: String,
    toolchain_sha256: Option<String>,
    outcome: ReceiptOutcome<'_>,
) -> FormalProofReceipt {
    let receipt = FormalProofReceipt {
        driver: driver.to_string(),
        target_path,
        source_sha256,
        toolchain_sha256,
        status: outcome.status.to_string(),
        granted_assurance: outcome.assurance,
        rejection_reasons: outcome.reasons,
    };
    match receipt.validate() {
        Ok(()) => receipt,
        Err(reason) => FormalProofReceipt {
            status: "rejected".to_string(),
            granted_assurance: AssuranceLevel::Unverified,
            rejection_reasons: {
                let mut r = receipt.rejection_reasons;
                r.push(reason);
                r
            },
            ..receipt
        },
    }
}
