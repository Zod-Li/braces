use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{FormalConfig, read_bounded_regular_file};
use serde::{Deserialize, Serialize};

use crate::FormalError;
use crate::cfg_parser::parse_cfg_metadata;
use crate::provers::common::{compute_file_sha256, is_unsafe_binary_dir};

const MAX_CFG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Verified local JVM + `tla2tools.jar` (+ optional `CommunityModules-deps.jar`) toolchain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlcToolchain {
    pub java_bin: PathBuf,
    pub tlc_jar: PathBuf,
    pub community_jar: Option<PathBuf>,
    pub toolchain_blake3: String,
}

/// Convention-discovered native TLA+ specification and its paired `.cfg` / `tests/` / `traces/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSpec {
    pub module_name: String,
    pub tla_path: PathBuf,
    pub smoke_cfg: Option<PathBuf>,
    pub deep_cfg: Option<PathBuf>,
    pub test_cfgs: Vec<PathBuf>,
    pub trace_files: Vec<PathBuf>,
    pub custom_trace_tla: Option<PathBuf>,
}

/// Complete specification suite discovered under `[formal].spec_dirs`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscoveredSpecSuite {
    pub specs: Vec<DiscoveredSpec>,
    pub search_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub raw_tla_count: usize,
}

/// Discovers Java and `tla2tools.jar` (+ optional `CommunityModules-deps.jar`) and hashes jar bytes.
pub fn discover_tlc_toolchain(
    repo_root: &Path,
    explicit_jar: Option<&Path>,
) -> Result<TlcToolchain, FormalError> {
    let java_bin = find_safe_java_bin()?;
    let (tlc_jar, from_repo_local) = find_tlc_jar(repo_root, explicit_jar)?;
    let community_jar = find_community_modules_jar(repo_root, &tlc_jar, from_repo_local)?;
    let toolchain_blake3 = hash_toolchain_jars(&tlc_jar, community_jar.as_deref())?;
    Ok(TlcToolchain {
        java_bin,
        tlc_jar,
        community_jar,
        toolchain_blake3,
    })
}

/// Discovers all native `.tla` specs, `.cfg` models, `tests/*.cfg`, and `traces/*.jsonl`.
pub fn discover_spec_suite(
    repo_root: &Path,
    cfg: &FormalConfig,
) -> Result<DiscoveredSpecSuite, FormalError> {
    let canon_root = fs::canonicalize(repo_root)?;
    let mut search_dirs = Vec::new();
    let mut tla_files = Vec::new();
    for rel in &cfg.spec_dirs {
        let dir = resolve_contained_dir(&canon_root, rel, "formal.spec_dirs")?;
        if let Some(d) = dir {
            search_dirs.push(d.clone());
            collect_tla_files(&d, &mut tla_files);
        }
    }
    for rel in &cfg.library_dirs {
        if let Some(d) = resolve_contained_dir(&canon_root, rel, "formal.library_dirs")? {
            search_dirs.push(d);
        }
    }
    tla_files.sort();
    let raw_tla_count = tla_files.len();
    let specs = pair_discovered_specs(&tla_files)?;
    Ok(DiscoveredSpecSuite {
        specs,
        search_dirs,
        raw_tla_count,
    })
}

fn resolve_contained_dir(
    canon_root: &Path,
    rel: &str,
    field: &str,
) -> Result<Option<PathBuf>, FormalError> {
    let rel_p = Path::new(rel);
    if rel_p.is_absolute()
        || rel_p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(FormalError::ConfigPragma(format!(
            "{field} path `{rel}` escapes repository root"
        )));
    }
    let joined = canon_root.join(rel_p);
    if !joined.is_dir() {
        return Ok(None);
    }
    let canon = fs::canonicalize(&joined)?;
    if !canon.starts_with(canon_root) {
        return Err(FormalError::ConfigPragma(format!(
            "{field} symlink `{rel}` resolves outside repository root"
        )));
    }
    Ok(Some(canon))
}

fn collect_tla_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if !matches!(name.as_str(), ".git" | "target" | "states" | ".braces" | "node_modules") {
                collect_tla_files(&path, out);
            }
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("tla") {
            out.push(path);
        }
    }
}

fn pair_discovered_specs(tla_files: &[PathBuf]) -> Result<Vec<DiscoveredSpec>, FormalError> {
    let mut by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for p in tla_files {
        if let Some(parent) = p.parent() {
            by_dir.entry(parent.to_path_buf()).or_default().push(p.clone());
        }
    }
    let mut specs = Vec::new();
    for (dir, files) in by_dir {
        specs.extend(build_dir_specs(&dir, &files)?);
    }
    specs.sort_by(|a, b| a.tla_path.cmp(&b.tla_path));
    Ok(specs)
}

fn build_dir_specs(dir: &Path, files: &[PathBuf]) -> Result<Vec<DiscoveredSpec>, FormalError> {
    let stems: Vec<String> = files
        .iter()
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(ToString::to_string))
        .collect();
    let primary_files: Vec<&PathBuf> = files
        .iter()
        .filter(|p| !is_companion_trace_module(p, &stems))
        .collect();
    let test_cfgs_all = list_files_with_ext(&dir.join("tests"), "cfg");
    let trace_files_all = list_files_with_ext(&dir.join("traces"), "jsonl");

    let root_names = collect_root_spec_names(dir, &primary_files);
    let mut cfg_assign = assign_test_cfgs(&root_names, &test_cfgs_all)?;
    let mut trace_assign = assign_trace_files(&root_names, &trace_files_all)?;

    let mut out = Vec::new();
    for tla_path in primary_files {
        let module_name = tla_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let smoke = dir.join(format!("{module_name}.cfg"));
        let deep = dir.join(format!("{module_name}.deep.cfg"));
        let custom_trace = dir.join(format!("{module_name}Trace.tla"));
        let test_cfgs = cfg_assign.remove(&module_name).unwrap_or_default();
        let trace_files = trace_assign.remove(&module_name).unwrap_or_default();
        if smoke.is_file() || deep.is_file() || !test_cfgs.is_empty() || !trace_files.is_empty() {
            out.push(DiscoveredSpec {
                module_name,
                tla_path: tla_path.clone(),
                smoke_cfg: smoke.is_file().then_some(smoke),
                deep_cfg: deep.is_file().then_some(deep),
                test_cfgs,
                trace_files,
                custom_trace_tla: custom_trace.is_file().then_some(custom_trace),
            });
        }
    }
    Ok(out)
}

fn collect_root_spec_names(dir: &Path, primary_files: &[&PathBuf]) -> Vec<String> {
    let mut with_cfg = Vec::new();
    let mut all_names = Vec::new();
    for p in primary_files {
        let name = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if dir.join(format!("{name}.cfg")).is_file()
            || dir.join(format!("{name}.deep.cfg")).is_file()
        {
            with_cfg.push(name.clone());
        }
        all_names.push(name);
    }
    if with_cfg.is_empty() {
        all_names
    } else {
        with_cfg
    }
}

fn assign_test_cfgs(
    root_names: &[String],
    all_cfgs: &[PathBuf],
) -> Result<BTreeMap<String, Vec<PathBuf>>, FormalError> {
    let mut map: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let known: BTreeSet<&str> = root_names.iter().map(String::as_str).collect();
    for cfg in all_cfgs {
        let raw = read_bounded_regular_file(cfg, MAX_CFG_FILE_BYTES, "TLA+ test cfg")
            .map_err(|e| FormalError::ConfigPragma(e.to_string()))?;
        let meta = parse_cfg_metadata(&raw)?;
        let owner = resolve_cfg_owner(cfg, meta.spec_override.as_deref(), root_names, &known)?;
        map.entry(owner).or_default().push(cfg.clone());
    }
    Ok(map)
}

fn resolve_cfg_owner(
    cfg: &Path,
    explicit: Option<&str>,
    root_names: &[String],
    known: &BTreeSet<&str>,
) -> Result<String, FormalError> {
    if let Some(target) = explicit {
        if known.contains(target) {
            return Ok(target.to_string());
        }
        return Err(FormalError::ConfigPragma(format!(
            "`{}` declares `@braces.spec: {target}`, which matches no spec in directory",
            cfg.display()
        )));
    }
    if root_names.len() == 1 {
        return Ok(root_names[0].clone());
    }
    let stem = cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    longest_matching_spec_prefix(stem, root_names).ok_or_else(|| {
        FormalError::ConfigPragma(format!(
            "orphan test config `{}` does not match any spec (add `\\* @braces.spec: <Module>`)",
            cfg.display()
        ))
    })
}

fn assign_trace_files(
    root_names: &[String],
    all_traces: &[PathBuf],
) -> Result<BTreeMap<String, Vec<PathBuf>>, FormalError> {
    let mut map: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for trace in all_traces {
        let owner = if root_names.len() == 1 {
            root_names[0].clone()
        } else {
            let stem = trace.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            longest_matching_spec_prefix(stem, root_names).ok_or_else(|| {
                FormalError::ConfigPragma(format!(
                    "orphan trace file `{}` does not match any spec prefix in multi-spec dir",
                    trace.display()
                ))
            })?
        };
        map.entry(owner).or_default().push(trace.clone());
    }
    Ok(map)
}

fn longest_matching_spec_prefix(stem: &str, candidates: &[String]) -> Option<String> {
    let lower_stem = stem.to_ascii_lowercase();
    candidates
        .iter()
        .filter(|name| matches_spec_boundary(stem, &lower_stem, name))
        .max_by_key(|name| name.len())
        .cloned()
}

fn matches_spec_boundary(orig_stem: &str, lower_stem: &str, mod_name: &str) -> bool {
    let lower_mod = mod_name.to_ascii_lowercase();
    if !lower_stem.starts_with(&lower_mod) {
        return false;
    }
    let Some(next_ch) = orig_stem.chars().nth(lower_mod.chars().count()) else {
        return true;
    };
    matches!(next_ch, '_' | '-' | '.') || next_ch.is_ascii_uppercase()
}

fn is_companion_trace_module(path: &Path, dir_stems: &[String]) -> bool {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(stem, "BracesTraceData" | "BracesAutoTrace") {
        return true;
    }
    if let Some(base) = stem.strip_suffix("Trace") {
        return dir_stems.iter().any(|s| s == base);
    }
    false
}

fn list_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn find_safe_java_bin() -> Result<PathBuf, FormalError> {
    if let Some(java_home) = std::env::var_os("JAVA_HOME") {
        let p = PathBuf::from(java_home).join("bin").join("java");
        if let Some(canon) = verify_safe_executable(&p) {
            return Ok(canon);
        }
    }
    let usr_java = PathBuf::from("/usr/bin/java");
    if let Some(canon) = verify_safe_executable(&usr_java) {
        return Ok(canon);
    }
    if let Some(found) = find_java_in_sanitized_path() {
        return Ok(found);
    }
    Err(FormalError::ToolchainMissing(
        "Java runtime (`java`) not found in safe `JAVA_HOME`, `/usr/bin/java`, or sanitized `PATH`"
            .to_string(),
    ))
}

fn find_java_in_sanitized_path() -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .filter(|dir| !is_unsafe_dir(dir))
        .map(|dir| dir.join("java"))
        .find_map(|cand| verify_safe_executable(&cand))
}

fn find_tlc_jar(repo_root: &Path, explicit: Option<&Path>) -> Result<(PathBuf, bool), FormalError> {
    if let Some(p) = explicit {
        return Ok((verify_jar_path(p, "explicit `--tlc-jar`")?, false));
    }
    if let Some(env_jar) = std::env::var_os("BRACES_TLC_JAR")
        && !env_jar.is_empty()
    {
        return Ok((verify_jar_path(Path::new(&env_jar), "`BRACES_TLC_JAR`")?, false));
    }
    for rel in [".braces/tools/tla2tools.jar", "tools/tla2tools.jar"] {
        let p = repo_root.join(rel);
        if p.is_file() {
            return Ok((verify_jar_path(&p, rel)?, true));
        }
    }
    Err(FormalError::ToolchainMissing(
        "tla2tools.jar not found (set `BRACES_TLC_JAR`, pass `--tlc-jar`, or place at `.braces/tools/tla2tools.jar`)"
            .to_string(),
    ))
}

fn find_community_modules_jar(
    repo_root: &Path,
    tlc_jar: &Path,
    allow_repo_fallback: bool,
) -> Result<Option<PathBuf>, FormalError> {
    if let Some(env_jar) = std::env::var_os("BRACES_COMMUNITY_MODULES_JAR")
        && !env_jar.is_empty()
    {
        let p = verify_jar_path(Path::new(&env_jar), "`BRACES_COMMUNITY_MODULES_JAR`")?;
        return Ok(Some(p));
    }
    if let Some(parent) = tlc_jar.parent() {
        let sibling = parent.join("CommunityModules-deps.jar");
        if sibling.is_file() {
            return Ok(Some(verify_jar_path(&sibling, "sibling CommunityModules-deps.jar")?));
        }
    }
    if allow_repo_fallback {
        for rel in [
            ".braces/tools/CommunityModules-deps.jar",
            "tools/CommunityModules-deps.jar",
        ] {
            let p = repo_root.join(rel);
            if p.is_file() {
                return Ok(Some(verify_jar_path(&p, rel)?));
            }
        }
    }
    Ok(None)
}

fn verify_jar_path(path: &Path, label: &str) -> Result<PathBuf, FormalError> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        FormalError::ToolchainMissing(format!(
            "{label} does not point to an existing file: `{}`",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FormalError::ToolchainMissing(format!(
            "refusing symlink or non-regular jar for {label}: `{}`",
            path.display()
        )));
    }
    let canon = fs::canonicalize(path).map_err(|err| {
        FormalError::ToolchainMissing(format!(
            "failed to canonicalize {label} `{}`: {err}",
            path.display()
        ))
    })?;
    if is_unsafe_binary_dir(&canon) || is_world_writable(&canon) {
        return Err(FormalError::ToolchainMissing(format!(
            "refusing world-writable or temp-dir jar for {label}: `{}`",
            canon.display()
        )));
    }
    Ok(canon)
}

fn hash_toolchain_jars(tlc_jar: &Path, community_jar: Option<&Path>) -> Result<String, FormalError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:tlc-toolchain:v2\0");
    hasher.update(compute_file_sha256(tlc_jar)?.as_bytes());
    if let Some(cm) = community_jar {
        hasher.update(b"\0community\0");
        hasher.update(compute_file_sha256(cm)?.as_bytes());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_unsafe_dir(dir: &Path) -> bool {
    if !dir.is_absolute() {
        return true;
    }
    if is_unsafe_binary_dir(&dir.join("__probe__")) {
        return true;
    }
    is_world_writable(dir)
}

#[cfg(unix)]
fn is_world_writable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| (m.permissions().mode() & 0o002) != 0)
}

#[cfg(not(unix))]
fn is_world_writable(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn verify_safe_executable(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let canon = fs::canonicalize(path).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    let mode = meta.permissions().mode();
    let exec_ok = meta.is_file() && (mode & 0o111) != 0 && (mode & 0o002) == 0;
    let dir_ok = canon.parent().is_some_and(|p| !is_unsafe_dir(p));
    (exec_ok && dir_ok).then_some(canon)
}

#[cfg(not(unix))]
fn verify_safe_executable(path: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(path).ok()?;
    canon.is_file().then_some(canon)
}
