use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()),
    );
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);

    emit_git_rerun_hints(repo_root);
    let (git_sha, git_dirty) = detect_git_provenance(repo_root);
    let rules_digest = hash_builtin_packs(&repo_root.join("packs"));
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let state_label = if git_dirty { "dirty" } else { "clean" };
    let rules_short = rules_digest.get(..12).unwrap_or(&rules_digest);
    let banner = format!("{version} ({git_sha}, {state_label}, rules={rules_short})");

    println!("cargo:rustc-env=BRACES_BUILD_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=BRACES_BUILD_GIT_DIRTY={git_dirty}");
    println!("cargo:rustc-env=BRACES_BUILD_RULES_BLAKE3={rules_digest}");
    println!("cargo:rustc-env=BRACES_VERSION_BANNER={banner}");
}

fn emit_git_rerun_hints(repo_root: &Path) {
    println!("cargo:rerun-if-changed={}", repo_root.join("packs").display());
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        println!("cargo:rerun-if-changed={}", dot_git.join("HEAD").display());
        println!("cargo:rerun-if-changed={}", dot_git.join("index").display());
    } else if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let raw_dir = PathBuf::from(rest.trim());
        let gitdir = if raw_dir.is_absolute() {
            raw_dir
        } else {
            repo_root.join(raw_dir)
        };
        println!("cargo:rerun-if-changed={}", gitdir.join("HEAD").display());
        println!("cargo:rerun-if-changed={}", gitdir.join("index").display());
    }
}

fn detect_git_provenance(repo_root: &Path) -> (String, bool) {
    let sha = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let dirty = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_none_or(|o| !o.stdout.is_empty());

    (sha, dirty)
}

fn hash_builtin_packs(packs_dir: &Path) -> String {
    let mut files = BTreeMap::new();
    collect_files(packs_dir, packs_dir, &mut files);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:rules-pack:v1\0");
    for (rel, bytes) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

fn collect_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
            && let Ok(bytes) = fs::read(&path)
        {
            let norm = rel.to_string_lossy().replace('\\', "/");
            out.insert(norm, bytes);
        }
    }
}
