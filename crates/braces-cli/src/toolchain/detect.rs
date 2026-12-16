use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A toolchain check command paired with the exact project directory where it must run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainCmd {
    pub working_dir: PathBuf,
    pub argv: Vec<String>,
}

/// Resolves monorepo-aware toolchain commands with per-subproject `working_dir` directories.
#[must_use]
pub fn resolve_workspace_commands(
    repo_root: &Path,
    configured: &[Vec<String>],
    is_typecheck: bool,
    scanned_rel_paths: &[String],
) -> Vec<ToolchainCmd> {
    if !configured.is_empty() {
        return configured
            .iter()
            .cloned()
            .map(|argv| ToolchainCmd {
                working_dir: repo_root.to_path_buf(),
                argv,
            })
            .collect();
    }
    let project_dirs = discover_candidate_dirs(repo_root, scanned_rel_paths);
    let mut cmds = Vec::new();
    append_rust_workspace_cmds(&project_dirs, is_typecheck, &mut cmds);
    append_js_workspace_cmds(repo_root, &project_dirs, is_typecheck, &mut cmds);
    append_go_workspace_cmds(&project_dirs, is_typecheck, &mut cmds);
    append_python_workspace_cmds(repo_root, &project_dirs, is_typecheck, &mut cmds);
    append_jvm_workspace_cmds(repo_root, &project_dirs, is_typecheck, scanned_rel_paths, &mut cmds);
    append_bash_toolchain_cmds(repo_root, is_typecheck, scanned_rel_paths, &mut cmds);
    cmds
}

/// Checks whether a binary executable exists on the current `PATH`.
#[must_use]
pub fn binary_on_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn discover_candidate_dirs(repo_root: &Path, scanned_rel_paths: &[String]) -> Vec<PathBuf> {
    let mut rel_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    rel_dirs.insert(PathBuf::new());
    for rel in scanned_rel_paths {
        let mut cur = Path::new(rel).parent();
        while let Some(dir) = cur {
            if !dir.as_os_str().is_empty() {
                rel_dirs.insert(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    let mut abs_dirs: Vec<PathBuf> = rel_dirs
        .into_iter()
        .map(|rel| {
            if rel.as_os_str().is_empty() {
                repo_root.to_path_buf()
            } else {
                repo_root.join(rel)
            }
        })
        .filter(|p| p.is_dir())
        .collect();
    abs_dirs.sort_by_key(|p| (p.components().count(), p.clone()));
    abs_dirs
}

fn append_rust_workspace_cmds(dirs: &[PathBuf], is_typecheck: bool, cmds: &mut Vec<ToolchainCmd>) {
    let mut covered_roots: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        let manifest = dir.join("Cargo.toml");
        if !manifest.is_file() || is_covered_by_root(dir, &covered_roots) {
            continue;
        }
        if fs::read_to_string(&manifest).is_ok_and(|s| s.contains("[workspace]")) {
            covered_roots.push(dir.clone());
        }
        if let Some(argv) = rust_toolchain_argv(is_typecheck) {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv,
            });
        }
    }
}

fn rust_toolchain_argv(is_typecheck: bool) -> Option<Vec<String>> {
    if is_typecheck && binary_on_path("cargo") {
        Some(str_vec(&["cargo", "check", "--workspace", "--quiet"]))
    } else if !is_typecheck && cargo_subcommand_available("fmt") {
        Some(str_vec(&["cargo", "fmt", "--all", "--", "--check"]))
    } else {
        None
    }
}

fn append_js_workspace_cmds(
    repo_root: &Path,
    dirs: &[PathBuf],
    is_typecheck: bool,
    cmds: &mut Vec<ToolchainCmd>,
) {
    for dir in dirs {
        if dir.join("tsconfig.json").is_file()
            && is_typecheck
            && let Some(bin) = resolve_node_or_path_bin(dir, repo_root, "tsc")
        {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv: vec![
                    bin,
                    "--noEmit".to_string(),
                    "--pretty".to_string(),
                    "false".to_string(),
                ],
            });
        }
        let has_biome = dir.join("biome.json").is_file() || dir.join("biome.jsonc").is_file();
        if has_biome
            && !is_typecheck
            && let Some(bin) = resolve_node_or_path_bin(dir, repo_root, "biome")
        {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv: vec![bin, "check".to_string(), ".".to_string()],
            });
        } else if !has_biome
            && !is_typecheck
            && has_prettier_config(dir)
            && let Some(bin) = resolve_node_or_path_bin(dir, repo_root, "prettier")
        {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv: vec![bin, "--check".to_string(), ".".to_string()],
            });
        }
    }
}

fn append_go_workspace_cmds(dirs: &[PathBuf], is_typecheck: bool, cmds: &mut Vec<ToolchainCmd>) {
    for dir in dirs {
        if !dir.join("go.mod").is_file() {
            continue;
        }
        let argv = if is_typecheck && binary_on_path("go") {
            Some(str_vec(&["go", "vet", "./..."]))
        } else if !is_typecheck && binary_on_path("gofmt") {
            Some(str_vec(&["gofmt", "-l", "."]))
        } else {
            None
        };
        if let Some(argv) = argv {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv,
            });
        }
    }
}

fn append_python_workspace_cmds(
    repo_root: &Path,
    dirs: &[PathBuf],
    is_typecheck: bool,
    cmds: &mut Vec<ToolchainCmd>,
) {
    let mut covered_roots: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !has_python_project_marker(dir) || is_covered_by_root(dir, &covered_roots) {
            continue;
        }
        covered_roots.push(dir.clone());
        if let Some(argv) = python_toolchain_argv(dir, repo_root, is_typecheck) {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv,
            });
        }
    }
}

fn python_toolchain_argv(
    project_dir: &Path,
    repo_root: &Path,
    is_typecheck: bool,
) -> Option<Vec<String>> {
    if is_typecheck {
        if let Some(bin) = resolve_venv_or_path_bin(project_dir, repo_root, "pyright") {
            Some(vec![bin])
        } else {
            resolve_venv_or_path_bin(project_dir, repo_root, "mypy")
                .map(|bin| vec![bin, ".".to_string()])
        }
    } else {
        resolve_venv_or_path_bin(project_dir, repo_root, "ruff")
            .map(|bin| vec![bin, "format".to_string(), "--check".to_string(), ".".to_string()])
    }
}

fn resolve_venv_or_path_bin(project_dir: &Path, repo_root: &Path, name: &str) -> Option<String> {
    let local = project_dir.join(".venv/bin").join(name);
    if local.is_file() {
        return Some(format!("./.venv/bin/{name}"));
    }
    let root_bin = repo_root.join(".venv/bin").join(name);
    if root_bin.is_file() {
        return Some(root_bin.to_string_lossy().to_string());
    }
    binary_on_path(name).then(|| name.to_string())
}

fn append_jvm_workspace_cmds(
    repo_root: &Path,
    dirs: &[PathBuf],
    is_typecheck: bool,
    scanned_rel_paths: &[String],
    cmds: &mut Vec<ToolchainCmd>,
) {
    if !is_typecheck {
        append_ktlint_cmd(repo_root, scanned_rel_paths, cmds);
        return;
    }
    for dir in dirs {
        if dir.join("mvnw").is_file() && dir.join("pom.xml").is_file() {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv: str_vec(&["./mvnw", "test-compile", "-q"]),
            });
        }
        let has_gradle =
            dir.join("build.gradle").is_file() || dir.join("build.gradle.kts").is_file();
        if dir.join("gradlew").is_file() && has_gradle {
            cmds.push(ToolchainCmd {
                working_dir: dir.clone(),
                argv: str_vec(&["./gradlew", "classes", "-q"]),
            });
        }
    }
}

fn append_ktlint_cmd(
    repo_root: &Path,
    scanned_rel_paths: &[String],
    cmds: &mut Vec<ToolchainCmd>,
) {
    let has_kt_files = scanned_rel_paths.iter().any(|rel| {
        Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("kt"))
    });
    let has_ktlint_cfg =
        repo_root.join(".editorconfig").is_file() || repo_root.join(".ktlint").is_file();
    if has_kt_files && has_ktlint_cfg && binary_on_path("ktlint") {
        cmds.push(ToolchainCmd {
            working_dir: repo_root.to_path_buf(),
            argv: str_vec(&["ktlint"]),
        });
    }
}

fn append_bash_toolchain_cmds(
    repo_root: &Path,
    is_typecheck: bool,
    scanned_rel_paths: &[String],
    cmds: &mut Vec<ToolchainCmd>,
) {
    let mut sh_files: Vec<String> = scanned_rel_paths
        .iter()
        .filter(|rel| {
            Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sh"))
                && repo_root.join(rel).is_file()
        })
        .cloned()
        .collect();
    if sh_files.is_empty() {
        return;
    }
    sh_files.sort();
    sh_files.dedup();
    let argv = if is_typecheck && binary_on_path("shellcheck") {
        let mut cmd = Vec::with_capacity(sh_files.len() + 1);
        cmd.push("shellcheck".to_string());
        cmd.extend(sh_files);
        Some(cmd)
    } else if !is_typecheck && binary_on_path("shfmt") {
        let mut cmd = Vec::with_capacity(sh_files.len() + 2);
        cmd.push("shfmt".to_string());
        cmd.push("-d".to_string());
        cmd.extend(sh_files);
        Some(cmd)
    } else {
        None
    };
    if let Some(argv) = argv {
        cmds.push(ToolchainCmd {
            working_dir: repo_root.to_path_buf(),
            argv,
        });
    }
}

fn is_covered_by_root(dir: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| dir != r && dir.starts_with(r))
}

fn has_prettier_config(dir: &Path) -> bool {
    const PRETTIER_FILES: &[&str] = &[
        ".prettierrc",
        ".prettierrc.json",
        ".prettierrc.js",
        ".prettierrc.cjs",
        ".prettierrc.mjs",
        ".prettierrc.yml",
        ".prettierrc.yaml",
        "prettier.config.js",
        "prettier.config.cjs",
        "prettier.config.mjs",
    ];
    PRETTIER_FILES.iter().any(|f| dir.join(f).is_file())
}

fn has_python_project_marker(dir: &Path) -> bool {
    dir.join("pyproject.toml").is_file()
        || dir.join("pyrightconfig.json").is_file()
        || dir.join("mypy.ini").is_file()
}

fn resolve_node_or_path_bin(project_dir: &Path, repo_root: &Path, name: &str) -> Option<String> {
    let local = project_dir.join("node_modules/.bin").join(name);
    if local.is_file() {
        return Some(format!("./node_modules/.bin/{name}"));
    }
    let root_bin = repo_root.join("node_modules/.bin").join(name);
    if root_bin.is_file() {
        return Some(root_bin.to_string_lossy().to_string());
    }
    binary_on_path(name).then(|| name.to_string())
}

fn cargo_subcommand_available(subcommand: &str) -> bool {
    Command::new("cargo")
        .args([subcommand, "--version"])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}
