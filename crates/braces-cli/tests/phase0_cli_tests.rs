use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn read_counter(path: &Path) -> Result<u32, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(path)?;
    Ok(raw.trim().parse::<u32>()?)
}

fn setup_toolchain_cache_repo(root: &Path, counter_path: &Path) -> Result<(), std::io::Error> {
    let py_bump = format!(
        "import pathlib; p = pathlib.Path({:?}); p.write_text(str(int(p.read_text().strip()) + 1))",
        counter_path.to_string_lossy()
    );
    let manifest = format!(
        r#"schema_version = "2.0"

[project]
name = "tc-ignore-cache"
ignores = ["opensource/**", "!opensource/custom/**"]

[daemon]
enabled = true
cache_dir = ".braces-cache"

[rules]
use_builtin_packs = false

[toolchain]
typecheck_commands = [["python3", "-c", {py_bump:?}]]
"#
    );
    write_rel(root, "braces.toml", &manifest)?;
    write_rel(root, "src/app.py", "def ok() -> int:\n    return 1\n")?;
    write_rel(root, "opensource/upstream/data.txt", "v1\n")?;
    write_rel(root, "opensource/custom/kept.txt", "v1\n")
}

#[test]
fn braces_gate_toolchain_cache_skips_ignored_files_and_invalidates_on_reincluded_files()
-> TestResult {
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    let counter_path = obs.path().join("tc_runs.txt");
    fs::write(&counter_path, "0\n")?;
    setup_toolchain_cache_repo(ws.path(), &counter_path)?;

    let run1 = run_braces(ws.path(), &["gate", "--path", ".", "--toolchain"])?;
    assert!(
        run1.status.success(),
        "{}",
        String::from_utf8_lossy(&run1.stderr)
    );
    assert_eq!(read_counter(&counter_path)?, 1);

    // Editing an ignored file must NOT change workspace assets merkle -> cache HIT.
    write_rel(ws.path(), "opensource/upstream/data.txt", "v2-ignored\n")?;
    let run2 = run_braces(ws.path(), &["gate", "--path", ".", "--toolchain"])?;
    assert!(
        run2.status.success(),
        "{}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert_eq!(read_counter(&counter_path)?, 1);

    // Editing a `!pattern` re-included file MUST change workspace assets merkle -> cache MISS.
    write_rel(ws.path(), "opensource/custom/kept.txt", "v2-reincluded\n")?;
    let run3 = run_braces(ws.path(), &["gate", "--path", ".", "--toolchain"])?;
    assert!(
        run3.status.success(),
        "{}",
        String::from_utf8_lossy(&run3.stderr)
    );
    assert_eq!(read_counter(&counter_path)?, 2);
    Ok(())
}
