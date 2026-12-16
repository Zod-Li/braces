use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-audit-cli-{prefix}-{}-{seq}",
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

    fn write_executable(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        self.write(rel, content)?;
        let full = self.path.join(rel);
        let mut perms = std::fs::metadata(&full)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(full, perms)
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

fn run_braces_with_path(
    repo: &Path,
    args: &[&str],
    custom_path: &Path,
) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("PATH", custom_path)
        .current_dir(repo)
        .args(args)
        .output()
}

#[test]
fn cli_toolchain_detects_biome_jsonc_prettier_fallback_and_pyrightconfig() -> TestResult {
    // 1. `biome.jsonc` triggers `./node_modules/.bin/biome check .` and takes precedence over Prettier.
    let biome_repo = TempDir::new("tc-biome-jsonc")?;
    biome_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    biome_repo.write("biome.jsonc", "{\n  // comment\n}\n")?;
    biome_repo.write(".prettierrc.json", "{}\n")?;
    biome_repo.write("src/app.ts", "export function ok(v: number): number { return v + 1; }\n")?;
    biome_repo.write_executable(
        "node_modules/.bin/biome",
        "#!/bin/sh\necho \"$@\" > biome_args.log\nexit 0\n",
    )?;
    biome_repo.write_executable(
        "node_modules/.bin/prettier",
        "#!/bin/sh\necho \"$@\" > prettier_args.log\nexit 0\n",
    )?;

    let empty_path = TempDir::new("empty-bin-1")?;
    let biome_gate = run_braces_with_path(
        &biome_repo.path,
        &["gate", "--path", "."],
        &empty_path.path,
    )?;
    assert_eq!(
        biome_gate.status.code(),
        Some(0),
        "biome.jsonc gate failed: {}",
        String::from_utf8_lossy(&biome_gate.stderr)
    );
    assert_eq!(biome_repo.read("biome_args.log")?.trim(), "check .");
    assert!(
        !biome_repo.path.join("prettier_args.log").exists(),
        "Prettier must NOT run when biome.jsonc is present"
    );

    // 2. Without biome config, `.prettierrc.json` triggers `./node_modules/.bin/prettier --check .`.
    let prettier_repo = TempDir::new("tc-prettier")?;
    prettier_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    prettier_repo.write(".prettierrc.json", "{}\n")?;
    prettier_repo.write("src/app.ts", "export function ok(v: number): number { return v + 1; }\n")?;
    prettier_repo.write_executable(
        "node_modules/.bin/prettier",
        "#!/bin/sh\necho \"$@\" > prettier_args.log\nexit 0\n",
    )?;

    let prettier_gate = run_braces_with_path(
        &prettier_repo.path,
        &["gate", "--path", "."],
        &empty_path.path,
    )?;
    assert_eq!(
        prettier_gate.status.code(),
        Some(0),
        "prettier gate failed: {}",
        String::from_utf8_lossy(&prettier_gate.stderr)
    );
    assert_eq!(prettier_repo.read("prettier_args.log")?.trim(), "--check .");

    // 3. `pyrightconfig.json` (without `pyproject.toml`) triggers `pyright` on PATH.
    let py_repo = TempDir::new("tc-pyrightconfig")?;
    py_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[daemon]\nenabled = false\n[toolchain]\nenforce_in_gate = true\n",
    )?;
    py_repo.write("pyrightconfig.json", "{\"include\":[\"src\"]}\n")?;
    py_repo.write("src/app.py", "def ok(v: int) -> int:\n    return v + 1\n")?;
    let fake_bin = TempDir::new("fake-pyright-bin")?;
    fake_bin.write_executable(
        "pyright",
        "#!/bin/sh\necho \"invoked\" > pyright_ran.log\nexit 0\n",
    )?;

    let py_gate = run_braces_with_path(
        &py_repo.path,
        &["gate", "--path", "."],
        &fake_bin.path,
    )?;
    assert_eq!(
        py_gate.status.code(),
        Some(0),
        "pyrightconfig.json gate failed: {}",
        String::from_utf8_lossy(&py_gate.stderr)
    );
    assert_eq!(py_repo.read("pyright_ran.log")?.trim(), "invoked");
    Ok(())
}
