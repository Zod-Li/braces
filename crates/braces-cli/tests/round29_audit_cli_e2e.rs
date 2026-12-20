use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn run_pre_tool_hook(repo: &Path, cmd: &str) -> Result<Output, std::io::Error> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args([
            "hook",
            "pre-tool",
            "--agent",
            "claude-code",
            "--role",
            "worker",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    child.wait_with_output()
}

// ============================================================================
// S36 (CLI) — `braces hook pre-tool` AST bypass blocking & safe allowlist
// ============================================================================

#[test]
fn round29_s36_cli_pre_tool_blocks_governance_bypasses_and_wraps_shell_in_kernel_sandbox() -> TestResult {
    let dir = tempfile::tempdir()?;
    write_file(dir.path(), "braces.toml", "schema_version = \"2.0\"\n")?;

    for blocked in [
        "> braces.toml",
        "rm -rf .",
        "git commit --no-verify -m x",
        "git -c core.hooksPath=/dev/null commit -m x",
        "braces guard accept --spec docs/spec.md",
        "git cat-file -p HEAD:tests/a.rs",
    ] {
        let out = run_pre_tool_hook(dir.path(), blocked)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "`braces hook pre-tool` must exit 2 (Block) for `{blocked}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Kernel v2: non-blocked shell commands (including obfuscated ones) are kernel-wrapped via updatedInput.command.
    for wrapped in [
        "cargo test --workspace 2>&1",
        "git status .",
        "(cd crates/braces-ir/src && ls)",
        r#"git commit --no-ver"i"fy -m x"#,
    ] {
        let out = run_pre_tool_hook(dir.path(), wrapped)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`braces hook pre-tool` must exit 0 (Allow + sandbox wrap) for `{wrapped}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        let rewritten = parsed
            .pointer("/hookSpecificOutput/updatedInput/command")
            .and_then(serde_json::Value::as_str)
            .ok_or("expected updatedInput.command sandbox wrapper")?;
        assert!(
            rewritten.starts_with("braces sandbox run --role worker -- /bin/sh -c "),
            "expected OS sandbox wrapper for `{wrapped}`, got: {rewritten}"
        );
    }
    Ok(())
}

// ============================================================================
// S40 (CLI) — Stage-1 signature cache invalidates when `[architecture.dag]` changes
// ============================================================================

#[test]
fn round29_s40_dag_cache_invalidates_when_only_architecture_dag_config_changes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cache_dir = dir.path().join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    write_file(
        dir.path(),
        "packages/core/package.json",
        "{\"name\":\"core\",\"version\":\"1.0.0\"}\n",
    )?;
    write_file(
        dir.path(),
        "packages/app/package.json",
        "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
    )?;
    write_file(
        dir.path(),
        "packages/core/src/index.ts",
        "export const coreVal = 42;\n",
    )?;
    write_file(
        dir.path(),
        "packages/app/src/main.ts",
        "import { coreVal } from \"../../core/src/index\";\nexport const out = coreVal;\n",
    )?;

    // Run 1: `app` (rank 1) -> `core` (rank 0) is legal -> exit 0, warms cache.
    let manifest_v1 = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"core\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"app\"]\n",
        ),
        cache = cache_str
    );
    write_file(dir.path(), "braces.toml", &manifest_v1)?;

    let run1 = run_braces(dir.path(), &["dag", "--format", "json"])?;
    assert_eq!(
        run1.status.code(),
        Some(0),
        "run 1 (valid L1->L0 edge) must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );

    // Edit ONLY `[architecture.dag]` in braces.toml (flip ranks so `app` is L0 and `core` is L1),
    // touching NO source files!
    let manifest_v2 = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"app\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"core\"]\n",
        ),
        cache = cache_str
    );
    write_file(dir.path(), "braces.toml", &manifest_v2)?;

    // Run 2 (WITHOUT `--no-cache`): must invalidate cache and report `dag-layer-direction-violation`!
    let run2 = run_braces(dir.path(), &["dag", "--format", "json"])?;
    assert_ne!(
        run2.status.code(),
        Some(0),
        "run 2 after changing `[architecture.dag]` must NOT return stale cached PASS: stdout={} stderr={}",
        String::from_utf8_lossy(&run2.stdout),
        String::from_utf8_lossy(&run2.stderr)
    );
    let dag_json: serde_json::Value = serde_json::from_slice(&run2.stdout)?;
    assert!(
        dag_json.as_array().is_some_and(|arr| {
            arr.iter()
                .any(|f| f["rule_id"].as_str() == Some("dag-layer-direction-violation"))
        }),
        "expected dag-layer-direction-violation after `[architecture.dag]` change: {dag_json:#}"
    );
    Ok(())
}
