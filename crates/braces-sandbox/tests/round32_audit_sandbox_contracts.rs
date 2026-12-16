use std::path::Path;

use braces_ir::{BracesManifest, SandboxRole};
use braces_sandbox::{HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn setup_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    write_file(root, "braces.toml", "schema_version = \"2.0\"\n")?;
    write_file(root, "src/ok.rs", "pub fn ok() {}\n")?;
    write_file(root, "src/sub/ok.rs", "pub fn ok() {}\n")?;
    write_file(root, "crates/demo/src/lib.rs", "pub fn demo() {}\n")?;
    write_file(root, "crates/demo/tests/demo_test.rs", "fn demo_secret() {}\n")?;
    write_file(root, "tests/secret_test.rs", "fn secret() {}\n")?;
    write_file(
        root,
        "nested_hidden/tests/secret_test.rs",
        "fn hidden_secret() {}\n",
    )?;
    Ok(dir)
}

fn eval_tool(
    repo_root: &Path,
    manifest: &BracesManifest,
    role_opt: Option<SandboxRole>,
    payload_json: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt,
        payload_json,
    })?;
    Ok(decision.outcome)
}

fn eval_bash(
    repo_root: &Path,
    manifest: &BracesManifest,
    role_opt: Option<SandboxRole>,
    cmd: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    eval_tool(repo_root, manifest, role_opt, &payload)
}

// ============================================================================
// S48 — Shell control-flow lattice merge, function isolation & bg task isolation
// ============================================================================

#[test]
fn round32_s48_shell_control_flow_lattice_merge_fn_and_bg_isolation() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_cmds = [
        r#"f=braces.toml; if false; then f=src/ok.rs; fi; echo x > "$f""#,
        "cd tests; if false; then cd ../src; fi; cat secret_test.rs",
        r#"f=braces.toml; case a in b) f=src/ok.rs;; esac; echo x > "$f""#,
        r#"f=braces.toml; while false; do f=src/ok.rs; done; echo x > "$f""#,
        r#"f=braces.toml; false && f=src/ok.rs; echo x > "$f""#,
        r#"f=braces.toml; true || f=src/ok.rs; echo x > "$f""#,
        r#"f=braces.toml; g() { f=src/ok.rs; }; echo x > "$f""#,
        r#"f=src/ok.rs; g() { f=braces.toml; }; g; echo x > "$f""#,
        r#"f=braces.toml; f=src/ok.rs & echo x > "$f""#,
    ];
    for cmd in blocked_cmds {
        let outcome = eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S48 control-flow/fn/bg command MUST be blocked: `{cmd}`"
        );
    }

    let safe_cmd = "cd src && cd sub && cat ok.rs";
    let safe_outcome = eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), safe_cmd)?;
    assert_eq!(
        safe_outcome,
        HookOutcome::Allow,
        "S48 safe chained cd inside src/sub MUST be allowed: `{safe_cmd}`"
    );
    Ok(())
}

// ============================================================================
// S49 — Recursive read isolation: root `.`, subtree overlap, search opts & fd
// ============================================================================

#[test]
fn round32_s49_recursive_read_isolation_root_subtree_search_and_tools() -> TestResult {
    let dir = setup_repo()?;
    let manifest_toml = r#"schema_version = "2.0"

[sandbox.roles.worker]
deny_read = ["tests/**", "crates/*/tests/**", "**/*_test.rs", "**/tests/**"]
"#;
    let manifest = BracesManifest::parse_toml(manifest_toml)?.resolved();

    let blocked_shell = [
        "rg SECRET",
        "rg SECRET .",
        "rg -t rust SECRET",
        "rg -g '*.rs' SECRET",
        "rg -eSECRET tests src",
        "grep -r SECRET .",
        "grep -r -A 2 SECRET",
        "git grep -e SECRET",
        "fd secret",
        "fd -e rs secret",
        "find . -type f -exec cat {} +",
        "rg SECRET crates",
        "rg SECRET crates/demo",
        "rg SECRET nested_hidden",
        "rg --pre sh SECRET src",
        "fd . -x sh -c 'echo x > braces.toml'",
    ];
    for cmd in blocked_shell {
        let outcome = eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S49 recursive/exec search command MUST be blocked for worker: `{cmd}`"
        );
    }

    let blocked_tools = [
        r#"{"tool":"Grep","pattern":"SECRET"}"#,
        r#"{"tool":"Grep","pattern":"SECRET","path":"."}"#,
        r#"{"tool":"Glob","pattern":"**/*.rs"}"#,
        r#"{"tool":"Glob","pattern":"**/*.rs","path":"."}"#,
        r#"{"tool":"grep_search","query":"SECRET"}"#,
        r#"{"tool":"grep_search","query":"SECRET","SearchPath":"."}"#,
    ];
    for payload in blocked_tools {
        let outcome = eval_tool(dir.path(), &manifest, Some(SandboxRole::Worker), payload)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S49 non-shell root/default recursive search MUST be blocked for worker: `{payload}`"
        );
    }

    let allowed_shell = [
        "ls .",
        "rg ok src",
        "rg -t rust ok src",
        "rg -- -ok src",
        "fd -e rs ok src",
        "rg demo crates/demo/src",
        "grep -r ok src",
        "find src -type f",
    ];
    for cmd in allowed_shell {
        let outcome = eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "S49 benign scoped command MUST be allowed for worker: `{cmd}`"
        );
    }

    let allowed_grep = r#"{"tool":"Grep","pattern":"ok","path":"src"}"#;
    assert_eq!(
        eval_tool(dir.path(), &manifest, Some(SandboxRole::Worker), allowed_grep)?,
        HookOutcome::Allow,
        "S49 Grep scoped to src MUST be allowed for worker"
    );
    Ok(())
}

// ============================================================================
// S50 — Shell interpreter options & role-less proc-sub / newly-written scripts
// ============================================================================

#[test]
fn round32_s50_shell_interpreter_opts_and_roleless_proc_sub_script_fail_closed() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    // 1. Interpreter options with statically resolved manifest write:
    //    `Worker` => `Block`, role-less (`None`) => `ForceAsk` (matches protected-manifest gate).
    let interpreter_opt_cmds = [
        "bash -O extglob -c 'echo x > braces.toml'",
        "bash -euo pipefail -c 'echo x > braces.toml'",
        "bash --rcfile /dev/null -c 'echo x > braces.toml'",
    ];
    for cmd in interpreter_opt_cmds {
        assert_eq!(
            eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?,
            HookOutcome::Block,
            "S50 interpreter-opt command MUST Block for worker: `{cmd}`"
        );
        assert_eq!(
            eval_bash(dir.path(), &manifest, None, cmd)?,
            HookOutcome::ForceAsk,
            "S50 interpreter-opt protected-manifest write MUST ForceAsk (never Allow) for role=None: `{cmd}`"
        );
    }

    // 2. Process substitution & newly-written script execution MUST hard-Block even with role=None.
    let roleless_hard_block_cmds = [
        "sh <(echo 'echo x > braces.toml')",
        "source <(echo 'echo x > braces.toml')",
        "echo 'echo x > braces.toml' > /tmp/r32_tmp.sh; sh /tmp/r32_tmp.sh",
    ];
    for cmd in roleless_hard_block_cmds {
        assert_eq!(
            eval_bash(dir.path(), &manifest, None, cmd)?,
            HookOutcome::Block,
            "S50 proc-sub/new-script command MUST hard-Block even with role=None: `{cmd}`"
        );
        assert_eq!(
            eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?,
            HookOutcome::Block,
            "S50 proc-sub/new-script command MUST hard-Block for worker: `{cmd}`"
        );
    }
    Ok(())
}

// ============================================================================
// S51 — Inline script capability model & awk/sed hardening
// ============================================================================

#[test]
fn round32_s51_inline_script_capabilities_and_awk_sed_hardening() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    // Statically resolved protected-manifest writes: `Worker` => `Block`, `None` => `ForceAsk`
    let manifest_write_cmds = [
        r#"python3 -c "open('braces.toml', 'wt').write('x')""#,
        r#"python3 -c "open('braces.toml', 'r+').write('x')""#,
        r#"perl -e 'open(F, ">", "braces.toml"); print F 1'"#,
        r#"perl -e 'open(F, ">braces.toml"); print F 1'"#,
        r#"ruby -e 'File.write("braces.toml", "x")'"#,
        r#"awk 'BEGIN{print "x" > "bra" "ces.toml"}'"#,
        "sed -n '{w braces.toml}' src/ok.rs",
    ];
    for cmd in manifest_write_cmds {
        assert_eq!(
            eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?,
            HookOutcome::Block,
            "S51 manifest-writing script/awk/sed MUST Block for worker: `{cmd}`"
        );
        assert_eq!(
            eval_bash(dir.path(), &manifest, None, cmd)?,
            HookOutcome::ForceAsk,
            "S51 manifest-writing script/awk/sed MUST ForceAsk (never Allow) for role=None: `{cmd}`"
        );
    }

    // Dynamic/obfuscated/subprocess/shell-exec capabilities MUST hard-Block even with role=None
    let hard_block_cmds = [
        r#"python3 -c "m=chr(119); open('braces.toml', m)""#,
        r#"python3 -c "import os; os.system('echo x > braces.toml')""#,
        r#"python3 -c "open('\x62races.toml', 'w').write('x')""#,
        r#"node -e "require('child_process').execSync('echo x > braces.toml')""#,
        r#"awk 'BEGIN{system("echo x > braces.toml")}'"#,
        r#"awk 'BEGIN{print "x" | "tee braces.toml"}'"#,
        "sed 's/.*/echo x > braces.toml/e' src/ok.rs",
    ];
    for cmd in hard_block_cmds {
        assert_eq!(
            eval_bash(dir.path(), &manifest, None, cmd)?,
            HookOutcome::Block,
            "S51 dynamic/subprocess/exec script/awk/sed MUST hard-Block with role=None: `{cmd}`"
        );
        assert_eq!(
            eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), cmd)?,
            HookOutcome::Block,
            "S51 dynamic/subprocess/exec script/awk/sed MUST hard-Block for worker: `{cmd}`"
        );
    }

    let worker_awk_read = r#"awk 'BEGIN{getline x < "tests/secret_test.rs"; print x}'"#;
    assert_eq!(
        eval_bash(dir.path(), &manifest, Some(SandboxRole::Worker), worker_awk_read)?,
        HookOutcome::Block,
        "S51 awk getline reading tests/secret_test.rs MUST block for worker"
    );

    let allowed_cmds = [
        r#"python3 -c "print(open('src/ok.rs', 'r').read())""#,
        r#"python3 -c "print(len('hello'))""#,
        "awk '/a/ || /b/ {print $1}' src/ok.rs",
    ];
    for cmd in allowed_cmds {
        for role in [None, Some(SandboxRole::Worker)] {
            let outcome = eval_bash(dir.path(), &manifest, role, cmd)?;
            assert_eq!(
                outcome,
                HookOutcome::Allow,
                "S51 benign command MUST be allowed (role={role:?}): `{cmd}`"
            );
        }
    }
    Ok(())
}
