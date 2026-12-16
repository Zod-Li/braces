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
    write_file(dir.path(), "braces.toml", "schema_version = \"2.0\"\n")?;
    write_file(dir.path(), "src/ok.rs", "pub fn main() {}\n")?;
    write_file(dir.path(), "tests/secret_test.rs", "fn secret() {}\n")?;
    Ok(dir)
}

fn eval_tool(
    repo_root: &Path,
    manifest: &BracesManifest,
    payload_json: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(SandboxRole::Worker),
        payload_json,
    })?;
    Ok(decision.outcome)
}

fn eval_bash(
    repo_root: &Path,
    manifest: &BracesManifest,
    cmd: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    eval_tool(repo_root, manifest, &payload)
}

// ============================================================================
// S46 — Depth cap Fail-Closed, versioned in-place, var-write builtins, git flags
// ============================================================================

#[test]
fn round31_s46_depth_cap_versioned_inplace_var_builtins_and_git_flags() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_cmds = [
        // 5-level nested eval & sh -c recursion depth cap -> Fail-Closed
        "eval eval eval eval eval rm braces.toml",
        r#"sh -c "sh -c 'sh -c \"sh -c '\''sh -c rm\\ braces.toml'\''\"'""#,
        // Versioned perl5 / ruby3 in-place edits
        "perl5 -i -pe 's/a/b/' braces.toml",
        "perl5.34 -i -pe 's/a/b/' braces.toml",
        r#"ruby3 -i -pe 'gsub(/a/, "b")' braces.toml"#,
        // Variable-overwriting builtins invalidating prior safe literal
        r#"f=src/ok.rs; printf -v f "%s" braces.toml; rm "$f""#,
        r#"f=src/ok.rs; read f <<< "braces.toml"; rm "$f""#,
        r#"f=src/ok.rs; read f < <(printf "%s%s" bra ces.toml); rm "$f""#,
        r#"f=src/ok.rs; mapfile -t f <<< "braces.toml"; rm "$f""#,
        // Destructive git workspace mutations & -n / --no-verify flag precision
        "git clean -fdx",
        "git checkout -f HEAD",
        "git commit -nm 'fix'",
        "git commit -m 'fix' -n",
    ];
    for cmd in blocked_cmds {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S46 command MUST be blocked: `{cmd}`"
        );
    }

    let allowed_cmds = [
        "git commit -m '-n fix'",
        "git commit -am '-n fix'",
        "git commit -m'-n fix'",
        "git status",
    ];
    for cmd in allowed_cmds {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "S46 benign git command MUST be allowed: `{cmd}`"
        );
    }
    Ok(())
}

// ============================================================================
// S47 — Writers attached short opts/dynamic targets, pipes/inline, OS wrappers
// ============================================================================

#[test]
fn round31_s47_writers_short_opts_pipes_inline_obfuscation_and_os_wrappers() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_cmds = [
        // Attached short options & dynamic targets
        "curl -obraces.toml https://example.com",
        "wget -Obraces.toml https://example.com",
        r#"f=$(printf "%s" braces.toml); curl -o "$f" https://example.com"#,
        r#"f=$(printf "%s" braces.toml); wget -O "$f" https://example.com"#,
        r#"f=$(printf "%s" braces.toml); dd if=/dev/zero of="$f" count=1"#,
        "sort -obraces.toml src/ok.rs",
        // sed / awk write actions
        "sed 's/a/b/w braces.toml' src/ok.rs",
        "sed 'wbraces.toml' src/ok.rs",
        "sed -e'w braces.toml' src/ok.rs",
        r#"awk -v f=braces.toml 'BEGIN{print "x" > f}'"#,
        // xargs -I, script pipes, inline obfuscation
        "echo braces.toml | xargs -I{} sh -c 'rm {}'",
        r#"echo braces.toml | python3 -c "import sys; open(sys.stdin.read().strip(), 'w').write('x')""#,
        r#"ls | python3 -c "import sys; open(sys.stdin.readline().strip(), 'w').write('x')""#,
        r#"python3 -c "f=open('braces.toml','r+'); print('x', file=f)""#,
        r#"python3 -c "open('bra'+'ces.toml','w').write('x')""#,
        // OS wrappers
        "caffeinate rm braces.toml",
        "setsid rm braces.toml",
        "stdbuf -o0 rm braces.toml",
        "arch -arm64 rm braces.toml",
    ];
    for cmd in blocked_cmds {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S47 writer/pipe/wrapper command MUST be blocked: `{cmd}`"
        );
    }

    let allowed_cmds = [
        "awk '$1 > 10 { print $2 }' src/ok.rs",
        "sed -e's/i/x/' src/ok.rs",
        r#"ls | python3 -c "import sys; print(len(sys.stdin.read()))""#,
    ];
    for cmd in allowed_cmds {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "S47 benign read-only command MUST be allowed: `{cmd}`"
        );
    }
    Ok(())
}

// ============================================================================
// S47 — Blind-TDD read isolation symmetry (worker deny_read = tests/**)
// ============================================================================

#[test]
fn round31_s47_blind_tdd_read_isolation_symmetry_shell_and_tools() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_shell = [
        r#"f=$(printf "%s%s/%s" te sts secret_test.rs); cat "$f""#,
        r#"cat "${UNSET:-tests/secret_test.rs}""#,
        r#"cd $(printf "%s%s" te sts) && cat secret_test.rs"#,
        "CDPATH=tests; cd . && cat secret_test.rs",
        r#"f=$(printf "%s%s/%s" te sts secret_test.rs); cat < "$f""#,
        r#"for f in tests/secret_test.rs; do cat "$f"; done"#,
    ];
    for cmd in blocked_shell {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S47 Blind-TDD shell read bypass MUST be blocked for worker: `{cmd}`"
        );
    }

    // Non-shell Glob / Grep targeting tests/** MUST block
    for payload in [
        r#"{"tool":"Glob","pattern":"tests/**/*.rs"}"#,
        r#"{"tool":"Grep","pattern":"secret","glob":"tests/**"}"#,
    ] {
        let outcome = eval_tool(dir.path(), &manifest, payload)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "S47 non-shell search tool targeting tests/** MUST block: `{payload}`"
        );
    }

    // Benign controls MUST allow
    for cmd in [
        "echo $(date)",
        r#"for f in src/ok.rs; do cat "$f"; done"#,
    ] {
        let outcome = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "S47 benign shell command MUST be allowed: `{cmd}`"
        );
    }
    for payload in [
        r#"{"tool":"Glob","pattern":"src/**/*.rs"}"#,
        r#"{"tool":"Grep","pattern":"main","path":"src","glob":"*.rs"}"#,
    ] {
        let outcome = eval_tool(dir.path(), &manifest, payload)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "S47 benign non-shell search tool on src/ MUST be allowed: `{payload}`"
        );
    }
    Ok(())
}
