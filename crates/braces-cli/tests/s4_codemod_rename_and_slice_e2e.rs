use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn run_braces(repo: &Path, args: &[&str], role: Option<&str>) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(BRACES_BIN);
    cmd.env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args);
    match role {
        Some(r) => {
            cmd.env("BRACES_SANDBOX_ROLE", r);
        }
        None => {
            cmd.env_remove("BRACES_SANDBOX_ROLE");
        }
    }
    cmd.output()
}

fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

#[test]
fn e04_codemod_apply_test_policy_blind_tdd_vs_normal() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e04-blind\"\nprofiles = [\"blind-tdd\"]\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(repo, "src/lib.py", "def f():\n    return old_call()\n")?;
    write_file(repo, "tests/test_f.py", "def test_f():\n    assert old_call() == 1\n")?;
    write_file(
        repo,
        "cm.yml",
        concat!(
            "id: py-rename\n",
            "language: python\n",
            "rule:\n",
            "  pattern: old_call()\n",
            "fix: new_call()\n",
        ),
    )?;

    // Under blind-tdd + implementer, tests/test_f.py MUST stay untouched.
    let _ = run_braces(
        repo,
        &[
            "codemod",
            "apply",
            "--path",
            ".",
            "--spec",
            "cm.yml",
            "--tx-mode",
            "partial-verified",
        ],
        Some("implementer"),
    )?;
    let test_after = fs::read_to_string(repo.join("tests/test_f.py"))?;
    assert!(
        test_after.contains("old_call()"),
        "blind-tdd + implementer must skip test files during codemod apply: {test_after}"
    );
    Ok(())
}

#[test]
fn e04_codemod_apply_fails_closed_when_required_verifier_missing() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e04-missing-verifier\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "Cargo.toml",
        "[package]\nname = \"cm-fail\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(repo, "src/lib.rs", "pub fn f() -> i32 { old_val() }\npub fn old_val() -> i32 { 1 }\npub fn new_val() -> i32 { 2 }\n")?;
    write_file(
        repo,
        "cm.yml",
        concat!(
            "id: rs-rename\n",
            "language: rust\n",
            "rule:\n",
            "  pattern: old_val()\n",
            "fix: new_val()\n",
        ),
    )?;

    let empty_bin = tmp.path().join("empty_bin");
    fs::create_dir_all(&empty_bin)?;
    let out = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("PATH", &empty_bin)
        .current_dir(repo)
        .args(["codemod", "apply", "--path", ".", "--spec", "cm.yml"])
        .output()?;
    assert!(
        !out.status.success(),
        "codemod apply with unavailable cargo verifier must fail closed: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e05_codemod_rename_missing_server_returns_indeterminate_exit_3() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(repo, "braces.toml", "schema_version = \"2.0\"\n")?;
    write_file(repo, "src/lib.rs", "pub fn foo() {}\n")?;

    let out = run_braces(
        repo,
        &[
            "codemod",
            "rename",
            "--file",
            "src/lib.rs",
            "--line",
            "1",
            "--col",
            "8",
            "--new-name",
            "bar",
            "--server",
            "nonexistent_lsp_server_s4",
        ],
        None,
    )?;
    assert_eq!(
        out.status.code(),
        Some(3),
        "missing LSP server must exit 3 (EXIT_INDETERMINATE): stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[cfg(unix)]
fn write_fake_lsp_script(repo: &Path) -> Result<std::path::PathBuf, std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let lsp_script = repo.join("fake_lsp.py");
    fs::write(
        &lsp_script,
        concat!(
            "#!/usr/bin/env python3\n",
            "import json, sys\n",
            "def read_msg():\n",
            "    hdrs = {}\n",
            "    while True:\n",
            "        line = sys.stdin.buffer.readline()\n",
            "        if not line: return None\n",
            "        s = line.decode('ascii').strip()\n",
            "        if not s: break\n",
            "        k, v = s.split(':', 1)\n",
            "        hdrs[k.lower()] = v.strip()\n",
            "    n = int(hdrs.get('content-length', '0'))\n",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8'))\n",
            "def send(obj):\n",
            "    body = json.dumps(obj).encode('utf-8')\n",
            "    sys.stdout.buffer.write(f'Content-Length: {len(body)}\\r\\n\\r\\n'.encode('ascii') + body)\n",
            "    sys.stdout.buffer.flush()\n",
            "uri = None\n",
            "while True:\n",
            "    msg = read_msg()\n",
            "    if msg is None: break\n",
            "    m = msg.get('method')\n",
            "    if m == 'initialize':\n",
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':{'capabilities':{'renameProvider':True}}})\n",
            "    elif m == 'textDocument/didOpen':\n",
            "        uri = msg['params']['textDocument']['uri']\n",
            "    elif m == 'textDocument/rename':\n",
            "        nn = msg['params']['newName']\n",
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':{'changes':{uri:[{'range':{'start':{'line':0,'character':36},'end':{'line':0,'character':39}},'newText':nn}]}}})\n",
            "    elif m == 'shutdown':\n",
            "        send({'jsonrpc':'2.0','id':msg['id'],'result':None})\n",
            "    elif m == 'exit':\n",
            "        break\n",
        ),
    )?;
    let mut perms = fs::metadata(&lsp_script)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&lsp_script, perms)?;
    Ok(lsp_script)
}

#[cfg(unix)]
#[test]
fn e05_codemod_rename_stdio_lsp_utf16_emoji_and_guards() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        "schema_version = \"2.0\"\n[project]\nname = \"e05-lsp\"\nprofiles = [\"blind-tdd\"]\n",
    )?;
    // Emoji `🚀` occupies 2 UTF-16 code units (4 UTF-8 bytes) before `foo` on the same line.
    write_file(repo, "src/lib.rs", "pub const ICON: &str = \"🚀\"; pub fn foo() {}\n")?;
    write_file(repo, "tests/t.rs", "#[test] fn t() {}\n")?;
    let lsp_script = write_fake_lsp_script(repo)?;

    let out = run_braces(
        repo,
        &[
            "codemod",
            "rename",
            "--file",
            "src/lib.rs",
            "--line",
            "1",
            "--col",
            "37",
            "--new-name",
            "renamed_fn",
            "--server",
            lsp_script.to_str().ok_or("non-utf8 script")?,
        ],
        None,
    )?;
    assert!(
        out.status.success(),
        "LSP rename failed: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let after = fs::read_to_string(repo.join("src/lib.rs"))?;
    assert!(
        after.contains("pub fn renamed_fn() {}"),
        "expected renamed_fn in src/lib.rs, got: {after}"
    );
    assert!(after.contains("🚀"), "emoji must be preserved");

    // Control-plane path, traversal, and blind-tdd implementer test file MUST be refused.
    for (rel, role) in [
        ("braces.toml", None),
        ("../outside.rs", None),
        ("tests/t.rs", Some("implementer")),
    ] {
        let bad = run_braces(
            repo,
            &[
                "codemod",
                "rename",
                "--file",
                rel,
                "--line",
                "1",
                "--col",
                "1",
                "--new-name",
                "nope",
                "--server",
                lsp_script.to_str().ok_or("non-utf8 script")?,
            ],
            role,
        )?;
        assert!(
            !bad.status.success(),
            "codemod rename must refuse `{rel}` (role={role:?})"
        );
    }
    Ok(())
}

#[test]
fn e07_slice_check_pulls_in_reverse_dep_importing_stem() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e07-slice-rev\"\n",
            "[rules]\nuse_builtin_packs = true\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(repo, "crates/core/src/lib.rs", "pub mod helper;\npub mod caller;\n")?;
    write_file(repo, "crates/core/src/helper.rs", "pub fn val() -> i32 { 1 }\n")?;
    write_file(
        repo,
        "crates/core/src/caller.rs",
        "use crate::helper::val;\npub fn run() -> i32 { Some(val()).unwrap() }\n",
    )?;

    let out = run_braces(
        repo,
        &["check", "--slice", "--path", "crates/core/src/helper.rs", "--format", "json"],
        None,
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() && stdout.contains("caller.rs"),
        "slice check on helper.rs must pull reverse dep caller.rs into evaluation: rc={:?} stdout={stdout} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn s4_public_reexports_compatibility_smoke() {
    let _ = std::any::type_name::<braces_learn::LearnRequest>();
    let _ = std::any::type_name::<braces_mutate::MutantOutcome>();
    let _ = std::any::type_name::<braces_mutate::MutantStatus>();
    let _ = std::any::type_name::<braces_sandbox::GeneratedAgentFile>();
}
