use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_TLC_JAR_PATH: &str = "/Users/boyuli/.gemini/antigravity/brain/1fc3c933-1800-470e-a4f7-be84f1455a60/scratch/tools/tla2tools.jar";

fn resolve_tlc_jar_path() -> Option<String> {
    if let Ok(raw) = std::env::var("BRACES_TLC_JAR")
        && std::path::Path::new(&raw).is_file()
    {
        return Some(raw);
    }
    std::path::Path::new(DEFAULT_TLC_JAR_PATH)
        .is_file()
        .then(|| DEFAULT_TLC_JAR_PATH.to_owned())
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-m2m5-cli-{prefix}-{}-{seq}",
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
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_braces(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .args(args)
        .output()
}

fn sign_spec_with_ephemeral_ssh_key(
    root: &std::path::Path,
    spec_rel: &str,
    principal: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root.join("config"))?;
    let key_path = root.join(".tmp_test_ed25519");
    if !key_path.exists() {
        let keygen = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", principal, "-f"])
            .arg(&key_path)
            .output()?;
        if !keygen.status.success() {
            return Err(format!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&keygen.stderr)
            )
            .into());
        }
        let pub_key = std::fs::read_to_string(root.join(".tmp_test_ed25519.pub"))?;
        let parts: Vec<&str> = pub_key.split_whitespace().collect();
        std::fs::write(
            root.join("config/allowed_signers"),
            format!("{principal} {} {}\n", parts[0], parts[1]),
        )?;
    }
    let abs_spec = root.join(spec_rel);
    let sign = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-n", "braces-l1-accept", "-f"])
        .arg(&key_path)
        .arg(&abs_spec)
        .output()?;
    if !sign.status.success() {
        return Err(format!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&sign.stderr)
        )
        .into());
    }
    Ok(format!("{spec_rel}.sig"))
}

#[test]
fn cli_sync_agents_and_hook_enforcement() -> TestResult {
    let tmp = TempDir::new("sync-hook")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "m2-cli"
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]
"#,
    )?;
    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    let dry = run_braces(&["sync-agents", "--path", root, "--config", cfg, "--dry-run"])?;
    assert_eq!(dry.status.code(), Some(0));
    assert!(!tmp.path.join(".claude/settings.json").exists());

    let apply = run_braces(&["sync-agents", "--path", root, "--config", cfg])?;
    assert_eq!(apply.status.code(), Some(0));
    let apply_stdout = String::from_utf8(apply.stdout)?;
    assert!(apply_stdout.contains("claude-code") && apply_stdout.contains("opencode"));

    // Hook blocks `--no-verify` and allows normal source file edits.
    let hook_block = run_braces(&[
        "hook",
        "--path",
        root,
        "--config",
        cfg,
        "--agent",
        "claude-code",
        "--role",
        "worker",
        "--payload",
        r#"{"tool":"Bash","command":"git commit --no-verify"}"#,
        "pre-tool",
    ])?;
    assert_ne!(hook_block.status.code(), Some(0));

    let hook_allow = run_braces(&[
        "hook",
        "--path",
        root,
        "--config",
        cfg,
        "--agent",
        "claude-code",
        "--role",
        "worker",
        "--payload",
        r#"{"tool":"Edit","file_path":"src/order.rs"}"#,
        "pre-tool",
    ])?;
    assert_eq!(hook_allow.status.code(), Some(0));

    Ok(())
}

#[test]
fn cli_guard_classify_accept_and_stage2_stage3_lock() -> TestResult {
    let tmp = TempDir::new("guard")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "m3-cli"

[attestation]
l1_paths = ["crates/risk/**"]
"#,
    )?;
    tmp.write("docs/spec.md", "# Spec\nInvariant: qty > 0\n")?;
    tmp.write(
        "crates/ir/src/contracts.rs",
        "pub struct Order { pub id: u64 }\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    let classify = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "classify",
        "--changed",
        "crates/risk/engine.rs",
        "--loc-delta",
        "12",
    ])?;
    assert_eq!(classify.status.code(), Some(0));
    let cls_str = String::from_utf8(classify.stdout)?;
    assert!(
        cls_str.contains("HumanL1Required")
            || cls_str.contains("human-l1-required")
            || cls_str.contains("human_l1_required"),
        "expected L1 classification in {cls_str}"
    );

    let sig_rel = sign_spec_with_ephemeral_ssh_key(&tmp.path, "docs/spec.md", "boyuli")?;

    // Forged signature must fail closed (exit 1 = GateViolation).
    tmp.write(
        "docs/forged.sig",
        "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    )?;
    let forged_blocked = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "accept",
        "--spec",
        "docs/spec.md",
        "--approver",
        "boyuli",
        "--sig",
        "docs/forged.sig",
    ])?;
    assert_eq!(forged_blocked.status.code(), Some(1));

    // Banned AI approver handle must fail closed even with a valid signature.
    let banned_blocked = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "accept",
        "--spec",
        "docs/spec.md",
        "--approver",
        "claude-code",
        "--sig",
        &sig_rel,
    ])?;
    assert_eq!(banned_blocked.status.code(), Some(1));

    let human_ok = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "accept",
        "--spec",
        "docs/spec.md",
        "--approver",
        "boyuli",
        "--sig",
        &sig_rel,
        "--rationale",
        "signed off",
    ])?;
    assert_eq!(human_ok.status.code(), Some(0));

    let lock_path = tmp.path.join(".braces/stage2.lock.json");
    let lock_arg = lock_path.to_str().ok_or("non-utf8 lock path")?;
    let lock_out = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "lock-contracts",
        "--out",
        lock_arg,
        "--files",
        "crates/ir/src/contracts.rs",
    ])?;
    assert_eq!(lock_out.status.code(), Some(0));

    let verify_ok = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "verify-stage3",
        "--lock",
        lock_arg,
    ])?;
    assert_eq!(verify_ok.status.code(), Some(0));

    // Tamper contract -> verify-stage3 fails.
    tmp.write(
        "crates/ir/src/contracts.rs",
        "pub struct Order { pub id: i64 }\n",
    )?;
    let verify_fail = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "verify-stage3",
        "--lock",
        lock_arg,
    ])?;
    assert_ne!(verify_fail.status.code(), Some(0));

    Ok(())
}

const FORMAL_ORDER_TLA: &str = r#"---- MODULE OrderGate ----
EXTENDS Integers
VARIABLES status, qty

Init == status = "OPEN" /\ qty = 0
Fill == status = "OPEN" /\ qty = 0 /\ status' = "CLOSED" /\ qty' = 5
BadFill == status = "OPEN" /\ status' = "CLOSED" /\ qty' = 99
Next == Fill
NextBad == Fill \/ BadFill
BoundedQty == qty >= 0 /\ qty <= 10
====
"#;

#[test]
fn cli_formal_inspect_check_test_and_verify_traces_with_real_tlc() -> TestResult {
    let tmp = TempDir::new("formal")?;
    tmp.write("braces.toml", "schema_version = \"2.0\"\n")?;
    tmp.write("specs/OrderGate.tla", FORMAL_ORDER_TLA)?;
    tmp.write(
        "specs/OrderGate.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\nINVARIANT BoundedQty\n",
    )?;
    tmp.write(
        "specs/tests/OrderGateBreach.cfg",
        "\\* @braces.spec: OrderGate\n\\* @braces.test: expect=\"violation\" target=\"BoundedQty\"\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextBad\nINVARIANT BoundedQty\n",
    )?;
    tmp.write(
        "specs/traces/ok.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0}\n{\"status\":\"CLOSED\",\"qty\":5}\n",
    )?;
    tmp.write(
        "negative_traces/bad.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0}\n{\"status\":\"CLOSED\",\"qty\":99}\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;
    let ok_traces = tmp.path.join("specs/traces/ok.jsonl");
    let ok_traces_arg = ok_traces.to_str().ok_or("non-utf8 ok traces path")?;
    let bad_traces = tmp.path.join("negative_traces/bad.jsonl");
    let bad_traces_arg = bad_traces.to_str().ok_or("non-utf8 bad traces path")?;

    // Removed v1 `formal project` subcommand must be rejected.
    let removed_proj = run_braces(&["formal", "--path", root, "--config", cfg, "project"])?;
    assert_ne!(removed_proj.status.code(), Some(0));

    // `braces formal inspect` discovers OrderGate closure without requiring Java.
    let inspect = run_braces(&["formal", "--path", root, "--config", cfg, "inspect"])?;
    assert_eq!(inspect.status.code(), Some(0));
    let inspect_stdout = String::from_utf8(inspect.stdout)?;
    assert!(inspect_stdout.contains("OrderGate"));

    let Some(tlc_jar) = resolve_tlc_jar_path() else {
        return Ok(());
    };

    let check = run_braces(&[
        "formal", "--path", root, "--config", cfg, "check", "--tlc-jar", &tlc_jar,
    ])?;
    assert_eq!(
        check.status.code(),
        Some(0),
        "formal check failed: stderr={}",
        String::from_utf8_lossy(&check.stderr)
    );

    let test_run = run_braces(&[
        "formal", "--path", root, "--config", cfg, "test", "--tlc-jar", &tlc_jar,
    ])?;
    assert_eq!(
        test_run.status.code(),
        Some(0),
        "formal test failed: stderr={}",
        String::from_utf8_lossy(&test_run.stderr)
    );

    let vt_ok = run_braces(&[
        "formal",
        "--path",
        root,
        "--config",
        cfg,
        "verify-traces",
        "--spec",
        "OrderGate",
        "--traces",
        ok_traces_arg,
        "--tlc-jar",
        &tlc_jar,
    ])?;
    assert_eq!(vt_ok.status.code(), Some(0));
    let vt_ok_str = String::from_utf8(vt_ok.stdout)?;
    assert!(vt_ok_str.contains("\"passed\": true") || vt_ok_str.contains("\"passed\":true"));

    let vt_bad = run_braces(&[
        "formal",
        "--path",
        root,
        "--config",
        cfg,
        "verify-traces",
        "--spec",
        "OrderGate",
        "--traces",
        bad_traces_arg,
        "--tlc-jar",
        &tlc_jar,
    ])?;
    assert_ne!(vt_bad.status.code(), Some(0));

    Ok(())
}

#[test]
fn cli_learn_init_ci_and_wasm_plugin() -> TestResult {
    let tmp = TempDir::new("m5")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "m5-cli"

[rules]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
use_builtin_packs = false
"#,
    )?;
    tmp.write(
        "src/Order.java",
        "import java.math.BigDecimal;\npublic class Order { BigDecimal f(double r) { return new BigDecimal(r); } }\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    // 1. `braces learn --write` (takes --before/--after file paths)
    tmp.write("snippets/before.java", "new BigDecimal(rate)")?;
    tmp.write("snippets/after.java", "BigDecimal.valueOf(rate)")?;
    let before_file = tmp.path.join("snippets/before.java");
    let after_file = tmp.path.join("snippets/after.java");
    let before_arg = before_file.to_str().ok_or("non-utf8 before path")?;
    let after_arg = after_file.to_str().ok_or("non-utf8 after path")?;
    let learn_out = run_braces(&[
        "learn",
        "--path",
        root,
        "--config",
        cfg,
        "--id",
        "learned-bd",
        "--lang",
        "java",
        "--before",
        before_arg,
        "--after",
        after_arg,
        "--write",
    ])?;
    assert_eq!(
        learn_out.status.code(),
        Some(0),
        "learn failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&learn_out.stdout),
        String::from_utf8_lossy(&learn_out.stderr)
    );
    assert!(tmp.path.join("lint/rules/learned-bd.yml").exists());
    assert!(tmp.path.join("lint/rule-tests/learned-bd-test.yml").exists());

    // 2. `braces init-ci` across all supported providers
    let github_workflow = tmp.path.join(".github/workflows/braces.yml");
    let github_out_arg = github_workflow.to_str().ok_or("non-utf8 github ci path")?;
    let github_run = run_braces(&[
        "init-ci",
        "--provider",
        "github-actions",
        "--out",
        github_out_arg,
    ])?;
    assert_eq!(github_run.status.code(), Some(0));
    assert!(github_workflow.exists());
    let github_yaml = std::fs::read_to_string(&github_workflow)?;
    assert!(github_yaml.contains("braces gate --path . --toolchain"));
    assert!(!github_yaml.contains("check-release-window"));

    let gitlab_config = tmp.path.join(".gitlab-ci.yml");
    let gitlab_out_arg = gitlab_config.to_str().ok_or("non-utf8 gitlab ci path")?;
    let gitlab_run = run_braces(&[
        "init-ci",
        "--provider",
        "gitlab-ci",
        "--out",
        gitlab_out_arg,
    ])?;
    assert_eq!(gitlab_run.status.code(), Some(0));
    let gitlab_yaml = std::fs::read_to_string(&gitlab_config)?;
    assert!(gitlab_yaml.contains("braces gate --path . --toolchain"));
    assert!(!gitlab_yaml.contains("check-release-window"));

    let queue_script = tmp.path.join("scripts/merge_queue.sh");
    let queue_out_arg = queue_script.to_str().ok_or("non-utf8 merge queue path")?;
    let queue_run = run_braces(&[
        "init-ci",
        "--provider",
        "local-merge-queue",
        "--out",
        queue_out_arg,
    ])?;
    assert_eq!(queue_run.status.code(), Some(0));
    let queue_content = std::fs::read_to_string(&queue_script)?;
    assert!(queue_content.contains("braces gate --path . --toolchain"));
    assert!(!queue_content.contains("check-release-window"));

    verify_removed_release_window_subcommand_and_plugin(&tmp, root, cfg)
}

fn verify_removed_release_window_subcommand_and_plugin(
    tmp: &TempDir,
    root: &str,
    cfg: &str,
) -> TestResult {
    // 3. Removed `braces check-release-window` subcommand must be rejected by CLI parser.
    let removed_cmd = run_braces(&["check-release-window", "--path", root, "--config", cfg])?;
    assert_ne!(
        removed_cmd.status.code(),
        Some(0),
        "removed check-release-window subcommand must fail"
    );
    let removed_stderr = String::from_utf8_lossy(&removed_cmd.stderr);
    assert!(
        removed_stderr.contains("unrecognized subcommand")
            || removed_stderr.contains("check-release-window"),
        "expected CLI rejection message for removed subcommand, got stderr={removed_stderr}"
    );

    // 4. `braces plugin`
    let wat_payload = r#"[{"rule_id":"cli-wat","message":"wat hit","line":1}]"#;
    let escaped = wat_payload.replace('"', "\\\"");
    let wat_len = wat_payload.len();
    let plugin_wat = format!(
        r#"(module
  (memory (export "memory") 1)
  (data (i32.const 4096) "{escaped}")
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (i64.or (i64.shl (i64.const 4096) (i64.const 32)) (i64.const {wat_len}))
  )
)"#
    );
    tmp.write("plugins/demo.wat", &plugin_wat)?;
    let plugin_file = tmp.path.join("plugins/demo.wat");
    let plugin_arg = plugin_file.to_str().ok_or("non-utf8 plugin path")?;
    let plugin_out = run_braces(&[
        "plugin",
        "--path",
        root,
        "--config",
        cfg,
        "--plugin",
        plugin_arg,
    ])?;
    let plugin_stdout = String::from_utf8(plugin_out.stdout)?;
    let plugin_stderr = String::from_utf8(plugin_out.stderr)?;
    assert!(
        plugin_stdout.contains("cli-wat"),
        "expected cli-wat in plugin stdout (code={:?}), stdout={plugin_stdout}, stderr={plugin_stderr}",
        plugin_out.status.code()
    );
    assert_eq!(plugin_out.status.code(), Some(1));

    Ok(())
}
