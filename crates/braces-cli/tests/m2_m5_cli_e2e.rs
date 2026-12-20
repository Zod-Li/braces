use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TLC_JAR_PATH: &str =
    "/Users/boyuli/.gemini/antigravity/brain/0be94d4e-54b0-43fc-8980-c44cf27ad891/scratch/tla/tla2tools.jar";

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

const FORMAL_ORDER_TOML: &str = r#"
[invariants.order_gate]
name = "order_gate"
projections = ["tla", "proptest", "runtime-monitor"]

[[invariants.order_gate.variables]]
name = "status"
ty = "string"
init = "OPEN"

[[invariants.order_gate.variables]]
name = "qty"
ty = "int"
init = 0

[[invariants.order_gate.transitions]]
name = "Fill"
guard = "status == 'OPEN' && qty == 0"
updates = { status = "'CLOSED'", qty = "5" }

[[invariants.order_gate.rules]]
id = "BoundedQty"
expr = "qty >= 0 && qty <= 10"
severity = "fatal"
"#;

#[test]
fn cli_formal_project_and_verify_traces_with_real_tlc() -> TestResult {
    let tmp = TempDir::new("formal")?;
    tmp.write("braces.toml", "schema_version = \"2.0\"\n")?;
    tmp.write("invariants/order.toml", FORMAL_ORDER_TOML)?;
    tmp.write(
        "traces/ok.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0}\n{\"status\":\"CLOSED\",\"qty\":5}\n",
    )?;
    tmp.write(
        "traces/bad.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0}\n{\"status\":\"CLOSED\",\"qty\":99}\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;
    let out_dir = tmp.path.join("generated");
    let out_arg = out_dir.to_str().ok_or("non-utf8 out dir")?;
    let spec_file = tmp.path.join("invariants/order.toml");
    let spec_arg = spec_file.to_str().ok_or("non-utf8 spec path")?;
    let ok_traces = tmp.path.join("traces/ok.jsonl");
    let ok_traces_arg = ok_traces.to_str().ok_or("non-utf8 ok traces path")?;
    let bad_traces = tmp.path.join("traces/bad.jsonl");
    let bad_traces_arg = bad_traces.to_str().ok_or("non-utf8 bad traces path")?;

    let proj = run_braces(&[
        "formal", "--path", root, "--config", cfg, "project", "--spec", spec_arg, "--out-dir",
        out_arg,
    ])?;
    assert_eq!(proj.status.code(), Some(0));
    let out_entries: Vec<_> = std::fs::read_dir(&out_dir)?
        .filter_map(|e| e.ok().map(|ent| ent.file_name().to_string_lossy().into_owned()))
        .collect();
    assert!(
        out_entries.iter().any(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tla"))
        }),
        "expected .tla file in out_dir, got: {out_entries:?}"
    );
    assert!(
        out_entries.iter().any(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("cfg"))
        }),
        "expected .cfg file in out_dir, got: {out_entries:?}"
    );

    let vt_ok = run_braces(&[
        "formal",
        "--path",
        root,
        "--config",
        cfg,
        "verify-traces",
        "--spec",
        spec_arg,
        "--traces",
        ok_traces_arg,
        "--tlc-jar",
        TLC_JAR_PATH,
    ])?;
    assert_eq!(vt_ok.status.code(), Some(0));
    let vt_ok_str = String::from_utf8(vt_ok.stdout)?;
    assert!(
        vt_ok_str.contains("\"tlc_verified\": true") || vt_ok_str.contains("\"tlc_verified\":true")
    );

    let vt_bad = run_braces(&[
        "formal",
        "--path",
        root,
        "--config",
        cfg,
        "verify-traces",
        "--spec",
        spec_arg,
        "--traces",
        bad_traces_arg,
        "--tlc-jar",
        TLC_JAR_PATH,
    ])?;
    assert_ne!(vt_bad.status.code(), Some(0));

    Ok(())
}

#[test]
fn cli_learn_init_ci_release_window_and_wasm_plugin() -> TestResult {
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

[[plugins.release_freeze_windows]]
name = "midnight-freeze"
start_hour_utc = 22
end_hour_utc = 4
reason = "No deploys overnight"
"#,
    )?;
    tmp.write(
        "src/Order.java",
        "import java.math.BigDecimal;\npublic class Order { BigDecimal f(double r) { return new BigDecimal(r); } }\n",
    )?;
    tmp.write(
        "docs/release.md",
        "# Release Signoff\nApproved hotfix\n",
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

    // 2. `braces init-ci`
    let ci_path = tmp.path.join(".github/workflows/braces.yml");
    let ci_arg = ci_path.to_str().ok_or("non-utf8 ci path")?;
    let init_ci = run_braces(&[
        "init-ci",
        "--provider",
        "github-actions",
        "--out",
        ci_arg,
    ])?;
    assert_eq!(init_ci.status.code(), Some(0));
    assert!(ci_path.exists());

    verify_release_window_and_plugin(&tmp, root, cfg)
}

fn verify_release_window_and_plugin(tmp: &TempDir, root: &str, cfg: &str) -> TestResult {
    // 3. `braces check-release-window`
    let freeze_fail = run_braces(&[
        "check-release-window",
        "--path",
        root,
        "--config",
        cfg,
        "--hour-utc",
        "23",
    ])?;
    assert_ne!(freeze_fail.status.code(), Some(0));

    let release_sig = sign_spec_with_ephemeral_ssh_key(&tmp.path, "docs/release.md", "boyuli")?;
    let accept_out = run_braces(&[
        "guard",
        "--path",
        root,
        "--config",
        cfg,
        "accept",
        "--spec",
        "docs/release.md",
        "--approver",
        "boyuli",
        "--sig",
        &release_sig,
        "--rationale",
        "hotfix",
    ])?;
    assert_eq!(accept_out.status.code(), Some(0));
    let att_dir = tmp.path.join(".git/braces/attestations");
    let receipt_file = std::fs::read_dir(&att_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .ok_or_else(|| {
            format!(
                "expected human accept receipt json in {}, stdout={}",
                att_dir.display(),
                String::from_utf8_lossy(&accept_out.stdout)
            )
        })?;
    let receipt_arg = receipt_file.to_str().ok_or("non-utf8 receipt path")?;
    let freeze_override = run_braces(&[
        "check-release-window",
        "--path",
        root,
        "--config",
        cfg,
        "--hour-utc",
        "23",
        "--override-receipt",
        receipt_arg,
    ])?;
    assert_eq!(freeze_override.status.code(), Some(0));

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
