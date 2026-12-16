use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use braces_db::ContentCache;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-m2m8-cli-{prefix}-{}-{seq}",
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

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn setup_four_pkg_dag(tmp: &TempDir, cache_str: &str) -> Result<(), std::io::Error> {
    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"
[project]
name = "dag-cache-test"
[daemon]
enabled = true
cache_dir = "{cache_str}"
[architecture.dag]
enabled = true
[[architecture.dag.layers]]
name = "L0"
rank = 0
packages = ["base"]
[[architecture.dag.layers]]
name = "L1"
rank = 1
packages = ["mid-a", "mid-b"]
[[architecture.dag.layers]]
name = "L2"
rank = 2
packages = ["leaf"]
"#
        ),
    )?;
    tmp.write("crates/base/Cargo.toml", "[package]\nname = \"base\"\nversion = \"0.1.0\"\n")?;
    tmp.write("crates/base/src/lib.rs", "pub fn base_val() -> i64 { 1 }\n")?;
    tmp.write(
        "crates/mid-a/Cargo.toml",
        "[package]\nname = \"mid-a\"\nversion = \"0.1.0\"\n[dependencies]\nbase = { path = \"../base\" }\n",
    )?;
    tmp.write("crates/mid-a/src/lib.rs", "use base::base_val;\npub fn mid_a_val() -> i64 { base_val() + 1 }\n")?;
    tmp.write(
        "crates/mid-b/Cargo.toml",
        "[package]\nname = \"mid-b\"\nversion = \"0.1.0\"\n[dependencies]\nbase = { path = \"../base\" }\n",
    )?;
    tmp.write("crates/mid-b/src/lib.rs", "use base::base_val;\npub fn mid_b_val() -> i64 { base_val() + 2 }\n")?;
    tmp.write(
        "crates/leaf/Cargo.toml",
        "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\n[dependencies]\nmid-a = { path = \"../mid-a\" }\n",
    )?;
    tmp.write("crates/leaf/src/lib.rs", "use mid_a::mid_a_val;\npub fn leaf_val() -> i64 { mid_a_val() + 3 }\n")?;
    Ok(())
}

#[test]
fn m2_c2_slot_cache_stays_o_n_files_across_five_edits_and_condensation_dag_preserves_siblings()
-> TestResult {
    let tmp = TempDir::new("m2-dag-cache")?;
    let cache_dir = tmp.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;
    setup_four_pkg_dag(&tmp, cache_str)?;

    // Cold scan populates 4 files.
    let cold = run_braces(&tmp.path, &["scan", "--path", ".", "--format", "json"])?;
    assert!(
        cold.status.success(),
        "cold scan failed: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_json: serde_json::Value = serde_json::from_slice(&cold.stdout)?;
    assert_eq!(cold_json["scanned_files_count"].as_u64(), Some(4));
    assert_eq!(cold_json["cache_hits"].as_u64(), Some(0));

    let baseline_entries = {
        let cc = ContentCache::open(&tmp.path, Some(cache_str))?;
        cc.stats()?.entries
    };
    assert_eq!(
        baseline_entries, 8,
        "4 scanned files must produce exactly 8 slot entries (4 sig + 4 unit)"
    );

    // Edit leaf signature 5 consecutive times: base, mid-a, and orthogonal sibling mid-b MUST hit Stage-2 cache,
    // and redb entries must stay strictly O(N_files) == 8 without growing.
    let ret_types = ["i32", "i64", "u32", "u64", "isize"];
    for (idx, ret_ty) in ret_types.iter().enumerate() {
        tmp.write(
            "crates/leaf/src/lib.rs",
            &format!(
                "use mid_a::mid_a_val;\npub fn leaf_val_{idx}() -> {ret_ty} {{ let _ = mid_a_val(); {idx} }}\n"
            ),
        )?;
        let warm = run_braces(&tmp.path, &["scan", "--path", ".", "--format", "json"])?;
        assert!(
            warm.status.success(),
            "warm scan rev {idx} failed: {}",
            String::from_utf8_lossy(&warm.stderr)
        );
        let warm_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
        assert_eq!(warm_json["scanned_files_count"].as_u64(), Some(4));
        assert_eq!(
            warm_json["cache_hits"].as_u64(),
            Some(3),
            "modifying leaf signature must preserve Stage-2 cache hits for base, mid-a, and sibling mid-b: {warm_json}"
        );
        assert_eq!(warm_json["cache_misses"].as_u64(), Some(1));
    }

    let entries_after = {
        let cc = ContentCache::open(&tmp.path, Some(cache_str))?;
        cc.stats()?.entries
    };
    assert_eq!(
        entries_after, baseline_entries,
        "5 consecutive edits to leaf must keep redb slot count strictly O(N_files) without growth"
    );

    Ok(())
}

fn setup_post_tool_repo(tmp: &TempDir, cache_str: &str) -> Result<(), std::io::Error> {
    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"
[project]
name = "post-tool-test"
[daemon]
enabled = true
cache_dir = "{cache_str}"
[architecture.dag]
enabled = true
enforce_entrypoint_reachability = true
entrypoints = ["crates/app/src/main.rs"]
[[contracts.bindings]]
name = "Order"
invariants = ["complete_fields", "lossless_numeric_precision"]
[[contracts.bindings.sources]]
lang = "rust"
path = "crates/domain/src/order.rs"
symbol = "Order"
[[contracts.bindings.sources]]
lang = "typescript"
path = "services/order/order.ts"
symbol = "Order"
"#
        ),
    )?;
    tmp.write("crates/domain/src/order.rs", "pub struct Order {\n    pub count: i64,\n}\n")?;
    tmp.write("services/order/order.ts", "export interface Order {\n  count: number;\n}\n")?;
    tmp.write("crates/app/src/main.rs", "pub fn main() { let _ = 1; }\n")?;
    Ok(())
}

#[test]
fn m8_c3_post_tool_exempts_dead_symbol_and_blocks_contract_anchor_drift() -> TestResult {
    let tmp = TempDir::new("m8-post-tool")?;
    let cache_dir = tmp.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;
    setup_post_tool_repo(&tmp, cache_str)?;

    // 1. Creating a brand-new unwired module must NOT deadlock PostTool (`DeadSymbol` exempted).
    tmp.write(
        "crates/domain/src/draft.rs",
        "pub fn brand_new_unwired_helper(x: i32) -> i32 {\n    x + 1\n}\n",
    )?;
    let allow_out = run_braces(
        &tmp.path,
        &[
            "hook",
            "--path",
            ".",
            "--agent",
            "claude-code",
            "--role",
            "worker",
            "--payload",
            r#"{"tool_name":"Write","tool_input":{"file_path":"crates/domain/src/draft.rs"}}"#,
            "post-tool",
        ],
    )?;
    assert_eq!(allow_out.status.code(), Some(0));
    let allow_json: serde_json::Value = serde_json::from_slice(&allow_out.stdout)?;
    assert_ne!(
        allow_json.get("decision").and_then(serde_json::Value::as_str),
        Some("block"),
        "PostTool must exempt DeadSymbol to avoid deadlocking new module creation; got: {allow_json}"
    );

    // Confirm the unwired helper truly triggers dead-unwired-public-symbol in full gate.
    let gate_dead = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_ne!(gate_dead.status.code(), Some(0));
    let gate_dead_stdout = String::from_utf8(gate_dead.stdout)?;
    assert!(
        gate_dead_stdout.contains("dead-unwired-public-symbol")
            && gate_dead_stdout.contains("brand_new_unwired_helper"),
        "full gate must still catch unwired brand_new_unwired_helper: {gate_dead_stdout}"
    );

    // 2. Editing contract `sources[0]` Anchor to introduce a drift must penetrate and block PostTool.
    tmp.write(
        "crates/domain/src/order.rs",
        "pub struct Order {\n    pub count: i64,\n    pub extra_anchor_field: i64,\n}\n",
    )?;
    let block_out = run_braces(
        &tmp.path,
        &[
            "hook",
            "--path",
            ".",
            "--agent",
            "claude-code",
            "--role",
            "worker",
            "--payload",
            r#"{"tool_name":"Edit","tool_input":{"file_path":"crates/domain/src/order.rs"}}"#,
            "post-tool",
        ],
    )?;
    assert_eq!(block_out.status.code(), Some(0));
    let block_json: serde_json::Value = serde_json::from_slice(&block_out.stdout)?;
    assert_eq!(
        block_json.get("decision").and_then(serde_json::Value::as_str),
        Some("block"),
        "editing contract sources[0] Anchor with drift must emit block in PostTool; got: {block_json}"
    );
    let reason = block_json
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        reason.contains("contract") || reason.contains("Order"),
        "PostTool block reason must explain contract drift violation, got:\n{reason}"
    );

    Ok(())
}

#[test]
fn m8_c2_dual_speed_check_vs_gate_toolchain_pass_cache_and_never_caches_failures() -> TestResult {
    let tmp = TempDir::new("m8-tc-cache")?;
    let cache_dir = tmp.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "tc-cache-test"

[daemon]
enabled = true
cache_dir = "{cache_str}"

[toolchain]
enforce_in_gate = true
typecheck_commands = [["sh", "tools/tc_check.sh"]]
"#
        ),
    )?;
    tmp.write("src/lib.rs", "pub fn healthy(x: i32) -> i32 { x + 1 }\n")?;
    tmp.write(
        "tools/tc_check.sh",
        r#"#!/bin/sh
echo "run" >> tools/tc_count.log
if [ -f tools/fail.flag ]; then
  echo "src/lib.rs:1:1: error: simulated typecheck failure" >&2
  exit 1
fi
exit 0
"#,
    )?;

    let count_runs = || -> usize {
        std::fs::read_to_string(tmp.path.join("tools/tc_count.log"))
            .map_or(0, |s| s.lines().count())
    };

    // 1. `braces check` defaults `enforce_in_check = false` -> skips toolchain (0 executions).
    let check_out = run_braces(&tmp.path, &["check", "--path", "."])?;
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "braces check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    assert_eq!(
        count_runs(),
        0,
        "braces check must skip external toolchain by default"
    );

    // 2. First `braces gate` executes toolchain once and caches PASS.
    let gate1 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_eq!(
        gate1.status.code(),
        Some(0),
        "first braces gate failed: {}",
        String::from_utf8_lossy(&gate1.stderr)
    );
    assert_eq!(count_runs(), 1, "first braces gate must execute toolchain once");

    // 3. Second `braces gate` with unchanged repo hits PASS cache and skips external command!
    let gate2 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_eq!(
        gate2.status.code(),
        Some(0),
        "second braces gate failed: {}",
        String::from_utf8_lossy(&gate2.stderr)
    );
    assert_eq!(
        count_runs(),
        1,
        "second braces gate must hit toolchain PASS cache and skip re-running command"
    );

    // 4. Introduce failure + source change -> gate fails and executes command (count = 2).
    tmp.write("tools/fail.flag", "1\n")?;
    tmp.write("src/lib.rs", "pub fn healthy(x: i32) -> i32 { x + 2 }\n")?;
    let gate_fail1 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_ne!(
        gate_fail1.status.code(),
        Some(0),
        "failing toolchain command must fail braces gate"
    );
    assert_eq!(count_runs(), 2);

    // 5. Re-run `braces gate` immediately -> failure state must NEVER be cached (count = 3).
    let gate_fail2 = run_braces(&tmp.path, &["gate", "--path", ".", "--format", "json"])?;
    assert_ne!(
        gate_fail2.status.code(),
        Some(0),
        "repeated failing braces gate must still fail"
    );
    assert_eq!(
        count_runs(),
        3,
        "toolchain failure state must NEVER be cached; command must re-run"
    );

    Ok(())
}
