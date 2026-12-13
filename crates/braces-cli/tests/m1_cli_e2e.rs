use std::path::PathBuf;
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
            "braces-m1-cli-{prefix}-{}-{seq}",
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
        .args(args)
        .output()
}

#[test]
fn m1_cli_test_rules_and_fix_dry_run_and_write() -> TestResult {
    let tmp = TempDir::new("fix")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "m1-fix-test"
profiles = ["strict-architecture"]

[rules]
use_builtin_packs = true
"#,
    )?;
    let orig_java = r"import java.math.BigDecimal;

public class OrderCalc {
  public BigDecimal total() {
    double rate = 0.25;
    return new BigDecimal(rate);
  }
}
";
    tmp.write("src/OrderCalc.java", orig_java)?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    let tr = run_braces(&["test-rules", "--path", root, "--config", cfg])?;
    assert_eq!(tr.status.code(), Some(0));

    let dry = run_braces(&["fix", "--path", root, "--config", cfg, "--dry-run"])?;
    assert_eq!(dry.status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(tmp.path.join("src/OrderCalc.java"))?,
        orig_java,
        "dry-run must not mutate file on disk"
    );

    let applied = run_braces(&["fix", "--path", root, "--config", cfg])?;
    assert_eq!(applied.status.code(), Some(0));
    let updated_java = std::fs::read_to_string(tmp.path.join("src/OrderCalc.java"))?;
    assert!(updated_java.contains("BigDecimal.valueOf(rate)"));
    assert!(!updated_java.contains("new BigDecimal(rate)"));

    // After fix, ratchet init + check should pass cleanly.
    let init = run_braces(&["ratchet", "--path", root, "--config", cfg, "init"])?;
    assert_eq!(init.status.code(), Some(0));
    let check = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check.status.code(), Some(0));

    Ok(())
}

#[test]
fn m1_cli_dag_and_contracts_commands_detect_violations() -> TestResult {
    let tmp = TempDir::new("dag-contracts")?;
    let cache_dir = tmp.path.join(".bcache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "m1-sem-cli"
profiles = ["strict-architecture"]

[daemon]
enabled = true
cache_dir = "{cache_str}"

[rules]
use_builtin_packs = false

[architecture.dag]
enabled = true
public_seam_names = ["contracts", "lib"]
entrypoints = ["crates/app/src/main.rs"]
enforce_entrypoint_reachability = false
layers = [
    {{ name = "L0_ir", rank = 0, packages = ["ir"] }},
    {{ name = "L1_app", rank = 1, packages = ["app"] }},
]

[[contracts.bindings]]
name = "Order"
invariants = ["lossless_numeric_precision", "aligned_nullability", "complete_fields"]
sources = [
    {{ lang = "sql", path = "db/orders.sql", symbol = "orders" }},
    {{ lang = "rust", path = "crates/ir/src/contracts.rs", symbol = "Order" }},
]
"#
        ),
    )?;
    tmp.write(
        "db/orders.sql",
        "CREATE TABLE orders (\n  order_id BIGINT NOT NULL,\n  qty NUMERIC(18, 8) NOT NULL\n);\n",
    )?;
    tmp.write(
        "crates/ir/src/contracts.rs",
        "pub struct Order {\n  pub order_id: i64,\n  pub qty: Decimal,\n}\n",
    )?;
    tmp.write(
        "crates/app/src/main.rs",
        "use ir::contracts::Order;\nfn main() { let _ = std::mem::size_of::<Order>(); }\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    let dag_ok = run_braces(&["dag", "--path", root, "--config", cfg, "--format", "json"])?;
    assert_eq!(dag_ok.status.code(), Some(0));

    let contracts_ok = run_braces(&[
        "contracts",
        "--path",
        root,
        "--config",
        cfg,
        "--format",
        "json",
    ])?;
    assert_eq!(contracts_ok.status.code(), Some(0));

    // Introduce acyclic reverse-layer DAG violation (`ir` -> `app`) and Decimal -> f64 precision drift.
    tmp.write(
        "crates/app/src/main.rs",
        "pub struct AppApi;\nfn main() { let _ = AppApi; }\n",
    )?;
    tmp.write(
        "crates/ir/src/contracts.rs",
        "use app::main::AppApi;\npub struct Order {\n  pub order_id: i64,\n  pub qty: f64,\n}\n",
    )?;

    let dag_fail = run_braces(&["dag", "--path", root, "--config", cfg, "--format", "json"])?;
    assert_eq!(dag_fail.status.code(), Some(1));
    let dag_out = String::from_utf8(dag_fail.stdout)?;
    assert!(
        dag_out.contains("dag-layer-direction-violation"),
        "expected dag-layer-direction-violation, got stdout: {dag_out}"
    );

    let contracts_fail = run_braces(&[
        "contracts",
        "--path",
        root,
        "--config",
        cfg,
        "--format",
        "json",
    ])?;
    assert_eq!(contracts_fail.status.code(), Some(1));
    let contracts_out = String::from_utf8(contracts_fail.stdout)?;
    assert!(contracts_out.contains("contract-precision-loss"));

    Ok(())
}

#[test]
fn m1_cli_scan_cold_vs_warm_redb_cache_and_ratchet_check() -> TestResult {
    let tmp = TempDir::new("redb-cache")?;
    let cache_dir = tmp.path.join(".bcache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    tmp.write(
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "m1-cache-cli"
profiles = ["strict-architecture"]

[daemon]
enabled = true
cache_dir = "{cache_str}"

[ratchet]
baseline_file = "config/braces_fingerprints.json"

[rules]
use_builtin_packs = true
"#
        ),
    )?;
    tmp.write(
        "src/alpha.py",
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )?;
    tmp.write(
        "src/beta.py",
        "def sub(a: int, b: int) -> int:\n    return a - b\n",
    )?;
    tmp.write(
        "tests/test_alpha.py",
        "def test_add():\n    assert 1 + 1 == 2\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    // Cold scan: misses > 0, hits == 0.
    let cold = run_braces(&["scan", "--path", root, "--config", cfg, "--format", "json"])?;
    assert_eq!(cold.status.code(), Some(0));
    let cold_json: serde_json::Value = serde_json::from_slice(&cold.stdout)?;
    let cold_hits = cold_json
        .get("cache_hits")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing cache_hits in cold scan")?;
    let cold_misses = cold_json
        .get("cache_misses")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing cache_misses in cold scan")?;
    assert_eq!(cold_hits, 0);
    assert!(cold_misses >= 3);

    // Warm scan: hits > 0 and increases over cold_hits, misses == 0.
    let warm = run_braces(&["scan", "--path", root, "--config", cfg, "--format", "json"])?;
    assert_eq!(warm.status.code(), Some(0));
    let warm_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    let warm_hits = warm_json
        .get("cache_hits")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing cache_hits in warm scan")?;
    let warm_misses = warm_json
        .get("cache_misses")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing cache_misses in warm scan")?;
    assert!(
        warm_hits > cold_hits,
        "expected warm_hits > cold_hits (cold_hits={cold_hits}, cold_misses={cold_misses}), warm_json={warm_json}"
    );
    assert_eq!(warm_misses, 0);

    // Ratchet init -> check passes; introducing lookahead violation fails check.
    let init = run_braces(&["ratchet", "--path", root, "--config", cfg, "init"])?;
    assert_eq!(init.status.code(), Some(0));
    let check_ok = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check_ok.status.code(), Some(0));

    tmp.write(
        "src/alpha.py",
        "def leak(df):\n    return df.shift(-1)\n",
    )?;
    let check_fail = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check_fail.status.code(), Some(1));

    Ok(())
}
