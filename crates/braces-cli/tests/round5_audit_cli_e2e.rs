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
            "braces-r5-cli-{prefix}-{}-{seq}",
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

fn run_cached_scan_json(repo: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = run_braces(repo, &["scan", "--path", ".", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn has_rule(report: &serde_json::Value, file_path: &str, rule_id: &str) -> bool {
    report["findings"]
        .as_array()
        .is_some_and(|arr| {
            arr.iter().any(|f| {
                f["file_path"].as_str() == Some(file_path) && f["rule_id"].as_str() == Some(rule_id)
            })
        })
}

#[test]
fn r5_1_ts_subpackage_importing_root_file_via_alias_and_relative_invalidates_stage2_cache()
-> TestResult {
    let repo = TempDir::new("ts-root-slice")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = true\ncache_dir = \"{cache_str}\"\n"
        ),
    )?;
    repo.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@root/*": ["*"]
    }
  }
}
"#,
    )?;
    repo.write(
        "packages/web/package.json",
        "{\"name\":\"web\",\"version\":\"1.0.0\"}\n",
    )?;
    repo.write(
        "shared.ts",
        "export type Price = bigint & { readonly __brand: \"Price\" };\n",
    )?;
    repo.write(
        "packages/web/src/api/order.ts",
        "import type { Price } from \"@root/shared\";\nexport interface Order {\n    unitPrice: Price;\n}\n",
    )?;
    repo.write(
        "packages/web/src/api/quote.ts",
        "import type { Price } from \"../../../../shared\";\nexport interface Quote {\n    unitPrice: Price;\n}\n",
    )?;

    let cold = run_cached_scan_json(&repo.path)?;
    assert!(
        !has_rule(&cold, "packages/web/src/api/order.ts", "shape-unrefined-seam-primitive"),
        "branded bigint Price must not trigger shape-unrefined-seam-primitive on cold scan: {cold}"
    );
    assert!(
        !has_rule(&cold, "packages/web/src/api/quote.ts", "shape-unrefined-seam-primitive"),
        "branded bigint Price via relative import must not trigger on cold scan: {cold}"
    );

    // Edit ONLY root `shared.ts` to weaken `Price` to unrefined `number`.
    repo.write("shared.ts", "export type Price = number;\n")?;
    let warm = run_cached_scan_json(&repo.path)?;
    assert!(
        has_rule(&warm, "packages/web/src/api/order.ts", "shape-unrefined-seam-primitive"),
        "editing root shared.ts must invalidate cached packages/web/src/api/order.ts (tsconfig @root/*): {warm}"
    );
    assert!(
        has_rule(&warm, "packages/web/src/api/quote.ts", "shape-unrefined-seam-primitive"),
        "editing root shared.ts must invalidate cached packages/web/src/api/quote.ts (relative ../../../../shared): {warm}"
    );
    Ok(())
}

#[test]
fn r5_1_python_subpackage_importing_root_module_invalidates_stage2_cache() -> TestResult {
    let repo = TempDir::new("py-root-slice")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = true\n[daemon]\nenabled = true\ncache_dir = \"{cache_str}\"\n"
        ),
    )?;
    repo.write("svc/pyproject.toml", "[project]\nname = \"svc\"\n")?;
    repo.write(
        "py_shared.py",
        concat!(
            "from dataclasses import dataclass\n\n",
            "@dataclass(frozen=True)\n",
            "class Price:\n",
            "    cents: int\n",
            "    def __post_init__(self) -> None:\n",
            "        if self.cents < 0:\n",
            "            raise ValueError(\"negative\")\n",
        ),
    )?;
    repo.write(
        "svc/api/order.py",
        concat!(
            "from dataclasses import dataclass\n",
            "from py_shared import Price\n\n",
            "@dataclass\n",
            "class Order:\n",
            "    unit_price: Price\n",
        ),
    )?;

    let cold = run_cached_scan_json(&repo.path)?;
    assert!(
        !has_rule(&cold, "svc/api/order.py", "shape-unrefined-seam-primitive"),
        "validated Price from root py_shared.py must not trigger shape-unrefined-seam-primitive on cold scan: {cold}"
    );

    // Edit ONLY root `py_shared.py` so `Price` weakens to unrefined `float`.
    repo.write(
        "py_shared.py",
        "from typing import TypeAlias\nPrice: TypeAlias = float\n",
    )?;
    let warm = run_cached_scan_json(&repo.path)?;
    assert!(
        has_rule(&warm, "svc/api/order.py", "shape-unrefined-seam-primitive"),
        "editing root py_shared.py must invalidate cached svc/api/order.py and report shape-unrefined-seam-primitive: {warm}"
    );
    Ok(())
}

#[test]
fn r5_1_two_distinct_non_git_dirs_scanned_via_dot_do_not_collide_in_default_cache() -> TestResult {
    let repo_a = TempDir::new("nongit-e2e-a")?;
    let repo_b = TempDir::new("nongit-e2e-b")?;

    let manifest = "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = true\n";
    repo_a.write("braces.toml", manifest)?;
    repo_b.write("braces.toml", manifest)?;
    repo_a.write("src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 1 }\n")?;
    repo_b.write("src/lib.rs", "pub fn bad(o: Option<i32>) -> i32 { o.unwrap() }\n")?;

    let scan_a = run_cached_scan_json(&repo_a.path)?;
    let scan_b = run_cached_scan_json(&repo_b.path)?;
    assert!(
        !has_rule(&scan_a, "src/lib.rs", "escape-rs-unwrap"),
        "clean non-Git dir A must have 0 unwrap findings: {scan_a}"
    );
    assert!(
        has_rule(&scan_b, "src/lib.rs", "escape-rs-unwrap"),
        "polluted non-Git dir B must detect unwrap without hitting dir A's cache: {scan_b}"
    );
    Ok(())
}
