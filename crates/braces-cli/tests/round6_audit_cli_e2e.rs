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
            "braces-r6-cli-{prefix}-{}-{seq}",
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

    fn remove(&self, rel: &str) -> Result<(), std::io::Error> {
        std::fs::remove_file(self.path.join(rel))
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

fn run_scan_json(repo: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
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

// ============================================================================
// P0-3: Stage-2 cache invalidates implicit/ambient cross-pkg symbol & isolates
// ============================================================================

#[test]
fn round6_audit_p0_3_stage2_cache_invalidates_implicit_cross_pkg_symbol_and_isolates_unrelated_pkg()
-> TestResult {
    let repo = TempDir::new("p0-3-ambient-slice")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = true\ncache_dir = \"{cache_str}\"\n"
        ),
    )?;
    repo.write(
        "packages/core/package.json",
        "{\"name\":\"core\",\"version\":\"1.0.0\"}\n",
    )?;
    repo.write(
        "packages/app/package.json",
        "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
    )?;
    repo.write(
        "packages/other/package.json",
        "{\"name\":\"other\",\"version\":\"1.0.0\"}\n",
    )?;

    repo.write(
        "packages/core/src/money.ts",
        "export type Money = bigint & { readonly __brand: \"Money\" };\n",
    )?;
    repo.write(
        "packages/app/src/api/order.ts",
        "export interface Order {\n    price: Money;\n}\n",
    )?;
    repo.write(
        "packages/other/src/other.ts",
        "export interface Other {\n    label: string;\n}\n",
    )?;

    let cold_scan = run_scan_json(&repo.path)?;
    assert!(
        !has_rule(
            &cold_scan,
            "packages/app/src/api/order.ts",
            "shape-unrefined-seam-primitive"
        ),
        "cold scan with branded Money must produce 0 findings: {cold_scan}"
    );
    let total_entries = cold_scan["scanned_files_count"]
        .as_u64()
        .ok_or("missing scanned_files_count")?;
    let per_file_entries = total_entries / 3;
    assert!(per_file_entries >= 1);

    let cold_check = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        cold_check.status.code(),
        Some(0),
        "cold check with branded Money must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&cold_check.stdout),
        String::from_utf8_lossy(&cold_check.stderr),
    );

    // Edit ONLY packages/core/src/money.ts so Money weakens to raw number.
    repo.write("packages/core/src/money.ts", "export type Money = number;\n")?;

    let warm_scan = run_scan_json(&repo.path)?;
    assert!(
        has_rule(
            &warm_scan,
            "packages/app/src/api/order.ts",
            "shape-unrefined-seam-primitive"
        ),
        "implicit cross-pkg symbol Money change must invalidate packages/app/src/api/order.ts: {warm_scan}"
    );
    assert_eq!(
        warm_scan["cache_hits"].as_u64(),
        Some(per_file_entries),
        "unrelated package packages/other/src/other.ts must remain a Stage-2 cache hit: {warm_scan}"
    );
    assert_eq!(
        warm_scan["cache_misses"].as_u64(),
        Some(per_file_entries * 2),
        "only money.ts and order.ts should re-scan: {warm_scan}"
    );

    let warm_check = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        warm_check.status.code(),
        Some(1),
        "cached check must fail with gate violation after Money weakens to number: stdout={}",
        String::from_utf8_lossy(&warm_check.stdout)
    );
    let check_json: serde_json::Value = serde_json::from_slice(&warm_check.stdout)?;
    let check_has_finding = check_json["violations"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["file_path"].as_str() == Some("packages/app/src/api/order.ts")
                && f["rule_id"].as_str() == Some("shape-unrefined-seam-primitive")
        })
    });
    assert!(
        check_has_finding,
        "cached braces check must emit shape-unrefined-seam-primitive for packages/app/src/api/order.ts: {check_json}"
    );
    Ok(())
}

// ============================================================================
// P0-4: Toolchain cache includes non-source compile assets Merkle
// ============================================================================

#[test]
fn round6_audit_p0_4_toolchain_cache_includes_non_source_assets_merkle() -> TestResult {
    let repo = TempDir::new("p0-4-asset-merkle")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    repo.write(
        "braces.toml",
        &format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\n",
                "use_builtin_packs = false\n",
                "[daemon]\n",
                "enabled = true\n",
                "cache_dir = \"{cache}\"\n",
                "[toolchain]\n",
                "typecheck_commands = [[\"cargo\", \"check\", \"--quiet\"]]\n",
            ),
            cache = cache_str
        ),
    )?;
    repo.write(
        "Cargo.toml",
        concat!(
            "[package]\n",
            "name = \"asset_probe\"\n",
            "version = \"0.1.0\"\n",
            "edition = \"2021\"\n",
        ),
    )?;
    repo.write("src/data.txt", "hello asset\n")?;
    repo.write(
        "src/lib.rs",
        "pub const EMBEDDED: &str = include_str!(\"data.txt\");\n",
    )?;

    let first = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_eq!(
        first.status.code(),
        Some(0),
        "initial braces check --toolchain must pass when src/data.txt exists: stdout={} stderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    // Delete non-source compile asset referenced by include_str!.
    repo.remove("src/data.txt")?;
    let second = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_ne!(
        second.status.code(),
        Some(0),
        "deleting src/data.txt must bust toolchain pass cache and fail cargo check (no stale PASS): stdout={} stderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    // Restoring asset makes toolchain check pass again.
    repo.write("src/data.txt", "restored asset\n")?;
    let third = run_braces(&repo.path, &["check", "--toolchain"])?;
    assert_eq!(
        third.status.code(),
        Some(0),
        "restoring src/data.txt must pass toolchain check again: stdout={} stderr={}",
        String::from_utf8_lossy(&third.stdout),
        String::from_utf8_lossy(&third.stderr),
    );
    Ok(())
}

// ============================================================================
// P0-7: Multi-file package-level unvalidated newtype aggregation & isolation
// ============================================================================

#[test]
fn round6_audit_p0_7_multifile_package_unvalidated_newtype_aggregation_and_isolation() -> TestResult
{
    let repo = TempDir::new("p0-7-pkg-newtypes")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "crates/bad/Cargo.toml",
            "[package]\nname = \"bad\"\nversion = \"0.1.0\"\n",
        ),
        ("crates/bad/src/types.rs", "pub struct Money(i64);\n"),
        (
            "crates/bad/src/conversions.rs",
            "use crate::types::Money;\nimpl From<i64> for Money {\n    fn from(raw: i64) -> Self { Self(raw) }\n}\n",
        ),
        (
            "crates/bad/src/api.rs",
            "use crate::types::Money;\npub struct Order {\n    pub price: Money,\n}\n",
        ),
        (
            "crates/web/Cargo.toml",
            "[package]\nname = \"web\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/web/src/api.rs",
            "use bad::types::Money;\npub struct WebOrder {\n    pub price: Money,\n}\n",
        ),
        (
            "crates/good/Cargo.toml",
            "[package]\nname = \"good\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/good/src/types.rs",
            concat!(
                "pub struct Money(i64);\n",
                "impl Money {\n",
                "    pub fn try_new(raw: i64) -> Result<Self, &'static str> {\n",
                "        if raw < 0 { return Err(\"negative\"); }\n",
                "        Ok(Self(raw))\n",
                "    }\n",
                "}\n",
            ),
        ),
        (
            "crates/good/src/api.rs",
            "use crate::types::Money;\npub struct GoodOrder {\n    pub price: Money,\n}\n",
        ),
        ("go_svc/go.mod", "module example.com/go_svc\n\ngo 1.22\n"),
        (
            "go_svc/types.go",
            "package go_svc\n\ntype Price struct {\n\tcents int64\n}\n",
        ),
        (
            "go_svc/ctor.go",
            "package go_svc\n\nfunc NewPrice(raw int64) Price {\n\treturn Price{cents: raw}\n}\n",
        ),
        (
            "go_svc/api.go",
            "package go_svc\n\ntype Order struct {\n\tPrice Price\n}\n",
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let out = run_braces(
        &repo.path,
        &["scan", "--path", ".", "--no-cache", "--format", "json"],
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;

    assert!(
        has_rule(&report, "crates/bad/src/api.rs", "shape-leaky-unvalidated-newtype"),
        "same-package impl From<i64> in conversions.rs must flag crates/bad/src/api.rs: {report}"
    );
    assert!(
        has_rule(&report, "crates/web/src/api.rs", "shape-leaky-unvalidated-newtype"),
        "cross-package use bad::types::Money must flag crates/web/src/api.rs: {report}"
    );
    assert!(
        !has_rule(&report, "crates/good/src/api.rs", "shape-leaky-unvalidated-newtype")
            && !has_rule(&report, "crates/good/src/api.rs", "shape-unrefined-seam-primitive"),
        "independent crate `good` with validated Money must NOT be polluted by `bad`: {report}"
    );
    assert!(
        has_rule(&report, "go_svc/api.go", "shape-leaky-unvalidated-newtype"),
        "Go multi-file same-package NewPrice in ctor.go must flag go_svc/api.go: {report}"
    );
    Ok(())
}
