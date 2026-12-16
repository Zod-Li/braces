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
            "braces-r13-cli-{prefix}-{}-{seq}",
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

fn has_check_violation(check_json: &serde_json::Value, rule_id: &str) -> bool {
    check_json["violations"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v["rule_id"].as_str() == Some(rule_id)))
}

// ============================================================================
// P0-1A: Incremental cache invalidation on Maven JVM LCP alias drift
// ============================================================================

#[test]
fn round13_audit_p0_1a_incremental_cache_invalidates_on_jvm_lcp_alias_drift() -> TestResult {
    let repo = TempDir::new("p0-1a-jvm-lcp-cache")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    let manifest = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"core-mod\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"billing-mod\"]\n",
        ),
        cache = cache_str
    );
    repo.write("braces.toml", &manifest)?;
    repo.write(
        "core-mod/pom.xml",
        "<project><artifactId>core-mod</artifactId></project>\n",
    )?;
    repo.write(
        "billing-mod/pom.xml",
        "<project><artifactId>billing-mod</artifactId></project>\n",
    )?;
    repo.write(
        "core-mod/src/main/java/com/acme/core/CoreService.java",
        concat!(
            "package com.acme.core;\n",
            "import com.acme.invoices.other.*;\n",
            "public class CoreService {}\n",
        ),
    )?;
    repo.write(
        "billing-mod/src/main/java/com/acme/invoices/sub/Alpha.java",
        "package com.acme.invoices.sub;\npublic class Alpha {}\n",
    )?;

    let cold = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        cold.status.code(),
        Some(0),
        "cold check should pass before billing-mod widens LCP to com.acme.invoices: stdout={} stderr={}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );

    // Add ONLY Beta.java under `com.acme.invoices.other` without touching pom.xml or CoreService.java.
    repo.write(
        "billing-mod/src/main/java/com/acme/invoices/other/Beta.java",
        "package com.acme.invoices.other;\npublic class Beta {}\n",
    )?;

    let warm = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        warm.status.code(),
        Some(1),
        "cached check must invalidate on JVM LCP alias drift and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    assert!(
        has_check_violation(&warm_json, "dag-layer-direction-violation"),
        "warm cached check must report dag-layer-direction-violation: {warm_json}"
    );
    Ok(())
}

// ============================================================================
// P0-1B: Incremental cache invalidation when Python root `<root>` module added
// ============================================================================

#[test]
fn round13_audit_p0_1b_incremental_cache_invalidates_on_python_root_module_added() -> TestResult {
    let repo = TempDir::new("p0-1b-py-root-cache")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    let manifest = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"core\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"<root>\"]\n",
        ),
        cache = cache_str
    );
    repo.write("braces.toml", &manifest)?;
    repo.write("core/pyproject.toml", "[project]\nname = \"core\"\n")?;
    repo.write(
        "core/engine.py",
        "import helper\n\ndef run() -> int:\n    return 1\n",
    )?;

    let cold = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        cold.status.code(),
        Some(0),
        "cold check should pass before root helper.py exists: stdout={} stderr={}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );

    // Add root `helper.py` without touching `core/engine.py`.
    repo.write("helper.py", "def help_me() -> int:\n    return 42\n")?;

    let warm = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        warm.status.code(),
        Some(1),
        "cached check must invalidate when root helper.py is added and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    assert!(
        has_check_violation(&warm_json, "dag-layer-direction-violation"),
        "warm cached check must report dag-layer-direction-violation: {warm_json}"
    );
    Ok(())
}

// ============================================================================
// P0-2 (CLI): `braces scan` cross-package type index package isolation
// ============================================================================

#[test]
fn round13_audit_p0_2_cli_scan_cross_pkg_type_matches_isolation() -> TestResult {
    let repo = TempDir::new("p0-2-scan-pkg-iso")?;
    let modern_main = concat!(
        "mod client;\n",
        "use client::make_client;\n",
        "pub fn run() {\n",
        "    let c = make_client();\n",
        "    c.send(1);\n",
        "}\n",
    );
    let legacy_main = concat!(
        "mod client;\n",
        "use client::make_client;\n",
        "pub fn run() {\n",
        "    let c = make_client();\n",
        "    c.send(1);\n",
        "}\n",
    );
    let rule_yml = concat!(
        "id: legacy-client-send\n",
        "language: rust\n",
        "severity: warning\n",
        "message: \"Disallow LegacyClient.send\"\n",
        "rule:\n",
        "  pattern: $C.send($X)\n",
        "semantic:\n",
        "  C:\n",
        "    type_matches: [LegacyClient]\n",
    );
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\ndirs = [\"rules\"]\n[daemon]\nenabled = false\n",
        ),
        ("rules/legacy.yml", rule_yml),
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/pkg-a\", \"crates/pkg-z\"]\n",
        ),
        (
            "crates/pkg-a/Cargo.toml",
            "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/pkg-a/src/client.rs",
            "pub struct ModernClient;\nimpl ModernClient { pub fn send(&self, _: i32) {} }\npub fn make_client() -> ModernClient { ModernClient }\n",
        ),
        ("crates/pkg-a/src/main.rs", modern_main),
        (
            "crates/pkg-z/Cargo.toml",
            "[package]\nname = \"pkg-z\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/pkg-z/src/client.rs",
            "pub struct LegacyClient;\nimpl LegacyClient { pub fn send(&self, _: i32) {} }\npub fn make_client() -> LegacyClient { LegacyClient }\n",
        ),
        ("crates/pkg-z/src/main.rs", legacy_main),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let out = run_braces(&repo.path, &["scan", "--no-cache", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    assert!(
        !findings.iter().any(|f| {
            f["file_path"].as_str() == Some("crates/pkg-a/src/main.rs")
                && f["rule_id"].as_str() == Some("legacy-client-send")
        }),
        "pkg-a (ModernClient) must NOT match LegacyClient rule: {report:#}"
    );
    assert!(
        findings.iter().any(|f| {
            f["file_path"].as_str() == Some("crates/pkg-z/src/main.rs")
                && f["rule_id"].as_str() == Some("legacy-client-send")
        }),
        "pkg-z (LegacyClient) must match legacy-client-send: {report:#}"
    );
    Ok(())
}

// ============================================================================
// P1-2: Third-party external imports block global fallback in `ScopedTypeEnv`
// ============================================================================

#[test]
fn round13_audit_p1_2_third_party_external_imports_block_global_fallback() -> TestResult {
    let repo = TempDir::new("p1-2-ext-block")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "crates/pkg-a/Cargo.toml",
            "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\n",
        ),
        ("crates/pkg-a/src/lib.rs", "pub struct Price(pub f64);\n"),
        (
            "crates/pkg-b/Cargo.toml",
            "[package]\nname = \"pkg-b\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/pkg-b/src/api.rs",
            "use external_money::Price;\npub struct Quote { pub price: Price }\n",
        ),
        (
            "packages/ts-a/package.json",
            "{\"name\":\"ts-a\",\"version\":\"1.0.0\"}\n",
        ),
        ("packages/ts-a/src/types.ts", "export type Payload = any;\n"),
        (
            "packages/ts-b/package.json",
            "{\"name\":\"ts-b\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/ts-b/src/api.ts",
            concat!(
                "import { Payload } from \"@external/sdk\";\n",
                "export interface Event { id: string; }\n",
                "export function parse(x: unknown): Event {\n",
                "  return (x as Payload) as Event;\n",
                "}\n",
            ),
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
    let findings = report["findings"].as_array().ok_or("missing findings")?;

    for clean_file in ["crates/pkg-b/src/api.rs", "packages/ts-b/src/api.ts"] {
        assert!(
            !findings
                .iter()
                .any(|f| f["file_path"].as_str() == Some(clean_file)),
            "external third-party import in {clean_file} must block global fallback (0 findings): {report}"
        );
    }
    Ok(())
}
