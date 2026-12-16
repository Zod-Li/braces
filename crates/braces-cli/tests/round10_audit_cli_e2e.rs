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
            "braces-r10-cli-{prefix}-{}-{seq}",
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

fn has_rule(report: &serde_json::Value, file_path: &str, rule_id: &str) -> bool {
    report["findings"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["file_path"].as_str() == Some(file_path) && f["rule_id"].as_str() == Some(rule_id)
        })
    })
}

// ============================================================================
// P1-1 (TS): Cross-package + same-package struct vs transparent alias isolation
// ============================================================================

#[test]
fn round10_audit_p1_1_scoped_struct_vs_alias_ts() -> TestResult {
    let repo = TempDir::new("p1-1-ts-scoped")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "packages/legacy/package.json",
            "{\"name\":\"@acme/legacy\",\"version\":\"1.0.0\"}\n",
        ),
        ("packages/legacy/src/index.ts", "export type Amount = number;\n"),
        (
            "packages/app/package.json",
            "{\"name\":\"@acme/app\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/app/src/money.ts",
            "export interface Amount {\n    cents: bigint;\n    currency: string;\n}\n",
        ),
        (
            "packages/app/src/old_local.ts",
            "export type Amount = number;\n",
        ),
        (
            "packages/app/src/api/checkout.ts",
            "import { Amount } from \"../money\";\nexport interface CheckoutReq { amount: Amount; }\n",
        ),
        (
            "packages/app/src/api/legacy_caller.ts",
            "import { Amount } from \"@acme/legacy\";\nexport interface LegacyReq { amount: Amount; }\n",
        ),
        (
            "packages/app/src/api/same_pkg_alias.ts",
            "import { Amount } from \"../old_local\";\nexport interface SamePkgReq { amount: Amount; }\n",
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
        !has_rule(
            &report,
            "packages/app/src/api/checkout.ts",
            "shape-unrefined-seam-primitive"
        ),
        "relative import `../money` interface Amount must produce 0 shape-unrefined-seam-primitive: {report}"
    );
    assert!(
        has_rule(
            &report,
            "packages/app/src/api/legacy_caller.ts",
            "shape-unrefined-seam-primitive"
        ),
        "import from `@acme/legacy` type Amount = number must trigger shape-unrefined-seam-primitive: {report}"
    );
    assert!(
        has_rule(
            &report,
            "packages/app/src/api/same_pkg_alias.ts",
            "shape-unrefined-seam-primitive"
        ),
        "same-package import `../old_local` type Amount = number must trigger shape-unrefined-seam-primitive: {report}"
    );
    Ok(())
}

// ============================================================================
// P1-1 (Go): Single-module multi-dir subpackage isolation & qualified imports
// ============================================================================

#[test]
fn round10_audit_p1_1_scoped_struct_vs_alias_go() -> TestResult {
    let repo = TempDir::new("p1-1-go-scoped")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        ("go.mod", "module example.com/p1_1\n\ngo 1.22\n"),
        (
            "legacy/api/types.go",
            concat!(
                "package api\n\n",
                "type Amount = float64\n\n",
                "type LegacyReq struct {\n",
                "\tAmount Amount\n",
                "}\n",
            ),
        ),
        (
            "billing/api/types.go",
            concat!(
                "package api\n\n",
                "type Amount struct {\n",
                "\tCents int64\n",
                "\tCurrency string\n",
                "}\n",
            ),
        ),
        (
            "billing/api/charge.go",
            concat!(
                "package api\n\n",
                "type ChargeReq struct {\n",
                "\tAmount Amount\n",
                "}\n",
            ),
        ),
        (
            "billing/api/cross.go",
            concat!(
                "package api\n\n",
                "import leg \"example.com/p1_1/legacy/api\"\n\n",
                "type CrossReq struct {\n",
                "\tAmount leg.Amount\n",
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

    assert!(
        !has_rule(
            &report,
            "billing/api/charge.go",
            "shape-unrefined-seam-primitive"
        ),
        "billing/api/charge.go using local struct Amount must produce 0 shape-unrefined-seam-primitive: {report}"
    );
    assert!(
        has_rule(
            &report,
            "legacy/api/types.go",
            "shape-unrefined-seam-primitive"
        ),
        "legacy/api/types.go using `type Amount = float64` must trigger shape-unrefined-seam-primitive: {report}"
    );
    assert!(
        has_rule(
            &report,
            "billing/api/cross.go",
            "shape-unrefined-seam-primitive"
        ),
        "billing/api/cross.go using `leg.Amount` must trigger shape-unrefined-seam-primitive: {report}"
    );
    Ok(())
}
