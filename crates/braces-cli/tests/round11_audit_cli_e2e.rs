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
            "braces-r11-cli-{prefix}-{}-{seq}",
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

fn run_scan_no_cache(repo: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(["scan", "--path", ".", "--no-cache", "--format", "json"])
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn has_rule(report: &serde_json::Value, file_path: &str, rule_id: &str) -> bool {
    report["findings"].as_array().is_some_and(|arr| {
        arr.iter().any(|f| {
            f["file_path"].as_str() == Some(file_path) && f["rule_id"].as_str() == Some(rule_id)
        })
    })
}


// ============================================================================
// P1-1: TS relative namespace `import * as t` & Rust `use crate::types as t`
// ============================================================================



// ============================================================================
// P1-2: TS union alias escape detection (`UnsafePayload` vs `SafePayload`)
// ============================================================================


// ============================================================================
// P1-5: Python relative import `from .foo import Price` vs sibling package `foo`
// ============================================================================

#[test]
fn round11_audit_p1_5_python_relative_import_vs_sibling_pkg() -> TestResult {
    let repo = TempDir::new("p1-5-py-rel")?;
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        ("foo/pyproject.toml", "[project]\nname = \"foo\"\n"),
        (
            "foo/__init__.py",
            "from typing import TypeAlias\nPrice: TypeAlias = float\n",
        ),
        ("billing/pyproject.toml", "[project]\nname = \"billing\"\n"),
        (
            "billing/foo.py",
            concat!(
                "from dataclasses import dataclass\n",
                "from decimal import Decimal\n\n",
                "@dataclass(frozen=True)\n",
                "class Price:\n",
                "    amount: Decimal\n",
                "    def __post_init__(self) -> None:\n",
                "        if self.amount < 0:\n",
                "            raise ValueError(\"negative\")\n",
            ),
        ),
        (
            "billing/api.py",
            concat!(
                "from dataclasses import dataclass\n",
                "from .foo import Price\n\n",
                "@dataclass\n",
                "class Order:\n",
                "    price: Price\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let report = run_scan_no_cache(&repo.path)?;
    assert!(
        !has_rule(&report, "billing/api.py", "shape-unrefined-seam-primitive"),
        "`from .foo import Price` in billing/api.py must resolve local safe Price without sibling `foo` float alias pollution: {report}"
    );
    Ok(())
}

// ============================================================================
// P1-6: Go exact module dir subpackage resolution (Case A & Case B)
// ============================================================================

