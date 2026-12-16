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

fn file_findings<'a>(
    report: &'a serde_json::Value,
    file_path: &str,
) -> Vec<&'a serde_json::Value> {
    report["findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|f| f["file_path"].as_str() == Some(file_path))
                .collect()
        })
        .unwrap_or_default()
}

// ============================================================================
// P1-1: TS relative namespace `import * as t` & Rust `use crate::types as t`
// ============================================================================

#[test]
fn round11_audit_p1_1_explicit_qualified_relative_ts_namespace() -> TestResult {
    // Part A: TypeScript relative namespace import `import * as t from '../types'`
    let ts_repo = TempDir::new("p1-1-ts-ns")?;
    ts_repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
    )?;
    ts_repo.write(
        "src/types.ts",
        concat!(
            "export type Escape = unknown;\n",
            "export type BadPrice = number & { readonly __brand: 'Price' };\n",
            "export type RawStr = string;\n",
        ),
    )?;
    ts_repo.write(
        "src/api/use.ts",
        concat!(
            "import * as t from '../types';\n",
            "export function cast(x: string): number { return (x as t.Escape) as number; }\n",
            "export interface Quote { price: t.BadPrice; }\n",
            "export function clump(a: t.RawStr, b: t.RawStr, c: t.RawStr, d: t.RawStr): void {\n",
            "  void a; void b; void c; void d;\n",
            "}\n",
        ),
    )?;
    let ts_report = run_scan_no_cache(&ts_repo.path)?;
    for rule in [
        "escape-ts-double-cast",
        "shape-unrefined-seam-primitive",
        "shape-positional-primitive-clump",
    ] {
        assert!(
            has_rule(&ts_report, "src/api/use.ts", rule),
            "TS `import * as t from '../types'` must trigger {rule}: {ts_report}"
        );
    }
    Ok(())
}

#[test]
fn round11_audit_p1_1_explicit_qualified_rust_crate_scopes() -> TestResult {
    // Part B: Rust `use crate::types;` + `use crate::types as t;` across crates with same `types` mod
    let rs_repo = TempDir::new("p1-1-rs-crate-alias")?;
    let rs_fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "crates/aother/Cargo.toml",
            "[package]\nname = \"aother\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/aother/src/types.rs",
            concat!(
                "pub struct BadPrice(u64);\n",
                "impl BadPrice {\n",
                "    pub fn try_new(raw: u64) -> Result<Self, &'static str> {\n",
                "        if raw == 0 { return Err(\"zero\"); }\n",
                "        Ok(Self(raw))\n",
                "    }\n",
                "}\n",
            ),
        ),
        (
            "crates/aother/src/api/mod.rs",
            "use crate::types::BadPrice;\npub struct SafeOrder { pub price: BadPrice }\n",
        ),
        (
            "crates/zapp/Cargo.toml",
            "[package]\nname = \"zapp\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/zapp/src/types.rs",
            "pub struct BadPrice(pub f64);\npub type RawStr = String;\n",
        ),
        (
            "crates/zapp/src/api/mod.rs",
            concat!(
                "use crate::types;\n",
                "use crate::types as t;\n",
                "pub struct OrderDirect { pub price: types::BadPrice }\n",
                "pub struct OrderAliased { pub price: t::BadPrice }\n",
                "pub fn clump(a: t::RawStr, b: t::RawStr, c: t::RawStr, d: t::RawStr) {\n",
                "    let _ = (a, b, c, d);\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in rs_fixtures {
        rs_repo.write(rel, content)?;
    }

    let rs_report = run_scan_no_cache(&rs_repo.path)?;
    assert!(
        file_findings(&rs_report, "crates/aother/src/api/mod.rs").is_empty(),
        "safe crate aother must produce 0 findings: {rs_report}"
    );
    let zapp_findings = file_findings(&rs_report, "crates/zapp/src/api/mod.rs");
    let unrefined_hits = zapp_findings
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("shape-unrefined-seam-primitive"))
        .count();
    let leaky_hits = zapp_findings
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("shape-leaky-unvalidated-newtype"))
        .count();
    let clump_hits = zapp_findings
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("shape-positional-primitive-clump"))
        .count();
    assert_eq!(
        unrefined_hits, 2,
        "zapp must report 2 shape-unrefined-seam-primitive violations (types::BadPrice & t::BadPrice): {rs_report}"
    );
    assert_eq!(
        leaky_hits, 2,
        "zapp must report 2 shape-leaky-unvalidated-newtype violations (types::BadPrice & t::BadPrice): {rs_report}"
    );
    assert_eq!(
        clump_hits, 1,
        "zapp must report 1 shape-positional-primitive-clump via t::RawStr: {rs_report}"
    );
    Ok(())
}

// ============================================================================
// P1-2: Same-package TS union alias stem scoping (`./a` vs `./b`)
// ============================================================================

#[test]
fn round11_audit_p1_2_same_pkg_ts_union_alias_stem_scoping() -> TestResult {
    let repo = TempDir::new("p1-2-ts-stem")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
    )?;
    repo.write("src/a.ts", "export type Payload = string | unknown;\n")?;
    repo.write("src/b.ts", "export type Payload = string | number;\n")?;
    repo.write(
        "src/caller.ts",
        "import type { Payload } from \"./a\";\nexport function f(x: number): string { return (x as Payload) as string; }\n",
    )?;
    repo.write(
        "src/caller_b.ts",
        "import type { Payload } from \"./b\";\nexport function g(x: number): string { return (x as Payload) as string; }\n",
    )?;

    let report = run_scan_no_cache(&repo.path)?;
    assert!(
        has_rule(&report, "src/caller.ts", "escape-ts-double-cast"),
        "caller importing `Payload = string | unknown` from ./a must trigger escape-ts-double-cast: {report}"
    );
    assert!(
        !has_rule(&report, "src/caller_b.ts", "escape-ts-double-cast"),
        "caller_b importing `Payload = string | number` from ./b must produce 0 escape-ts-double-cast: {report}"
    );
    Ok(())
}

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

#[test]
fn round11_audit_p1_6_go_exact_mod_dir_subpackage_resolution() -> TestResult {
    // Case A: subdir module path (`example.com/acme/billing`) differs from dir name (`services/api`)
    let repo_a = TempDir::new("p1-6-go-case-a")?;
    let fixtures_a = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        (
            "services/aaa/go.mod",
            "module example.com/acme/aaa\n\ngo 1.22\n",
        ),
        (
            "services/aaa/money/money.go",
            "package money\ntype Price struct { cents uint64 }\n",
        ),
        (
            "services/api/go.mod",
            "module example.com/acme/billing\n\ngo 1.22\n",
        ),
        (
            "services/api/money/money.go",
            "package money\ntype Price struct { Raw float64 }\n",
        ),
        (
            "services/api/contracts/order.go",
            concat!(
                "package contracts\n\n",
                "import \"example.com/acme/billing/money\"\n\n",
                "type Order struct {\n",
                "\tPrice money.Price\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures_a {
        repo_a.write(rel, content)?;
    }
    let report_a = run_scan_no_cache(&repo_a.path)?;
    let order_a_hits = file_findings(&report_a, "services/api/contracts/order.go");
    assert!(
        order_a_hits.iter().any(|f| {
            matches!(
                f["rule_id"].as_str(),
                Some("shape-unrefined-seam-primitive" | "shape-leaky-unvalidated-newtype")
            )
        }),
        "Case A: services/api/contracts/order.go importing example.com/acme/billing/money must detect leaky float Price: {report_a}"
    );

    // Case B: root module (`example.com/app`) with same-named `internal/app` subpackage
    let repo_b = TempDir::new("p1-6-go-case-b")?;
    let fixtures_b = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        ),
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        (
            "a_root.go",
            "package app\ntype Price struct { cents uint64 }\n",
        ),
        (
            "internal/app/bad.go",
            "package app\ntype Price struct { Raw float64 }\n",
        ),
        (
            "api/order.go",
            concat!(
                "package api\n\n",
                "import rootapp \"example.com/app\"\n\n",
                "type Order struct {\n",
                "\tPrice rootapp.Price\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures_b {
        repo_b.write(rel, content)?;
    }
    let report_b = run_scan_no_cache(&repo_b.path)?;
    assert!(
        file_findings(&report_b, "api/order.go").is_empty(),
        "Case B: api/order.go importing rootapp `example.com/app` must NOT be polluted by internal/app/bad.go: {report_b}"
    );
    Ok(())
}
