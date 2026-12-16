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
            "braces-r12-cli-{prefix}-{}-{seq}",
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

fn run_scan_no_cache(repo: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = run_braces(
        repo,
        &["scan", "--path", ".", "--no-cache", "--format", "json"],
    )?;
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
// P0-1 (CLI): `tsconfig.base.json` edit immediately invalidates `braces dag` cache
// ============================================================================

#[test]
fn round12_audit_p0_1_cli_tsconfig_extends_ancestor_invalidates_dag_cache() -> TestResult {
    let repo = TempDir::new("p0-1-dag-tsconfig-cache")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    let manifest = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"domain\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"infra\"]\n",
        ),
        cache = cache_str
    );
    repo.write("braces.toml", &manifest)?;
    repo.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@target/*": ["packages/domain/src/*"]
    }
  }
}
"#,
    )?;
    repo.write("tsconfig.json", "{\n  \"extends\": \"./tsconfig.base.json\"\n}\n")?;
    repo.write(
        "packages/domain/package.json",
        "{\"name\":\"domain\",\"version\":\"1.0.0\"}\n",
    )?;
    repo.write(
        "packages/infra/package.json",
        "{\"name\":\"infra\",\"version\":\"1.0.0\"}\n",
    )?;
    repo.write(
        "packages/domain/src/ok.ts",
        "export function helper(): number { return 1; }\n",
    )?;
    repo.write(
        "packages/infra/src/ok.ts",
        "export function helper(): number { return 2; }\n",
    )?;
    repo.write(
        "packages/domain/src/svc.ts",
        "import { helper } from \"@target/ok\";\nexport function run(): number { return helper(); }\n",
    )?;

    let cold = run_braces(&repo.path, &["dag", "--format", "json"])?;
    assert_eq!(
        cold.status.code(),
        Some(0),
        "cold braces dag should pass when @target/* points to domain: stdout={} stderr={}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );

    // Edit ONLY ancestor `tsconfig.base.json` so `@target/*` now points to `infra`.
    repo.write(
        "tsconfig.base.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@target/*": ["packages/infra/src/*"]
    }
  }
}
"#,
    )?;
    let warm = run_braces(&repo.path, &["dag", "--format", "json"])?;
    assert_ne!(
        warm.status.code(),
        Some(0),
        "editing ancestor tsconfig.base.json must bust dag cache and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    let dag_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    assert!(
        dag_json.as_array().is_some_and(|arr| {
            arr.iter().any(|f| {
                f["file_path"].as_str() == Some("packages/domain/src/svc.ts")
                    && f["rule_id"].as_str() == Some("dag-layer-direction-violation")
            })
        }),
        "warm braces dag must report dag-layer-direction-violation after ancestor edit: {dag_json}"
    );
    Ok(())
}

// ============================================================================
// P1-2: Go DAG short layer name & `go.mod` module path type scope isolation
// ============================================================================

#[test]
fn round12_audit_p1_2_go_dag_layer_short_name_and_go_mod_type_scope() -> TestResult {
    let repo = TempDir::new("p1-2-go-dag-scope")?;
    let fixtures = [
        (
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = true\n",
                "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"billing\"]\n",
                "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"app\"]\n",
                "[[ratchet.shape.refinement_rules]]\nfield = \"email\"\ndomain = \"domain-newtype\"\n",
            ),
        ),
        (
            "billing/go.mod",
            "module github.com/acme/billing\n\ngo 1.22\n",
        ),
        (
            "billing/models.go",
            "package billing\n\ntype Email = string\n",
        ),
        ("app/go.mod", "module github.com/acme/app\n\ngo 1.22\n"),
        (
            "app/api.go",
            concat!(
                "package app\n\n",
                "import \"github.com/acme/billing\"\n\n",
                "type UserReq struct {\n",
                "\tEmail billing.Email\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let check = run_braces(&repo.path, &["check", "--format", "json"])?;
    assert_eq!(
        check.status.code(),
        Some(1),
        "braces check must fail with shape-unrefined-seam-primitive: stdout={} stderr={}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    assert!(
        check_json["violations"].as_array().is_some_and(|arr| {
            arr.iter().any(|v| {
                v["file_path"].as_str() == Some("app/api.go")
                    && v["rule_id"].as_str() == Some("shape-unrefined-seam-primitive")
            })
        }),
        "app/api.go billing.Email must pierce through go.mod scope to report shape-unrefined-seam-primitive: {check_json}"
    );
    Ok(())
}

// ============================================================================
// P1-3: Cross-package `type_fields` isolation for `extends` boolean explosion
// ============================================================================

#[test]
fn round12_audit_p1_3_cross_pkg_type_fields_isolation() -> TestResult {
    let repo = TempDir::new("p1-3-type-fields")?;
    let fixtures = [
        (
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[ratchet.shape]\nmax_bool_fields_per_type = 2\n",
            ),
        ),
        (
            "packages/alpha/package.json",
            "{\"name\":\"@acme/alpha\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/alpha/src/api.ts",
            "export interface BaseFlags {\n    a: boolean;\n    b: boolean;\n    c: boolean;\n}\n",
        ),
        (
            "packages/beta/package.json",
            "{\"name\":\"@acme/beta\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/beta/src/api.ts",
            concat!(
                "export interface BaseFlags {\n    id: string;\n}\n",
                "export interface Child extends BaseFlags {\n    ok: boolean;\n}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let report = run_scan_no_cache(&repo.path)?;
    assert!(
        has_rule(
            &report,
            "packages/alpha/src/api.ts",
            "shape-boolean-state-explosion"
        ),
        "@acme/alpha BaseFlags (3 bools > max 2) must trigger shape-boolean-state-explosion: {report}"
    );
    assert!(
        !has_rule(
            &report,
            "packages/beta/src/api.ts",
            "shape-boolean-state-explosion"
        ),
        "@acme/beta Child extending local BaseFlags must NOT be polluted by @acme/alpha BaseFlags: {report}"
    );
    Ok(())
}

// ============================================================================
// P1-4: Cross-package subpath same-name branded type vs transparent alias
// ============================================================================

#[test]
fn round12_audit_p1_4_cross_pkg_subpath_same_name_type_vs_alias_disambiguation() -> TestResult {
    let repo = TempDir::new("p1-4-subpath-disambig")?;
    let fixtures = [
        (
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[[ratchet.shape.refinement_rules]]\nfield = \"email\"\ndomain = \"domain-newtype\"\n",
            ),
        ),
        (
            "packages/alpha/package.json",
            "{\"name\":\"@acme/alpha\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/alpha/src/a.ts",
            "export type Email = string & { readonly __brand: 'Email' };\n",
        ),
        (
            "packages/alpha/src/b.ts",
            "export type Email = string;\n",
        ),
        (
            "packages/beta/package.json",
            "{\"name\":\"@acme/beta\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/beta/src/api.ts",
            "import type { Email } from '@acme/alpha/src/a';\nexport interface SafeUser { email: Email; }\n",
        ),
        (
            "packages/beta/src/models.ts",
            "import type { Email } from '@acme/alpha/src/b';\nexport interface LeakyUser { email: Email; }\n",
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let report = run_scan_no_cache(&repo.path)?;
    assert!(
        !has_rule(
            &report,
            "packages/beta/src/api.ts",
            "shape-unrefined-seam-primitive"
        ),
        "api.ts importing branded Email from @acme/alpha/src/a must produce 0 findings: {report}"
    );
    assert!(
        has_rule(
            &report,
            "packages/beta/src/models.ts",
            "shape-unrefined-seam-primitive"
        ),
        "models.ts importing raw Email alias from @acme/alpha/src/b must trigger shape-unrefined-seam-primitive: {report}"
    );
    Ok(())
}

// ============================================================================
// P1-6 (CLI E2E): Python cross-file `typing as t` alias + forward refs + Literal control
// ============================================================================

#[test]
fn round12_audit_p1_6_cli_python_cross_file_typing_alias_any() -> TestResult {
    let repo = TempDir::new("p1-6-py-cross-any")?;
    repo.write(
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
    )?;
    repo.write(
        "mod1.py",
        concat!(
            "import typing as t\n",
            "from typing import TypeAlias\n",
            "CrossPayload: TypeAlias = dict[str, t.Any]\n",
            "UnannotAlias = dict[str, t.Any]\n",
        ),
    )?;
    repo.write(
        "mod2.py",
        concat!(
            "from mod1 import CrossPayload\n",
            "from typing import Any, Literal, Literal as Lit\n\n",
            "def handle(\n",
            "    x: \"Any\",\n",
            "    y: \"dict[str, Any]\",\n",
            "    z: CrossPayload,\n",
            "    a: Literal[\"Any\"],\n",
            "    b: Lit[\"Any\"],\n",
            ") -> int:\n",
            "    return 1\n",
        ),
    )?;

    let report = run_scan_no_cache(&repo.path)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    let mod1_hits = findings
        .iter()
        .filter(|f| {
            f["file_path"].as_str() == Some("mod1.py")
                && f["rule_id"].as_str() == Some("escape-py-dynamic-any")
        })
        .count();
    let mod2_lines: Vec<u64> = findings
        .iter()
        .filter(|f| {
            f["file_path"].as_str() == Some("mod2.py")
                && f["rule_id"].as_str() == Some("escape-py-dynamic-any")
        })
        .filter_map(|f| f["span"]["start_line"].as_u64())
        .collect();
    assert_eq!(
        mod1_hits, 2,
        "mod1.py must detect 2 escape-py-dynamic-any findings: {report}"
    );
    assert_eq!(
        mod2_lines,
        vec![5, 6, 7],
        "mod2.py must flag x, y, z and produce 0 false positives on Literal[\"Any\"] / Lit[\"Any\"]: {report}"
    );
    Ok(())
}
