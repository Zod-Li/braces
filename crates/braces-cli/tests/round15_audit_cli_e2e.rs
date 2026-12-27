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
            "braces-r15-cli-{prefix}-{}-{seq}",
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

// ============================================================================
// P0-1 (CLI): Adding a `.ts` file matching `tsconfig.json` `paths` fallback #1
//             busts `braces dag` cache immediately and catches `dag-forbidden-import`
// ============================================================================

#[test]
fn round15_audit_ts_paths_fallback_file_addition_invalidates_dag_cache() -> TestResult {
    let repo = TempDir::new("p0-1-fallback-cache")?;
    let cache_dir = repo.path.join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache path")?;
    let manifest = format!(
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = true\ncache_dir = \"{cache}\"\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.deny_imports]]\nfrom = \"app\"\ndeny = [\"forbidden*\"]\nreason = \"app must not import forbidden\"\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"safe\", \"forbidden\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"app\"]\n",
        ),
        cache = cache_str
    );

    let fixtures = [
        ("braces.toml", manifest.as_str()),
        (
            "tsconfig.json",
            r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@lib/*": ["packages/forbidden/src/*", "packages/safe/src/*"]
    }
  }
}
"#,
        ),
        (
            "packages/forbidden/package.json",
            "{\"name\":\"forbidden\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/safe/package.json",
            "{\"name\":\"safe\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/app/package.json",
            "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/safe/src/util.ts",
            "export function ok(): number { return 1; }\n",
        ),
        (
            "packages/app/src/main.ts",
            "import { ok } from \"@lib/util\";\nexport function run(): number { return ok(); }\n",
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    // Cold cached run: only `packages/safe/src/util.ts` exists -> resolves to `safe` -> PASS.
    let cold = run_braces(&repo.path, &["dag", "--format", "json"])?;
    assert_eq!(
        cold.status.code(),
        Some(0),
        "cold cached braces dag must pass when only safe fallback exists: stdout={} stderr={}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );

    // Add ONLY `packages/forbidden/src/util.ts` (first fallback target) — touch NO config/manifest.
    repo.write(
        "packages/forbidden/src/util.ts",
        "export function ok(): number { return 999; }\n",
    )?;

    // Warm cached run (without `--no-cache`): must bust cache immediately and report `dag-forbidden-import`.
    let warm = run_braces(&repo.path, &["dag", "--format", "json"])?;
    assert_ne!(
        warm.status.code(),
        Some(0),
        "adding fallback #1 ts file must bust dag cache and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    let dag_json: serde_json::Value = serde_json::from_slice(&warm.stdout)?;
    assert!(
        dag_json.as_array().is_some_and(|arr| {
            arr.iter().any(|f| {
                f["file_path"].as_str() == Some("packages/app/src/main.ts")
                    && f["rule_id"].as_str() == Some("dag-forbidden-import")
            })
        }),
        "expected dag-forbidden-import on packages/app/src/main.ts, got: {dag_json:#}"
    );
    Ok(())
}

// ============================================================================
// P0-2 (CLI): `braces scan` with `tsconfig.json` `extends` +
//             `paths` fallback array (first existing candidate wins)
// ============================================================================

#[test]
fn round15_audit_ts_paths_unified_fallback_and_scan() -> TestResult {
    // ADR-0006: Tier-A `braces scan` matches explicitly typed TS params (`LegacyClient` vs
    // `ModernClient`) under `tsconfig.json` `extends`; call-return inference is delegated to eslint/tsc.
    let repo = TempDir::new("p0-2-scan-fallback")?;
    let caller_fallback = concat!(
        "import type { LegacyClient } from \"@svc/legacy_only\";\n",
        "export function runFallback(c: LegacyClient) {\n",
        "  c.send(1);\n",
        "}\n",
    );
    let caller_primary = concat!(
        "import type { ModernClient } from \"@svc/shadowed\";\n",
        "export function runPrimary(c: ModernClient) {\n",
        "  c.send(2);\n",
        "}\n",
    );
    let rule_yml = concat!(
        "id: ts-legacy-fallback-send\n",
        "language: typescript\n",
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
            "tsconfig.base.json",
            r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@svc/*": ["packages/primary/src/*", "packages/secondary/src/*"]
    }
  }
}
"#,
        ),
        (
            "tsconfig.json",
            "{\n  \"extends\": \"./tsconfig.base.json\"\n}\n",
        ),
        (
            "packages/primary/package.json",
            "{\"name\":\"primary\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/secondary/package.json",
            "{\"name\":\"secondary\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/app/package.json",
            "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
        ),
        // `legacy_only.ts` exists ONLY in secondary fallback -> returns `LegacyClient` (should match).
        (
            "packages/secondary/src/legacy_only.ts",
            concat!(
                "export interface LegacyClient { send(v: number): void; }\n",
                "export function makeClient(): LegacyClient { return { send() {} }; }\n",
            ),
        ),
        // `shadowed.ts` exists in BOTH primary (ModernClient) and secondary (LegacyClient).
        // Primary wins -> returns ModernClient -> MUST NOT match!
        (
            "packages/primary/src/shadowed.ts",
            concat!(
                "export interface ModernClient { send(v: number): void; }\n",
                "export function makeClient(): ModernClient { return { send() {} }; }\n",
            ),
        ),
        (
            "packages/secondary/src/shadowed.ts",
            concat!(
                "export interface LegacyClient { send(v: number): void; }\n",
                "export function makeClient(): LegacyClient { return { send() {} }; }\n",
            ),
        ),
        ("packages/app/src/caller_fallback.ts", caller_fallback),
        ("packages/app/src/caller_primary.ts", caller_primary),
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
        findings.iter().any(|f| {
            f["file_path"].as_str() == Some("packages/app/src/caller_fallback.ts")
                && f["rule_id"].as_str() == Some("ts-legacy-fallback-send")
        }),
        "fallback resolution via tsconfig extends + paths array must match LegacyClient: {report:#}"
    );
    assert!(
        !findings.iter().any(|f| {
            f["file_path"].as_str() == Some("packages/app/src/caller_primary.ts")
                && f["rule_id"].as_str() == Some("ts-legacy-fallback-send")
        }),
        "primary fallback entry (ModernClient) must shadow secondary LegacyClient: {report:#}"
    );
    Ok(())
}
