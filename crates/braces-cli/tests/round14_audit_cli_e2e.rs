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
            "braces-r14-cli-{prefix}-{}-{seq}",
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
// P1-3: `braces scan` resolves `tsconfig.json` `paths` & blocks 3p leak
// ============================================================================

#[test]
fn round14_audit_p1_3_scan_type_matches_tsconfig_paths_and_blocks_third_party_leak() -> TestResult {
    // ADR-0006: Tier-A `braces scan` matches explicitly typed TS parameters (`LegacyClient` vs
    // `ExternalClient`); cross-file call-return guessing (`resolve.rs`/`pkg_scope.rs`) is removed.
    let repo = TempDir::new("p1-3-scan-tsconfig-paths")?;
    let internal_src = concat!(
        "import type { LegacyClient } from \"@core/client\";\n",
        "export function run(c: LegacyClient) {\n",
        "  c.send(1);\n",
        "}\n",
    );
    let external_src = concat!(
        "import type { ExternalClient } from \"third-party-sdk\";\n",
        "export function run(c: ExternalClient) {\n",
        "  c.send(1);\n",
        "}\n",
    );
    let rule_yml = concat!(
        "id: ts-legacy-client-send\n",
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
            "tsconfig.json",
            r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@core/*": ["packages/core/src/*"]
    }
  }
}
"#,
        ),
        (
            "packages/core/package.json",
            "{\"name\":\"core\",\"version\":\"1.0.0\"}\n",
        ),
        (
            "packages/core/src/client.ts",
            concat!(
                "export interface LegacyClient { send(v: number): void; }\n",
                "export function makeClient(): LegacyClient { return { send() {} }; }\n",
            ),
        ),
        (
            "packages/app/package.json",
            "{\"name\":\"app\",\"version\":\"1.0.0\"}\n",
        ),
        ("packages/app/src/internal_user.ts", internal_src),
        ("packages/app/src/external_user.ts", external_src),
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
            f["file_path"].as_str() == Some("packages/app/src/internal_user.ts")
                && f["rule_id"].as_str() == Some("ts-legacy-client-send")
        }),
        "tsconfig `@core/client` import must resolve LegacyClient return type: {report:#}"
    );
    assert!(
        !findings.iter().any(|f| {
            f["file_path"].as_str() == Some("packages/app/src/external_user.ts")
                && f["rule_id"].as_str() == Some("ts-legacy-client-send")
        }),
        "third-party-sdk import of same-name `makeClient` must NOT leak global fn_returns: {report:#}"
    );
    Ok(())
}
