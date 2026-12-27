use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::DagConfig;
use braces_semantic::WorkspacePackageRegistry;
use braces_syntax::TsPathResolver;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r15-sem-{prefix}-{}-{seq}",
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




// ============================================================================
// P0-1: `braces_semantic::tsconfig_paths::TsPathResolver` re-export & digest
// ============================================================================

#[test]
fn round15_audit_ts_paths_pure_memory_and_digest() -> TestResult {
    let tmp = TempDir::new("p0-1-digest")?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@svc/*": ["packages/override/src/*", "packages/safe/src/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "packages/safe/package.json",
        "{\"name\":\"safe\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/override/package.json",
        "{\"name\":\"override\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/safe/src/auth.ts",
        "export function login(): boolean { return true; }\n",
    )?;

    // Verify re-exported TsPathResolver supports `.with_known_ts_files(...)` in pure memory.
    let known: BTreeSet<String> = ["packages/safe/src/auth.ts".to_owned()].into_iter().collect();
    let resolver =
        TsPathResolver::from_config_files(&tmp.path, &[tmp.path.join("tsconfig.json")])
            .with_known_ts_files(known);
    assert_eq!(
        resolver.resolve_alias("packages/app/src/main.ts", "@svc/auth"),
        vec!["packages/safe/src/auth".to_owned()]
    );

    let cfg = DagConfig::default();
    let digest_before = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();

    // Add a `.ts` file matching the first fallback entry WITHOUT changing any manifest/tsconfig.
    tmp.write(
        "packages/override/src/auth.ts",
        "export function login(): boolean { return false; }\n",
    )?;
    let digest_after = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg)
        .manifest_digest_blake3()
        .to_owned();

    assert_ne!(
        digest_before, digest_after,
        "adding a .ts file affecting tsconfig fallback resolution must change manifest_digest_blake3"
    );
    Ok(())
}

// ============================================================================
// P0-4: TS `export class` DTO, string enum wire values, discriminated union
//       guard, and `PreservedRefinements` (`Positive` vs `NonNegative` vs bare)
// ============================================================================




// ============================================================================
// P1-1: Exact polymorphic RTA dispatch (subtype alive, unrelated same-name dead)
// ============================================================================


// ============================================================================
// P1-2: Rust trait default methods, Java/Kotlin static imports, Go struct embed
// ============================================================================




// ============================================================================
// P1-4 (Semantic): Java hoisting guard & Go `if` short-var scoping in RTA
// ============================================================================

