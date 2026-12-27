use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::DagConfig;
use braces_semantic::WorkspacePackageRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-audit-sem-{prefix}-{}-{seq}",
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

#[test]
fn manifest_deps_ignore_npm_dev_deps_and_extract_cargo_renamed_and_target_deps() -> TestResult {
    let tmp = TempDir::new("manifest-deps-audit")?;
    tmp.write(
        "packages/ui/package.json",
        "{\"name\":\"@acme/ui\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/test-kit/package.json",
        "{\"name\":\"@acme/test-kit\",\"version\":\"1.0.0\"}\n",
    )?;
    tmp.write(
        "packages/web/package.json",
        r#"{
  "name": "@acme/web",
  "version": "1.0.0",
  "dependencies": { "@acme/ui": "workspace:*" },
  "devDependencies": { "@acme/test-kit": "workspace:*" }
}
"#,
    )?;

    tmp.write(
        "crates/real-core/Cargo.toml",
        "[package]\nname = \"real-core\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/unix-io/Cargo.toml",
        "[package]\nname = \"unix-io\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
alias_dep = { package = "real-core", path = "../real-core" }

[target.'cfg(unix)'.dependencies]
unix-io = { path = "../unix-io" }
"#,
    )?;

    let dag_cfg = DagConfig::default();
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &dag_cfg);
    let edges = reg.manifest_edges();

    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "@acme/web" && e.target_package == "@acme/ui"),
        "package.json production dependencies must emit DAG edge: {edges:#?}"
    );
    assert!(
        !edges
            .iter()
            .any(|e| e.source_package == "@acme/web" && e.target_package == "@acme/test-kit"),
        "package.json devDependencies must NOT emit production DAG edge: {edges:#?}"
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "app" && e.target_package == "real-core"),
        "Cargo.toml renamed dependency must emit edge to real-core: {edges:#?}"
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source_package == "app" && e.target_package == "unix-io"),
        "Cargo.toml [target.*.dependencies] must emit edge to unix-io: {edges:#?}"
    );
    Ok(())
}

// ============================================================================
// 8. Multi-Language Contract Wire Attributes
// ============================================================================



// ============================================================================
// 9. RTA, Glob Entrypoints, Decorators, Deprecated Markers, Re-exports & Exact Line Numbers
// ============================================================================




