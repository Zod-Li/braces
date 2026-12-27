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
            "braces-l1l2-sem-{prefix}-{}-{seq}",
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
fn extract_manifest_dependency_edges_covers_cargo_package_json_pyproject_and_go_mod() -> TestResult {
    let tmp = TempDir::new("manifest-deps")?;
    tmp.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\n",
    )?;
    tmp.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )?;
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore = { path = \"../core\" }\ntokio = \"1.0\"\n",
    )?;
    tmp.write(
        "packages/web/package.json",
        r#"{
  "name": "@acme/web",
  "dependencies": {
    "@acme/ui": "1.0.0",
    "lodash": "4.17.21"
  }
}
"#,
    )?;
    tmp.write(
        "services/ml/pyproject.toml",
        r#"[project]
name = "ml-service"
dependencies = [
  "numpy>=1.26",
  "pydantic==2.7.0",
]
"#,
    )?;
    tmp.write(
        "services/gw/go.mod",
        r"module github.com/acme/gw

go 1.22

require (
	github.com/acme/shared v0.1.0
	golang.org/x/sync v0.7.0
)
",
    )?;

    let cfg = DagConfig::default();
    let registry = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);
    let edges = registry.manifest_edges();
    let pairs: Vec<(&str, &str)> = edges
        .iter()
        .map(|e| (e.source_package.as_str(), e.target_package.as_str()))
        .collect();

    for expected in [
        ("app", "core"),
        ("app", "tokio"),
        ("core", "serde"),
        ("@acme/web", "@acme/ui"),
        ("@acme/web", "lodash"),
        ("ml-service", "numpy"),
        ("ml-service", "pydantic"),
        ("github.com/acme/gw", "github.com/acme/shared"),
        ("github.com/acme/gw", "golang.org/x/sync"),
    ] {
        assert!(
            pairs.contains(&expected),
            "missing manifest edge {expected:?} in extracted pairs: {pairs:#?}"
        );
    }

    Ok(())
}




