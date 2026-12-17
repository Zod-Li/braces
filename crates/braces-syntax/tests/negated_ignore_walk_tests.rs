use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_syntax::collect_target_files;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-syntax-neg-{prefix}-{}-{seq}",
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
fn collect_target_files_honors_negated_ignore_reinclusion() -> TestResult {
    let tmp = TempDir::new("reinclusion")?;
    tmp.write("src/lib.rs", "pub fn root() -> i32 { 1 }\n")?;
    tmp.write(
        "opensource/sub/upstream.rs",
        "pub fn upstream() -> i32 { 2 }\n",
    )?;
    tmp.write(
        "opensource/sub/custom/mod.rs",
        "pub fn custom() -> i32 { 3 }\n",
    )?;
    tmp.write(
        "opensource/sub/custom/gen/auto.rs",
        "pub fn generated() -> i32 { 4 }\n",
    )?;

    let ignores = vec![
        "opensource/**".to_owned(),
        "!opensource/sub/custom/**".to_owned(),
        "opensource/sub/custom/gen/**".to_owned(),
    ];
    let files = collect_target_files(&tmp.path, &ignores)?;
    let rels: Vec<String> = files.into_iter().map(|(_, rel, _)| rel).collect();

    assert!(rels.contains(&"src/lib.rs".to_owned()));
    assert!(rels.contains(&"opensource/sub/custom/mod.rs".to_owned()));
    assert!(!rels.contains(&"opensource/sub/upstream.rs".to_owned()));
    assert!(!rels.contains(&"opensource/sub/custom/gen/auto.rs".to_owned()));
    Ok(())
}
