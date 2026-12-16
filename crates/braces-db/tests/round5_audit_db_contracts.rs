use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use braces_db::resolve_cache_dir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r5-db-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct CwdGuard {
    prev: PathBuf,
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.prev);
    }
}

#[test]
fn r5_1_resolve_cache_dir_isolates_distinct_non_git_dirs_even_with_dot_and_preserves_16_hex_hash()
-> TestResult {
    let dir_a = TempDir::new("nongit-alpha")?;
    let dir_b = TempDir::new("nongit-beta")?;
    let sub_a = dir_a.path.join("sub");
    std::fs::create_dir_all(&sub_a)?;

    let prev = std::env::current_dir()?;
    let _guard = CwdGuard { prev };

    std::env::set_current_dir(&dir_a.path)?;
    let dot_a = resolve_cache_dir(Path::new("."), None);
    let sub_rel_a = resolve_cache_dir(Path::new("./sub"), None);
    let sub_abs_a = resolve_cache_dir(&sub_a, None);

    std::env::set_current_dir(&dir_b.path)?;
    let dot_b = resolve_cache_dir(Path::new("."), None);
    let abs_a = resolve_cache_dir(&dir_a.path, None);

    assert_ne!(
        dot_a, dot_b,
        "two distinct non-Git directories resolved via `.` must never collide on cache dir"
    );
    assert_eq!(
        dot_a, abs_a,
        "non-Git `.` must canonicalize to the same cache dir as its absolute path"
    );
    assert_eq!(
        sub_rel_a, sub_abs_a,
        "non-Git `./sub` must canonicalize to the same cache dir as its absolute path"
    );

    let leaf = dot_a
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("missing cache dir leaf name")?;
    assert_eq!(
        leaf.len(),
        16,
        "non-Git cache dir hash leaf must stay 16 hex chars for macOS Unix socket limit, got `{leaf}`"
    );
    assert!(
        leaf.bytes().all(|b| b.is_ascii_hexdigit()),
        "cache dir leaf must be hex, got `{leaf}`"
    );
    let sock_len = dot_a.join("bracesd.sock").to_string_lossy().len();
    assert!(
        sock_len < 104,
        "Unix socket path length {sock_len} must stay under macOS 104-byte limit"
    );
    Ok(())
}
