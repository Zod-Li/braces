use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use braces_db::{
    ContentCache, DaemonClient, SmartCache, compute_unit_cache_key, serve_daemon,
};
use braces_ir::{
    CachedFileUnit, DaemonConfig, DiagnosticFinding, FileEntropyReport, FileSemanticFacts,
    FindingCategory, Severity, SourceSpan, StableFingerprint, TestAssertionFileCount,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bdb-{prefix}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sample_cached_unit(rel_path: &str) -> CachedFileUnit {
    CachedFileUnit {
        findings: vec![DiagnosticFinding {
            tool: "ast-grep".to_owned(),
            rule_id: "py-no-wallclock-in-domain".to_owned(),
            category: FindingCategory::RuleViolation,
            severity: Severity::Warning,
            message: "Avoid datetime.now()".to_owned(),
            file_path: rel_path.to_owned(),
            span: SourceSpan {
                start_line: 3,
                start_col: 1,
                end_line: 3,
                end_col: 15,
            },
            fingerprint: StableFingerprint::compute(
                "ast-grep",
                "py-no-wallclock-in-domain",
                "work",
                "blake3hash",
            ),
            suppression_reason: None,
            fix_suggestion: Some("Use explicit as_of".to_owned()),
        }],
        entropy: Some(FileEntropyReport {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            code_loc: 10,
            functions: Vec::new(),
        }),
        assertions: Some(TestAssertionFileCount {
            file_path: rel_path.to_owned(),
            assertion_count: 2,
        }),
        semantic: FileSemanticFacts {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            package: "app".to_owned(),
            imports: Vec::new(),
            symbols: Vec::new(),
            referenced_identifiers: Vec::new(),
            local_var_types: BTreeMap::new(),
            declarations: Vec::new(),
        },
    }
}

#[test]
fn compute_unit_cache_key_is_deterministic_and_sensitive_to_all_inputs() {
    let k1 = compute_unit_cache_key("cfg_abc", "src/main.rs", "fn main() {}");
    let k2 = compute_unit_cache_key("cfg_abc", "src/main.rs", "fn main() {}");
    assert_eq!(k1, k2);
    assert_ne!(k1, "");

    assert_ne!(
        k1,
        compute_unit_cache_key("cfg_xyz", "src/main.rs", "fn main() {}")
    );
    assert_ne!(
        k1,
        compute_unit_cache_key("cfg_abc", "src/other.rs", "fn main() {}")
    );
    assert_ne!(
        k1,
        compute_unit_cache_key("cfg_abc", "src/main.rs", "fn main() { let x = 1; }")
    );
}

#[test]
fn content_cache_put_get_stats_and_persistence() -> TestResult {
    let tmp = TempDir::new("cc")?;
    let cache_dir = tmp.path.join("cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    let key_a = compute_unit_cache_key("cfg1", "src/a.py", "def a(): pass");
    let key_b = compute_unit_cache_key("cfg1", "src/b.py", "def b(): pass");
    let unit_a = sample_cached_unit("src/a.py");
    let unit_b = sample_cached_unit("src/b.py");

    {
        let cache = ContentCache::open(&tmp.path, Some(cache_str))?;
        let empty = cache.get_many(std::slice::from_ref(&key_a))?;
        assert_eq!(empty.len(), 0);

        cache.put_many(&[
            (key_a.clone(), unit_a.clone()),
            (key_b.clone(), unit_b.clone()),
        ])?;
        let stats = cache.stats()?;
        assert_eq!(stats.entries, 2);
        assert!(cache.db_path().exists());

        let got = cache.get_many(&[key_a.clone(), key_b.clone(), "missing_key".to_owned()])?;
        assert_eq!(got.len(), 2);
        assert_eq!(
            serde_json::to_string(got.get(&key_a).ok_or("missing key_a")?)?,
            serde_json::to_string(&unit_a)?
        );
    }

    // Reopen from disk and confirm persistence.
    let reopened = ContentCache::open(&tmp.path, Some(cache_str))?;
    let stats_reopened = reopened.stats()?;
    assert_eq!(stats_reopened.entries, 2);
    let got_after = reopened.get_many(&[key_b])?;
    assert_eq!(got_after.len(), 1);
    assert_eq!(
        serde_json::to_string(got_after.values().next().ok_or("missing unit_b")?)?,
        serde_json::to_string(&unit_b)?
    );

    Ok(())
}

fn wait_for_daemon(
    repo_root: &std::path::Path,
    cache_dir: &str,
    timeout: Duration,
) -> Option<DaemonClient> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(client) = DaemonClient::try_connect(repo_root, Some(cache_dir)) {
            return Some(client);
        }
        thread::sleep(Duration::from_millis(25));
    }
    None
}

#[test]
fn daemon_socket_lifecycle_smart_cache_and_fallback() -> TestResult {
    let tmp = TempDir::new("dm")?;
    let cache_dir = tmp.path.join("dcache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?.to_owned();

    let cfg = DaemonConfig {
        enabled: true,
        idle_timeout_secs: 10,
        cache_dir: Some(cache_str.clone()),
    };

    // Before daemon starts, SmartCache falls back to Embedded(ContentCache).
    let smart_before = SmartCache::open(&tmp.path, &cfg)?;
    assert!(matches!(smart_before, SmartCache::Embedded(_)));
    drop(smart_before);

    let repo_for_thread = tmp.path.clone();
    let cfg_for_thread = cfg.clone();
    let handle = thread::spawn(move || serve_daemon(&repo_for_thread, &cfg_for_thread));

    let client = wait_for_daemon(&tmp.path, &cache_str, Duration::from_secs(3))
        .ok_or("daemon socket did not become ready in time")?;

    let status0 = client.status()?;
    assert!(status0.running);
    assert_eq!(status0.entries, 0);

    // SmartCache::open now connects to the running daemon.
    let smart_live = SmartCache::open(&tmp.path, &cfg)?;
    assert!(matches!(smart_live, SmartCache::Daemon(_)));

    let key = compute_unit_cache_key("cfg1", "src/live.py", "def live(): pass");
    let unit = sample_cached_unit("src/live.py");
    smart_live.put_many(&[(key.clone(), unit.clone())])?;

    let fetched = smart_live.get_many(std::slice::from_ref(&key))?;
    assert_eq!(fetched.len(), 1);
    assert_eq!(
        serde_json::to_string(fetched.get(&key).ok_or("missing key from daemon")?)?,
        serde_json::to_string(&unit)?
    );

    let status1 = client.status()?;
    assert!(status1.running);
    assert!(status1.entries >= 1);
    assert!(status1.in_memory_items >= 1);

    // Graceful shutdown via client.
    client.shutdown()?;
    let server_res = handle
        .join()
        .map_err(|_| "daemon server thread panicked")?;
    server_res?;

    // After shutdown, try_connect returns None and SmartCache falls back to Embedded.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && DaemonClient::try_connect(&tmp.path, Some(&cache_str)).is_some()
    {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(DaemonClient::try_connect(&tmp.path, Some(&cache_str)).is_none());

    let smart_after = SmartCache::open(&tmp.path, &cfg)?;
    assert!(matches!(smart_after, SmartCache::Embedded(_)));
    let persisted = smart_after.get_many(&[key])?;
    assert_eq!(persisted.len(), 1);

    Ok(())
}

#[test]
fn daemon_exits_automatically_after_idle_timeout() -> TestResult {
    let tmp = TempDir::new("idle")?;
    let cache_dir = tmp.path.join("icache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?.to_owned();

    let cfg = DaemonConfig {
        enabled: true,
        idle_timeout_secs: 1,
        cache_dir: Some(cache_str.clone()),
    };

    let repo_for_thread = tmp.path.clone();
    let cfg_for_thread = cfg.clone();
    let handle = thread::spawn(move || serve_daemon(&repo_for_thread, &cfg_for_thread));

    let client = wait_for_daemon(&tmp.path, &cache_str, Duration::from_secs(3))
        .ok_or("idle-test daemon did not start")?;
    let status = client.status()?;
    assert!(status.running);
    drop(client);

    // Wait up to 4s for the 1s idle timeout to stop the daemon cleanly.
    let deadline = Instant::now() + Duration::from_secs(4);
    while !handle.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.is_finished(),
        "daemon should have exited after idle_timeout_secs = 1"
    );
    let server_res = handle
        .join()
        .map_err(|_| "idle daemon server thread panicked")?;
    server_res?;

    Ok(())
}
