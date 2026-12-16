use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use braces_db::{ContentCache, DaemonClient, SmartCache, serve_daemon};
use braces_ir::{
    CachedFileUnit, DaemonConfig, DiagnosticFinding, FileEntropyReport, FileSemanticFacts,
    FileSigSummary, FindingCategory, Severity, SourceSpan, StableFingerprint,
    TestAssertionFileCount,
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
            description: Some("Use explicit as_of timestamp instead of ambient wallclock".to_owned()),
        }],
        entropy: Some(FileEntropyReport {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            code_loc: 10,
            functions: Vec::new(),
            public_functions: 0,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }),
        assertions: Some(TestAssertionFileCount {
            file_path: rel_path.to_owned(),
            assertion_count: 2,
        }),
        semantic: FileSemanticFacts {
            file_path: rel_path.to_owned(),
            language: "python".to_owned(),
            package: "app".to_owned(),
            ..FileSemanticFacts::default()
        },
    }
}

fn test_slot_key(cfg: &str, rel_path: &str, content: &str) -> String {
    blake3::hash(format!("{cfg}\0{rel_path}\0{content}").as_bytes())
        .to_hex()
        .to_string()
}

#[test]
fn content_cache_put_get_stats_and_persistence() -> TestResult {
    let tmp = TempDir::new("cc")?;
    let cache_dir = tmp.path.join("cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    let key_a = test_slot_key("cfg1", "src/a.py", "def a(): pass");
    let key_b = test_slot_key("cfg1", "src/b.py", "def b(): pass");
    let unit_a = sample_cached_unit("src/a.py");
    let unit_b = sample_cached_unit("src/b.py");

    {
        let cache = ContentCache::open(&tmp.path, Some(cache_str))?;
        let empty = cache.get_unit_slots(&[("src/a.py".to_owned(), key_a.clone())])?;
        assert_eq!(empty.len(), 0);

        cache.put_unit_slots(&[
            ("src/a.py".to_owned(), key_a.clone(), unit_a.clone()),
            ("src/b.py".to_owned(), key_b.clone(), unit_b.clone()),
        ])?;
        let stats = cache.stats()?;
        assert_eq!(stats.entries, 2);
        assert!(cache.db_path().exists());

        let got = cache.get_unit_slots(&[
            ("src/a.py".to_owned(), key_a.clone()),
            ("src/b.py".to_owned(), key_b.clone()),
            ("src/missing.py".to_owned(), "missing_key".to_owned()),
        ])?;
        assert_eq!(got.len(), 2);
        assert_eq!(
            serde_json::to_string(got.get("src/a.py").ok_or("missing src/a.py")?)?,
            serde_json::to_string(&unit_a)?
        );
    }

    // Reopen from disk and confirm persistence.
    let reopened = ContentCache::open(&tmp.path, Some(cache_str))?;
    let stats_reopened = reopened.stats()?;
    assert_eq!(stats_reopened.entries, 2);
    let got_after = reopened.get_unit_slots(&[("src/b.py".to_owned(), key_b)])?;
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

    let key = test_slot_key("cfg1", "src/live.py", "def live(): pass");
    let unit = sample_cached_unit("src/live.py");
    smart_live.put_unit_slots(&[("src/live.py".to_owned(), key.clone(), unit.clone())])?;

    let fetched = smart_live.get_unit_slots(&[("src/live.py".to_owned(), key.clone())])?;
    assert_eq!(fetched.len(), 1);
    assert_eq!(
        serde_json::to_string(fetched.get("src/live.py").ok_or("missing src/live.py from daemon")?)?,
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
    let persisted = smart_after.get_unit_slots(&[("src/live.py".to_owned(), key)])?;
    assert_eq!(persisted.len(), 1);

    Ok(())
}

#[test]
fn daemon_rpc_sig_slots_prune_and_toolchain_pass_roundtrip() -> TestResult {
    let tmp = TempDir::new("dm-v3")?;
    let cache_dir = tmp.path.join("dcache-v3");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?.to_owned();
    let cfg = DaemonConfig {
        enabled: true,
        idle_timeout_secs: 10,
        cache_dir: Some(cache_str.clone()),
    };

    let repo_for_thread = tmp.path.clone();
    let cfg_for_thread = cfg.clone();
    let handle = thread::spawn(move || serve_daemon(&repo_for_thread, &cfg_for_thread));
    let client = wait_for_daemon(&tmp.path, &cache_str, Duration::from_secs(3))
        .ok_or("v3 daemon did not start")?;

    let smart = SmartCache::open(&tmp.path, &cfg)?;
    assert!(matches!(smart, SmartCache::Daemon(_)));

    let sig_key_a = test_slot_key("cfg1", "src/a.rs", "pub fn a() {}");
    let sig_key_b = test_slot_key("cfg1", "src/b.rs", "pub fn b() {}");
    let sig_a = FileSigSummary {
        file_path: "src/a.rs".to_owned(),
        package: "core".to_owned(),
        ..FileSigSummary::default()
    };
    let sig_b = FileSigSummary {
        file_path: "src/b.rs".to_owned(),
        package: "core".to_owned(),
        ..FileSigSummary::default()
    };
    smart.put_sig_slots(&[
        ("src/a.rs".to_owned(), sig_key_a.clone(), sig_a.clone()),
        ("src/b.rs".to_owned(), sig_key_b.clone(), sig_b),
    ])?;

    let got_sigs = smart.get_sig_slots(&[
        ("src/a.rs".to_owned(), sig_key_a.clone()),
        ("src/b.rs".to_owned(), sig_key_b.clone()),
    ])?;
    assert_eq!(got_sigs.len(), 2);
    assert_eq!(got_sigs.get("src/a.rs"), Some(&sig_a));

    // Prune `src/b.rs` and verify both daemon memory and redb drop it.
    let active = BTreeSet::from(["src/a.rs".to_owned()]);
    smart.prune_stale_paths(&active)?;
    let after_prune = smart.get_sig_slots(&[
        ("src/a.rs".to_owned(), sig_key_a),
        ("src/b.rs".to_owned(), sig_key_b),
    ])?;
    assert_eq!(after_prune.len(), 1);
    assert!(after_prune.contains_key("src/a.rs"));

    // Toolchain pass cache over daemon RPC.
    assert!(!smart.check_toolchain_pass("tc:0:cargo", "merkle-v1")?);
    smart.record_toolchain_pass("tc:0:cargo", "merkle-v1")?;
    assert!(smart.check_toolchain_pass("tc:0:cargo", "merkle-v1")?);
    assert!(!smart.check_toolchain_pass("tc:0:cargo", "merkle-v2")?);

    client.shutdown()?;
    handle
        .join()
        .map_err(|_| "v3 daemon server thread panicked")??;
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
