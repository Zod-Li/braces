use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::thread;

use braces_db::daemon_rpc::DAEMON_PROTOCOL_VERSION;
use braces_db::{ContentCache, DaemonClient, resolve_socket_path};
use braces_ir::{CachedFileUnit, FileSemanticFacts, FileSigSummary};
use redb::{Database, TableDefinition};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SIG_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("sig_slots_v3");
const UNIT_SLOTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("unit_slots_v3");

// ============================================================================
// S1 — Daemon protocol version negotiation & legacy Pong (missing protocol_version)
// ============================================================================

#[test]
fn round20_s1_daemon_protocol_version_is_2_and_rejects_legacy_pong() -> TestResult {
    assert_eq!(DAEMON_PROTOCOL_VERSION, 2);

    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir)?;
    let sock_path = resolve_socket_path(tmp.path(), cache_dir.to_str());

    let listener = UnixListener::bind(&sock_path)?;
    let observed_ops = Arc::new(Mutex::new(Vec::<String>::new()));
    let observed_clone = Arc::clone(&observed_ops);

    let server = thread::spawn(move || {
        // First connection: Ping -> reply with legacy Pong missing `protocol_version` (deserializes as 0)
        // Second connection: Shutdown triggered by DaemonClient rejecting stale daemon
        for expected_idx in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap_or_else(|_| unreachable!()));
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                if let Ok(mut guard) = observed_clone.lock() {
                    guard.push(line.trim().to_string());
                }
                let resp = if expected_idx == 0 {
                    "{\"kind\":\"pong\"}\n"
                } else {
                    "{\"kind\":\"stopped\"}\n"
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let client = DaemonClient::try_connect(tmp.path(), cache_dir.to_str());
    let _ = server.join();

    assert!(
        client.is_none(),
        "DaemonClient must reject a legacy Pong missing protocol_version (deserialized as 0 != 2)"
    );
    let ops = observed_ops
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    assert_eq!(
        ops.len(),
        2,
        "client should send ping followed by shutdown to stale daemon, got: {ops:?}"
    );
    assert!(ops[0].contains("\"ping\""), "first op must be ping: {:?}", ops[0]);
    assert!(
        ops[1].contains("\"shutdown\""),
        "second op must be shutdown: {:?}",
        ops[1]
    );
    Ok(())
}

#[test]
fn round20_s1_daemon_client_accepts_matching_protocol_version() -> TestResult {
    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir)?;
    let sock_path = resolve_socket_path(tmp.path(), cache_dir.to_str());

    let listener = UnixListener::bind(&sock_path)?;
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap_or_else(|_| unreachable!()));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let resp = format!(
                "{{\"kind\":\"pong\",\"protocol_version\":{DAEMON_PROTOCOL_VERSION}}}\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let client = DaemonClient::try_connect(tmp.path(), cache_dir.to_str());
    let _ = server.join();

    assert!(
        client.is_some(),
        "DaemonClient must connect when Pong advertises DAEMON_PROTOCOL_VERSION == 2"
    );
    Ok(())
}

// ============================================================================
// S1 — ContentCache self-heals on corrupt JSON slots (framed & unframed)
// ============================================================================

#[test]
fn round20_s1_content_cache_self_heals_corrupt_slot_json() -> TestResult {
    let tmp = TempDir::new()?;
    let cache_dir = tmp.path().join("cache");
    let db_path = {
        let cache = ContentCache::open(tmp.path(), cache_dir.to_str())?;
        cache.put_sig_slots(&[(
            "src/good.rs".to_string(),
            "key-good".to_string(),
            FileSigSummary {
                file_path: "src/good.rs".to_string(),
                package: "app".to_string(),
                declared_types: Vec::new(),
                exported_fn_returns: BTreeMap::new(),
                exported_type_fields: BTreeMap::new(),
                newtypes: BTreeMap::new(),
                direct_imported_pkgs: Vec::new(),
            },
        )])?;
        cache.db_path().to_path_buf()
    };

    // Inject corrupt framed JSON and corrupt legacy unframed JSON directly into redb tables.
    {
        let db = Database::open(&db_path)?;
        let txn = db.begin_write()?;
        {
            let mut sig_tbl = txn.open_table(SIG_SLOTS_TABLE)?;
            // Framed slot with matching key but broken JSON body
            sig_tbl.insert(
                "src/corrupt_framed.rs",
                b"\x1ekey-framed\x1e{\"broken\":".as_slice(),
            )?;
            // Legacy unframed slot with broken JSON
            sig_tbl.insert("src/corrupt_legacy.rs", b"{not valid json".as_slice())?;

            let mut unit_tbl = txn.open_table(UNIT_SLOTS_TABLE)?;
            unit_tbl.insert(
                "src/corrupt_unit.rs",
                b"\x1ekey-unit\x1e{truncated".as_slice(),
            )?;
        }
        txn.commit()?;
    }

    let cache = ContentCache::open(tmp.path(), cache_dir.to_str())?;
    let sig_hits = cache.get_sig_slots(&[
        ("src/corrupt_framed.rs".to_string(), "key-framed".to_string()),
        ("src/corrupt_legacy.rs".to_string(), "key-legacy".to_string()),
        ("src/good.rs".to_string(), "key-good".to_string()),
    ])?;
    assert!(
        !sig_hits.contains_key("src/corrupt_framed.rs"),
        "corrupt framed sig slot must self-heal as cache miss"
    );
    assert!(
        !sig_hits.contains_key("src/corrupt_legacy.rs"),
        "corrupt legacy sig slot must self-heal as cache miss"
    );
    assert!(
        sig_hits.contains_key("src/good.rs"),
        "valid sibling sig slot must remain readable alongside corrupt slots"
    );

    let unit_hits = cache.get_unit_slots(&[(
        "src/corrupt_unit.rs".to_string(),
        "key-unit".to_string(),
    )])?;
    assert!(
        unit_hits.is_empty(),
        "corrupt unit slot must self-heal as empty Ok result rather than hard error"
    );

    // Overwriting the corrupt slot with a valid entry must recover cleanly.
    let recovered = CachedFileUnit {
        findings: Vec::new(),
        entropy: None,
        assertions: None,
        semantic: FileSemanticFacts {
            file_path: "src/corrupt_unit.rs".to_string(),
            language: "rust".to_string(),
            package: "app".to_string(),
            ..FileSemanticFacts::default()
        },
    };
    cache.put_unit_slots(&[(
        "src/corrupt_unit.rs".to_string(),
        "key-unit".to_string(),
        recovered.clone(),
    )])?;
    let re_read = cache.get_unit_slots(&[(
        "src/corrupt_unit.rs".to_string(),
        "key-unit".to_string(),
    )])?;
    assert_eq!(re_read.get("src/corrupt_unit.rs"), Some(&recovered));
    Ok(())
}
