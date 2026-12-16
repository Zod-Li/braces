use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::{RatchetConfig, ScanReport, TestAssertionFileCount};
use braces_ratchet::{RatchetBaseline, ViolationKind, evaluate_ratchet, init_baseline};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-hardened-ratchet-{prefix}-{}-{seq}",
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

#[test]
fn per_file_assertion_anti_gutting_blocks_drop_in_file_a_even_when_file_b_is_padded() -> TestResult
{
    let cfg = RatchetConfig::default();

    let base_report = ScanReport {
        test_assertions: vec![
            TestAssertionFileCount {
                file_path: "tests/test_alpha.py".to_owned(),
                assertion_count: 5,
            },
            TestAssertionFileCount {
                file_path: "tests/test_beta.py".to_owned(),
                assertion_count: 5,
            },
        ],
        ..ScanReport::default()
    };
    let baseline = init_baseline(&base_report, &cfg.entropy);
    assert_eq!(baseline.total_test_assertions, 10);
    assert_eq!(baseline.test_assertion_files.get("tests/test_alpha.py"), Some(&5));
    assert_eq!(baseline.test_assertion_files.get("tests/test_beta.py"), Some(&5));

    // Drop 3 assertions in file A while padding 10 assertions in file B (net total increases 10 -> 17!).
    let padded_report = ScanReport {
        test_assertions: vec![
            TestAssertionFileCount {
                file_path: "tests/test_alpha.py".to_owned(),
                assertion_count: 2,
            },
            TestAssertionFileCount {
                file_path: "tests/test_beta.py".to_owned(),
                assertion_count: 15,
            },
        ],
        ..ScanReport::default()
    };

    let verdict = evaluate_ratchet(&baseline, &padded_report, &cfg)?;
    assert!(
        !verdict.passed,
        "dropping assertions in file A while padding file B must fail per-file anti-gutting"
    );
    assert!(
        verdict.violations.iter().any(|v| {
            v.kind == ViolationKind::TestAssertionDrop
                && v.rule_id == "escape-test-assertion-drop"
                && v.file_path == "tests/test_alpha.py"
        }),
        "expected escape-test-assertion-drop on tests/test_alpha.py, got: {:#?}",
        verdict.violations
    );

    Ok(())
}

#[test]
fn baseline_atomic_save_writes_cleanly_and_leaves_zero_stray_temp_files() -> TestResult {
    let tmp = TempDir::new("atomic-save")?;
    let cfg = RatchetConfig::default();
    let report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/core_test.rs".to_owned(),
            assertion_count: 4,
        }],
        ..ScanReport::default()
    };
    let baseline = init_baseline(&report, &cfg.entropy);
    let target = tmp.path.join("config/braces_fingerprints.json");

    // Save twice to exercise atomic overwrite as well as initial creation.
    baseline.save(&target)?;
    baseline.save(&target)?;

    let loaded = RatchetBaseline::load(&target)?;
    assert_eq!(loaded, baseline);

    let config_dir = tmp.path.join("config");
    let entries: Vec<String> = std::fs::read_dir(&config_dir)?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(
        entries,
        vec!["braces_fingerprints.json".to_owned()],
        "atomic save must leave zero stray temp files in target dir, got: {entries:?}"
    );

    Ok(())
}
