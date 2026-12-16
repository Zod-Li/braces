use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, ScanReport};
use braces_ratchet::{
    RatchetError, ViolationKind, evaluate_ratchet, init_baseline, tighten_baseline,
};
use braces_syntax::{
    ParsedSourceUnit, ScopedTypeEnv, collect_target_files, filter_files_by_language_roots,
    load_rule_suite, scan_parsed_unit, sort_report,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-e2e-inv-{prefix}-{}-{seq}",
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

    fn remove(&self, rel: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if full.exists() {
            std::fs::remove_file(full)?;
        }
        Ok(())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn scan_repo(repo_root: &Path, manifest: &BracesManifest) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let suite = load_rule_suite(repo_root, manifest)?;
    let raw_files = collect_target_files(repo_root, &manifest.project.ignores)?;
    let files = filter_files_by_language_roots(raw_files, &manifest.languages)?;
    let mut report = ScanReport {
        scanned_files_count: u64::try_from(files.len()).unwrap_or(u64::MAX),
        ..ScanReport::default()
    };
    for (abs, rel, lang) in files {
        let source = std::fs::read_to_string(&abs)?;
        let root = AstGrep::new(&source, lang);
        let type_env = ScopedTypeEnv::build(lang, &root);
        let unit = ParsedSourceUnit {
            rel_path: &rel,
            lang,
            source: &source,
            root: &root,
            type_env: &type_env,
        };
        let out = scan_parsed_unit(&unit, manifest, &suite);
        report.findings.extend(out.findings);
        if let Some(ent) = out.entropy {
            report.file_entropy.push(ent);
        }
        if let Some(assertions) = out.assertions {
            report.test_assertions.push(assertions);
        }
    }
    sort_report(&mut report);
    Ok(report)
}

const COMPLEX_VIOLATING_FN: &str = r"from datetime import datetime

def compute_risk(a, b, c, d, e, f):
    now = datetime.utcnow()
    score = 0
    if a > 0:
        score += 1
    if b > 0:
        score += 2
    if c > 0:
        score += 3
    if d > 0:
        score += 4
    if e > 0:
        score += 5
    if f > 0:
        score += 6
    if score > 10:
        score += 1
    if score > 15:
        score += 1
    if score > 18:
        score += 1
    if score > 20:
        score += 1
    if score > 22:
        score += 1
    return (score, now)
";

#[test]
fn e2e_relocation_invariant_monolith_to_split_zero_false_positives() -> TestResult {
    let tmp = TempDir::new("relocation")?;
    tmp.write("monolith.py", COMPLEX_VIOLATING_FN)?;
    tmp.write(
        "tests/test_risk.py",
        "def test_ok():\n    assert risk_score(1) == 1\n",
    )?;

    let manifest = BracesManifest::default().resolved();
    let initial_report = scan_repo(&tmp.path, &manifest)?;
    assert!(
        !initial_report.findings.is_empty(),
        "expected datetime.utcnow() finding in monolith.py"
    );

    let baseline = init_baseline(&initial_report, &manifest.ratchet.entropy);

    // Move `compute_risk` verbatim from `monolith.py` to `split_a.py`.
    tmp.remove("monolith.py")?;
    tmp.write("split_a.py", COMPLEX_VIOLATING_FN)?;

    let split_report = scan_repo(&tmp.path, &manifest)?;
    let verdict = evaluate_ratchet(&baseline, &split_report, &manifest.ratchet)?;

    assert!(
        verdict.passed,
        "relocating function from monolith.py to split_a.py must produce 0 violations, got: {:?}",
        verdict.violations
    );
    assert_eq!(verdict.violations.len(), 0);
    Ok(())
}

#[test]
fn e2e_same_file_swap_invariant_catches_debt_swap() -> TestResult {
    let tmp = TempDir::new("same-file-swap")?;
    tmp.write(
        "legacy.py",
        r"from datetime import datetime

def fn_old(as_of):
    return datetime.utcnow()

def fn_new(as_of):
    return as_of
",
    )?;

    let manifest = BracesManifest::default().resolved();
    let report0 = scan_repo(&tmp.path, &manifest)?;
    let baseline = init_baseline(&report0, &manifest.ratchet.entropy);
    assert_eq!(baseline.fingerprints.len(), 1);

    // Fix fn_old, introduce identical violation in fn_new inside same file `legacy.py`.
    tmp.write(
        "legacy.py",
        r"from datetime import datetime

def fn_old(as_of):
    return as_of

def fn_new(as_of):
    return datetime.utcnow()
",
    )?;

    let report1 = scan_repo(&tmp.path, &manifest)?;
    let verdict = evaluate_ratchet(&baseline, &report1, &manifest.ratchet)?;

    assert!(!verdict.passed, "same-file swap must fail ratchet");
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FingerprintRegression),
        "expected FingerprintRegression on same-file swap, got: {:?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn e2e_multiplicity_breach_and_monotonic_tighten_with_real_ast() -> TestResult {
    let tmp = TempDir::new("multiplicity-tighten")?;
    tmp.write(
        "service.py",
        r"from datetime import datetime

def process(as_of):
    t1 = datetime.utcnow()
    return t1
",
    )?;
    tmp.write(
        "tests/test_service.py",
        "def test_s():\n    assert process(1) == 1\n",
    )?;

    let manifest = BracesManifest::default().resolved();
    let report1 = scan_repo(&tmp.path, &manifest)?;
    let baseline1 = init_baseline(&report1, &manifest.ratchet.entropy);
    assert_eq!(baseline1.fingerprints.len(), 1);

    // Add a 2nd identical AST violation inside the same `process` function.
    tmp.write(
        "service.py",
        r"from datetime import datetime

def process(as_of):
    t1 = datetime.utcnow()
    t2 = datetime.utcnow()
    return (t1, t2)
",
    )?;

    let report2 = scan_repo(&tmp.path, &manifest)?;
    let breach_verdict = evaluate_ratchet(&baseline1, &report2, &manifest.ratchet)?;
    assert!(!breach_verdict.passed);
    assert!(
        breach_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FingerprintRegression)
    );

    // tighten_baseline must refuse while regressions exist.
    let err = tighten_baseline(&baseline1, &report2, &manifest.ratchet)
        .err()
        .ok_or("expected tighten_baseline to reject multiplicity breach")?;
    assert!(matches!(err, RatchetError::TightenBlockedByViolations(_)));

    // Fix all violations and add test assertions -> tighten_baseline clears tombstone and raises assertions.
    tmp.write(
        "service.py",
        "def process(as_of):\n    return as_of\n",
    )?;
    tmp.write(
        "tests/test_service.py",
        "def test_s():\n    assert process(1) == 1\n    assert process(2) == 2\n    assert process(3) == 3\n",
    )?;

    let clean_report = scan_repo(&tmp.path, &manifest)?;
    let (tightened, summary) = tighten_baseline(&baseline1, &clean_report, &manifest.ratchet)?;
    assert_eq!(summary.fingerprints_before, 1);
    assert_eq!(summary.fingerprints_after, 0);
    assert!(tightened.fingerprints.is_empty());
    assert!(tightened.total_test_assertions > baseline1.total_test_assertions);

    Ok(())
}

#[test]
fn e2e_reasoned_vs_unreasoned_escape_hatch_zero_tolerance_and_assertion_drop() -> TestResult {
    let tmp = TempDir::new("policy-e2e")?;
    tmp.write("core/safe.py", "def ok(x: int) -> int:\n    return x\n")?;
    tmp.write("adapters/client.py", "def clean() -> int:\n    return 1\n")?;
    tmp.write(
        "tests/test_core.py",
        "def test_core():\n    assert ok(1) == 1\n    assert ok(2) == 2\n    assert ok(3) == 3\n",
    )?;

    let mut manifest = BracesManifest::default();
    manifest.ratchet.escape_hatches.forbid_new_without_reason = Some(true);
    manifest.ratchet.escape_hatches.zero_tolerance_in = vec!["core/**".to_owned()];
    manifest.ratchet.escape_hatches.max_assertion_net_drop = Some(0);
    let manifest = manifest.resolved();

    let base_report = scan_repo(&tmp.path, &manifest)?;
    let baseline = init_baseline(&base_report, &manifest.ratchet.entropy);

    // 1. Add bare `# noqa` (unreasoned) -> must trigger UnreasonedEscapeHatch.
    tmp.write(
        "adapters/client.py",
        "def clean() -> int:\n    x = 1  # noqa\n    return x\n",
    )?;
    let unreasoned_report = scan_repo(&tmp.path, &manifest)?;
    let unreasoned_verdict = evaluate_ratchet(&baseline, &unreasoned_report, &manifest.ratchet)?;
    assert!(!unreasoned_verdict.passed);
    assert!(
        unreasoned_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::UnreasonedEscapeHatch),
        "expected UnreasonedEscapeHatch for `# noqa`, got: {:?}",
        unreasoned_verdict.violations
    );

    // 2. Replace with reasoned `// ast-grep-ignore: legacy-rule -- legacy interop` in TS -> must NOT trigger UnreasonedEscapeHatch.
    tmp.write("adapters/client.py", "def clean() -> int:\n    return 1\n")?;
    tmp.write(
        "adapters/bridge.ts",
        "export function bridge(): number {\n  // ast-grep-ignore: legacy-rule -- legacy interop\n  return 1;\n}\n",
    )?;
    let reasoned_report = scan_repo(&tmp.path, &manifest)?;
    let reasoned_verdict = evaluate_ratchet(&baseline, &reasoned_report, &manifest.ratchet)?;
    assert!(
        !reasoned_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::UnreasonedEscapeHatch),
        "reasoned `// ast-grep-ignore: legacy interop` must not trigger UnreasonedEscapeHatch: {:?}",
        reasoned_verdict.violations
    );

    // 3. Even if baselined, a finding inside `zero_tolerance_in` (`core/**`) MUST fail with ZeroToleranceFinding.
    tmp.remove("adapters/bridge.ts")?;
    tmp.write(
        "core/safe.py",
        "def ok(x: int) -> int:\n    y = x  # noqa: legacy\n    return y\n",
    )?;
    let zt_report = scan_repo(&tmp.path, &manifest)?;
    let zt_baseline = init_baseline(&zt_report, &manifest.ratchet.entropy);
    let zt_verdict = evaluate_ratchet(&zt_baseline, &zt_report, &manifest.ratchet)?;
    assert!(!zt_verdict.passed);
    assert!(
        zt_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ZeroToleranceFinding),
        "expected ZeroToleranceFinding even when baselined, got: {:?}",
        zt_verdict.violations
    );

    // 4. Deleting assertions in `tests/test_core.py` triggers TestAssertionDrop.
    tmp.write("core/safe.py", "def ok(x: int) -> int:\n    return x\n")?;
    tmp.write("tests/test_core.py", "def test_core():\n    assert ok(1) == 1\n")?;
    let drop_report = scan_repo(&tmp.path, &manifest)?;
    let drop_verdict = evaluate_ratchet(&baseline, &drop_report, &manifest.ratchet)?;
    assert!(!drop_verdict.passed);
    assert!(
        drop_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::TestAssertionDrop)
    );

    Ok(())
}
