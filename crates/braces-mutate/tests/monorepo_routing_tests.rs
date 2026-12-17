use std::fs;
use std::path::Path;

use braces_ir::{FileSemanticFacts, MutationConfig, SymbolDef, SymbolKind};
use braces_mutate::{DiffFileHunk, run_mutation_campaign, synthesize_diff_mutants};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn make_py_facts(
    file_path: &str,
    exported: &[&str],
    referenced: &[&str],
) -> FileSemanticFacts {
    let symbols = exported
        .iter()
        .map(|name| SymbolDef {
            name: (*name).to_owned(),
            qualname: format!("pricing::{name}"),
            file_path: file_path.to_owned(),
            package: "pricing".to_owned(),
            line: 1,
            kind: SymbolKind::Function,
            is_public: true,
            is_entrypoint: false,
            is_in_seam: false,
            owner_type: None,
            deprecated_note: None,
            reexport_target: None,
        })
        .collect();
    FileSemanticFacts {
        file_path: file_path.to_owned(),
        language: "python".to_owned(),
        package: "pricing".to_owned(),
        symbols,
        referenced_identifiers: referenced.iter().map(|s| (*s).to_owned()).collect(),
        ..FileSemanticFacts::default()
    }
}

fn setup_nested_python_fixture(
    root: &Path,
    calc_marker: &Path,
    unrelated_marker: &Path,
    ignored_seen_marker: &Path,
) -> Result<(), std::io::Error> {
    let test_calc_src = format!(
        "from pathlib import Path\nfrom calc import is_positive\n\ndef test_is_positive_boundary() -> None:\n    Path({calc_m:?}).write_text('ran')\n    ws_root = Path(__file__).resolve().parents[3]\n    if (ws_root / 'ignored_vendor').exists():\n        Path({ign_m:?}).write_text('copied')\n    assert is_positive(1) is True\n    assert is_positive(0) is False\n    assert is_positive(-1) is False\n",
        calc_m = calc_marker.to_string_lossy(),
        ign_m = ignored_seen_marker.to_string_lossy(),
    );
    let test_unrelated_src = format!(
        "from pathlib import Path\n\ndef test_unrelated() -> None:\n    Path({unrel_m:?}).write_text('ran')\n    assert 1 + 1 == 2\n",
        unrel_m = unrelated_marker.to_string_lossy(),
    );
    write_rel(
        root,
        "braces.toml",
        "schema_version = \"2.0\"\n\n[project]\nignores = [\"ignored_vendor/**\"]\n",
    )?;
    write_rel(root, "ignored_vendor/heavy.bin", "do-not-copy\n")?;
    write_rel(root, "services/pricing/pytest.ini", "[pytest]\npythonpath = .\n")?;
    write_rel(
        root,
        "services/pricing/calc.py",
        "def is_positive(x: int) -> bool:\n    return x > 0\n",
    )?;
    write_rel(root, "services/pricing/tests/test_calc.py", &test_calc_src)?;
    write_rel(
        root,
        "services/pricing/tests/test_unrelated.py",
        &test_unrelated_src,
    )
}

#[test]
fn mutation_campaign_routes_nested_python_forwards_impacted_tests_and_skips_manifest_ignores()
-> TestResult {
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    let calc_marker = obs.path().join("calc_ran.txt");
    let unrelated_marker = obs.path().join("unrelated_ran.txt");
    let ignored_seen_marker = obs.path().join("ignored_copied.txt");

    setup_nested_python_fixture(
        ws.path(),
        &calc_marker,
        &unrelated_marker,
        &ignored_seen_marker,
    )?;

    let facts = vec![
        make_py_facts("services/pricing/calc.py", &["is_positive"], &[]),
        make_py_facts(
            "services/pricing/tests/test_calc.py",
            &[],
            &["is_positive"],
        ),
        make_py_facts("services/pricing/tests/test_unrelated.py", &[], &[]),
    ];
    let hunks = vec![DiffFileHunk {
        file_path: "services/pricing/calc.py".to_owned(),
        added_lines: vec![2],
    }];
    let mutants = synthesize_diff_mutants(ws.path(), &hunks, 8)?;
    assert_ne!(mutants.len(), 0);

    let cfg = MutationConfig {
        timeout_secs: 20,
        min_kill_ratio: 1.0,
        max_mutants: 8,
        test_command: None,
    };
    let report = run_mutation_campaign(ws.path(), &cfg, &mutants, &facts)?;

    assert_eq!(report.mutants_generated, mutants.len());
    assert_eq!(report.survived, 0);
    assert!(report.passed);
    assert_eq!(
        report.impacted_tests,
        vec!["services/pricing/tests/test_calc.py".to_owned()]
    );
    assert!(calc_marker.is_file(), "impacted test_calc.py must execute");
    assert!(
        !unrelated_marker.is_file(),
        "unrelated test must not execute when impacted_tests are forwarded"
    );
    assert!(
        !ignored_seen_marker.is_file(),
        "ignored_vendor subtree must not be copied into temp mutation workspace"
    );
    Ok(())
}

#[test]
fn mutation_campaign_routes_nested_go_subproject_without_root_manifest() -> TestResult {
    let ws = TempDir::new()?;
    let root = ws.path();

    write_rel(
        root,
        "services/matcher/go.mod",
        "module example.com/matcher\n\ngo 1.21\n",
    )?;
    write_rel(
        root,
        "services/matcher/calc.go",
        "package matcher\n\nfunc IsPositive(x int) bool {\n\treturn x > 0\n}\n",
    )?;
    write_rel(
        root,
        "services/matcher/calc_test.go",
        "package matcher\n\nimport \"testing\"\n\nfunc TestIsPositive(t *testing.T) {\n\tif !IsPositive(1) || IsPositive(0) || IsPositive(-1) {\n\t\tt.Fatal(\"boundary failed\")\n\t}\n}\n",
    )?;

    let hunks = vec![DiffFileHunk {
        file_path: "services/matcher/calc.go".to_owned(),
        added_lines: vec![4],
    }];
    let mutants = synthesize_diff_mutants(root, &hunks, 8)?;
    assert_ne!(mutants.len(), 0);

    let cfg = MutationConfig {
        timeout_secs: 30,
        min_kill_ratio: 1.0,
        max_mutants: 8,
        test_command: None,
    };
    let report = run_mutation_campaign(root, &cfg, &mutants, &[])?;

    assert_eq!(report.mutants_generated, mutants.len());
    assert_eq!(report.survived, 0);
    assert!(report.passed);
    Ok(())
}

#[test]
fn mutation_campaign_go_subpackage_without_local_tests_falls_back_to_module_tests() -> TestResult {
    let ws = TempDir::new()?;
    let root = ws.path();

    write_rel(
        root,
        "services/engine/go.mod",
        "module example.com/engine\n\ngo 1.21\n",
    )?;
    // Mutated leaf package intentionally contains NO `*_test.go` files.
    write_rel(
        root,
        "services/engine/pkg/calc/calc.go",
        "package calc\n\nfunc IsPositive(x int) bool {\n\treturn x > 0\n}\n",
    )?;
    // Integration test lives in a sibling/parent package within the same Go module.
    write_rel(
        root,
        "services/engine/pkg/calc_integration_test.go",
        "package pkg_test\n\nimport (\n\t\"testing\"\n\t\"example.com/engine/pkg/calc\"\n)\n\nfunc TestCalcBoundary(t *testing.T) {\n\tif !calc.IsPositive(1) || calc.IsPositive(0) || calc.IsPositive(-1) {\n\t\tt.Fatal(\"boundary failed\")\n\t}\n}\n",
    )?;

    let hunks = vec![DiffFileHunk {
        file_path: "services/engine/pkg/calc/calc.go".to_owned(),
        added_lines: vec![4],
    }];
    let mutants = synthesize_diff_mutants(root, &hunks, 8)?;
    assert_ne!(mutants.len(), 0);

    let cfg = MutationConfig {
        timeout_secs: 30,
        min_kill_ratio: 1.0,
        max_mutants: 8,
        test_command: None,
    };
    // Exercises the preserved 4-argument `run_mutation_campaign` backwards-compatible API.
    let report = run_mutation_campaign(root, &cfg, &mutants, &[])?;

    assert_eq!(report.mutants_generated, mutants.len());
    assert_eq!(report.survived, 0);
    assert!(report.passed);
    Ok(())
}
