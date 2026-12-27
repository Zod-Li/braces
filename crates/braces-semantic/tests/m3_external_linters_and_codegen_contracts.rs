use std::fs;

use braces_ir::{
    CodegenContractSpec, ExternalToolsConfig,
    TypeProvenance,
};
use braces_semantic::{
    ToolStatus, parse_clippy_json_findings,
    parse_eslint_json_findings, parse_go_vet_json_findings, parse_knip_json_findings,
    parse_mypy_output_findings, parse_pyright_json_findings, parse_sarif_findings,
    run_external_tools, verify_codegen_contracts,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 64,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(det_cfg(32, 0x0000_2026_3003))]

    #[test]
    fn prop_external_linter_sarif_json_ingest_and_unavailable_honesty(
        rule_stem in "[a-z][a-z0-9_-]{2,10}",
        line_no in 1u32..500u32,
        garbage in "\\PC{0,64}",
    ) {
        // 1. SARIF 2.1.0 ingestion (ruff / golangci-lint / Java Error Prone).
        let sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "ruff" } },
                "results": [{
                    "ruleId": rule_stem,
                    "level": "error",
                    "message": { "text": "typed lint finding" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "app/main.py" },
                            "region": { "startLine": line_no, "startColumn": 3 }
                        }
                    }]
                }]
            }]
        })
        .to_string();
        let sarif_findings = parse_sarif_findings("ruff", &sarif);
        prop_assert_eq!(sarif_findings.len(), 1);
        prop_assert_eq!(sarif_findings[0].span.start_line, line_no);

        // 2. Clippy JSON lines ingestion.
        let clippy_jsonl = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "code": { "code": format!("clippy::{rule_stem}") },
                "level": "warning",
                "message": "clippy lint",
                "spans": [{
                    "file_name": "src/lib.rs",
                    "line_start": line_no,
                    "column_start": 1,
                    "line_end": line_no,
                    "column_end": 5,
                    "is_primary_span": true
                }]
            }
        })
        .to_string();
        let clippy_findings = parse_clippy_json_findings(&clippy_jsonl);
        prop_assert_eq!(clippy_findings.len(), 1);
        prop_assert_eq!(clippy_findings[0].span.start_line, line_no);

        // 3. Mypy text output ingestion.
        let mypy_line = format!("pkg/mod.py:{line_no}: error: Incompatible types [{rule_stem}]\n");
        let mypy_findings = parse_mypy_output_findings(&mypy_line);
        prop_assert_eq!(mypy_findings.len(), 1);
        prop_assert_eq!(mypy_findings[0].span.start_line, line_no);

        // 4. Pyright JSON ingestion (0-indexed line in pyright -> 1-indexed span).
        let pyright_json = serde_json::json!({
            "generalDiagnostics": [{
                "file": "pkg/mod.py",
                "severity": "error",
                "message": "type mismatch",
                "rule": rule_stem,
                "range": {
                    "start": { "line": line_no.saturating_sub(1), "character": 0 },
                    "end": { "line": line_no.saturating_sub(1), "character": 4 }
                }
            }]
        })
        .to_string();
        let pyright_findings = parse_pyright_json_findings(&pyright_json);
        prop_assert_eq!(pyright_findings.len(), 1);

        // 5. go vet JSON ingestion.
        let govet_json = serde_json::json!({
            "example.com/pkg": {
                rule_stem.clone(): [{
                    "posn": format!("pkg/a.go:{line_no}:2"),
                    "message": "printf format mismatch"
                }]
            }
        })
        .to_string();
        let govet_findings = parse_go_vet_json_findings(&govet_json);
        prop_assert_eq!(govet_findings.len(), 1);
        prop_assert_eq!(govet_findings[0].span.start_line, line_no);

        // 6. ESLint JSON ingestion.
        let eslint_json = serde_json::json!([{
            "filePath": "web/app.ts",
            "messages": [{
                "ruleId": rule_stem,
                "severity": 2,
                "message": "unsafe any",
                "line": line_no,
                "column": 2
            }]
        }])
        .to_string();
        let eslint_findings = parse_eslint_json_findings(&eslint_json);
        prop_assert_eq!(eslint_findings.len(), 1);
        prop_assert_eq!(eslint_findings[0].span.start_line, line_no);

        // 7. Knip JSON ingestion.
        let knip_json = serde_json::json!({
            "files": ["web/unused.ts"],
            "issues": [{
                "file": "web/app.ts",
                "exports": [{ "name": rule_stem, "line": line_no, "col": 1 }]
            }]
        })
        .to_string();
        let knip_findings = parse_knip_json_findings(&knip_json);
        prop_assert!(!knip_findings.is_empty());

        // 8. Arbitrary malformed input MUST NEVER panic across all 7 parsers.
        let _ = parse_sarif_findings("fuzz", &garbage);
        let _ = parse_clippy_json_findings(&garbage);
        let _ = parse_mypy_output_findings(&garbage);
        let _ = parse_pyright_json_findings(&garbage);
        let _ = parse_go_vet_json_findings(&garbage);
        let _ = parse_eslint_json_findings(&garbage);
        let _ = parse_knip_json_findings(&garbage);
    }
}

#[test]
fn external_tools_report_unavailable_honestly_without_pretending_pass() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg = ExternalToolsConfig {
        enabled: true,
        linters: vec!["nonexistent_linter_xyz_999".to_owned()],
        dead_code_tools: vec!["nonexistent_deadcode_xyz_999".to_owned()],
        sarif_paths: Vec::new(),
        timeout_secs: 5,
    };
    let report = run_external_tools(tmp.path(), &cfg);
    assert_eq!(report.reports.len(), 2);
    for r in &report.reports {
        assert_eq!(r.provenance, TypeProvenance::Unavailable);
        assert!(
            matches!(r.status, ToolStatus::Unavailable { .. }),
            "missing external tool must honestly report ToolStatus::Unavailable, got {:?}",
            r.status
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_3004))]

    #[test]
    fn prop_codegen_drift_detects_byte_diff_with_zero_worktree_mutation(
        schema_val in "[a-z0-9]{4,12}",
        introduce_drift in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        fs::create_dir_all(repo.join("proto")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("gen")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let schema_content = format!("version={schema_val}\n");
        fs::write(repo.join("proto/api.schema"), &schema_content)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let expected_gen = format!("// generated from {schema_content}");
        let committed_gen = if introduce_drift {
            format!("// STALE_DRIFT_{schema_val}\n")
        } else {
            expected_gen
        };
        fs::write(repo.join("gen/api.rs"), &committed_gen)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let spec = CodegenContractSpec {
            name: "api-codegen".to_owned(),
            schema_path: "proto/api.schema".to_owned(),
            command: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "mkdir -p gen && printf '// generated from ' > gen/api.rs && cat proto/api.schema >> gen/api.rs".to_owned(),
            ],
            output_paths: vec!["gen/api.rs".to_owned()],
            evolution_tool: None,
            evolution_args: Vec::new(),
        };

        let report = verify_codegen_contracts(repo, std::slice::from_ref(&spec), 10);
        prop_assert_eq!(report.checked_specs, 1);
        let has_drift = report
            .findings
            .iter()
            .any(|f| f.rule_id == "contract-codegen-drift");
        prop_assert_eq!(
            has_drift,
            introduce_drift,
            "codegen drift mismatch (introduce_drift={}): findings={:?}",
            introduce_drift,
            report.findings
        );

        // Worktree file MUST remain byte-for-byte untouched (regeneration happens in $TMPDIR only!).
        let after_gen = fs::read_to_string(repo.join("gen/api.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            after_gen,
            committed_gen,
            "verify_codegen_contracts must NEVER mutate main worktree generated file"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_3006))]

    /// M3-fix1 (#137/#138): External linter ingestion MUST:
    /// - accept OASIS SARIF 2.1.0 with non-string `PropertyBag` and strip `file://` + `repo_root` prefix;
    /// - fail closed (`ToolStatus::Failed`) on corrupt SARIF and symlinked SARIF;
    /// - report `ToolStatus::Unavailable` on missing SARIF or missing cargo subcommand (`dylint`);
    /// - report `ToolStatus::Failed` (never `Passed`) when `cargo clippy` crashes on broken `Cargo.toml`.
    #[test]
    fn prop_external_linters_fail_closed_on_corrupt_symlink_crash_and_strip_repo_root(
        mod_stem in "[a-z][a-z0-9_]{2,8}",
        line_no in 1u32..200u32,
        corrupt_tail in "[a-z0-9 ]{1,12}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        fs::create_dir_all(repo.join("reports")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let rel_target = format!("src/{mod_stem}.rs");
        fs::write(repo.join(&rel_target), "pub fn ok() {}\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let canon_repo = fs::canonicalize(repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let abs_uri = format!("file://{}/{}", canon_repo.display(), rel_target);

        // 1. Valid SARIF with non-string PropertyBag + file://<repo_root>/... URI.
        let valid_sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "ruff" } },
                "results": [{
                    "ruleId": "F401",
                    "level": "error",
                    "message": { "text": "unused import" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": abs_uri },
                            "region": { "startLine": line_no, "startColumn": 1 }
                        }
                    }],
                    "properties": {
                        "tags": ["correctness", "style"],
                        "score": 9.5,
                        "fixable": true
                    }
                }]
            }]
        })
        .to_string();
        fs::write(repo.join("reports/valid.sarif"), valid_sarif)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 2. Corrupt SARIF -> MUST return ToolStatus::Failed (never Passed).
        fs::write(repo.join("reports/corrupt.sarif"), format!("{{NOT_JSON {corrupt_tail}"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 3. Symlinked SARIF pointing outside repo -> MUST return ToolStatus::Failed.
        let outside_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let outside_file = outside_tmp.path().join("outside.sarif");
        fs::write(&outside_file, "{\"version\":\"2.1.0\",\"runs\":[]}")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_file, repo.join("reports/sym.sarif"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 4. Broken Cargo.toml -> `clippy` non-zero crash MUST be Failed (or Unavailable if clippy absent), NEVER Passed.
        fs::write(repo.join("Cargo.toml"), "[package\nBROKEN_TOML")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mut sarif_paths = vec![
            "reports/valid.sarif".to_owned(),
            "reports/corrupt.sarif".to_owned(),
            "reports/missing.sarif".to_owned(),
        ];
        #[cfg(unix)]
        sarif_paths.push("reports/sym.sarif".to_owned());

        let cfg = ExternalToolsConfig {
            enabled: true,
            linters: vec!["clippy".to_owned(), "dylint".to_owned()],
            dead_code_tools: Vec::new(),
            sarif_paths,
            timeout_secs: 15,
        };
        let ext = run_external_tools(repo, &cfg);

        // Valid SARIF finding has repo_root & file:// stripped to repo-relative path.
        let valid_report = ext
            .reports
            .iter()
            .find(|r| r.tool.contains("valid.sarif"))
            .ok_or_else(|| TestCaseError::fail("missing valid.sarif report"))?;
        prop_assert_eq!(valid_report.findings.len(), 1);
        prop_assert_eq!(
            valid_report.findings[0].file_path.as_str(),
            rel_target.as_str(),
            "SARIF URI must strip file:// and repo_root prefix"
        );

        // Corrupt SARIF MUST be Failed.
        let corrupt_report = ext
            .reports
            .iter()
            .find(|r| r.tool.contains("corrupt.sarif"))
            .ok_or_else(|| TestCaseError::fail("missing corrupt.sarif report"))?;
        prop_assert!(
            matches!(corrupt_report.status, ToolStatus::Failed { .. }),
            "corrupt SARIF must fail closed with ToolStatus::Failed, got {:?}",
            corrupt_report.status
        );

        // Missing configured SARIF MUST fail closed with ToolStatus::Failed (S1 contract).
        let missing_report = ext
            .reports
            .iter()
            .find(|r| r.tool.contains("missing.sarif"))
            .ok_or_else(|| TestCaseError::fail("missing missing.sarif report"))?;
        prop_assert!(
            matches!(missing_report.status, ToolStatus::Failed { .. }),
            "missing configured SARIF must report ToolStatus::Failed, got {:?}",
            missing_report.status
        );

        // Symlinked SARIF MUST be Failed.
        #[cfg(unix)]
        {
            let sym_report = ext
                .reports
                .iter()
                .find(|r| r.tool.contains("sym.sarif"))
                .ok_or_else(|| TestCaseError::fail("missing sym.sarif report"))?;
            prop_assert!(
                matches!(sym_report.status, ToolStatus::Failed { .. }),
                "symlinked SARIF must fail closed with ToolStatus::Failed, got {:?}",
                sym_report.status
            );
        }

        // Broken Cargo.toml + clippy MUST NEVER pretend Passed!
        let clippy_report = ext
            .reports
            .iter()
            .find(|r| r.tool == "clippy")
            .ok_or_else(|| TestCaseError::fail("missing clippy report"))?;
        prop_assert!(
            !matches!(clippy_report.status, ToolStatus::Passed),
            "broken Cargo.toml clippy run must NEVER report Passed, got {:?}",
            clippy_report.status
        );

        // `dylint` MUST NEVER pretend Passed on a broken Cargo.toml or when cargo-dylint is absent!
        let dylint_report = ext
            .reports
            .iter()
            .find(|r| r.tool == "dylint")
            .ok_or_else(|| TestCaseError::fail("missing dylint report"))?;
        prop_assert!(
            !matches!(dylint_report.status, ToolStatus::Passed),
            "dylint on broken/missing env must NEVER report Passed, got {:?}",
            dylint_report.status
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(8, 0x0000_2026_3007))]

    /// M3-fix1 (#137/#138): `verify_codegen_contracts` MUST:
    /// - reject `None == None` when both staged and repo outputs are absent;
    /// - reject flat-filename collisions (`a/<name>.rs` vs `b/<name>.rs` when only one is generated);
    /// - reject symlinked `schema_path` or `output_paths` without following outside the repo.
    #[test]
    fn prop_codegen_drift_rejects_none_eq_none_symlinks_and_flat_filename_collision(
        file_stem in "[a-z][a-z0-9_]{2,8}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        fs::create_dir_all(repo.join("proto")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join("proto/api.schema"), "v=1\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. None == None: generator `true` produces nothing and workspace output does not exist -> MUST drift!
        let missing_spec = CodegenContractSpec {
            name: "none-eq-none".to_owned(),
            schema_path: "proto/api.schema".to_owned(),
            command: vec!["true".to_owned()],
            output_paths: vec![format!("gen/{file_stem}.rs")],
            evolution_tool: None,
            evolution_args: Vec::new(),
        };
        let missing_rep = verify_codegen_contracts(repo, &[missing_spec], 10);
        prop_assert!(
            missing_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "contract-codegen-drift"),
            "missing staged + repo output (None == None) must emit contract-codegen-drift: {:?}",
            missing_rep.findings
        );

        // 2. Flat filename collision: output_paths = [a/<stem>.rs, b/<stem>.rs], repo has both,
        //    generator writes ONLY `<stem>.rs` at staging root (or only `a/<stem>.rs`) -> MUST drift!
        let path_a = format!("a/{file_stem}.rs");
        let path_b = format!("b/{file_stem}.rs");
        fs::create_dir_all(repo.join("a")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("b")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join(&path_a), "// same\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join(&path_b), "// same\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let flat_spec = CodegenContractSpec {
            name: "flat-collision".to_owned(),
            schema_path: "proto/api.schema".to_owned(),
            command: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("mkdir -p a && printf '// same\\n' > a/{file_stem}.rs"),
            ],
            output_paths: vec![path_a, path_b],
            evolution_tool: None,
            evolution_args: Vec::new(),
        };
        let flat_rep = verify_codegen_contracts(repo, &[flat_spec], 10);
        prop_assert!(
            flat_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "contract-codegen-drift"),
            "missing exact relative path b/{}.rs must emit contract-codegen-drift (no flat filename fallback): {:?}",
            file_stem,
            flat_rep.findings
        );

        // 3. Symlinked schema_path and symlinked output_path MUST fail closed.
        #[cfg(unix)]
        {
            let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let secret = outside.path().join("secret.txt");
            fs::write(&secret, "TOP_SECRET\n").map_err(|e| TestCaseError::fail(e.to_string()))?;

            std::os::unix::fs::symlink(&secret, repo.join("proto/sym.schema"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let sym_schema_spec = CodegenContractSpec {
                name: "sym-schema".to_owned(),
                schema_path: "proto/sym.schema".to_owned(),
                command: vec!["true".to_owned()],
                output_paths: vec![format!("a/{file_stem}.rs")],
                evolution_tool: None,
                evolution_args: Vec::new(),
            };
            let sym_schema_rep = verify_codegen_contracts(repo, &[sym_schema_spec], 10);
            prop_assert!(
                sym_schema_rep
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "contract-codegen-drift"),
                "symlinked schema_path must fail closed with contract-codegen-drift: {:?}",
                sym_schema_rep.findings
            );

            fs::create_dir_all(repo.join("sym_out"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let sym_out_rel = format!("sym_out/{file_stem}.rs");
            std::os::unix::fs::symlink(&secret, repo.join(&sym_out_rel))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let sym_out_spec = CodegenContractSpec {
                name: "sym-output".to_owned(),
                schema_path: "proto/api.schema".to_owned(),
                command: vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    format!("mkdir -p sym_out && printf 'TOP_SECRET\\n' > {sym_out_rel}"),
                ],
                output_paths: vec![sym_out_rel],
                evolution_tool: None,
                evolution_args: Vec::new(),
            };
            let sym_out_rep = verify_codegen_contracts(repo, &[sym_out_spec], 10);
            prop_assert!(
                sym_out_rep
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "contract-codegen-drift"),
                "symlinked output_path must fail closed with contract-codegen-drift: {:?}",
                sym_out_rep.findings
            );
        }
    }
}


proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_3009))]

    /// M3-fix2 (#153/#154/#155):
    /// - File vs empty-directory mismatch in `output_paths` MUST emit `contract-codegen-drift` (never `PASS`);
    /// - Parent/ancestor directory symlinks (`linkdir -> outside_dir`) MUST be rejected in `sarif_paths`,
    ///   `schema_path`, and `output_paths`;
    /// - Local `go-vet` (when `go version` is available) MUST NOT falsely report `Unavailable`, MUST
    ///   detect a `printf` mismatch, and MUST strip `repo_root` into a repo-relative `file_path`.
    #[test]
    fn prop_m3_fix2_file_vs_dir_drift_ancestor_symlink_and_go_vet_rel_path(
        stem in "[a-z][a-z0-9_]{2,7}",
        swap_dir_and_file in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        fs::create_dir_all(repo.join("proto")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(repo.join("proto/api.schema"), "v=1\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Regular file vs empty directory mismatch MUST emit `contract-codegen-drift`.
        let target_name = format!("gen_{stem}");
        let cmd_str = if swap_dir_and_file {
            // Repo has regular file, generator creates empty directory.
            fs::write(repo.join(&target_name), "REPO_FILE\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            format!("mkdir -p {target_name}")
        } else {
            // Repo has empty directory, generator writes regular file.
            fs::create_dir_all(repo.join(&target_name))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            format!("printf 'DRIFTED_FILE\\n' > {target_name}")
        };
        let mismatch_spec = CodegenContractSpec {
            name: "file-vs-dir".to_owned(),
            schema_path: "proto/api.schema".to_owned(),
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), cmd_str],
            output_paths: vec![target_name],
            evolution_tool: None,
            evolution_args: Vec::new(),
        };
        let mismatch_rep = verify_codegen_contracts(repo, &[mismatch_spec], 10);
        prop_assert!(
            mismatch_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "contract-codegen-drift"),
            "file vs empty-directory mismatch (swap={}) must emit contract-codegen-drift: {:?}",
            swap_dir_and_file,
            mismatch_rep.findings
        );

        // 2. Parent/ancestor directory symlink (`linkdir -> outside_dir`) MUST fail closed
        //    for `sarif_paths`, `schema_path`, and `output_paths`.
        #[cfg(unix)]
        {
            let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(
                outside.path().join("ext.sarif"),
                "{\"version\":\"2.1.0\",\"runs\":[]}",
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(outside.path().join("secret.sql"), "CREATE TABLE s (id INT);\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(outside.path().join("out.rs"), "// outside\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            std::os::unix::fs::symlink(outside.path(), repo.join("linkdir"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            // (a) `sarif_paths` through symlinked parent directory -> ToolStatus::Failed.
            let sarif_cfg = ExternalToolsConfig {
                enabled: true,
                linters: Vec::new(),
                dead_code_tools: Vec::new(),
                sarif_paths: vec!["linkdir/ext.sarif".to_owned()],
                timeout_secs: 5,
            };
            let sarif_ext = run_external_tools(repo, &sarif_cfg);
            prop_assert!(
                sarif_ext
                    .reports
                    .iter()
                    .any(|r| matches!(r.status, ToolStatus::Failed { .. })),
                "ancestor symlink in sarif_paths must fail closed with ToolStatus::Failed: {:?}",
                sarif_ext.reports
            );

            // (b) `schema_path` through symlinked parent directory -> contract-codegen-drift.
            let sym_schema_spec = CodegenContractSpec {
                name: "ancestor-sym-schema".to_owned(),
                schema_path: "linkdir/secret.sql".to_owned(),
                command: vec!["true".to_owned()],
                output_paths: vec!["proto/api.schema".to_owned()],
                evolution_tool: None,
                evolution_args: Vec::new(),
            };
            let sym_schema_rep = verify_codegen_contracts(repo, &[sym_schema_spec], 10);
            prop_assert!(
                sym_schema_rep
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "contract-codegen-drift"),
                "ancestor symlink in schema_path must fail closed: {:?}",
                sym_schema_rep.findings
            );

            // (c) `output_paths` through symlinked parent directory -> contract-codegen-drift.
            let sym_out_spec = CodegenContractSpec {
                name: "ancestor-sym-out".to_owned(),
                schema_path: "proto/api.schema".to_owned(),
                command: vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "mkdir -p linkdir && printf '// outside\\n' > linkdir/out.rs".to_owned(),
                ],
                output_paths: vec!["linkdir/out.rs".to_owned()],
                evolution_tool: None,
                evolution_args: Vec::new(),
            };
            let sym_out_rep = verify_codegen_contracts(repo, &[sym_out_spec], 10);
            prop_assert!(
                sym_out_rep
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "contract-codegen-drift"),
                "ancestor symlink in output_paths must fail closed: {:?}",
                sym_out_rep.findings
            );
        }

        // 3. Real local `go-vet` (when `go version` succeeds): must NOT be Unavailable,
        //    must catch printf format bug, and must emit repo-relative `file_path`.
        let go_available = std::process::Command::new("go")
            .arg("version")
            .output()
            .is_ok_and(|o| o.status.success());
        if go_available {
            let go_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let go_repo = go_tmp.path();
            let go_file = format!("{stem}.go");
            fs::write(go_repo.join("go.mod"), "module example.com/vetprobe\n\ngo 1.22\n")
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            fs::write(
                go_repo.join(&go_file),
                "package vetprobe\nimport \"fmt\"\nfunc Bad() { fmt.Printf(\"%d\", \"oops\") }\n",
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let vet_cfg = ExternalToolsConfig {
                enabled: true,
                linters: vec!["go-vet".to_owned()],
                dead_code_tools: Vec::new(),
                sarif_paths: Vec::new(),
                timeout_secs: 20,
            };
            let vet_ext = run_external_tools(go_repo, &vet_cfg);
            let vet_rep = vet_ext
                .reports
                .iter()
                .find(|r| r.tool == "go-vet")
                .ok_or_else(|| TestCaseError::fail("missing go-vet report"))?;
            prop_assert!(
                !matches!(vet_rep.status, ToolStatus::Unavailable { .. }),
                "go-vet must NOT report Unavailable when `go version` succeeds: {:?}",
                vet_rep.status
            );
            prop_assert!(
                !vet_rep.findings.is_empty(),
                "go-vet must detect fmt.Printf(\"%d\", \"oops\") mismatch: {:?}",
                vet_rep
            );
            for finding in &vet_rep.findings {
                prop_assert!(
                    !finding.file_path.starts_with('/') && finding.file_path == go_file,
                    "go-vet finding path must be stripped to repo-relative `{}`, got `{}`",
                    go_file,
                    finding.file_path
                );
                prop_assert!(
                    !finding.fingerprint.symbol_qualname.contains(&go_repo.display().to_string()),
                    "go-vet StableFingerprint symbol must not leak absolute temp repo path: {:?}",
                    finding.fingerprint
                );
            }
        }
    }
}
