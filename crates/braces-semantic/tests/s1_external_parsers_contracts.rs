use std::fs;

use braces_ir::{ExternalToolsConfig, FindingCategory};
use braces_semantic::{
    ToolStatus, parse_cargo_machete_findings, parse_depcruise_json_findings,
    parse_go_arch_lint_json_findings, parse_go_deadcode_json_findings, run_external_tools,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn e09_go_deadcode_json_parser_contract() -> Result<(), String> {
    assert_eq!(parse_go_deadcode_json_findings("")?, []);
    assert_eq!(parse_go_deadcode_json_findings("   \n\t")?, []);
    assert!(parse_go_deadcode_json_findings("{not json").is_err());
    assert!(parse_go_deadcode_json_findings("{\"Funcs\": []}").is_err());

    let raw = serde_json::json!([
        {
            "Name": "example.com/pkg",
            "Funcs": [
                {
                    "Name": "UnusedHelper",
                    "Position": { "Filename": "pkg/util.go", "Line": 42, "Col": 6 }
                },
                {
                    "Name": "MissingFileSkipped",
                    "Position": { "Filename": "", "Line": 1 }
                }
            ]
        }
    ])
    .to_string();
    let findings = parse_go_deadcode_json_findings(&raw)?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].tool, "deadcode");
    assert_eq!(findings[0].rule_id, "deadcode-unreachable-func");
    assert_eq!(findings[0].category, FindingCategory::DeadSymbol);
    assert_eq!(findings[0].file_path, "pkg/util.go");
    assert_eq!(findings[0].span.start_line, 42);
    Ok(())
}

#[test]
fn e09_cargo_machete_parser_contract() {
    let raw = concat!(
        "cargo-machete found the following unused dependencies in this directory:\n",
        "crates/alpha/Cargo.toml:\n",
        "    unused_crate_a\n",
        "    -- unused_crate_b\n",
        "crates/beta/Cargo.toml\n",
        "\tunused_crate_c\n",
        "Done! Finished checking.\n",
    );
    let findings = parse_cargo_machete_findings(raw);
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].file_path, "crates/alpha/Cargo.toml");
    assert_eq!(findings[1].file_path, "crates/alpha/Cargo.toml");
    assert_eq!(findings[2].file_path, "crates/beta/Cargo.toml");
    for f in &findings {
        assert_eq!(f.tool, "cargo-machete");
        assert_eq!(f.rule_id, "cargo-machete-unused-dep");
        assert_eq!(f.category, FindingCategory::DeadSymbol);
    }
    assert!(findings[0].message.contains("unused_crate_a"));
    assert!(findings[1].message.contains("unused_crate_b"));
    assert!(findings[2].message.contains("unused_crate_c"));
}

#[test]
fn e09_depcruise_json_parser_contract() -> Result<(), String> {
    assert_eq!(parse_depcruise_json_findings("")?, []);
    assert!(parse_depcruise_json_findings("{bad").is_err());
    assert!(parse_depcruise_json_findings("{}").is_err());

    let raw = serde_json::json!({
        "summary": {
            "violations": [
                {
                    "from": "src/ui/page.ts",
                    "to": "src/db/conn.ts",
                    "rule": { "name": "no-ui-to-db" }
                },
                {
                    "from": "",
                    "to": "src/db/conn.ts",
                    "rule": { "name": "ignored-empty-from" }
                }
            ]
        }
    })
    .to_string();
    let findings = parse_depcruise_json_findings(&raw)?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].tool, "dependency-cruiser");
    assert_eq!(findings[0].rule_id, "no-ui-to-db");
    assert_eq!(findings[0].category, FindingCategory::ArchitectureDag);
    assert_eq!(findings[0].file_path, "src/ui/page.ts");
    Ok(())
}

#[test]
fn e09_go_arch_lint_json_parser_contract() -> Result<(), String> {
    assert_eq!(parse_go_arch_lint_json_findings("")?, []);
    assert!(parse_go_arch_lint_json_findings("{bad").is_err());
    assert!(parse_go_arch_lint_json_findings("{}").is_err());

    let raw = serde_json::json!({
        "Payload": {
            "ArchWarningsDeps": [
                {
                    "FileRelativePath": "internal/api/handler.go",
                    "Line": 19,
                    "Message": "illegal import of internal/infra"
                },
                {
                    "FileRelativePath": "",
                    "Line": 1,
                    "Message": "skipped empty path"
                }
            ]
        }
    })
    .to_string();
    let findings = parse_go_arch_lint_json_findings(&raw)?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].tool, "go-arch-lint");
    assert_eq!(findings[0].category, FindingCategory::ArchitectureDag);
    assert_eq!(findings[0].file_path, "internal/api/handler.go");
    assert_eq!(findings[0].span.start_line, 19);
    Ok(())
}

#[test]
fn missing_configured_sarif_path_reports_failed_not_unavailable() -> TestResult {
    let tmp = TempDir::new()?;
    fs::create_dir_all(tmp.path().join("reports"))?;
    let cfg = ExternalToolsConfig {
        enabled: true,
        linters: Vec::new(),
        dead_code_tools: Vec::new(),
        sarif_paths: vec!["reports/does_not_exist.sarif".to_owned()],
        timeout_secs: 5,
    };
    let ext = run_external_tools(tmp.path(), &cfg);
    assert_eq!(ext.reports.len(), 1);
    assert!(
        matches!(ext.reports[0].status, ToolStatus::Failed { .. }),
        "missing configured sarif_paths must be ToolStatus::Failed, got {:?}",
        ext.reports[0].status
    );
    Ok(())
}

#[test]
fn sarif_path_normalization_preserves_sibling_prefix_and_leading_dot() -> TestResult {
    let tmp = TempDir::new()?;
    let app_root = tmp.path().join("app");
    fs::create_dir_all(app_root.join("reports"))?;
    let canon_root = fs::canonicalize(&app_root)?;
    let sibling_uri = format!("file://{}-v2/src/lib.rs", canon_root.display());
    let sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "probe" } },
            "results": [
                {
                    "ruleId": "sib-check",
                    "level": "warning",
                    "message": { "text": "sibling" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": sibling_uri },
                            "region": { "startLine": 1, "startColumn": 1 }
                        }
                    }]
                },
                {
                    "ruleId": "dot-check",
                    "level": "warning",
                    "message": { "text": "dotfile" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": ".github/scripts/check.py" },
                            "region": { "startLine": 2, "startColumn": 1 }
                        }
                    }]
                }
            ]
        }]
    })
    .to_string();
    fs::write(app_root.join("reports/norm.sarif"), sarif)?;

    let cfg = ExternalToolsConfig {
        enabled: true,
        linters: Vec::new(),
        dead_code_tools: Vec::new(),
        sarif_paths: vec!["reports/norm.sarif".to_owned()],
        timeout_secs: 5,
    };
    let ext = run_external_tools(&app_root, &cfg);
    assert_eq!(ext.findings.len(), 2);

    let sib = ext
        .findings
        .iter()
        .find(|f| f.rule_id == "sib-check")
        .ok_or("missing sib-check")?;
    assert!(
        sib.file_path.contains("app-v2/src/lib.rs"),
        "sibling path was wrongly truncated: {}",
        sib.file_path
    );
    let dot = ext
        .findings
        .iter()
        .find(|f| f.rule_id == "dot-check")
        .ok_or("missing dot-check")?;
    assert_eq!(
        dot.file_path, ".github/scripts/check.py",
        "leading dot in relative path must be preserved"
    );
    Ok(())
}

#[test]
fn go_vet_json_parser_filters_package_header_lines() {
    let raw = concat!(
        "# example.com/pkg/a\n",
        "{\n",
        "  \"example.com/pkg/a\": {\n",
        "    \"printf\": [\n",
        "      { \"posn\": \"pkg/a/main.go:12:3\", \"message\": \"format mismatch\" }\n",
        "    ]\n",
        "  }\n",
        "}\n",
        "# example.com/pkg/b\n",
        "{\n",
        "  \"example.com/pkg/b\": {\n",
        "    \"unreachable\": [\n",
        "      { \"posn\": \"pkg/b/util.go:7:2\", \"message\": \"unreachable code\" }\n",
        "    ]\n",
        "  }\n",
        "}\n",
    );
    let findings = braces_semantic::parse_go_vet_json_findings(raw);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].file_path, "pkg/a/main.go");
    assert_eq!(findings[0].span.start_line, 12);
    assert_eq!(findings[1].file_path, "pkg/b/util.go");
    assert_eq!(findings[1].span.start_line, 7);
}
