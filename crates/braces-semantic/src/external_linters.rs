use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use braces_ir::{
    DiagnosticFinding, ExternalToolsConfig, FindingCategory, ProofClass, Severity, SourceSpan,
    StableFingerprint, TypeProvenance, from_sarif_json, normalize_workspace_rel,
    read_bounded_regular_file,
};
use serde_json::Value;

use crate::pkg_metadata_cache::{run_cmd_with_timeout, run_cmd_with_timeout_status};

/// Maximum permitted byte size for an external SARIF 2.1.0 report (`16 MiB`).
pub const MAX_SARIF_BYTES: u64 = 16 * 1024 * 1024;

/// Execution status for a single external typed linter or dead-code tool (`ADR-0006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolStatus {
    Passed,
    Findings(usize),
    Unavailable { tool: String, reason: String },
    Failed { tool: String, reason: String },
}

/// Per-tool report including honest [`TypeProvenance`] and normalized findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalToolReport {
    pub tool: String,
    pub provenance: TypeProvenance,
    pub status: ToolStatus,
    pub findings: Vec<DiagnosticFinding>,
}

/// Aggregated report across all configured external typed linters and dead-code tools.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalLintersReport {
    pub reports: Vec<ExternalToolReport>,
    pub findings: Vec<DiagnosticFinding>,
}

/// Executes configured external linters, dead-code tools, and static SARIF ingestion (`ADR-0006`).
#[must_use]
pub fn run_external_tools(repo_root: &Path, cfg: &ExternalToolsConfig) -> ExternalLintersReport {
    let mut out = ExternalLintersReport::default();
    if !cfg.enabled {
        return out;
    }
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    for tool in cfg.linters.iter().chain(cfg.dead_code_tools.iter()) {
        let rep = run_single_external_tool(repo_root, tool, timeout);
        out.findings.extend(rep.findings.iter().cloned());
        out.reports.push(rep);
    }
    for rel_sarif in &cfg.sarif_paths {
        let rep = ingest_sarif_file(repo_root, rel_sarif);
        out.findings.extend(rep.findings.iter().cloned());
        out.reports.push(rep);
    }
    out
}

fn ingest_sarif_file(repo_root: &Path, rel_sarif: &str) -> ExternalToolReport {
    if has_symlink_component(repo_root, rel_sarif) {
        return failed_report(
            rel_sarif,
            &format!("refusing symlink component in SARIF path `{rel_sarif}`"),
        );
    }
    let full = repo_root.join(rel_sarif);
    if fs::symlink_metadata(&full).is_err() {
        return failed_report(rel_sarif, &format!("configured SARIF file not found: `{rel_sarif}`"));
    }
    let raw = match read_bounded_regular_file(&full, MAX_SARIF_BYTES, "SARIF file") {
        Ok(content) => content,
        Err(err) => return failed_report(rel_sarif, &err.to_string()),
    };
    let mut findings = match parse_sarif_findings_strict("external-sarif", &raw) {
        Ok(f) => f,
        Err(err) => return failed_report(rel_sarif, &err),
    };
    normalize_finding_paths(repo_root, &mut findings);
    let status = if findings.is_empty() {
        ToolStatus::Passed
    } else {
        ToolStatus::Findings(findings.len())
    };
    ExternalToolReport {
        tool: rel_sarif.to_string(),
        provenance: TypeProvenance::ExternalTypedLinter,
        status,
        findings,
    }
}

fn run_single_external_tool(
    repo_root: &Path,
    tool: &str,
    timeout: Duration,
) -> ExternalToolReport {
    let Some((prog, args)) = tool_command_spec(tool) else {
        return unavailable_report(tool, "unsupported external tool identifier");
    };
    if !is_tool_available(prog, args) {
        return unavailable_report(tool, &format!("tool `{tool}` (`{prog}`) not installed"));
    }
    let mut cmd = Command::new(prog);
    cmd.args(args).current_dir(repo_root);
    let Some((exit_ok, stdout, stderr)) = run_cmd_with_timeout_status(&mut cmd, timeout) else {
        return failed_report(tool, "process timed out or failed to spawn");
    };
    let is_go_vet = matches!(tool.trim().to_ascii_lowercase().as_str(), "go-vet" | "govet");
    let raw_bytes = if is_go_vet && stdout.is_empty() {
        &stderr
    } else {
        &stdout
    };
    let raw = String::from_utf8_lossy(raw_bytes);
    let mut findings = match parse_tool_output_strict(tool, &raw) {
        Ok(f) => f,
        Err(err) => return failed_report(tool, &err),
    };
    if !exit_ok && findings.is_empty() {
        return failed_report(
            tool,
            "tool exited non-zero without emitting parseable diagnostics",
        );
    }
    normalize_finding_paths(repo_root, &mut findings);
    let status = if findings.is_empty() {
        ToolStatus::Passed
    } else {
        ToolStatus::Findings(findings.len())
    };
    ExternalToolReport {
        tool: tool.to_string(),
        provenance: TypeProvenance::ExternalTypedLinter,
        status,
        findings,
    }
}

const TOOL_COMMAND_SPECS: &[(&str, &str, &[&str])] = &[
    ("clippy", "cargo", &["clippy", "--message-format=json"]),
    ("cargo-clippy", "cargo", &["clippy", "--message-format=json"]),
    ("cargo-machete", "cargo-machete", &["--with-metadata"]),
    ("dylint", "cargo", &["dylint", "--all", "--message-format=json"]),
    ("cargo-dylint", "cargo", &["dylint", "--all", "--message-format=json"]),
    ("ruff", "ruff", &["check", "--output-format=sarif", "."]),
    ("mypy", "mypy", &["--no-error-summary", "."]),
    ("pyright", "pyright", &["--outputjson"]),
    ("vulture", "vulture", &["."]),
    ("go-vet", "go", &["vet", "-json", "./..."]),
    ("govet", "go", &["vet", "-json", "./..."]),
    ("golangci-lint", "golangci-lint", &["run", "--out-format=sarif"]),
    ("deadcode", "deadcode", &["-json", "./..."]),
    ("dependency-cruiser", "depcruise", &["--output-type", "json", "."]),
    ("depcruise", "depcruise", &["--output-type", "json", "."]),
    ("import-linter", "lint-imports", &[]),
    ("go-arch-lint", "go-arch-lint", &["check", "--json"]),
    ("eslint", "eslint", &["--format", "json", "."]),
    ("typescript-eslint", "eslint", &["--format", "json", "."]),
    ("knip", "knip", &["--reporter", "json"]),
];

fn tool_command_spec(tool: &str) -> Option<(&'static str, &'static [&'static str])> {
    let key = tool.trim().to_ascii_lowercase();
    TOOL_COMMAND_SPECS
        .iter()
        .find_map(|&(name, prog, args)| (name == key).then_some((prog, args)))
}

fn parse_tool_output_strict(tool: &str, raw: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let key = tool.trim().to_ascii_lowercase();
    if let Some(res) = parse_structured_tool_output(tool, &key, raw) {
        return res;
    }
    match key.as_str() {
        "ruff" | "golangci-lint" if raw.trim().is_empty() => Ok(Vec::new()),
        "ruff" | "golangci-lint" => parse_sarif_findings_strict(tool, raw),
        "deadcode" => parse_go_deadcode_json_findings(raw),
        "dependency-cruiser" | "depcruise" => parse_depcruise_json_findings(raw),
        "go-arch-lint" => parse_go_arch_lint_json_findings(raw),
        _ => Ok(parse_line_text_findings(tool, raw)),
    }
}

fn parse_structured_tool_output(
    _tool: &str,
    key: &str,
    raw: &str,
) -> Option<Result<Vec<DiagnosticFinding>, String>> {
    let trimmed = raw.trim();
    match key {
        "clippy" | "cargo-clippy" | "dylint" | "cargo-dylint" => {
            Some(parse_clippy_jsonl_strict(trimmed))
        }
        "cargo-machete" => Some(Ok(parse_cargo_machete_findings(raw))),
        "mypy" => Some(Ok(parse_mypy_output_findings(raw))),
        "pyright" => Some(parse_json_object_then(trimmed, "pyright", parse_pyright_json_findings)),
        "go-vet" | "govet" => Some(parse_go_vet_json_strict(trimmed)),
        "eslint" | "typescript-eslint" => {
            Some(parse_json_array_then(trimmed, "eslint", parse_eslint_json_findings))
        }
        "knip" => Some(parse_json_object_then(trimmed, "knip", parse_knip_json_findings)),
        _ => None,
    }
}

fn parse_clippy_jsonl_strict(trimmed: &str) -> Result<Vec<DiagnosticFinding>, String> {
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if !l.is_empty() {
            let _: Value = serde_json::from_str(l)
                .map_err(|e| format!("invalid clippy JSONL line: {e}"))?;
        }
    }
    Ok(parse_clippy_json_findings(trimmed))
}

fn strip_go_vet_header_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if !line.starts_with('#') {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn parse_go_vet_json_strict(trimmed: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let cleaned = strip_go_vet_header_lines(trimmed);
    if cleaned.trim().is_empty() {
        return Ok(Vec::new());
    }
    for item in serde_json::Deserializer::from_str(&cleaned).into_iter::<Value>() {
        item.map_err(|e| format!("invalid go-vet JSON stream: {e}"))?;
    }
    Ok(parse_go_vet_json_findings(&cleaned))
}

fn parse_json_object_then<F>(
    trimmed: &str,
    label: &str,
    parser: F,
) -> Result<Vec<DiagnosticFinding>, String>
where
    F: FnOnce(&str) -> Vec<DiagnosticFinding>,
{
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid {label} JSON: {e}"))?;
    if !val.is_object() {
        return Err(format!("invalid {label} JSON: expected object"));
    }
    Ok(parser(trimmed))
}

fn parse_json_array_then<F>(
    trimmed: &str,
    label: &str,
    parser: F,
) -> Result<Vec<DiagnosticFinding>, String>
where
    F: FnOnce(&str) -> Vec<DiagnosticFinding>,
{
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid {label} JSON: {e}"))?;
    if !val.is_array() {
        return Err(format!("invalid {label} JSON: expected array"));
    }
    Ok(parser(trimmed))
}

fn has_symlink_component(base: &Path, rel_path: &str) -> bool {
    braces_ir::has_symlink_component(base, Path::new(rel_path))
}

fn is_tool_available(prog: &str, args: &[&str]) -> bool {
    if prog == "go" {
        let mut cmd = Command::new("go");
        cmd.arg("version");
        return run_cmd_with_timeout(&mut cmd, Duration::from_secs(2)).is_some();
    }
    if prog == "cargo"
        && let Some(&subcmd) = args.first()
    {
        let mut cmd = Command::new("cargo");
        cmd.args([subcmd, "--version"]);
        return run_cmd_with_timeout(&mut cmd, Duration::from_secs(2)).is_some();
    }
    let mut cmd_v = Command::new(prog);
    cmd_v.arg("--version");
    if run_cmd_with_timeout(&mut cmd_v, Duration::from_secs(2)).is_some() {
        return true;
    }
    let mut cmd_cap = Command::new(prog);
    cmd_cap.arg("-V");
    run_cmd_with_timeout(&mut cmd_cap, Duration::from_secs(2)).is_some()
}

fn normalize_finding_paths(repo_root: &Path, findings: &mut [DiagnosticFinding]) {
    let raw_root = repo_root.to_string_lossy().replace('\\', "/");
    let canon_root = fs::canonicalize(repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"));
    for f in findings {
        f.file_path = strip_repo_prefix(&f.file_path, &raw_root, canon_root.as_deref());
        let ast_hash = blake3::hash(
            format!(
                "{}:{}:{}:{}:{}",
                f.tool, f.rule_id, f.file_path, f.span.start_line, f.message
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();
        f.fingerprint = StableFingerprint::compute(&f.tool, &f.rule_id, &f.file_path, &ast_hash);
    }
}

fn strip_repo_prefix(raw_path: &str, raw_root: &str, canon_root: Option<&str>) -> String {
    let without_uri = raw_path
        .strip_prefix("file://")
        .unwrap_or(raw_path)
        .replace('\\', "/");
    for prefix in [canon_root, Some(raw_root)].into_iter().flatten() {
        let clean_pref = prefix.trim_end_matches('/');
        if clean_pref.is_empty() || clean_pref == "." {
            continue;
        }
        if let Some(rest) = strip_path_boundary(&without_uri, clean_pref) {
            return normalize_workspace_rel(rest);
        }
        let no_slash_pref = clean_pref.trim_start_matches('/');
        if !no_slash_pref.is_empty()
            && no_slash_pref != "."
            && let Some(rest) =
                strip_path_boundary(without_uri.trim_start_matches('/'), no_slash_pref)
        {
            return normalize_workspace_rel(rest);
        }
    }
    normalize_workspace_rel(&without_uri)
}

fn strip_path_boundary<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some("");
    }
    rest.strip_prefix('/')
}

fn unavailable_report(tool: &str, reason: &str) -> ExternalToolReport {
    ExternalToolReport {
        tool: tool.to_string(),
        provenance: TypeProvenance::Unavailable,
        status: ToolStatus::Unavailable {
            tool: tool.to_string(),
            reason: reason.to_string(),
        },
        findings: Vec::new(),
    }
}

fn failed_report(tool: &str, reason: &str) -> ExternalToolReport {
    ExternalToolReport {
        tool: tool.to_string(),
        provenance: TypeProvenance::Unavailable,
        status: ToolStatus::Failed {
            tool: tool.to_string(),
            reason: reason.to_string(),
        },
        findings: Vec::new(),
    }
}

fn parse_sarif_findings_strict(tool: &str, raw_json: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let mut findings = from_sarif_json(raw_json).map_err(|err| format!("invalid SARIF: {err}"))?;
    for f in &mut findings {
        if f.tool.is_empty() || f.tool == "braces" {
            f.tool = tool.to_string();
        }
        f.proof_class = Some(ProofClass::SemanticSound);
    }
    Ok(findings)
}

/// Parses SARIF 2.1.0 JSON (`ruff`, `golangci-lint`, Error Prone, `SpotBugs`) into normalized findings.
#[must_use]
pub fn parse_sarif_findings(tool: &str, raw_json: &str) -> Vec<DiagnosticFinding> {
    let Ok(mut findings) = from_sarif_json(raw_json) else {
        return Vec::new();
    };
    for f in &mut findings {
        if f.tool.is_empty() || f.tool == "braces" {
            f.tool = tool.to_string();
        }
        f.proof_class = Some(ProofClass::SemanticSound);
    }
    findings
}

/// Parses `cargo clippy --message-format=json` JSONL output into normalized findings.
#[must_use]
pub fn parse_clippy_json_findings(raw_jsonl: &str) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    for line in raw_jsonl.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg.get("level").and_then(Value::as_str).unwrap_or("");
        if !matches!(level, "error" | "warning") {
            continue;
        }
        let (file, line_no) = match msg.get("spans").and_then(Value::as_array).and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        }) {
            Some(span) => (
                span.get("file_name").and_then(Value::as_str).unwrap_or("Cargo.toml"),
                span.get("line_start").and_then(Value::as_u64).unwrap_or(1),
            ),
            None if level == "error" => ("Cargo.toml", 1),
            None => continue,
        };
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("clippy");
        let text = msg.get("message").and_then(Value::as_str).unwrap_or("");
        out.push(build_finding(ExtFindingSpec {
            tool: "clippy",
            rule_id: code,
            category: FindingCategory::ToolchainGate,
            severity: if level == "error" {
                Severity::Error
            } else {
                Severity::Warning
            },
            file_path: file,
            line: u32::try_from(line_no).unwrap_or(1),
            message: text,
        }));
    }
    out
}

/// Parses `mypy` JSONL (`--output=json`) or standard text diagnostics (`file:line: error: msg [code]`).
#[must_use]
pub fn parse_mypy_output_findings(raw: &str) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && let Some(file) = val.get("file").and_then(Value::as_str)
        {
            let line_no = val.get("line").and_then(Value::as_u64).unwrap_or(1);
            let code = val.get("code").and_then(Value::as_str).unwrap_or("mypy");
            let msg = val.get("message").and_then(Value::as_str).unwrap_or("");
            out.push(build_finding(ExtFindingSpec {
                tool: "mypy",
                rule_id: code,
                category: FindingCategory::ToolchainGate,
                severity: Severity::Error,
                file_path: file,
                line: u32::try_from(line_no).unwrap_or(1),
                message: msg,
            }));
            continue;
        }
        if let Some(finding) = parse_mypy_text_line(trimmed) {
            out.push(finding);
        }
    }
    out
}

fn parse_mypy_text_line(line: &str) -> Option<DiagnosticFinding> {
    let mut parts = line.splitn(5, ':');
    let file = parts.next()?.trim();
    let line_no = parts.next()?.trim().parse::<u32>().ok()?;
    let third = parts.next()?.trim();
    let (sev_raw, rest) = if third.bytes().all(|b| b.is_ascii_digit()) && !third.is_empty() {
        let sev = parts.next()?.trim();
        let msg = parts.next()?.trim();
        (sev, msg)
    } else {
        let p4 = parts.next()?.trim();
        let combined = match parts.next() {
            Some(p5) => format!("{p4}:{p5}"),
            None => p4.to_string(),
        };
        return build_mypy_text_finding(file, line_no, third, combined.trim());
    };
    build_mypy_text_finding(file, line_no, sev_raw, rest)
}

fn build_mypy_text_finding(
    file: &str,
    line_no: u32,
    sev_raw: &str,
    rest: &str,
) -> Option<DiagnosticFinding> {
    if !matches!(sev_raw, "error" | "warning") {
        return None;
    }
    let code = rest
        .rsplit_once('[')
        .and_then(|(_, tail)| tail.strip_suffix(']'))
        .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        .unwrap_or("mypy");
    let sev = if sev_raw == "error" {
        Severity::Error
    } else {
        Severity::Warning
    };
    Some(build_finding(ExtFindingSpec {
        tool: "mypy",
        rule_id: code,
        category: FindingCategory::ToolchainGate,
        severity: sev,
        file_path: file,
        line: line_no,
        message: rest,
    }))
}

/// Parses `pyright --outputjson` output into normalized findings.
#[must_use]
pub fn parse_pyright_json_findings(raw_json: &str) -> Vec<DiagnosticFinding> {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return Vec::new();
    };
    let Some(diags) = val.get("generalDiagnostics").and_then(Value::as_array) else {
        return Vec::new();
    };
    diags
        .iter()
        .filter_map(|d| {
            let file = d.get("file").and_then(Value::as_str)?;
            let msg = d.get("message").and_then(Value::as_str).unwrap_or("");
            let rule = d.get("rule").and_then(Value::as_str).unwrap_or("pyright");
            let line = d
                .get("range")
                .and_then(|r| r.get("start"))
                .and_then(|s| s.get("line"))
                .and_then(Value::as_u64)
                .map_or(1, |l| l.saturating_add(1));
            let sev = match d.get("severity").and_then(Value::as_str) {
                Some("warning") => Severity::Warning,
                Some("information") => Severity::Note,
                _ => Severity::Error,
            };
            Some(build_finding(ExtFindingSpec {
                tool: "pyright",
                rule_id: rule,
                category: FindingCategory::ToolchainGate,
                severity: sev,
                file_path: file,
                line: u32::try_from(line).unwrap_or(1),
                message: msg,
            }))
        })
        .collect()
}

/// Parses `go vet -json ./...` output into normalized findings.
#[must_use]
pub fn parse_go_vet_json_findings(raw_json: &str) -> Vec<DiagnosticFinding> {
    let cleaned = strip_go_vet_header_lines(raw_json);
    let stream = serde_json::Deserializer::from_str(&cleaned).into_iter::<Value>();
    let mut out = Vec::new();
    for obj in stream.flatten() {
        let Some(pkg_map) = obj.as_object() else {
            continue;
        };
        for analyzers in pkg_map.values() {
            let Some(an_map) = analyzers.as_object() else {
                continue;
            };
            for (analyzer, items) in an_map {
                let Some(arr) = items.as_array() else {
                    continue;
                };
                for item in arr {
                    let posn = item.get("posn").and_then(Value::as_str).unwrap_or("");
                    let msg = item.get("message").and_then(Value::as_str).unwrap_or("");
                    let (file, line) = parse_go_posn(posn);
                    out.push(build_finding(ExtFindingSpec {
                        tool: "go-vet",
                        rule_id: analyzer,
                        category: FindingCategory::ToolchainGate,
                        severity: Severity::Error,
                        file_path: file,
                        line,
                        message: msg,
                    }));
                }
            }
        }
    }
    out
}

fn parse_go_posn(posn: &str) -> (&str, u32) {
    let mut parts = posn.split(':');
    let file = parts.next().unwrap_or("");
    let line = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(1);
    (file, line)
}

/// Parses `eslint --format json` output into normalized findings.
#[must_use]
pub fn parse_eslint_json_findings(raw_json: &str) -> Vec<DiagnosticFinding> {
    let Ok(Value::Array(files)) = serde_json::from_str::<Value>(raw_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in files {
        let file = entry.get("filePath").and_then(Value::as_str).unwrap_or("");
        let Some(msgs) = entry.get("messages").and_then(Value::as_array) else {
            continue;
        };
        for m in msgs {
            let rule = m.get("ruleId").and_then(Value::as_str).unwrap_or("eslint");
            let text = m.get("message").and_then(Value::as_str).unwrap_or("");
            let line = m.get("line").and_then(Value::as_u64).unwrap_or(1);
            let sev = if m.get("severity").and_then(Value::as_u64) == Some(2) {
                Severity::Error
            } else {
                Severity::Warning
            };
            out.push(build_finding(ExtFindingSpec {
                tool: "eslint",
                rule_id: rule,
                category: FindingCategory::ToolchainGate,
                severity: sev,
                file_path: file,
                line: u32::try_from(line).unwrap_or(1),
                message: text,
            }));
        }
    }
    out
}

/// Parses `knip --reporter json` output into dead-code findings.
#[must_use]
pub fn parse_knip_json_findings(raw_json: &str) -> Vec<DiagnosticFinding> {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(files) = val.get("files").and_then(Value::as_array) {
        for f in files.iter().filter_map(Value::as_str) {
            out.push(make_dead_ext_finding("knip", "knip-unused-file", f, 1, "unused file"));
        }
    }
    if let Some(issues) = val.get("issues").and_then(Value::as_array) {
        for issue in issues {
            collect_knip_issue_exports(issue, &mut out);
        }
    }
    out
}

fn collect_knip_issue_exports(issue: &Value, out: &mut Vec<DiagnosticFinding>) {
    let file = issue.get("file").and_then(Value::as_str).unwrap_or("");
    let Some(exports) = issue.get("exports").and_then(Value::as_array) else {
        return;
    };
    for exp in exports {
        let name = exp.get("name").and_then(Value::as_str).unwrap_or("export");
        let line = exp.get("line").and_then(Value::as_u64).unwrap_or(1);
        out.push(make_dead_ext_finding(
            "knip",
            "knip-unused-export",
            file,
            u32::try_from(line).unwrap_or(1),
            &format!("unused export `{name}`"),
        ));
    }
}

/// Parses official Go `deadcode -json ./...` JSON output into dead-symbol findings.
pub fn parse_go_deadcode_json_findings(raw_json: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid deadcode JSON: {e}"))?;
    let Some(pkgs) = val.as_array() else {
        return Err("invalid deadcode JSON: expected top-level array".to_string());
    };
    let mut out = Vec::new();
    for pkg in pkgs {
        let Some(funcs) = pkg.get("Funcs").and_then(Value::as_array) else {
            continue;
        };
        for func in funcs {
            let name = func.get("Name").and_then(Value::as_str).unwrap_or("func");
            let pos = func.get("Position");
            let file = pos
                .and_then(|p| p.get("Filename"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let line = pos
                .and_then(|p| p.get("Line"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            if !file.is_empty() {
                out.push(make_dead_ext_finding(
                    "deadcode",
                    "deadcode-unreachable-func",
                    file,
                    u32::try_from(line).unwrap_or(1),
                    &format!("unreachable Go function `{name}`"),
                ));
            }
        }
    }
    Ok(out)
}

/// Parses `cargo-machete` tree/indented text output into unused-dependency findings.
#[must_use]
pub fn parse_cargo_machete_findings(raw: &str) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    let mut current_manifest = "Cargo.toml".to_string();
    for line in raw.lines() {
        if let Some(next_manifest) = cargo_machete_manifest_header(line) {
            current_manifest = next_manifest;
            continue;
        }
        if let Some(dep) = cargo_machete_dep_name(line) {
            out.push(make_dead_ext_finding(
                "cargo-machete",
                "cargo-machete-unused-dep",
                &current_manifest,
                1,
                &format!("unused Cargo dependency `{dep}`"),
            ));
        }
    }
    out
}

fn cargo_machete_manifest_header(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if let Some((path_part, _)) = trimmed.split_once(':')
        && path_part.trim().ends_with("Cargo.toml")
    {
        return Some(path_part.trim().to_string());
    }
    (!line.starts_with([' ', '\t']) && trimmed.ends_with("Cargo.toml"))
        .then(|| trimmed.to_string())
}

fn cargo_machete_dep_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("cargo-machete")
        || trimmed.starts_with("Done!")
    {
        return None;
    }
    if let Some(after_dash) = trimmed.strip_prefix("-- ") {
        let dep = after_dash.trim();
        return (!dep.is_empty()).then_some(dep);
    }
    (line.starts_with([' ', '\t']) && !trimmed.contains(' ')).then_some(trimmed)
}

/// Parses `dependency-cruiser --output-type json` output into architecture DAG findings.
pub fn parse_depcruise_json_findings(raw_json: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid depcruise JSON: {e}"))?;
    let Some(violations) = val
        .get("summary")
        .and_then(|s| s.get("violations"))
        .and_then(Value::as_array)
    else {
        return Err("invalid depcruise JSON: missing `summary.violations` array".to_string());
    };
    let mut out = Vec::new();
    for v in violations {
        let from = v.get("from").and_then(Value::as_str).unwrap_or("");
        let to = v.get("to").and_then(Value::as_str).unwrap_or("");
        let rule = v
            .get("rule")
            .and_then(|r| r.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("depcruise");
        if !from.is_empty() {
            out.push(build_finding(ExtFindingSpec {
                tool: "dependency-cruiser",
                rule_id: rule,
                category: FindingCategory::ArchitectureDag,
                severity: Severity::Error,
                file_path: from,
                line: 1,
                message: &format!("dependency-cruiser violation `{rule}`: `{from}` -> `{to}`"),
            }));
        }
    }
    Ok(out)
}

/// Parses `go-arch-lint check --json` output into architecture DAG findings.
pub fn parse_go_arch_lint_json_findings(raw_json: &str) -> Result<Vec<DiagnosticFinding>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid go-arch-lint JSON: {e}"))?;
    let Some(warnings) = val
        .get("Payload")
        .and_then(|p| p.get("ArchWarningsDeps"))
        .and_then(Value::as_array)
    else {
        return Err("invalid go-arch-lint JSON: missing `Payload.ArchWarningsDeps` array".to_string());
    };
    let mut out = Vec::new();
    for w in warnings {
        let file = w.get("FileRelativePath").and_then(Value::as_str).unwrap_or("");
        let line = w.get("Line").and_then(Value::as_u64).unwrap_or(1);
        let msg = w.get("Message").and_then(Value::as_str).unwrap_or("architecture violation");
        if !file.is_empty() {
            out.push(build_finding(ExtFindingSpec {
                tool: "go-arch-lint",
                rule_id: "go-arch-lint",
                category: FindingCategory::ArchitectureDag,
                severity: Severity::Error,
                file_path: file,
                line: u32::try_from(line).unwrap_or(1),
                message: msg,
            }));
        }
    }
    Ok(out)
}

fn parse_line_text_findings(tool: &str, raw: &str) -> Vec<DiagnosticFinding> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ':');
            let file = parts.next()?.trim();
            let line_no = parts.next()?.trim().parse::<u32>().ok()?;
            let msg = parts.next()?.trim();
            (!file.is_empty() && !msg.is_empty())
                .then(|| make_dead_ext_finding(tool, tool, file, line_no, msg))
        })
        .collect()
}

#[derive(Clone, Copy)]
struct ExtFindingSpec<'a> {
    tool: &'a str,
    rule_id: &'a str,
    category: FindingCategory,
    severity: Severity,
    file_path: &'a str,
    line: u32,
    message: &'a str,
}

fn make_dead_ext_finding(
    tool: &str,
    rule_id: &str,
    file_path: &str,
    line: u32,
    message: &str,
) -> DiagnosticFinding {
    build_finding(ExtFindingSpec {
        tool,
        rule_id,
        category: FindingCategory::DeadSymbol,
        severity: Severity::Warning,
        file_path,
        line,
        message,
    })
}

fn build_finding(spec: ExtFindingSpec<'_>) -> DiagnosticFinding {
    let norm = normalize_workspace_rel(spec.file_path);
    let ast_hash = blake3::hash(
        format!(
            "{}:{}:{}:{}:{}",
            spec.tool, spec.rule_id, norm, spec.line, spec.message
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();
    let fp = StableFingerprint::compute(spec.tool, spec.rule_id, &norm, &ast_hash);
    DiagnosticFinding {
        tool: spec.tool.to_string(),
        rule_id: spec.rule_id.to_string(),
        category: spec.category,
        severity: spec.severity,
        message: spec.message.to_string(),
        file_path: norm,
        span: SourceSpan {
            start_line: spec.line.max(1),
            start_col: 1,
            end_line: spec.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric: None,
    }
}
