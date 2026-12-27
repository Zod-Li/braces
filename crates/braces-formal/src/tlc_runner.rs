use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{DaemonConfig, FormalConfig, FormalProfile};
use braces_sandbox::run_supervised;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::FormalError;
use crate::discovery::{DiscoveredSpec, TlcToolchain};
use crate::scanner::{CfgMetadata, TestExpectation, parse_cfg_metadata, scan_spec_closure};

const FORMAL_CACHE_SLOT_ID: &str = "braces-formal-tlc-v2";

/// Execution context for running TLC model checking and trace refinement.
pub struct TlcExecCtx<'a> {
    pub repo_root: &'a Path,
    pub formal_cfg: &'a FormalConfig,
    pub daemon_cfg: &'a DaemonConfig,
    pub toolchain: &'a TlcToolchain,
    pub search_dirs: &'a [PathBuf],
    pub profile: FormalProfile,
    pub use_cache: bool,
}

/// Deterministic structured verdict produced by running TLC on one `(spec, cfg)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlcRunVerdict {
    pub module_name: String,
    pub cfg_path: String,
    pub passed: bool,
    pub cache_hit: bool,
    pub exit_code: i32,
    pub total_states: u64,
    pub distinct_states: u64,
    pub violated_targets: Vec<String>,
    pub zero_hit_actions: Vec<String>,
    pub action_counts: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Internal parsed telemetry from TLC `-tool` stdout/stderr blocks.
#[derive(Debug, Default)]
pub(crate) struct ParsedTlcOutput {
    pub total_states: u64,
    pub distinct_states: u64,
    pub violated_targets: Vec<String>,
    pub action_counts: BTreeMap<String, u64>,
    pub action_loc_counts: BTreeMap<String, (String, u64)>,
    pub temporal_property_violated: bool,
    pub syntax_or_eval_error: bool,
    pub postcondition_failed: bool,
    pub error_snippets: Vec<String>,
}

/// Executes TLC on a `(spec, cfg_path)` pair with `-tool -coverage 1`, anti-vacuity enforcement,
/// exact negative-test target matching, and `SlotCache` caching.
pub fn run_tlc_model_check(
    ctx: &TlcExecCtx<'_>,
    spec: &DiscoveredSpec,
    cfg_path: &Path,
) -> Result<TlcRunVerdict, FormalError> {
    let closure = scan_spec_closure(&spec.tla_path, ctx.search_dirs)?;
    let cfg_raw = braces_ir::read_bounded_regular_file(cfg_path, 2 * 1024 * 1024, "TLA+ cfg")
        .map_err(|e| FormalError::ConfigPragma(e.to_string()))?;
    let cfg_meta = parse_cfg_metadata(&cfg_raw)?;
    let rel_cfg = rel_display(ctx.repo_root, cfg_path);
    if let Some(vacuous) = check_vacuous_pass_cfg(&spec.module_name, &rel_cfg, &cfg_meta) {
        return Ok(vacuous);
    }
    let cfg_bytes = cfg_raw.as_bytes();
    let cache = open_cache(ctx);
    let slot_id = [FORMAL_CACHE_SLOT_ID, ":", &rel_cfg].concat();
    let cache_key = compute_tlc_cache_key(ctx, &closure.closure_blake3, cfg_bytes);
    if let Some(c) = cache.as_ref()
        && c.check_toolchain_pass(&slot_id, &cache_key)
    {
        return Ok(cached_pass_verdict(&spec.module_name, rel_cfg));
    }
    let raw_out = invoke_tlc_process(ctx, &spec.tla_path, cfg_path, false, &[])?;
    let parsed = parse_tlc_tool_output(&raw_out.stdout, &raw_out.stderr);
    let target = VerdictTarget {
        module_name: &spec.module_name,
        cfg_path: rel_cfg,
        exit_code: raw_out.exit_code,
    };
    let verdict = evaluate_tlc_verdict(
        target,
        &parsed,
        &cfg_meta,
        ctx.formal_cfg.require_action_coverage,
    );
    if verdict.passed
        && let Some(c) = cache.as_ref()
    {
        let mut tel = CacheTelemetry::default();
        c.try_record_toolchain_pass(&slot_id, &cache_key, &mut tel);
    }
    Ok(verdict)
}

fn check_vacuous_pass_cfg(
    module_name: &str,
    rel_cfg: &str,
    cfg_meta: &CfgMetadata,
) -> Option<TlcRunVerdict> {
    if cfg_meta.expectation != TestExpectation::Pass
        || !cfg_meta.invariants.is_empty()
        || !cfg_meta.properties.is_empty()
    {
        return None;
    }
    Some(TlcRunVerdict {
        module_name: module_name.to_string(),
        cfg_path: rel_cfg.to_string(),
        passed: false,
        cache_hit: false,
        exit_code: 1,
        total_states: 0,
        distinct_states: 0,
        violated_targets: Vec::new(),
        zero_hit_actions: Vec::new(),
        action_counts: BTreeMap::new(),
        diagnostic: Some("vacuous `.cfg`: declares 0 INVARIANT and 0 PROPERTY checks".to_string()),
    })
}

pub(crate) fn invoke_tlc_process(
    ctx: &TlcExecCtx<'_>,
    tla_path: &Path,
    cfg_path: &Path,
    allow_deadlock: bool,
    extra_env: &[(&str, &str)],
) -> Result<braces_sandbox::SupervisedOutput, FormalError> {
    let meta_dir = TempDir::new()?;
    let canon_tla = fs::canonicalize(tla_path)?;
    let canon_cfg = fs::canonicalize(cfg_path)?;
    let work_dir = canon_tla.parent().unwrap_or(ctx.repo_root);
    let mut cmd = build_tlc_command(ctx, work_dir, meta_dir.path(), allow_deadlock);
    cmd.arg("-config")
        .arg(&canon_cfg)
        .arg(&canon_tla)
        .current_dir(work_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = run_supervised(
        &mut cmd,
        Duration::from_secs(ctx.formal_cfg.idle_timeout_secs),
        Duration::from_secs(ctx.formal_cfg.timeout_secs),
    )?;
    Ok(out)
}

fn build_tlc_command(
    ctx: &TlcExecCtx<'_>,
    work_dir: &Path,
    meta_dir: &Path,
    allow_deadlock: bool,
) -> Command {
    let cp = build_classpath(ctx.toolchain);
    let lib_prop = build_tla_library_prop(work_dir, ctx.search_dirs);
    let mut cmd = Command::new(&ctx.toolchain.java_bin);
    crate::provers::common::sanitize_prover_env(&mut cmd);
    cmd.args(["-XX:-UsePerfData", "-Duser.language=en", "-Duser.country=US"]);
    if !lib_prop.is_empty() {
        cmd.arg(format!("-DTLA-Library={lib_prop}"));
    }
    let (gc_args, workers) = match ctx.profile {
        FormalProfile::Smoke => (&["-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC"][..], "1"),
        FormalProfile::Deep => (&["-XX:+UseParallelGC"][..], "auto"),
    };
    cmd.args(gc_args)
        .arg("-cp")
        .arg(&cp)
        .arg("tlc2.TLC")
        .args(["-tool", "-cleanup", "-metadir"])
        .arg(meta_dir);
    if allow_deadlock {
        cmd.arg("-deadlock");
    } else {
        cmd.args(["-coverage", "1"]);
    }
    cmd.args(["-workers", workers]);
    cmd
}

pub(crate) fn parse_tlc_tool_output(stdout: &str, stderr: &str) -> ParsedTlcOutput {
    let mut parsed = ParsedTlcOutput::default();
    let combined = format!("{stdout}\n{stderr}");
    let mut cursor = combined.as_str();
    let mut non_trace_text = String::new();
    while let Some(start) = cursor.find("@!@!@STARTMSG ") {
        if let Some(prefix) = cursor.get(..start) {
            non_trace_text.push_str(prefix);
        }
        let Some(after) = cursor.get(start + "@!@!@STARTMSG ".len()..) else {
            break;
        };
        let Some(hdr_end) = after.find("@!@!@") else {
            break;
        };
        let header = after.get(..hdr_end).map_or("", str::trim);
        let Some(body_start) = after.get(hdr_end + "@!@!@".len()..) else {
            break;
        };
        let Some(end_rel) = body_start.find("@!@!@ENDMSG ") else {
            break;
        };
        let body = body_start.get(..end_rel).map_or("", str::trim);
        process_tlc_message(header, body, &mut parsed);
        cursor = body_start.get(end_rel + "@!@!@ENDMSG ".len()..).unwrap_or("");
    }
    non_trace_text.push_str(cursor);
    if non_trace_text.contains("Semantic errors:")
        || non_trace_text.contains("Parse Error")
        || (non_trace_text.contains("SANY") && non_trace_text.contains("Encountered \""))
    {
        parsed.syntax_or_eval_error = true;
    }
    parsed
}

fn process_tlc_message(header: &str, body: &str, out: &mut ParsedTlcOutput) {
    let (code, sev) = parse_msg_header(header);
    match code {
        2199 => parse_state_counts(body, out),
        2772 | 2773 => parse_action_coverage_line(body, out),
        2107 | 2110 => record_invariant_violation(body, out),
        2111 => out.violated_targets.push("Deadlock".to_string()),
        2114 | 2116 => record_property_violation(code, body, out),
        2404 => {
            out.postcondition_failed = true;
            record_postcondition_failure(body, out);
        }
        _ => record_severity_error(code, sev, body, out),
    }
}

fn record_severity_error(code: u32, sev: u32, body: &str, out: &mut ParsedTlcOutput) {
    if sev == 0 || sev == 3 || code == 2217 {
        return;
    }
    if is_syntax_or_eval_code(code, body) {
        out.syntax_or_eval_error = true;
    }
    if out.error_snippets.len() < 6 {
        out.error_snippets.push(body.to_string());
    }
}

fn parse_msg_header(header: &str) -> (u32, u32) {
    let mut parts = header.split(':');
    let code = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let sev = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    (code, sev)
}

fn parse_state_counts(body: &str, out: &mut ParsedTlcOutput) {
    let nums = extract_grouped_u64s(body);
    if let Some(&total) = nums.first() {
        out.total_states = total;
    }
    if let Some(&distinct) = nums.get(1) {
        out.distinct_states = distinct;
    }
}

fn extract_grouped_u64s(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let mut buf = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            buf.push(ch);
        } else if ch != ',' || buf.is_empty() {
            if let Ok(v) = buf.parse::<u64>() {
                out.push(v);
            }
            buf.clear();
        }
    }
    if !buf.is_empty()
        && let Ok(v) = buf.parse::<u64>()
    {
        out.push(v);
    }
    out
}

fn parse_u64_grouped(raw: &str) -> Option<u64> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| c != ',' && c != '_')
        .collect();
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    cleaned.parse::<u64>().ok()
}

fn parse_action_coverage_line(body: &str, out: &mut ParsedTlcOutput) {
    let trimmed = body.trim();
    let Some((header_part, counts_str)) = trimmed.rsplit_once(">:") else {
        return;
    };
    let Some(rest) = header_part.strip_prefix('<') else {
        return;
    };
    let action_name = rest.split_whitespace().next().unwrap_or("").trim();
    if action_name.is_empty() {
        return;
    }
    let last_seg = counts_str.trim().split(':').next_back().unwrap_or("");
    let Some(count) = parse_u64_grouped(last_seg) else {
        out.syntax_or_eval_error = true;
        out.error_snippets
            .push(format!("unparseable TLC coverage count `{counts_str}`"));
        return;
    };
    let entry = out.action_counts.entry(action_name.to_string()).or_insert(0);
    *entry = entry.saturating_add(count);
    let loc_key = rest.trim().to_string();
    out.action_loc_counts
        .insert(loc_key, (action_name.to_string(), count));
}

fn record_invariant_violation(body: &str, out: &mut ParsedTlcOutput) {
    if let Some(after) = body.strip_prefix("Invariant ")
        && let Some(name) = after.split_whitespace().next()
    {
        out.violated_targets.push(name.trim_end_matches('.').to_string());
        return;
    }
    out.violated_targets.push(body.to_string());
}

fn record_property_violation(code: u32, body: &str, out: &mut ParsedTlcOutput) {
    if code == 2116 {
        out.temporal_property_violated = true;
    }
    for prefix in ["Action property ", "Property ", "Temporal property "] {
        if let Some(after) = body.strip_prefix(prefix)
            && let Some(name) = after.split_whitespace().next()
        {
            out.violated_targets.push(name.trim_end_matches('.').to_string());
            return;
        }
    }
    out.violated_targets.push("TemporalProperty".to_string());
}

fn record_postcondition_failure(body: &str, out: &mut ParsedTlcOutput) {
    if let Some(after) = body.strip_prefix("Postcondition ")
        && let Some(name) = after.split_whitespace().next()
    {
        out.violated_targets.push(name.to_string());
    } else {
        out.violated_targets.push("Postcondition".to_string());
    }
}

fn is_syntax_or_eval_code(code: u32, body: &str) -> bool {
    matches!(
        code,
        2100 | 2101 | 2102 | 2108 | 2113 | 2115 | 2124 | 2145 | 2146 | 2259 | 2260
    ) || body.contains("Semantic errors")
        || body.contains("Configuration file")
        || body.contains("configuration file")
        || body.contains("File not found")
        || body.contains("Parsing failed")
        || body.contains("Attempted to ")
        || body.contains("Cannot find")
        || body.contains("Division by zero")
}

struct VerdictTarget<'a> {
    module_name: &'a str,
    cfg_path: String,
    exit_code: i32,
}

fn evaluate_tlc_verdict(
    target: VerdictTarget<'_>,
    tlc_out: &ParsedTlcOutput,
    cfg_meta: &CfgMetadata,
    require_action_coverage: bool,
) -> TlcRunVerdict {
    if tlc_out.syntax_or_eval_error {
        return TlcRunVerdict {
            module_name: target.module_name.to_string(),
            cfg_path: target.cfg_path,
            passed: false,
            cache_hit: false,
            exit_code: target.exit_code,
            total_states: tlc_out.total_states,
            distinct_states: tlc_out.distinct_states,
            violated_targets: tlc_out.violated_targets.clone(),
            zero_hit_actions: Vec::new(),
            action_counts: tlc_out.action_counts.clone(),
            diagnostic: Some(format!(
                "TLC syntax/config/evaluation error: {}",
                tlc_out.error_snippets.join(" | ")
            )),
        };
    }

    match &cfg_meta.expectation {
        TestExpectation::Violation { target: exp } => {
            evaluate_expected_violation(target, tlc_out, cfg_meta, exp)
        }
        TestExpectation::Pass => {
            evaluate_expected_pass(target, tlc_out, cfg_meta, require_action_coverage)
        }
    }
}

fn evaluate_expected_violation(
    target: VerdictTarget<'_>,
    tlc_out: &ParsedTlcOutput,
    cfg_meta: &CfgMetadata,
    expected_name: &str,
) -> TlcRunVerdict {
    let mut effective_targets = tlc_out.violated_targets.clone();
    if tlc_out.temporal_property_violated
        && cfg_meta.properties.len() == 1
        && !effective_targets.contains(&cfg_meta.properties[0])
    {
        effective_targets.push(cfg_meta.properties[0].clone());
    }
    let matched =
        target.exit_code != 0 && effective_targets.iter().any(|v| v == expected_name);
    let diagnostic = if matched {
        None
    } else if target.exit_code == 0 || effective_targets.is_empty() {
        Some(format!(
            "expected violation of `{expected_name}`, but TLC exited {} with no matching violation",
            target.exit_code
        ))
    } else {
        Some(format!(
            "expected violation of `{expected_name}`, but TLC violated `{}`",
            effective_targets.join(", ")
        ))
    };
    TlcRunVerdict {
        module_name: target.module_name.to_string(),
        cfg_path: target.cfg_path,
        passed: matched,
        cache_hit: false,
        exit_code: target.exit_code,
        total_states: tlc_out.total_states,
        distinct_states: tlc_out.distinct_states,
        violated_targets: effective_targets,
        zero_hit_actions: Vec::new(),
        action_counts: tlc_out.action_counts.clone(),
        diagnostic,
    }
}

fn evaluate_expected_pass(
    target: VerdictTarget<'_>,
    tlc_out: &ParsedTlcOutput,
    cfg_meta: &CfgMetadata,
    require_action_coverage: bool,
) -> TlcRunVerdict {
    let zero_hit_actions = collect_zero_hit_actions(tlc_out, cfg_meta);

    let (is_ok, diagnostic) = if target.exit_code != 0 || !tlc_out.violated_targets.is_empty() {
        let detail = if tlc_out.violated_targets.is_empty() {
            tlc_out.error_snippets.join(" | ")
        } else {
            format!("violated: {}", tlc_out.violated_targets.join(", "))
        };
        (
            false,
            Some(format!("TLC failed (exit {}): {detail}", target.exit_code)),
        )
    } else if tlc_out.distinct_states == 0 {
        (
            false,
            Some("vacuous specification: 0 distinct reachable states".to_string()),
        )
    } else if require_action_coverage && !zero_hit_actions.is_empty() {
        (
            false,
            Some(format!(
                "zero-count action coverage vacuity: {}",
                zero_hit_actions.join(", ")
            )),
        )
    } else {
        (true, None)
    };

    TlcRunVerdict {
        module_name: target.module_name.to_string(),
        cfg_path: target.cfg_path,
        passed: is_ok,
        cache_hit: false,
        exit_code: target.exit_code,
        total_states: tlc_out.total_states,
        distinct_states: tlc_out.distinct_states,
        violated_targets: tlc_out.violated_targets.clone(),
        zero_hit_actions,
        action_counts: tlc_out.action_counts.clone(),
        diagnostic,
    }
}

fn collect_zero_hit_actions(tlc_out: &ParsedTlcOutput, cfg_meta: &CfgMetadata) -> Vec<String> {
    let mut zeros = Vec::new();
    for (loc, (action_name, count)) in &tlc_out.action_loc_counts {
        if *count != 0 {
            continue;
        }
        let allowed = cfg_meta
            .allow_unreachable_actions
            .iter()
            .any(|a| {
                a == action_name
                    || loc
                        .split("of module ")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().next())
                        .is_some_and(|m| m.trim_end_matches([',', '.', ')']) == a)
            });
        if !allowed {
            zeros.push(action_name.clone());
        }
    }
    zeros.sort();
    zeros.dedup();
    zeros
}

fn build_classpath(tc: &TlcToolchain) -> String {
    let sep = if cfg!(windows) { ";" } else { ":" };
    match &tc.community_jar {
        Some(cm) => format!("{}{sep}{}", tc.tlc_jar.display(), cm.display()),
        None => tc.tlc_jar.display().to_string(),
    }
}

fn build_tla_library_prop(work_dir: &Path, search_dirs: &[PathBuf]) -> String {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut dirs = vec![work_dir.display().to_string()];
    for d in search_dirs {
        let resolved = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
        let s = resolved.display().to_string();
        if !dirs.contains(&s) {
            dirs.push(s);
        }
    }
    dirs.join(sep)
}

fn compute_tlc_cache_key(
    ctx: &TlcExecCtx<'_>,
    closure_blake3: &str,
    cfg_bytes: &[u8],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:formal-tlc:v3\0");
    hasher.update(ctx.toolchain.toolchain_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(closure_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(blake3::hash(cfg_bytes).as_bytes());
    hasher.update(b"\0");
    hasher.update(format!("{:?}", ctx.profile).as_bytes());
    hasher.update(b"\0");
    hasher.update(if ctx.formal_cfg.require_action_coverage {
        b"cov1"
    } else {
        b"cov0"
    });
    hasher.finalize().to_hex().to_string()
}

pub(crate) fn open_cache(ctx: &TlcExecCtx<'_>) -> Option<SlotCache> {
    if !ctx.use_cache || !ctx.daemon_cfg.enabled {
        return None;
    }
    Some(SlotCache::open_lossy(
        ctx.repo_root,
        ctx.daemon_cfg.cache_dir.as_deref(),
    ))
}

pub(crate) fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn cached_pass_verdict(module_name: &str, cfg_path: String) -> TlcRunVerdict {
    TlcRunVerdict {
        module_name: module_name.to_string(),
        cfg_path,
        passed: true,
        cache_hit: true,
        exit_code: 0,
        total_states: 0,
        distinct_states: 0,
        violated_targets: Vec::new(),
        zero_hit_actions: Vec::new(),
        action_counts: BTreeMap::new(),
        diagnostic: None,
    }
}
