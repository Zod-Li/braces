use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use braces_db::CacheTelemetry;
use braces_ir::{FormalProfile, read_bounded_regular_file};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;

use crate::FormalError;
use crate::discovery::DiscoveredSpec;
use crate::scanner::{CfgMetadata, SpecClosure, parse_cfg_metadata, scan_spec_closure};
use crate::tlc_runner::{
    TlcExecCtx, invoke_tlc_process, open_cache, parse_tlc_tool_output, rel_display,
};

const TRACE_CACHE_SLOT_ID: &str = "braces-formal-trace-v4";
const MAX_TRACE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CFG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const BRACES_HIGHWATER_REGISTER: u32 = 99_731;

/// Structured conformance verdict from verifying a JSONL execution trace against a TLA+ spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceVerifyReport {
    pub spec_module: String,
    pub trace_path: String,
    pub trace_len: usize,
    pub passed: bool,
    pub cache_hit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Verifies that every step of an NDJSON trace refines `spec` under TLC via unified `Json.tla`
/// `ndJsonDeserialize` (zero hand-rolled literal encoder, strict all-`VARIABLES` presence check).
pub fn verify_spec_trace(
    ctx: &TlcExecCtx<'_>,
    spec: &DiscoveredSpec,
    trace_path: &Path,
) -> Result<TraceVerifyReport, FormalError> {
    let raw_trace = read_bounded_regular_file(trace_path, MAX_TRACE_FILE_BYTES, "trace file")
        .map_err(|e| FormalError::TraceRefinementFailed(e.to_string()))?;
    let raw_frames = parse_jsonl_frames(raw_trace.as_bytes())?;
    let closure = scan_spec_closure(&spec.tla_path, ctx.search_dirs)?;
    let cfg_meta = load_base_cfg_metadata(spec)?;
    let rel_trace = rel_display(ctx.repo_root, trace_path);
    let custom_closure = scan_optional_custom_trace(spec, ctx.search_dirs)?;

    let frames = if spec.custom_trace_tla.is_none() {
        validate_and_normalize_trace_frames(&raw_frames, &closure.variables)?
    } else {
        raw_frames
    };

    let cache = open_cache(ctx);
    let slot_id = [TRACE_CACHE_SLOT_ID, ":", &rel_trace].concat();
    let cache_key = compute_trace_cache_key(
        ctx,
        &closure,
        custom_closure.as_ref(),
        spec,
        raw_trace.as_bytes(),
    )?;
    if let Some(c) = cache.as_ref()
        && c.check_toolchain_pass(&slot_id, &cache_key)
    {
        return Ok(TraceVerifyReport {
            spec_module: spec.module_name.clone(),
            trace_path: rel_trace,
            trace_len: frames.len(),
            passed: true,
            cache_hit: true,
            diagnostic: None,
        });
    }

    let inputs = TraceRunInputs {
        spec,
        frames: &frames,
        closure: &closure,
        custom_closure: custom_closure.as_ref(),
        cfg_meta: &cfg_meta,
        rel_trace,
    };
    let report = run_staged_trace_inputs(ctx, inputs)?;
    if report.passed
        && let Some(c) = cache.as_ref()
    {
        let mut tel = CacheTelemetry::default();
        c.try_record_toolchain_pass(&slot_id, &cache_key, &mut tel);
    }
    Ok(report)
}

/// Validates every NDJSON frame against all declared spec `VARIABLES`, unwrapping `turmoil`/`madsim`/
/// `shuttle`/`loom` `{ "state": { ... } }` wrappers when present, and failing closed on any missing variable.
pub fn validate_and_normalize_trace_frames(
    frames: &[Value],
    variables: &[String],
) -> Result<Vec<Value>, FormalError> {
    if variables.is_empty() {
        return Err(FormalError::TraceRefinementFailed(
            "spec declares no top-level VARIABLES for automatic trace refinement".into(),
        ));
    }
    let known: BTreeSet<&str> = variables.iter().map(String::as_str).collect();
    let mut normalized = Vec::with_capacity(frames.len());
    for (idx, frame) in frames.iter().enumerate() {
        let state_obj = extract_frame_state_object(frame, idx + 1, &known)?;
        for var in variables {
            if !state_obj.contains_key(var) {
                return Err(FormalError::TraceRefinementFailed(format!(
                    "frame {} is missing declared spec VARIABLE `{var}` (all VARIABLES are required to prevent hidden-state guessing)",
                    idx + 1
                )));
            }
        }
        for key in state_obj.keys() {
            if !known.contains(key.as_str()) {
                return Err(FormalError::TraceRefinementFailed(format!(
                    "frame {} contains unknown state variable `{key}` not declared in spec VARIABLES",
                    idx + 1
                )));
            }
        }
        normalized.push(Value::Object(state_obj.clone()));
    }
    Ok(normalized)
}

fn extract_frame_state_object<'a>(
    frame: &'a Value,
    line_no: usize,
    known: &BTreeSet<&str>,
) -> Result<&'a serde_json::Map<String, Value>, FormalError> {
    let Some(map) = frame.as_object() else {
        return Err(FormalError::TraceRefinementFailed(format!(
            "frame {line_no} is not a JSON object"
        )));
    };
    if let Some(inner) = map.get("state").and_then(Value::as_object)
        && !known.contains("state")
    {
        return Ok(inner);
    }
    if map.is_empty() {
        return Err(FormalError::TraceRefinementFailed(format!(
            "frame {line_no} is an empty JSON object"
        )));
    }
    Ok(map)
}

/// Renders the unified `BracesTraceData.tla` module using `Json.tla` `ndJsonDeserialize` for all trace sizes.
#[must_use]
pub fn render_unified_trace_data_tla() -> String {
    [
        "---- MODULE BracesTraceData ----",
        "EXTENDS Naturals, Sequences, TLC, Json, IOUtils",
        "TraceLog == ndJsonDeserialize(IOEnv.BRACES_TRACE_PATH)",
        "====",
        "",
    ]
    .join("\n")
}

/// Renders `BracesAutoTrace.tla` with exact `DOMAIN __braces_frame = { ... }` and unconditional variable bindings.
pub fn render_auto_trace_tla(
    closure: &SpecClosure,
    cfg_meta: &CfgMetadata,
) -> Result<String, FormalError> {
    if closure.variables.is_empty() {
        return Err(FormalError::TraceRefinementFailed(format!(
            "spec `{}` declares no top-level VARIABLES for automatic trace refinement",
            closure.root_module
        )));
    }
    if cfg_meta.specification.is_some() && (cfg_meta.init.is_none() || cfg_meta.next.is_none()) {
        return Err(FormalError::TraceRefinementFailed(format!(
            "spec `{}` uses `SPECIFICATION` without explicit `INIT`/`NEXT`; provide `<Spec>Trace.tla` or declare `INIT` and `NEXT` in `.cfg`",
            closure.root_module
        )));
    }
    let init_op = cfg_meta.init.as_deref().unwrap_or("Init");
    let next_op = cfg_meta.next.as_deref().unwrap_or("Next");
    let mut out = String::from("---- MODULE BracesAutoTrace ----\n");
    out.push_str("EXTENDS Naturals, Sequences, TLC, BracesTraceData\n");
    if !closure.constants.is_empty() {
        let c_decls: Vec<&str> = closure.constants.iter().map(|c| c.raw_decl.as_str()).collect();
        let _ = writeln!(out, "CONSTANTS {}", c_decls.join(", "));
    }
    let _ = writeln!(out, "VARIABLES {}, __braces_idx", closure.variables.join(", "));
    let _ = writeln!(out, "LOCAL __BracesUser == INSTANCE {}", closure.root_module);

    write_strict_match_predicates(&mut out, &closure.variables);
    let reg = BRACES_HIGHWATER_REGISTER;
    let _ = writeln!(
        out,
        "BracesTraceInit == /\\ __braces_idx = 1 /\\ __BracesUser!{init_op} /\\ BracesMatchCurr(TraceLog[1]) /\\ TLCSet({reg}, 1)"
    );
    let _ = writeln!(
        out,
        "BracesTraceNext == /\\ __braces_idx < Len(TraceLog) /\\ __braces_idx' = __braces_idx + 1 /\\ __BracesUser!{next_op} /\\ BracesMatchNext(TraceLog[__braces_idx + 1]) /\\ TLCSet({reg}, IF __braces_idx + 1 > TLCGet({reg}) THEN __braces_idx + 1 ELSE TLCGet({reg}))"
    );
    for inv in &cfg_meta.invariants {
        let _ = writeln!(out, "BracesInv_{inv} == __BracesUser!{inv}");
    }
    let _ = writeln!(out, "BracesTraceAccepted == TLCGet({reg}) = Len(TraceLog)");
    out.push_str("====\n");
    Ok(out)
}

fn write_strict_match_predicates(out: &mut String, variables: &[String]) {
    let required_set = variables
        .iter()
        .map(|v| format!("\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str("BracesMatchCurr(__braces_frame) ==\n");
    let _ = writeln!(out, "  /\\ DOMAIN __braces_frame = {{{required_set}}}");
    for v in variables {
        let _ = writeln!(out, "  /\\ {v} = __braces_frame[\"{v}\"]");
    }
    out.push_str("BracesMatchNext(__braces_frame) ==\n");
    let _ = writeln!(out, "  /\\ DOMAIN __braces_frame = {{{required_set}}}");
    for v in variables {
        let _ = writeln!(out, "  /\\ {v}' = __braces_frame[\"{v}\"]");
    }
}

struct TraceRunInputs<'a> {
    spec: &'a DiscoveredSpec,
    frames: &'a [Value],
    closure: &'a SpecClosure,
    custom_closure: Option<&'a SpecClosure>,
    cfg_meta: &'a CfgMetadata,
    rel_trace: String,
}

fn scan_optional_custom_trace(
    spec: &DiscoveredSpec,
    search_dirs: &[PathBuf],
) -> Result<Option<SpecClosure>, FormalError> {
    let Some(custom_tla) = &spec.custom_trace_tla else {
        return Ok(None);
    };
    let mut dirs = search_dirs.to_vec();
    if let Some(parent) = custom_tla.parent() {
        dirs.push(parent.to_path_buf());
    }
    Ok(Some(scan_spec_closure(custom_tla, &dirs)?))
}

fn run_staged_trace_inputs(
    ctx: &TlcExecCtx<'_>,
    inputs: TraceRunInputs<'_>,
) -> Result<TraceVerifyReport, FormalError> {
    if ctx.toolchain.community_jar.is_none() {
        return Err(FormalError::ToolchainMissing(format!(
            "trace `{}` requires `CommunityModules-deps.jar` for unified `Json.tla` `ndJsonDeserialize`",
            inputs.rel_trace
        )));
    }
    let stage = TempDir::new()?;
    stage_closure_files(inputs.closure, stage.path())?;
    if let Some(custom_c) = inputs.custom_closure {
        stage_closure_files(custom_c, stage.path())?;
    }
    fs::write(stage.path().join("BracesTraceData.tla"), render_unified_trace_data_tla())?;

    let (harness_tla, harness_cfg) =
        prepare_trace_harness(stage.path(), inputs.spec, inputs.closure, inputs.cfg_meta)?;
    let normalized_trace_path = write_normalized_jsonl(stage.path(), inputs.frames)?;
    let trace_env_val = normalized_trace_path.to_string_lossy().to_string();
    let extra_env = vec![("BRACES_TRACE_PATH", trace_env_val.as_str())];

    let trace_ctx = TlcExecCtx {
        profile: FormalProfile::Smoke,
        ..*ctx
    };
    let output = invoke_tlc_process(&trace_ctx, &harness_tla, &harness_cfg, true, &extra_env)?;
    let tlc_out = parse_tlc_tool_output(&output.stdout, &output.stderr);
    let is_ok = output.exit_code == 0
        && !tlc_out.syntax_or_eval_error
        && !tlc_out.postcondition_failed
        && tlc_out.violated_targets.is_empty()
        && tlc_out.distinct_states > 0;
    let diagnostic = (!is_ok).then(|| build_trace_failure_diagnostic(output.exit_code, &tlc_out));

    Ok(TraceVerifyReport {
        spec_module: inputs.spec.module_name.clone(),
        trace_path: inputs.rel_trace,
        trace_len: inputs.frames.len(),
        passed: is_ok,
        cache_hit: false,
        diagnostic,
    })
}

fn write_normalized_jsonl(stage_dir: &Path, frames: &[Value]) -> Result<PathBuf, FormalError> {
    let mut buf = String::new();
    for frame in frames {
        buf.push_str(&serde_json::to_string(frame)?);
        buf.push('\n');
    }
    let out = stage_dir.join("braces_normalized_trace.jsonl");
    fs::write(&out, buf)?;
    Ok(out)
}

/// Parses NDJSON trace bytes into JSON object frames, rejecting invalid UTF-8 and preserving `null` vs `"null"`.
pub fn parse_jsonl_frames(bytes: &[u8]) -> Result<Vec<Value>, FormalError> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        FormalError::TraceRefinementFailed(format!("trace file contains invalid UTF-8: {e}"))
    })?;
    let mut frames = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            FormalError::TraceRefinementFailed(format!("line {} invalid JSON: {e}", idx + 1))
        })?;
        if !val.is_object() {
            return Err(FormalError::TraceRefinementFailed(format!(
                "line {} must be a JSON object",
                idx + 1
            )));
        }
        frames.push(val);
    }
    if frames.len() < 2 {
        return Err(FormalError::TraceRefinementFailed(format!(
            "JSONL trace file must contain at least 2 frames for transition refinement (got {})",
            frames.len()
        )));
    }
    Ok(frames)
}

fn load_base_cfg_metadata(spec: &DiscoveredSpec) -> Result<CfgMetadata, FormalError> {
    let Some(cfg_path) = spec.smoke_cfg.as_ref().or(spec.deep_cfg.as_ref()) else {
        return Ok(CfgMetadata::default());
    };
    let raw = read_bounded_regular_file(cfg_path, MAX_CFG_FILE_BYTES, "TLA+ cfg")
        .map_err(|e| FormalError::ConfigPragma(e.to_string()))?;
    parse_cfg_metadata(&raw)
}

fn stage_closure_files(closure: &SpecClosure, stage_dir: &Path) -> Result<(), FormalError> {
    for (mod_name, src_path) in &closure.closure_files {
        let meta = fs::symlink_metadata(src_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(FormalError::SpecSyntax(format!(
                "refusing symlink or non-regular closure module `{}`",
                src_path.display()
            )));
        }
        if meta.len() > MAX_CFG_FILE_BYTES.saturating_mul(2) {
            return Err(FormalError::SpecSyntax(format!(
                "closure module `{}` exceeds max allowed size",
                src_path.display()
            )));
        }
        fs::copy(src_path, stage_dir.join(format!("{mod_name}.tla")))?;
    }
    Ok(())
}

fn prepare_trace_harness(
    stage_dir: &Path,
    spec: &DiscoveredSpec,
    closure: &SpecClosure,
    cfg_meta: &CfgMetadata,
) -> Result<(PathBuf, PathBuf), FormalError> {
    if let Some(custom_tla) = &spec.custom_trace_tla {
        let name = custom_tla.file_name().unwrap_or_default().to_string_lossy().to_string();
        let dst_tla = stage_dir.join(&name);
        fs::copy(custom_tla, &dst_tla)?;
        let stem = custom_tla.file_stem().and_then(|s| s.to_str()).unwrap_or("Trace");
        let custom_cfg = custom_tla.with_extension("cfg");
        let dst_cfg = stage_dir.join(format!("{stem}.cfg"));
        if custom_cfg.is_file() {
            fs::copy(&custom_cfg, &dst_cfg)?;
        } else {
            fs::write(&dst_cfg, render_auto_trace_cfg(cfg_meta)?)?;
        }
        return Ok((dst_tla, dst_cfg));
    }
    let tla_path = stage_dir.join("BracesAutoTrace.tla");
    let cfg_path = stage_dir.join("BracesAutoTrace.cfg");
    fs::write(&tla_path, render_auto_trace_tla(closure, cfg_meta)?)?;
    fs::write(&cfg_path, render_auto_trace_cfg(cfg_meta)?)?;
    Ok((tla_path, cfg_path))
}

fn render_auto_trace_cfg(cfg_meta: &CfgMetadata) -> Result<String, FormalError> {
    let mut out = String::new();
    if !cfg_meta.constant_lines.is_empty() {
        out.push_str("CONSTANTS\n");
        for line in &cfg_meta.constant_lines {
            if line.contains("<-") {
                return Err(FormalError::TraceRefinementFailed(format!(
                    "operator override `{line}` is not supported in automatic trace refinement; provide `<Spec>Trace.tla`"
                )));
            }
            let _ = writeln!(out, "  {line}");
        }
    }
    out.push_str("INIT BracesTraceInit\nNEXT BracesTraceNext\n");
    for inv in &cfg_meta.invariants {
        let _ = writeln!(out, "INVARIANT BracesInv_{inv}");
    }
    out.push_str("POSTCONDITION BracesTraceAccepted\n");
    Ok(out)
}

fn build_trace_failure_diagnostic(
    exit_code: i32,
    parsed: &crate::tlc_runner::ParsedTlcOutput,
) -> String {
    if parsed.postcondition_failed {
        return format!(
            "trace could not complete full refinement under spec (`POSTCONDITION BracesTraceAccepted` failed; reached {} distinct states)",
            parsed.distinct_states
        );
    }
    if !parsed.violated_targets.is_empty() {
        return format!("trace violated spec invariant/property: {}", parsed.violated_targets.join(", "));
    }
    if !parsed.error_snippets.is_empty() {
        return format!("TLC trace error (exit {exit_code}): {}", parsed.error_snippets.join(" | "));
    }
    format!("TLC trace verification failed with exit code {exit_code}")
}

fn compute_trace_cache_key(
    ctx: &TlcExecCtx<'_>,
    closure: &SpecClosure,
    custom_closure: Option<&SpecClosure>,
    spec: &DiscoveredSpec,
    trace_bytes: &[u8],
) -> Result<String, FormalError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:formal-trace:v4\0");
    hasher.update(ctx.toolchain.toolchain_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(closure.closure_blake3.as_bytes());
    hasher.update(b"\0");
    if let Some(cfg_p) = spec.smoke_cfg.as_ref().or(spec.deep_cfg.as_ref()) {
        let raw = read_bounded_regular_file(cfg_p, MAX_CFG_FILE_BYTES, "TLA+ cfg")
            .map_err(|e| FormalError::ConfigPragma(e.to_string()))?;
        hasher.update(blake3::hash(raw.as_bytes()).as_bytes());
    }
    hasher.update(b"\0");
    if let Some(cc) = custom_closure {
        hasher.update(cc.closure_blake3.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(custom) = &spec.custom_trace_tla {
        let custom_cfg = custom.with_extension("cfg");
        if custom_cfg.exists() || fs::symlink_metadata(&custom_cfg).is_ok() {
            let raw = read_bounded_regular_file(&custom_cfg, MAX_CFG_FILE_BYTES, "custom trace cfg")
                .map_err(|e| FormalError::ConfigPragma(e.to_string()))?;
            hasher.update(blake3::hash(raw.as_bytes()).as_bytes());
        }
    }
    hasher.update(b"\0");
    hasher.update(blake3::hash(trace_bytes).as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}
