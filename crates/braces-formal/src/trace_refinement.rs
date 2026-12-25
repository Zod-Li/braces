use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use braces_db::CacheTelemetry;
use braces_ir::FormalProfile;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;

use crate::FormalError;
use crate::discovery::DiscoveredSpec;
use crate::scanner::{CfgMetadata, SpecClosure, parse_cfg_metadata, scan_spec_closure};
use crate::tlc_runner::{
    TlcExecCtx, invoke_tlc_process, open_cache, parse_tlc_tool_output, rel_display,
};

const TRACE_CACHE_SLOT_ID: &str = "braces-formal-trace-v3";
const LITERAL_TRACE_MAX_STEPS: usize = 500;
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

/// Verifies that every step of a JSONL trace refines `spec` under TLC (`-deadlock` + `POSTCONDITION BracesTraceAccepted`).
pub fn verify_spec_trace(
    ctx: &TlcExecCtx<'_>,
    spec: &DiscoveredSpec,
    trace_path: &Path,
) -> Result<TraceVerifyReport, FormalError> {
    let trace_bytes = fs::read(trace_path)?;
    let frames = parse_jsonl_frames(&trace_bytes)?;
    let closure = scan_spec_closure(&spec.tla_path, ctx.search_dirs)?;
    let cfg_meta = load_base_cfg_metadata(spec)?;
    let rel_trace = rel_display(ctx.repo_root, trace_path);
    let custom_closure = scan_optional_custom_trace(spec, ctx.search_dirs)?;

    if spec.custom_trace_tla.is_none() {
        validate_auto_trace_frames(&frames, &closure.variables)?;
    }

    let cache = open_cache(ctx);
    let slot_id = [TRACE_CACHE_SLOT_ID, ":", &rel_trace].concat();
    let cache_key =
        compute_trace_cache_key(ctx, &closure, custom_closure.as_ref(), spec, &trace_bytes)?;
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

fn validate_auto_trace_frames(frames: &[Value], variables: &[String]) -> Result<(), FormalError> {
    let known: BTreeSet<&str> = variables.iter().map(String::as_str).collect();
    for (idx, frame) in frames.iter().enumerate() {
        let Some(map) = frame.as_object() else {
            return Err(FormalError::TraceRefinementFailed(format!(
                "frame {} is not a JSON object",
                idx + 1
            )));
        };
        if map.is_empty() {
            return Err(FormalError::TraceRefinementFailed(format!(
                "frame {} is an empty JSON object; auto trace refinement requires at least one state variable",
                idx + 1
            )));
        }
        for key in map.keys() {
            if !known.contains(key.as_str()) {
                return Err(FormalError::TraceRefinementFailed(format!(
                    "frame {} contains unknown state variable `{key}` not declared in spec VARIABLES (use `<Spec>Trace.tla` for custom schemas)",
                    idx + 1
                )));
            }
        }
    }
    Ok(())
}

fn run_staged_trace_inputs(
    ctx: &TlcExecCtx<'_>,
    inputs: TraceRunInputs<'_>,
) -> Result<TraceVerifyReport, FormalError> {
    let stage = TempDir::new()?;
    stage_closure_files(inputs.closure, stage.path())?;
    if let Some(custom_c) = inputs.custom_closure {
        stage_closure_files(custom_c, stage.path())?;
    }
    let use_ndjson = inputs.frames.len() > LITERAL_TRACE_MAX_STEPS;
    if use_ndjson && ctx.toolchain.community_jar.is_none() {
        return Err(FormalError::ToolchainMissing(format!(
            "trace `{}` has {} steps (> {LITERAL_TRACE_MAX_STEPS}); `CommunityModules-deps.jar` is required for `ndJsonDeserialize`",
            inputs.rel_trace,
            inputs.frames.len()
        )));
    }
    write_trace_data_module(stage.path(), inputs.frames, use_ndjson)?;

    let (harness_tla, harness_cfg) =
        prepare_trace_harness(stage.path(), inputs.spec, inputs.closure, inputs.cfg_meta)?;

    let normalized_trace_path = write_normalized_jsonl(stage.path(), inputs.frames)?;
    let trace_env_val = normalized_trace_path.to_string_lossy().to_string();
    let extra_env: Vec<(&str, &str)> = if use_ndjson {
        vec![("BRACES_TRACE_PATH", trace_env_val.as_str())]
    } else {
        Vec::new()
    };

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
    let diagnostic = if is_ok {
        None
    } else {
        Some(build_trace_failure_diagnostic(output.exit_code, &tlc_out))
    };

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

fn parse_jsonl_frames(bytes: &[u8]) -> Result<Vec<Value>, FormalError> {
    let text = String::from_utf8_lossy(bytes);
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
    if frames.is_empty() {
        return Err(FormalError::TraceRefinementFailed(
            "JSONL trace file contains 0 frames".to_string(),
        ));
    }
    Ok(frames)
}

fn load_base_cfg_metadata(spec: &DiscoveredSpec) -> Result<CfgMetadata, FormalError> {
    let Some(cfg_path) = spec.smoke_cfg.as_ref().or(spec.deep_cfg.as_ref()) else {
        return Ok(CfgMetadata::default());
    };
    let raw = fs::read_to_string(cfg_path)?;
    parse_cfg_metadata(&raw)
}

fn stage_closure_files(closure: &SpecClosure, stage_dir: &Path) -> Result<(), FormalError> {
    for (mod_name, src_path) in &closure.closure_files {
        let dst = stage_dir.join(format!("{mod_name}.tla"));
        fs::copy(src_path, dst)?;
    }
    Ok(())
}

fn write_trace_data_module(
    stage_dir: &Path,
    frames: &[Value],
    use_ndjson: bool,
) -> Result<(), FormalError> {
    let mut tla = String::from("---- MODULE BracesTraceData ----\n");
    if use_ndjson {
        tla.push_str("EXTENDS Naturals, Sequences, TLC, Json, IOUtils\n");
        tla.push_str("TraceLog == ndJsonDeserialize(IOEnv.BRACES_TRACE_PATH)\n");
    } else {
        tla.push_str("EXTENDS Naturals, Sequences, TLC\n");
        tla.push_str("TraceLog == <<\n");
        for (i, frame) in frames.iter().enumerate() {
            let encoded = encode_json_as_tla(frame)?;
            let sep = if i + 1 < frames.len() { "," } else { "" };
            let _ = writeln!(tla, "  {encoded}{sep}");
        }
        tla.push_str(">>\n");
    }
    tla.push_str("====\n");
    fs::write(stage_dir.join("BracesTraceData.tla"), tla)?;
    Ok(())
}

fn encode_json_as_tla(val: &Value) -> Result<String, FormalError> {
    match val {
        Value::Null => Ok("\"null\"".to_string()),
        Value::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_string()),
        Value::Number(n) => encode_json_number(n),
        Value::String(s) => Ok(encode_tla_string(s)),
        Value::Array(arr) => encode_json_array(arr),
        Value::Object(map) => encode_json_object(map),
    }
}

fn encode_json_number(n: &serde_json::Number) -> Result<String, FormalError> {
    if let Some(i) = n.as_i64() {
        return Ok(i.to_string());
    }
    if let Some(u) = n.as_u64() {
        return Ok(u.to_string());
    }
    Err(FormalError::TraceRefinementFailed(format!(
        "non-integer numeric value `{n}` is not supported in TLA+ trace literal"
    )))
}

fn encode_json_array(arr: &[Value]) -> Result<String, FormalError> {
    let mut elems = Vec::with_capacity(arr.len());
    for item in arr {
        elems.push(encode_json_as_tla(item)?);
    }
    Ok(format!("<< {} >>", elems.join(", ")))
}

fn encode_json_object(map: &serde_json::Map<String, Value>) -> Result<String, FormalError> {
    if map.is_empty() {
        return Ok("[__k \\in {} |-> FALSE]".to_string());
    }
    let mut pairs = Vec::with_capacity(map.len());
    for (k, v) in map {
        let k_lit = encode_tla_string(k);
        let v_lit = encode_json_as_tla(v)?;
        pairs.push(format!("({k_lit} :> {v_lit})"));
    }
    Ok(format!("({})", pairs.join(" @@ ")))
}

fn encode_tla_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn prepare_trace_harness(
    stage_dir: &Path,
    spec: &DiscoveredSpec,
    closure: &SpecClosure,
    cfg_meta: &CfgMetadata,
) -> Result<(PathBuf, PathBuf), FormalError> {
    if let Some(custom_tla) = &spec.custom_trace_tla {
        let name = custom_tla
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let dst_tla = stage_dir.join(&name);
        fs::copy(custom_tla, &dst_tla)?;
        let stem = custom_tla
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Trace");
        let custom_cfg = custom_tla.with_extension("cfg");
        let dst_cfg = stage_dir.join(format!("{stem}.cfg"));
        if custom_cfg.is_file() {
            fs::copy(&custom_cfg, &dst_cfg)?;
        } else {
            fs::write(&dst_cfg, render_auto_trace_cfg(cfg_meta)?)?;
        }
        return Ok((dst_tla, dst_cfg));
    }

    let tla_body = render_auto_trace_tla(closure, cfg_meta)?;
    let cfg_body = render_auto_trace_cfg(cfg_meta)?;
    let tla_path = stage_dir.join("BracesAutoTrace.tla");
    let cfg_path = stage_dir.join("BracesAutoTrace.cfg");
    fs::write(&tla_path, tla_body)?;
    fs::write(&cfg_path, cfg_body)?;
    Ok((tla_path, cfg_path))
}

fn render_auto_trace_tla(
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
        let c_decls: Vec<&str> = closure
            .constants
            .iter()
            .map(|c| c.raw_decl.as_str())
            .collect();
        let _ = writeln!(out, "CONSTANTS {}", c_decls.join(", "));
    }
    let _ = writeln!(out, "VARIABLES {}, __braces_idx", closure.variables.join(", "));
    let _ = writeln!(out, "LOCAL __BracesUser == INSTANCE {}", closure.root_module);

    write_match_predicates(&mut out, &closure.variables);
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

fn write_match_predicates(out: &mut String, variables: &[String]) {
    let allowed_set = variables
        .iter()
        .map(|v| format!("\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str("BracesMatchCurr(__braces_frame) ==\n");
    let _ = writeln!(
        out,
        "  /\\ DOMAIN __braces_frame # {{}} /\\ DOMAIN __braces_frame \\subseteq {{{allowed_set}}}"
    );
    for v in variables {
        let _ = writeln!(
            out,
            "  /\\ (\"{v}\" \\in DOMAIN __braces_frame => {v} = __braces_frame[\"{v}\"])"
        );
    }
    out.push_str("BracesMatchNext(__braces_frame) ==\n");
    let _ = writeln!(
        out,
        "  /\\ DOMAIN __braces_frame # {{}} /\\ DOMAIN __braces_frame \\subseteq {{{allowed_set}}}"
    );
    for v in variables {
        let _ = writeln!(
            out,
            "  /\\ (\"{v}\" \\in DOMAIN __braces_frame => {v}' = __braces_frame[\"{v}\"])"
        );
    }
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
    out.push_str("INIT BracesTraceInit\n");
    out.push_str("NEXT BracesTraceNext\n");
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
        return format!(
            "trace violated spec invariant/property: {}",
            parsed.violated_targets.join(", ")
        );
    }
    if !parsed.error_snippets.is_empty() {
        return format!(
            "TLC trace error (exit {exit_code}): {}",
            parsed.error_snippets.join(" | ")
        );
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
    hasher.update(b"braces:formal-trace:v3\0");
    hasher.update(ctx.toolchain.toolchain_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(closure.closure_blake3.as_bytes());
    hasher.update(b"\0");
    if let Some(cfg_p) = spec.smoke_cfg.as_ref().or(spec.deep_cfg.as_ref()) {
        hasher.update(blake3::hash(&fs::read(cfg_p)?).as_bytes());
    }
    hasher.update(b"\0");
    if let Some(cc) = custom_closure {
        hasher.update(cc.closure_blake3.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(custom) = &spec.custom_trace_tla {
        let custom_cfg = custom.with_extension("cfg");
        if custom_cfg.is_file() {
            hasher.update(blake3::hash(&fs::read(custom_cfg)?).as_bytes());
        }
    }
    hasher.update(b"\0");
    hasher.update(blake3::hash(trace_bytes).as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}
