use std::fs;
use std::path::Path;

use braces_ir::{
    DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint,
};
use serde::{Deserialize, Serialize};
use wasmi::{Config, Engine, Linker, Module, Store, TrapCode};

use crate::WasmHostError;

/// JSON payload written into plugin linear memory (`braces_plugin_abi_v1`).
#[derive(Debug, Clone, Serialize)]
pub struct PluginInputPayload<'a> {
    pub file_path: &'a str,
    pub language: &'a str,
    pub source: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
struct PluginRawFinding {
    rule_id: String,
    message: String,
    #[serde(default = "default_line")]
    line: u32,
    #[serde(default)]
    severity: Option<String>,
}

const fn default_line() -> u32 {
    1
}

/// Summary metrics emitted after executing a `.wasm` or `.wat` plugin across repository inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExecutionReport {
    pub plugin_path: String,
    pub fuel_limit: u64,
    pub fuel_consumed: u64,
    pub findings: Vec<DiagnosticFinding>,
}

/// Executes a `.wasm` or `.wat` diagnostic plugin under strict deterministic fuel metering.
pub fn execute_wasm_plugin(
    plugin_path: &Path,
    inputs: &[(&str, &str, &str)],
    fuel_limit: u64,
) -> Result<PluginExecutionReport, WasmHostError> {
    let raw_bytes = fs::read(plugin_path)?;
    let wasm_bytes = if is_wat_file(plugin_path) {
        wat::parse_bytes(&raw_bytes)?.into_owned()
    } else {
        raw_bytes
    };

    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, &wasm_bytes)
        .map_err(|e| WasmHostError::Runtime(format!("module load failed: {e}")))?;

    let mut store = Store::new(&engine, ());
    store
        .set_fuel(fuel_limit)
        .map_err(|e| WasmHostError::Runtime(format!("fuel setup failed: {e}")))?;

    let linker = <Linker<()>>::new(&engine);
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| map_wasmi_err(&e, fuel_limit))?;

    let mut findings = Vec::new();
    for &(file_path, language, source) in inputs {
        let payload = PluginInputPayload {
            file_path,
            language,
            source,
        };
        run_single_plugin_input(instance, &mut store, fuel_limit, &payload, &mut findings)?;
    }

    let remaining = store.get_fuel().unwrap_or(0);
    Ok(PluginExecutionReport {
        plugin_path: plugin_path.display().to_string(),
        fuel_limit,
        fuel_consumed: fuel_limit.saturating_sub(remaining),
        findings,
    })
}

fn run_single_plugin_input(
    instance: wasmi::Instance,
    store: &mut Store<()>,
    fuel_limit: u64,
    input: &PluginInputPayload<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) -> Result<(), WasmHostError> {
    let memory = instance
        .get_memory(&*store, "memory")
        .ok_or_else(|| WasmHostError::Runtime("plugin must export `memory`".to_string()))?;
    let analyze = instance
        .get_typed_func::<(i32, i32), i64>(&*store, "braces_analyze")
        .map_err(|e| WasmHostError::Runtime(format!("missing `braces_analyze(i32, i32) -> i64`: {e}")))?;
    let alloc_fn = instance.get_typed_func::<i32, i32>(&*store, "braces_alloc").ok();

    let payload = serde_json::to_vec(input)?;
    let in_len = i32::try_from(payload.len())
        .map_err(|_| WasmHostError::Runtime("input exceeds 2GiB".to_string()))?;
    let in_ptr = if let Some(alloc) = &alloc_fn {
        alloc.call(&mut *store, in_len).map_err(|e| map_wasmi_err(&e, fuel_limit))?
    } else {
        0
    };
    let ptr_usize = usize::try_from(in_ptr)
        .map_err(|_| WasmHostError::Runtime("negative memory pointer from guest".to_string()))?;
    memory
        .write(&mut *store, ptr_usize, &payload)
        .map_err(|e| WasmHostError::Runtime(format!("memory write failed: {e}")))?;

    let packed = analyze
        .call(&mut *store, (in_ptr, in_len))
        .map_err(|e| map_wasmi_err(&e, fuel_limit))?;
    decode_packed_findings(packed, input.file_path, memory, store, findings)
}

fn decode_packed_findings(
    packed: i64,
    file_path: &str,
    memory: wasmi::Memory,
    store: &Store<()>,
    out: &mut Vec<DiagnosticFinding>,
) -> Result<(), WasmHostError> {
    if packed == 0 {
        return Ok(());
    }
    let u = packed.cast_unsigned();
    let out_ptr = usize::try_from(u >> 32).unwrap_or(0);
    let out_len = usize::try_from(u & 0xFFFF_FFFF).unwrap_or(0);
    if out_len == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; out_len];
    memory
        .read(store, out_ptr, &mut buf)
        .map_err(|e| WasmHostError::Runtime(format!("memory read failed: {e}")))?;
    let raw_findings: Vec<PluginRawFinding> = serde_json::from_slice(&buf)?;
    for rf in raw_findings {
        let ast_hash = blake3::hash(format!("{}:{}:{}", rf.rule_id, file_path, rf.message).as_bytes())
            .to_hex()
            .to_string();
        let fp = StableFingerprint::compute("braces-wasm", &rf.rule_id, file_path, &ast_hash);
        out.push(DiagnosticFinding {
            tool: "braces-wasm".to_string(),
            rule_id: rf.rule_id,
            category: FindingCategory::PluginFinding,
            severity: parse_sev(rf.severity.as_deref()),
            message: rf.message,
            file_path: file_path.to_string(),
            span: SourceSpan {
                start_line: rf.line.max(1),
                start_col: 1,
                end_line: rf.line.max(1),
                end_col: 1,
            },
            fingerprint: fp,
            suppression_reason: None,
            description: None,
            proof_class: None,
            shape_metric: None,
        });
    }
    Ok(())
}

fn parse_sev(raw: Option<&str>) -> Severity {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("warning") => Severity::Warning,
        Some("note" | "info") => Severity::Note,
        _ => Severity::Error,
    }
}

fn is_wat_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("wat"))
}

fn map_wasmi_err(err: &wasmi::Error, fuel_limit: u64) -> WasmHostError {
    if matches!(err.as_trap_code(), Some(TrapCode::OutOfFuel)) {
        WasmHostError::FuelExhausted(fuel_limit)
    } else {
        WasmHostError::Runtime(err.to_string())
    }
}
