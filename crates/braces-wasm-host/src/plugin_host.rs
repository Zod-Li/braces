use std::fs;
use std::path::Path;

use braces_ir::{
    DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint,
};
use serde::{Deserialize, Serialize};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode};

use crate::WasmHostError;

const MAX_PLUGIN_MEMORY_BYTES: usize = 32 * 1024 * 1024;
const MAX_PLUGIN_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PLUGIN_TABLE_ELEMENTS: usize = 10_000;
const MAX_PLUGIN_MEMORIES: usize = 4;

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

struct CompiledPlugin {
    engine: Engine,
    module: Module,
    linker: Linker<StoreLimits>,
    fuel_limit: u64,
}

impl CompiledPlugin {
    fn load(plugin_path: &Path, fuel_limit: u64) -> Result<Self, WasmHostError> {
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
        let linker = <Linker<StoreLimits>>::new(&engine);

        Ok(Self {
            engine,
            module,
            linker,
            fuel_limit,
        })
    }

    fn new_isolated_store(&self) -> Result<Store<StoreLimits>, WasmHostError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_PLUGIN_MEMORY_BYTES)
            .memories(MAX_PLUGIN_MEMORIES)
            .table_elements(MAX_PLUGIN_TABLE_ELEMENTS)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|lim| lim);
        store
            .set_fuel(self.fuel_limit)
            .map_err(|e| WasmHostError::Runtime(format!("fuel setup failed: {e}")))?;
        Ok(store)
    }

    fn run_input(
        &self,
        input: &PluginInputPayload<'_>,
        findings: &mut Vec<DiagnosticFinding>,
    ) -> Result<u64, WasmHostError> {
        let mut store = self.new_isolated_store()?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| map_wasmi_err(&e, self.fuel_limit))?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| WasmHostError::Runtime("plugin must export `memory`".to_string()))?;
        let analyze = instance
            .get_typed_func::<(i32, i32), i64>(&store, "braces_analyze")
            .map_err(|e| {
                WasmHostError::Runtime(format!("missing `braces_analyze(i32, i32) -> i64`: {e}"))
            })?;
        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&store, "braces_alloc")
            .ok();

        let (in_ptr, in_len) =
            write_input_payload(memory, &mut store, alloc_fn.as_ref(), input, self.fuel_limit)?;
        let packed = analyze
            .call(&mut store, (in_ptr, in_len))
            .map_err(|e| map_wasmi_err(&e, self.fuel_limit))?;
        decode_packed_findings(packed, input.file_path, memory, &store, findings)?;

        let remaining = store.get_fuel().unwrap_or(0);
        Ok(self.fuel_limit.saturating_sub(remaining))
    }
}

/// Executes a `.wasm` or `.wat` diagnostic plugin under strict deterministic fuel metering.
pub fn execute_wasm_plugin(
    plugin_path: &Path,
    inputs: &[(&str, &str, &str)],
    fuel_limit: u64,
) -> Result<PluginExecutionReport, WasmHostError> {
    let plugin = CompiledPlugin::load(plugin_path, fuel_limit)?;
    let mut findings = Vec::new();
    let mut total_fuel_consumed = 0u64;

    for &(file_path, language, source) in inputs {
        let payload = PluginInputPayload {
            file_path,
            language,
            source,
        };
        let consumed = plugin.run_input(&payload, &mut findings)?;
        total_fuel_consumed = total_fuel_consumed.saturating_add(consumed);
    }

    Ok(PluginExecutionReport {
        plugin_path: plugin_path.display().to_string(),
        fuel_limit,
        fuel_consumed: total_fuel_consumed,
        findings,
    })
}

fn write_input_payload(
    memory: wasmi::Memory,
    store: &mut Store<StoreLimits>,
    alloc_fn: Option<&wasmi::TypedFunc<i32, i32>>,
    input: &PluginInputPayload<'_>,
    fuel_limit: u64,
) -> Result<(i32, i32), WasmHostError> {
    let payload = serde_json::to_vec(input)?;
    let in_len = i32::try_from(payload.len())
        .map_err(|_| WasmHostError::Runtime("input exceeds 2GiB".to_string()))?;
    let in_ptr = if let Some(alloc) = alloc_fn {
        alloc
            .call(&mut *store, in_len)
            .map_err(|e| map_wasmi_err(&e, fuel_limit))?
    } else {
        0
    };
    let ptr_usize = usize::try_from(in_ptr)
        .map_err(|_| WasmHostError::Runtime("negative memory pointer from guest".to_string()))?;
    memory
        .write(&mut *store, ptr_usize, &payload)
        .map_err(|e| WasmHostError::Runtime(format!("memory write failed: {e}")))?;
    Ok((in_ptr, in_len))
}

fn decode_packed_findings(
    packed: i64,
    file_path: &str,
    memory: wasmi::Memory,
    store: &Store<StoreLimits>,
    out: &mut Vec<DiagnosticFinding>,
) -> Result<(), WasmHostError> {
    if packed == 0 {
        return Ok(());
    }
    let u = packed.cast_unsigned();
    let out_ptr = usize::try_from(u >> 32)
        .map_err(|_| WasmHostError::Runtime("plugin output pointer overflow".to_string()))?;
    let out_len = usize::try_from(u & 0xFFFF_FFFF)
        .map_err(|_| WasmHostError::Runtime("plugin output length overflow".to_string()))?;
    if out_len == 0 {
        return Ok(());
    }
    if out_len > MAX_PLUGIN_OUTPUT_BYTES {
        return Err(WasmHostError::Runtime(format!(
            "plugin output length {out_len} exceeds limit {MAX_PLUGIN_OUTPUT_BYTES}"
        )));
    }
    let mem_size = memory.data_size(store);
    let Some(end) = out_ptr.checked_add(out_len).filter(|&end| end <= mem_size) else {
        return Err(WasmHostError::Runtime(format!(
            "plugin output range [{out_ptr}..+{out_len}] exceeds linear memory size {mem_size}"
        )));
    };
    let raw_slice = memory
        .data(store)
        .get(out_ptr..end)
        .ok_or_else(|| WasmHostError::Runtime("plugin output slice out of bounds".to_string()))?;
    let raw_findings: Vec<PluginRawFinding> = serde_json::from_slice(raw_slice)?;
    for rf in raw_findings {
        out.push(build_plugin_finding(rf, file_path));
    }
    Ok(())
}

fn build_plugin_finding(rf: PluginRawFinding, file_path: &str) -> DiagnosticFinding {
    let ast_hash = blake3::hash(format!("{}:{}:{}", rf.rule_id, file_path, rf.message).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute("braces-wasm", &rf.rule_id, file_path, &ast_hash);
    DiagnosticFinding {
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
    }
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
