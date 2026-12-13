use thiserror::Error;

/// Errors raised by fuel-metered safe-Rust WASM plugin execution, CI template synthesis, or release guards.
#[derive(Debug, Error)]
pub enum WasmHostError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("WAT parse error: {0}")]
    Wat(#[from] wat::Error),
    #[error("WASM fuel exhausted (`limit={0}`): runaway plugin terminated deterministically")]
    FuelExhausted(u64),
    #[error("WASM plugin execution/ABI error: {0}")]
    Runtime(String),
}
