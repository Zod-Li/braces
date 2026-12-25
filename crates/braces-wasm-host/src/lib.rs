//! Safe-Rust fuel-metered WASM/WAT plugin host and CI template generator.

pub mod ci_gen;
pub mod error;
pub mod plugin_host;

pub use ci_gen::{CiProvider, generate_ci_pipeline};
pub use error::WasmHostError;
pub use plugin_host::{PluginExecutionReport, execute_wasm_plugin};
