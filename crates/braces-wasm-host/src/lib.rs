//! Safe-Rust fuel-metered WASM/WAT plugin host, CI template generator, and change-freeze release guard.

pub mod ci_gen;
pub mod error;
pub mod plugin_host;
pub mod release_guard;

pub use ci_gen::{CiProvider, generate_ci_pipeline};
pub use error::WasmHostError;
pub use plugin_host::{PluginExecutionReport, execute_wasm_plugin};
pub use release_guard::{ReleaseWindowVerdict, evaluate_release_window};
