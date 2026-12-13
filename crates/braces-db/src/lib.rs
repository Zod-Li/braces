//! Content-addressed `redb` incremental cache and on-demand `bracesd` daemon.

pub mod cache;
pub mod daemon;
pub mod error;

pub use cache::{CacheStatsSummary, ContentCache, compute_unit_cache_key, resolve_cache_dir};
pub use daemon::{
    DaemonClient, DaemonRequest, DaemonStatus, SmartCache, resolve_socket_path, serve_daemon,
};
pub use error::DbError;
