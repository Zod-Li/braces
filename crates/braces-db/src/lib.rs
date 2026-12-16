//! Content-addressed `redb` incremental cache and on-demand `bracesd` daemon.

pub mod cache;
pub mod daemon;
pub mod daemon_rpc;
pub mod error;
pub mod smart_cache;

pub use cache::{CacheStatsSummary, ContentCache, resolve_cache_dir};
pub use daemon::serve_daemon;
pub use daemon_rpc::{DaemonClient, DaemonRequest, DaemonStatus, resolve_socket_path};
pub use error::DbError;
pub use smart_cache::SmartCache;
