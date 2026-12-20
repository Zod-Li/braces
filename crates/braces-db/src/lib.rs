//! Lock-free-read, best-effort-write content-addressed `redb` slot cache.

pub mod cache;
pub mod error;

pub use cache::{CacheStatsSummary, CacheTelemetry, SlotCache, resolve_cache_dir};
pub use error::DbError;
