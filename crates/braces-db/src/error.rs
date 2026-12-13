use thiserror::Error;

/// Errors returned by `braces-db` cache storage and `bracesd` Unix-socket IPC.
#[derive(Debug, Error)]
pub enum DbError {
    /// Filesystem or Unix-socket I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `redb` database open error.
    #[error("redb database error: {0}")]
    Database(#[from] Box<redb::DatabaseError>),

    /// `redb` transaction error.
    #[error("redb transaction error: {0}")]
    Transaction(#[from] Box<redb::TransactionError>),

    /// `redb` table access error.
    #[error("redb table error: {0}")]
    Table(#[from] Box<redb::TableError>),

    /// `redb` storage error.
    #[error("redb storage error: {0}")]
    Storage(#[from] Box<redb::StorageError>),

    /// `redb` commit error.
    #[error("redb commit error: {0}")]
    Commit(#[from] Box<redb::CommitError>),

    /// JSON payload serialization or deserialization failure.
    #[error("cache serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Daemon returned an explicit error response.
    #[error("bracesd error: {0}")]
    DaemonRemote(String),
}
