use std::io;

use thiserror::Error;

/// Errors returned by repolish core operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("input rejected: {0}")]
    InputRejected(String),
    #[error("repolish storage error: {0}")]
    Storage(#[from] io::Error),
    #[error("repolish database error: {0}")]
    Database(String),
    #[error("could not determine the repolish data directory: {0}")]
    DataDirectory(String),
    #[error("stored data is invalid: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("authentication failed: {0}")]
    Auth(String),
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.to_string())
    }
}

impl Error {
    pub fn input(reason: impl Into<String>) -> Self {
        Self::InputRejected(reason.into())
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        Self::NotFound(what.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
