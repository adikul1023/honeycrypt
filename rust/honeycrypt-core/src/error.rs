use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HoneyCryptError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("File not found: {0}")]
    NotFound(String),

    #[error("Already exists: {0}")]
    AlreadyExists(String),

    #[error("Integrity / authentication error: {0}")]
    Integrity(String),

    #[error("Size limit exceeded: {0}")]
    SizeLimit(String),

    #[error("Unsafe path blocked: {0}")]
    UnsafePath(String),

    #[error("Crypto error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, HoneyCryptError>;
