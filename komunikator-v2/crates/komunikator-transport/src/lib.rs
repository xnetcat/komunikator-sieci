pub mod tcp;
pub mod udp;
pub mod discovery;
pub mod file_transfer;

pub use tcp::*;
pub use udp::*;
pub use discovery::*;
pub use file_transfer::*;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Timeout")]
    Timeout,

    #[error("Invalid message: {0}")]
    InvalidMessage(String),

    #[error("Transfer error: {0}")]
    TransferError(String),
}

pub type TransportResult<T> = Result<T, TransportError>;
