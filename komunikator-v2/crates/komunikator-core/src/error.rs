use thiserror::Error;

#[derive(Error, Debug)]
pub enum KomunikatorError {
    #[error("Authentication failed: {0}")]
    AuthError(String),

    #[error("User not found: {0}")]
    UserNotFound(String),

    #[error("Room not found: {0}")]
    RoomNotFound(String),

    #[error("Invalid message: {0}")]
    InvalidMessage(String),

    #[error("File transfer error: {0}")]
    FileTransferError(String),

    #[error("Database error: {0}")]
    DatabaseError(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Internal error: {0}")]
    InternalError(String),
}
