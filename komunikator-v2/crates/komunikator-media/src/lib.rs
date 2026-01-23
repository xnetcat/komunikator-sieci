pub mod image_processing;
pub mod thumbnail;

pub use image_processing::*;
pub use thumbnail::*;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum MediaError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Image error: {0}")]
    Image(#[from] image::ImageError),

    #[error("Invalid format: {0}")]
    InvalidFormat(String),

    #[error("Processing error: {0}")]
    ProcessingError(String),
}

pub type MediaResult<T> = Result<T, MediaError>;
