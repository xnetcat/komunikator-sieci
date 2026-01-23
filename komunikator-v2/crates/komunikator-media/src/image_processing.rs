use std::path::Path;

use image::{DynamicImage, GenericImageView, ImageFormat};
use tracing::debug;

use crate::{MediaError, MediaResult};

/// Maximum image dimension for processing
const MAX_DIMENSION: u32 = 4096;

/// Resize image if it exceeds maximum dimensions
pub fn resize_if_needed(img: &DynamicImage, max_width: u32, max_height: u32) -> DynamicImage {
    let (width, height) = img.dimensions();

    if width <= max_width && height <= max_height {
        return img.clone();
    }

    let ratio = (max_width as f64 / width as f64).min(max_height as f64 / height as f64);
    let new_width = (width as f64 * ratio) as u32;
    let new_height = (height as f64 * ratio) as u32;

    debug!(
        "Resizing image from {}x{} to {}x{}",
        width, height, new_width, new_height
    );

    img.resize(new_width, new_height, image::imageops::FilterType::Lanczos3)
}

/// Load and validate an image file
pub fn load_image<P: AsRef<Path>>(path: P) -> MediaResult<DynamicImage> {
    let img = image::open(&path)?;
    let (width, height) = img.dimensions();

    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(MediaError::InvalidFormat(format!(
            "Image dimensions {}x{} exceed maximum {}x{}",
            width, height, MAX_DIMENSION, MAX_DIMENSION
        )));
    }

    Ok(img)
}

/// Save image with format detection from extension
pub fn save_image<P: AsRef<Path>>(img: &DynamicImage, path: P) -> MediaResult<()> {
    let path = path.as_ref();
    let format = ImageFormat::from_path(path)
        .map_err(|_| MediaError::InvalidFormat("Unknown image format".to_string()))?;

    img.save_with_format(path, format)?;
    Ok(())
}

/// Convert image to JPEG bytes with quality setting
pub fn to_jpeg_bytes(img: &DynamicImage, quality: u8) -> MediaResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut bytes);

    img.write_to(&mut cursor, ImageFormat::Jpeg)?;
    Ok(bytes)
}

/// Convert image to PNG bytes
pub fn to_png_bytes(img: &DynamicImage) -> MediaResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut bytes);

    img.write_to(&mut cursor, ImageFormat::Png)?;
    Ok(bytes)
}

/// Get image dimensions without loading full image
pub fn get_dimensions<P: AsRef<Path>>(path: P) -> MediaResult<(u32, u32)> {
    let reader = image::io::Reader::open(path)?;
    let dimensions = reader.into_dimensions()?;
    Ok(dimensions)
}

/// Detect MIME type from image bytes
pub fn detect_mime_type(data: &[u8]) -> Option<&'static str> {
    if data.len() < 8 {
        return None;
    }

    // Check magic bytes
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if data.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.starts_with(b"RIFF") && data.len() > 12 && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Calculate aspect ratio
pub fn aspect_ratio(width: u32, height: u32) -> f64 {
    width as f64 / height as f64
}

/// Calculate dimensions maintaining aspect ratio
pub fn fit_dimensions(
    width: u32,
    height: u32,
    max_width: u32,
    max_height: u32,
) -> (u32, u32) {
    let ratio = (max_width as f64 / width as f64).min(max_height as f64 / height as f64);

    if ratio >= 1.0 {
        (width, height)
    } else {
        ((width as f64 * ratio) as u32, (height as f64 * ratio) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fit_dimensions() {
        // Image smaller than bounds
        assert_eq!(fit_dimensions(100, 100, 200, 200), (100, 100));

        // Image larger, width is limiting
        assert_eq!(fit_dimensions(400, 200, 200, 200), (200, 100));

        // Image larger, height is limiting
        assert_eq!(fit_dimensions(200, 400, 200, 200), (100, 200));
    }

    #[test]
    fn test_detect_mime_type() {
        assert_eq!(
            detect_mime_type(&[0xFF, 0xD8, 0xFF, 0x00]),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_mime_type(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
            Some("image/png")
        );
        assert_eq!(detect_mime_type(b"GIF89a"), Some("image/gif"));
    }
}
