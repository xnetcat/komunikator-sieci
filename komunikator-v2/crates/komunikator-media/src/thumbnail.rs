use std::path::{Path, PathBuf};

use image::{DynamicImage, GenericImageView, ImageFormat};
use sha2::{Digest, Sha256};
use tracing::debug;

use crate::{MediaError, MediaResult};

/// Thumbnail dimensions
pub const THUMBNAIL_SIZE: u32 = 200;
pub const PREVIEW_SIZE: u32 = 800;

/// Thumbnail generator
pub struct ThumbnailGenerator {
    cache_dir: PathBuf,
}

impl ThumbnailGenerator {
    pub fn new<P: AsRef<Path>>(cache_dir: P) -> Self {
        Self {
            cache_dir: cache_dir.as_ref().to_path_buf(),
        }
    }

    /// Generate thumbnail for an image
    pub async fn generate_thumbnail<P: AsRef<Path>>(
        &self,
        source_path: P,
    ) -> MediaResult<PathBuf> {
        let source_path = source_path.as_ref();
        let cache_key = self.cache_key(source_path, THUMBNAIL_SIZE);
        let thumb_path = self.cache_dir.join(format!("{}.jpg", cache_key));

        // Check cache
        if thumb_path.exists() {
            debug!("Thumbnail cache hit: {:?}", thumb_path);
            return Ok(thumb_path);
        }

        // Generate thumbnail
        let img = image::open(source_path)?;
        let thumb = self.create_thumbnail(&img, THUMBNAIL_SIZE);

        // Ensure cache directory exists
        tokio::fs::create_dir_all(&self.cache_dir).await?;

        // Save thumbnail
        thumb.save_with_format(&thumb_path, ImageFormat::Jpeg)?;
        debug!("Generated thumbnail: {:?}", thumb_path);

        Ok(thumb_path)
    }

    /// Generate preview (larger) for an image
    pub async fn generate_preview<P: AsRef<Path>>(
        &self,
        source_path: P,
    ) -> MediaResult<PathBuf> {
        let source_path = source_path.as_ref();
        let cache_key = self.cache_key(source_path, PREVIEW_SIZE);
        let preview_path = self.cache_dir.join(format!("{}.jpg", cache_key));

        // Check cache
        if preview_path.exists() {
            debug!("Preview cache hit: {:?}", preview_path);
            return Ok(preview_path);
        }

        // Generate preview
        let img = image::open(source_path)?;
        let preview = self.create_thumbnail(&img, PREVIEW_SIZE);

        // Ensure cache directory exists
        tokio::fs::create_dir_all(&self.cache_dir).await?;

        // Save preview
        preview.save_with_format(&preview_path, ImageFormat::Jpeg)?;
        debug!("Generated preview: {:?}", preview_path);

        Ok(preview_path)
    }

    /// Generate thumbnail from bytes
    pub fn generate_thumbnail_from_bytes(
        &self,
        data: &[u8],
        size: u32,
    ) -> MediaResult<Vec<u8>> {
        let img = image::load_from_memory(data)?;
        let thumb = self.create_thumbnail(&img, size);

        let mut bytes = Vec::new();
        let mut cursor = std::io::Cursor::new(&mut bytes);
        thumb.write_to(&mut cursor, ImageFormat::Jpeg)?;

        Ok(bytes)
    }

    /// Create a square center-crop thumbnail
    fn create_thumbnail(&self, img: &DynamicImage, size: u32) -> DynamicImage {
        let (width, height) = img.dimensions();

        // Determine crop dimensions for square
        let crop_size = width.min(height);
        let x = (width - crop_size) / 2;
        let y = (height - crop_size) / 2;

        // Crop to square
        let cropped = img.crop_imm(x, y, crop_size, crop_size);

        // Resize to target size
        cropped.resize_exact(size, size, image::imageops::FilterType::Lanczos3)
    }

    /// Generate cache key from file path and size
    fn cache_key<P: AsRef<Path>>(&self, path: P, size: u32) -> String {
        let path = path.as_ref();
        let mut hasher = Sha256::new();

        hasher.update(path.to_string_lossy().as_bytes());
        hasher.update(size.to_le_bytes());

        // Include file modification time if available
        if let Ok(metadata) = std::fs::metadata(path) {
            if let Ok(modified) = metadata.modified() {
                if let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH) {
                    hasher.update(duration.as_secs().to_le_bytes());
                }
            }
        }

        format!("{:x}", hasher.finalize())[..16].to_string()
    }

    /// Clear thumbnail cache
    pub async fn clear_cache(&self) -> MediaResult<()> {
        if self.cache_dir.exists() {
            tokio::fs::remove_dir_all(&self.cache_dir).await?;
        }
        tokio::fs::create_dir_all(&self.cache_dir).await?;
        Ok(())
    }

    /// Get cache size in bytes
    pub async fn cache_size(&self) -> MediaResult<u64> {
        let mut total = 0u64;

        if !self.cache_dir.exists() {
            return Ok(0);
        }

        let mut entries = tokio::fs::read_dir(&self.cache_dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            if let Ok(metadata) = entry.metadata().await {
                total += metadata.len();
            }
        }

        Ok(total)
    }
}

/// Video thumbnail generator (placeholder - requires ffmpeg)
pub struct VideoThumbnailGenerator {
    cache_dir: PathBuf,
}

impl VideoThumbnailGenerator {
    pub fn new<P: AsRef<Path>>(cache_dir: P) -> Self {
        Self {
            cache_dir: cache_dir.as_ref().to_path_buf(),
        }
    }

    /// Generate thumbnail from video (requires ffmpeg)
    pub async fn generate_thumbnail<P: AsRef<Path>>(
        &self,
        video_path: P,
    ) -> MediaResult<PathBuf> {
        let video_path = video_path.as_ref();

        // Generate cache key
        let mut hasher = Sha256::new();
        hasher.update(video_path.to_string_lossy().as_bytes());
        let cache_key = format!("{:x}", hasher.finalize())[..16].to_string();
        let thumb_path = self.cache_dir.join(format!("{}.jpg", cache_key));

        // Check cache
        if thumb_path.exists() {
            return Ok(thumb_path);
        }

        // Ensure cache directory exists
        tokio::fs::create_dir_all(&self.cache_dir).await?;

        // Use ffmpeg to extract frame
        let output = tokio::process::Command::new("ffmpeg")
            .args([
                "-i",
                &video_path.to_string_lossy(),
                "-ss",
                "00:00:01",
                "-vframes",
                "1",
                "-vf",
                &format!("scale={}:-1", THUMBNAIL_SIZE),
                "-y",
                &thumb_path.to_string_lossy(),
            ])
            .output()
            .await?;

        if !output.status.success() {
            return Err(MediaError::ProcessingError(format!(
                "ffmpeg failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }

        Ok(thumb_path)
    }
}
