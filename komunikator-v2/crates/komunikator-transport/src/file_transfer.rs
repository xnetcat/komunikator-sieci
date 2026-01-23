use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use komunikator_core::{FileTransfer, TransferStatus};
use sha2::{Digest, Sha256};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::sync::RwLock;
use tracing::{debug, error, info};
use uuid::Uuid;

use crate::{TransportError, TransportResult};

/// Default chunk size: 256KB
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;

/// Maximum file size: 100MB
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// File transfer manager
pub struct FileTransferManager {
    upload_dir: PathBuf,
    transfers: Arc<RwLock<HashMap<Uuid, TransferState>>>,
}

struct TransferState {
    transfer: FileTransfer,
    file_path: PathBuf,
    temp_path: PathBuf,
    hasher: Option<Sha256>,
}

impl FileTransferManager {
    pub fn new<P: AsRef<Path>>(upload_dir: P) -> Self {
        Self {
            upload_dir: upload_dir.as_ref().to_path_buf(),
            transfers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Start a new upload
    pub async fn start_upload(
        &self,
        filename: &str,
        file_size: u64,
        checksum: &str,
        room_id: Uuid,
    ) -> TransportResult<FileTransfer> {
        if file_size > MAX_FILE_SIZE {
            return Err(TransportError::TransferError(format!(
                "File size {} exceeds maximum {}",
                file_size, MAX_FILE_SIZE
            )));
        }

        let transfer_id = Uuid::new_v4();
        let file_id = Uuid::new_v4();

        let total_chunks = ((file_size + DEFAULT_CHUNK_SIZE as u64 - 1) / DEFAULT_CHUNK_SIZE as u64) as u32;

        // Create upload directory if needed
        let room_dir = self.upload_dir.join(room_id.to_string());
        tokio::fs::create_dir_all(&room_dir).await?;

        // File paths
        let file_path = room_dir.join(format!("{}_{}", file_id, filename));
        let temp_path = room_dir.join(format!("{}.tmp", transfer_id));

        // Create empty temp file
        File::create(&temp_path).await?;

        let transfer = FileTransfer {
            id: transfer_id,
            file_id,
            filename: filename.to_string(),
            total_size: file_size,
            transferred_bytes: 0,
            chunk_size: DEFAULT_CHUNK_SIZE,
            total_chunks,
            current_chunk: 0,
            status: TransferStatus::Pending,
            checksum: Some(checksum.to_string()),
        };

        let state = TransferState {
            transfer: transfer.clone(),
            file_path,
            temp_path,
            hasher: Some(Sha256::new()),
        };

        {
            let mut transfers = self.transfers.write().await;
            transfers.insert(transfer_id, state);
        }

        info!(
            "Started upload: {} ({} bytes, {} chunks)",
            filename, file_size, total_chunks
        );

        Ok(transfer)
    }

    /// Process a chunk upload
    pub async fn upload_chunk(
        &self,
        transfer_id: Uuid,
        chunk_index: u32,
        data: &[u8],
    ) -> TransportResult<FileTransfer> {
        let mut transfers = self.transfers.write().await;

        let state = transfers
            .get_mut(&transfer_id)
            .ok_or_else(|| TransportError::TransferError("Transfer not found".to_string()))?;

        // Validate chunk index
        if chunk_index != state.transfer.current_chunk {
            return Err(TransportError::TransferError(format!(
                "Expected chunk {}, got {}",
                state.transfer.current_chunk, chunk_index
            )));
        }

        // Validate chunk size
        let expected_size = if chunk_index == state.transfer.total_chunks - 1 {
            // Last chunk might be smaller
            (state.transfer.total_size - (chunk_index as u64 * DEFAULT_CHUNK_SIZE as u64)) as usize
        } else {
            DEFAULT_CHUNK_SIZE as usize
        };

        if data.len() != expected_size {
            return Err(TransportError::TransferError(format!(
                "Expected chunk size {}, got {}",
                expected_size,
                data.len()
            )));
        }

        // Update hash
        if let Some(ref mut hasher) = state.hasher {
            hasher.update(data);
        }

        // Write chunk to temp file
        let offset = chunk_index as u64 * DEFAULT_CHUNK_SIZE as u64;
        let mut file = OpenOptions::new()
            .write(true)
            .open(&state.temp_path)
            .await?;

        file.seek(SeekFrom::Start(offset)).await?;
        file.write_all(data).await?;
        file.flush().await?;

        // Update transfer state
        state.transfer.current_chunk = chunk_index + 1;
        state.transfer.transferred_bytes += data.len() as u64;
        state.transfer.status = TransferStatus::InProgress;

        debug!(
            "Chunk {} of {} uploaded for transfer {}",
            chunk_index + 1,
            state.transfer.total_chunks,
            transfer_id
        );

        Ok(state.transfer.clone())
    }

    /// Complete the upload and verify checksum
    pub async fn complete_upload(&self, transfer_id: Uuid) -> TransportResult<(FileTransfer, PathBuf)> {
        let mut transfers = self.transfers.write().await;

        let mut state = transfers
            .remove(&transfer_id)
            .ok_or_else(|| TransportError::TransferError("Transfer not found".to_string()))?;

        // Verify all chunks received
        if state.transfer.current_chunk != state.transfer.total_chunks {
            state.transfer.status = TransferStatus::Failed;
            return Err(TransportError::TransferError(format!(
                "Missing chunks: got {}, expected {}",
                state.transfer.current_chunk, state.transfer.total_chunks
            )));
        }

        // Verify checksum
        if let (Some(hasher), Some(expected)) = (state.hasher.take(), &state.transfer.checksum) {
            let computed = format!("{:x}", hasher.finalize());
            if computed != *expected {
                // Clean up temp file
                let _ = tokio::fs::remove_file(&state.temp_path).await;
                state.transfer.status = TransferStatus::Failed;
                return Err(TransportError::TransferError(format!(
                    "Checksum mismatch: expected {}, got {}",
                    expected, computed
                )));
            }
        }

        // Move temp file to final location
        tokio::fs::rename(&state.temp_path, &state.file_path).await?;

        state.transfer.status = TransferStatus::Completed;

        info!(
            "Upload completed: {} -> {:?}",
            state.transfer.filename, state.file_path
        );

        Ok((state.transfer, state.file_path))
    }

    /// Cancel an upload
    pub async fn cancel_upload(&self, transfer_id: Uuid) -> TransportResult<()> {
        let mut transfers = self.transfers.write().await;

        if let Some(state) = transfers.remove(&transfer_id) {
            // Clean up temp file
            let _ = tokio::fs::remove_file(&state.temp_path).await;
            info!("Upload cancelled: {}", state.transfer.filename);
        }

        Ok(())
    }

    /// Get transfer status
    pub async fn get_transfer(&self, transfer_id: Uuid) -> Option<FileTransfer> {
        let transfers = self.transfers.read().await;
        transfers.get(&transfer_id).map(|s| s.transfer.clone())
    }

    /// Resume an interrupted upload
    pub async fn resume_upload(&self, transfer_id: Uuid) -> TransportResult<FileTransfer> {
        let transfers = self.transfers.read().await;

        let state = transfers
            .get(&transfer_id)
            .ok_or_else(|| TransportError::TransferError("Transfer not found".to_string()))?;

        Ok(state.transfer.clone())
    }

    /// Read a file in chunks for download
    pub async fn read_file_chunk(
        &self,
        file_path: &Path,
        chunk_index: u32,
    ) -> TransportResult<(Vec<u8>, bool)> {
        let mut file = File::open(file_path).await?;
        let metadata = file.metadata().await?;
        let file_size = metadata.len();

        let offset = chunk_index as u64 * DEFAULT_CHUNK_SIZE as u64;
        if offset >= file_size {
            return Err(TransportError::TransferError("Chunk index out of range".to_string()));
        }

        file.seek(SeekFrom::Start(offset)).await?;

        let remaining = file_size - offset;
        let chunk_size = remaining.min(DEFAULT_CHUNK_SIZE as u64) as usize;

        let mut buffer = vec![0u8; chunk_size];
        file.read_exact(&mut buffer).await?;

        let is_last = offset + chunk_size as u64 >= file_size;

        Ok((buffer, is_last))
    }

    /// Calculate SHA-256 checksum for a file
    pub async fn calculate_checksum(file_path: &Path) -> TransportResult<String> {
        let mut file = File::open(file_path).await?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; DEFAULT_CHUNK_SIZE as usize];

        loop {
            let n = file.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }

        Ok(format!("{:x}", hasher.finalize()))
    }
}
