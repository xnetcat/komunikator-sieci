use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Multipart, Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use komunikator_core::protocol::{MessageSentPayload, WsEnvelope, WsMessageType};
use serde::Serialize;
use tokio::fs::File;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::state::AppState;

#[derive(Serialize)]
pub struct UploadResponse {
    pub success: bool,
    pub file_id: Option<String>,
    pub attachment: Option<AttachmentInfo>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct AttachmentInfo {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    pub file_size: i64,
    pub url: String,
    pub thumbnail_url: Option<String>,
}

/// POST /api/files/upload
pub async fn upload_file(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    mut multipart: Multipart,
) -> Json<UploadResponse> {
    let mut file_data: Option<(String, String, Vec<u8>)> = None; // (filename, mime_type, data)
    let mut room_id: Option<Uuid> = None;

    // Parse multipart form
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();

        match name.as_str() {
            "file" => {
                let filename = field.file_name().unwrap_or("unnamed").to_string();
                let content_type = field.content_type().unwrap_or("application/octet-stream").to_string();

                match field.bytes().await {
                    Ok(data) => {
                        file_data = Some((filename, content_type, data.to_vec()));
                    }
                    Err(e) => {
                        return Json(UploadResponse {
                            success: false,
                            file_id: None,
                            attachment: None,
                            error: Some(format!("Failed to read file: {}", e)),
                        });
                    }
                }
            }
            "room_id" => {
                if let Ok(text) = field.text().await {
                    room_id = Uuid::parse_str(&text).ok();
                }
            }
            _ => {}
        }
    }

    // Validate we got the required data
    let (filename, mime_type, data) = match file_data {
        Some(d) => d,
        None => {
            return Json(UploadResponse {
                success: false,
                file_id: None,
                attachment: None,
                error: Some("No file provided".to_string()),
            });
        }
    };

    let _room_id = match room_id {
        Some(id) => id,
        None => {
            return Json(UploadResponse {
                success: false,
                file_id: None,
                attachment: None,
                error: Some("No room_id provided".to_string()),
            });
        }
    };

    // Generate file ID and path
    let file_id = Uuid::new_v4();
    let extension = std::path::Path::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let stored_filename = if extension.is_empty() {
        file_id.to_string()
    } else {
        format!("{}.{}", file_id, extension)
    };
    let file_path = format!("{}/{}", state.upload_dir, stored_filename);

    // Write file to disk
    let mut file = match tokio::fs::File::create(&file_path).await {
        Ok(f) => f,
        Err(e) => {
            return Json(UploadResponse {
                success: false,
                file_id: None,
                attachment: None,
                error: Some(format!("Failed to create file: {}", e)),
            });
        }
    };

    if let Err(e) = file.write_all(&data).await {
        return Json(UploadResponse {
            success: false,
            file_id: None,
            attachment: None,
            error: Some(format!("Failed to write file: {}", e)),
        });
    }

    let file_size = data.len() as u64;

    // Generate thumbnail for images
    let thumbnail_path = if mime_type.starts_with("image/") {
        state.thumbnails.generate_thumbnail(&file_path).await.ok()
            .and_then(|p| p.to_str().map(String::from))
    } else {
        None
    };

    // Store attachment in database
    if let Err(e) = state.attachments.create(
        file_id,
        None, // message_id - will be set when message is sent
        &filename,
        &file_path,
        file_size,
        &mime_type,
        "", // checksum - TODO: compute SHA256
        thumbnail_path.as_deref(),
    ) {
        // Clean up file
        let _ = tokio::fs::remove_file(&file_path).await;
        return Json(UploadResponse {
            success: false,
            file_id: None,
            attachment: None,
            error: Some(format!("Failed to store attachment: {}", e)),
        });
    }

    let thumbnail_url = if mime_type.starts_with("image/") {
        Some(format!("/api/files/{}/thumbnail", file_id))
    } else {
        None
    };

    let _ = auth_user; // Mark as used

    Json(UploadResponse {
        success: true,
        file_id: Some(file_id.to_string()),
        attachment: Some(AttachmentInfo {
            id: file_id.to_string(),
            filename,
            mime_type,
            file_size: file_size as i64,
            url: format!("/api/files/{}", file_id),
            thumbnail_url,
        }),
        error: None,
    })
}

/// GET /api/files/{id}
pub async fn download_file(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(id): Path<Uuid>,
) -> Response {
    // Find attachment
    let attachment = match state.attachments.find_by_id(id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        }
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Open file
    let file = match File::open(&attachment.file_path).await {
        Ok(f) => f,
        Err(e) => {
            return (StatusCode::NOT_FOUND, format!("File not accessible: {}", e)).into_response();
        }
    };

    // Get file metadata for size
    let metadata = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Create stream
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    // Build response with headers
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, &attachment.mime_type)
        .header(header::CONTENT_LENGTH, metadata.len())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", attachment.filename),
        )
        .body(body)
        .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to build response").into_response())
}

/// GET /api/files/{id}/thumbnail
pub async fn get_thumbnail(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(id): Path<Uuid>,
) -> Response {
    // Find attachment
    let attachment = match state.attachments.find_by_id(id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        }
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Check if it's an image
    if !attachment.mime_type.starts_with("image/") {
        return (StatusCode::BAD_REQUEST, "Not an image").into_response();
    }

    // Generate or get cached thumbnail
    let thumbnail_path = match state.thumbnails.generate_thumbnail(&attachment.file_path).await {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to generate thumbnail: {}", e)).into_response();
        }
    };
    let thumbnail_path_str = match thumbnail_path.to_str() {
        Some(s) => s,
        None => return (StatusCode::INTERNAL_SERVER_ERROR, "Invalid thumbnail path").into_response(),
    };

    // Open thumbnail file
    let file = match File::open(thumbnail_path_str).await {
        Ok(f) => f,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Get metadata
    let metadata = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Create stream
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    // Build response
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/jpeg")
        .header(header::CONTENT_LENGTH, metadata.len())
        .header(header::CACHE_CONTROL, "public, max-age=86400") // Cache for 1 day
        .body(body)
        .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to build response").into_response())
}

#[derive(Serialize)]
pub struct VoiceUploadResponse {
    pub success: bool,
    pub message_id: Option<String>,
    pub error: Option<String>,
}

/// POST /api/voice/upload
pub async fn upload_voice(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    mut multipart: Multipart,
) -> Json<VoiceUploadResponse> {
    let mut audio_data: Option<Vec<u8>> = None;
    let mut room_id: Option<Uuid> = None;
    let mut duration_ms: Option<u32> = None;
    let mut waveform: Option<Vec<f64>> = None;

    // Parse multipart form
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();

        match name.as_str() {
            "audio" => {
                if let Ok(data) = field.bytes().await {
                    audio_data = Some(data.to_vec());
                }
            }
            "room_id" => {
                if let Ok(text) = field.text().await {
                    room_id = Uuid::parse_str(&text).ok();
                }
            }
            "duration_ms" => {
                if let Ok(text) = field.text().await {
                    duration_ms = text.parse().ok();
                }
            }
            "waveform" => {
                if let Ok(text) = field.text().await {
                    waveform = serde_json::from_str(&text).ok();
                }
            }
            _ => {}
        }
    }

    // Validate required fields
    let audio = match audio_data {
        Some(d) => d,
        None => {
            return Json(VoiceUploadResponse {
                success: false,
                message_id: None,
                error: Some("No audio provided".to_string()),
            });
        }
    };

    let room_id = match room_id {
        Some(id) => id,
        None => {
            return Json(VoiceUploadResponse {
                success: false,
                message_id: None,
                error: Some("No room_id provided".to_string()),
            });
        }
    };

    let duration = duration_ms.unwrap_or(0);
    let waveform_data = waveform.unwrap_or_default();

    // Convert waveform (0.0-1.0 floats) to bytes (0-255) for storage
    let waveform_bytes: Vec<u8> = waveform_data
        .iter()
        .map(|&f| (f.clamp(0.0, 1.0) * 255.0) as u8)
        .collect();

    // Generate IDs and paths
    let file_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let file_path = format!("{}/{}.webm", state.upload_dir, file_id);

    // Write audio file
    let mut file = match tokio::fs::File::create(&file_path).await {
        Ok(f) => f,
        Err(e) => {
            return Json(VoiceUploadResponse {
                success: false,
                message_id: None,
                error: Some(format!("Failed to create file: {}", e)),
            });
        }
    };

    if let Err(e) = file.write_all(&audio).await {
        return Json(VoiceUploadResponse {
            success: false,
            message_id: None,
            error: Some(format!("Failed to write file: {}", e)),
        });
    }

    // Create the chat message first
    let message = match state.messages.create(
        message_id,
        room_id,
        auth_user.user_id,
        komunikator_core::MessageType::Voice,
        "🎤 Voice message",
        None,
    ) {
        Ok(m) => m,
        Err(e) => {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Json(VoiceUploadResponse {
                success: false,
                message_id: None,
                error: Some(format!("Failed to create message: {}", e)),
            });
        }
    };

    // Store voice message in database
    let voice_msg = match state.voice_messages.create(
        file_id,
        message_id,
        duration,
        &waveform_bytes,
        &file_path,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Json(VoiceUploadResponse {
                success: false,
                message_id: None,
                error: Some(format!("Failed to store voice message: {}", e)),
            });
        }
    };

    // Broadcast the message with voice_message data to room members
    let mut message_with_voice = message;
    message_with_voice.voice_message = Some(voice_msg);
    let envelope = WsEnvelope::new(
        WsMessageType::MessageSent,
        MessageSentPayload { message: message_with_voice },
    );
    if let Ok(msg_str) = serde_json::to_string(&envelope) {
        state.send_to_room(room_id, &msg_str, None).await;
    }

    Json(VoiceUploadResponse {
        success: true,
        message_id: Some(message_id.to_string()),
        error: None,
    })
}

/// GET /api/voice/{message_id}
/// Serves voice message audio file by message ID
pub async fn get_voice_audio(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(message_id): Path<Uuid>,
) -> Response {
    // Find voice message by message_id
    let voice_msg = match state.voice_messages.find_by_message_id(message_id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, "Voice message not found").into_response();
        }
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Open audio file
    let file = match File::open(&voice_msg.file_path).await {
        Ok(f) => f,
        Err(e) => {
            return (StatusCode::NOT_FOUND, format!("Audio not accessible: {}", e)).into_response();
        }
    };

    // Get file metadata
    let metadata = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response();
        }
    };

    // Create stream
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    // Build response
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "audio/webm")
        .header(header::CONTENT_LENGTH, metadata.len())
        .header(header::CACHE_CONTROL, "public, max-age=31536000") // Cache for 1 year
        .body(body)
        .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to build response").into_response())
}
