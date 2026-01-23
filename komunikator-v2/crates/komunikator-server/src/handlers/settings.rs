use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use komunikator_core::{AccentColor, MessagePermission, ThemeMode, UserSettings};

use crate::auth::AuthUser;
use crate::state::AppState;

// ============================================================================
// User Settings Endpoints
// ============================================================================

#[derive(Serialize)]
pub struct SettingsResponse {
    pub success: bool,
    pub settings: Option<UserSettingsDto>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct UserSettingsDto {
    pub theme_mode: String,
    pub accent_color: String,
    pub message_permission: String,
    pub show_online_status: bool,
    pub show_read_receipts: bool,
    pub message_notifications: bool,
    pub call_notifications: bool,
    pub sound_enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl From<UserSettings> for UserSettingsDto {
    fn from(s: UserSettings) -> Self {
        Self {
            theme_mode: serde_json::to_string(&s.theme_mode)
                .unwrap_or_else(|_| "\"system\"".to_string())
                .trim_matches('"')
                .to_string(),
            accent_color: serde_json::to_string(&s.accent_color)
                .unwrap_or_else(|_| "\"cyan\"".to_string())
                .trim_matches('"')
                .to_string(),
            message_permission: serde_json::to_string(&s.message_permission)
                .unwrap_or_else(|_| "\"everyone\"".to_string())
                .trim_matches('"')
                .to_string(),
            show_online_status: s.show_online_status,
            show_read_receipts: s.show_read_receipts,
            message_notifications: s.message_notifications,
            call_notifications: s.call_notifications,
            sound_enabled: s.sound_enabled,
            updated_at: s.updated_at,
        }
    }
}

/// GET /api/settings
pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<SettingsResponse>) {
    match state.user_settings.get(auth_user.user_id) {
        Ok(settings) => (
            StatusCode::OK,
            Json(SettingsResponse {
                success: true,
                settings: Some(settings.into()),
                error: None,
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SettingsResponse {
                success: false,
                settings: None,
                error: Some(format!("{}", e)),
            }),
        ),
    }
}

#[derive(Deserialize)]
pub struct UpdateSettingsRequest {
    pub theme_mode: Option<String>,
    pub accent_color: Option<String>,
    pub message_permission: Option<String>,
    pub show_online_status: Option<bool>,
    pub show_read_receipts: Option<bool>,
    pub message_notifications: Option<bool>,
    pub call_notifications: Option<bool>,
    pub sound_enabled: Option<bool>,
}

/// PUT /api/settings
pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Json(req): Json<UpdateSettingsRequest>,
) -> (StatusCode, Json<SettingsResponse>) {
    // Get current settings
    let mut settings = match state.user_settings.get(auth_user.user_id) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(SettingsResponse {
                    success: false,
                    settings: None,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    // Apply updates
    if let Some(theme) = req.theme_mode {
        settings.theme_mode = serde_json::from_str(&format!("\"{}\"", theme))
            .unwrap_or(ThemeMode::System);
    }
    if let Some(accent) = req.accent_color {
        settings.accent_color = serde_json::from_str(&format!("\"{}\"", accent))
            .unwrap_or(AccentColor::Cyan);
    }
    if let Some(permission) = req.message_permission {
        settings.message_permission = serde_json::from_str(&format!("\"{}\"", permission))
            .unwrap_or(MessagePermission::Everyone);
    }
    if let Some(v) = req.show_online_status {
        settings.show_online_status = v;
    }
    if let Some(v) = req.show_read_receipts {
        settings.show_read_receipts = v;
    }
    if let Some(v) = req.message_notifications {
        settings.message_notifications = v;
    }
    if let Some(v) = req.call_notifications {
        settings.call_notifications = v;
    }
    if let Some(v) = req.sound_enabled {
        settings.sound_enabled = v;
    }

    // Save
    if let Err(e) = state.user_settings.update(&settings) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SettingsResponse {
                success: false,
                settings: None,
                error: Some(format!("{}", e)),
            }),
        );
    }

    (
        StatusCode::OK,
        Json(SettingsResponse {
            success: true,
            settings: Some(settings.into()),
            error: None,
        }),
    )
}

// ============================================================================
// Room Encryption Settings Endpoints
// ============================================================================

#[derive(Serialize)]
pub struct RoomEncryptionResponse {
    pub success: bool,
    pub e2ee_enabled: bool,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub fingerprint: Option<String>,
    pub error: Option<String>,
}

/// GET /api/rooms/:id/encryption
pub async fn get_room_encryption(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
) -> (StatusCode, Json<RoomEncryptionResponse>) {
    match state.room_encryption.get(room_id, auth_user.user_id) {
        Ok(Some(settings)) => (
            StatusCode::OK,
            Json(RoomEncryptionResponse {
                success: true,
                e2ee_enabled: settings.e2ee_enabled,
                verified: settings.verified_at.is_some(),
                verified_at: settings.verified_at,
                fingerprint: settings.public_key_fingerprint,
                error: None,
            }),
        ),
        Ok(None) => (
            StatusCode::OK,
            Json(RoomEncryptionResponse {
                success: true,
                e2ee_enabled: false,
                verified: false,
                verified_at: None,
                fingerprint: None,
                error: None,
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(RoomEncryptionResponse {
                success: false,
                e2ee_enabled: false,
                verified: false,
                verified_at: None,
                fingerprint: None,
                error: Some(format!("{}", e)),
            }),
        ),
    }
}

#[derive(Deserialize)]
pub struct UpdateRoomEncryptionRequest {
    pub e2ee_enabled: Option<bool>,
    pub mark_verified: Option<bool>,
    pub fingerprint: Option<String>,
}

#[derive(Serialize)]
pub struct GenericResponse {
    pub success: bool,
    pub error: Option<String>,
}

/// PUT /api/rooms/:id/encryption
pub async fn update_room_encryption(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
    Json(req): Json<UpdateRoomEncryptionRequest>,
) -> (StatusCode, Json<GenericResponse>) {
    // Check if user is a member of the room
    if !state.rooms.is_member(room_id, auth_user.user_id).unwrap_or(false) {
        return (
            StatusCode::FORBIDDEN,
            Json(GenericResponse {
                success: false,
                error: Some("Not a member of this room".to_string()),
            }),
        );
    }

    // Update E2EE enabled status
    if let Some(enabled) = req.e2ee_enabled {
        if let Err(e) = state.room_encryption.set_e2ee_enabled(room_id, auth_user.user_id, enabled) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(GenericResponse {
                    success: false,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    }

    // Handle verification
    if let Some(true) = req.mark_verified {
        if let Some(fingerprint) = req.fingerprint {
            if let Err(e) = state.room_encryption.mark_verified(room_id, auth_user.user_id, &fingerprint) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(GenericResponse {
                        success: false,
                        error: Some(format!("{}", e)),
                    }),
                );
            }
        }
    } else if let Some(false) = req.mark_verified {
        if let Err(e) = state.room_encryption.clear_verification(room_id, auth_user.user_id) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(GenericResponse {
                    success: false,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    }

    (
        StatusCode::OK,
        Json(GenericResponse {
            success: true,
            error: None,
        }),
    )
}

#[derive(Serialize)]
pub struct AllRoomEncryptionResponse {
    pub success: bool,
    pub settings: Vec<RoomEncryptionSettingsDto>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct RoomEncryptionSettingsDto {
    pub room_id: Uuid,
    pub e2ee_enabled: bool,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub fingerprint: Option<String>,
}

/// GET /api/settings/encryption - Get all room encryption settings for user
pub async fn get_all_room_encryption(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<AllRoomEncryptionResponse>) {
    match state.room_encryption.list_for_user(auth_user.user_id) {
        Ok(settings) => (
            StatusCode::OK,
            Json(AllRoomEncryptionResponse {
                success: true,
                settings: settings
                    .into_iter()
                    .map(|s| RoomEncryptionSettingsDto {
                        room_id: s.room_id,
                        e2ee_enabled: s.e2ee_enabled,
                        verified: s.verified_at.is_some(),
                        verified_at: s.verified_at,
                        fingerprint: s.public_key_fingerprint,
                    })
                    .collect(),
                error: None,
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AllRoomEncryptionResponse {
                success: false,
                settings: vec![],
                error: Some(format!("{}", e)),
            }),
        ),
    }
}
