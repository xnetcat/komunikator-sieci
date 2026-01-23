use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::state::AppState;

#[derive(Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub status: String,
    pub is_online: bool,
}

#[derive(Serialize)]
pub struct UsersListResponse {
    pub users: Vec<UserResponse>,
}

/// GET /api/users - Returns only the user's contacts (accepted)
pub async fn list_users(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<UsersListResponse>) {
    // Get user's contact IDs (accepted contacts only)
    let contact_ids = match state.contacts.get_contact_ids(auth_user.user_id) {
        Ok(ids) => ids,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(UsersListResponse { users: vec![] }),
            );
        }
    };

    let online_users = futures::executor::block_on(state.get_online_users());

    // Fetch user details for each contact
    let mut user_responses: Vec<UserResponse> = Vec::new();
    for contact_id in contact_ids {
        if let Ok(Some(u)) = state.users.find_by_id(contact_id) {
            user_responses.push(UserResponse {
                id: u.id,
                username: u.username,
                display_name: u.display_name,
                avatar_url: u.avatar_path.map(|p| format!("/uploads/{}", p)),
                status: serde_json::to_string(&u.status)
                    .unwrap_or_else(|_| "offline".to_string())
                    .trim_matches('"')
                    .to_string(),
                is_online: online_users.contains(&u.id),
            });
        }
    }

    // Sort by username for consistent ordering
    user_responses.sort_by(|a, b| a.username.cmp(&b.username));

    (StatusCode::OK, Json(UsersListResponse { users: user_responses }))
}

/// GET /api/users/:id
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(id): Path<Uuid>,
) -> (StatusCode, Json<Option<UserResponse>>) {
    match state.users.find_by_id(id) {
        Ok(Some(user)) => {
            let is_online = futures::executor::block_on(state.is_user_online(user.id));

            (
                StatusCode::OK,
                Json(Some(UserResponse {
                    id: user.id,
                    username: user.username,
                    display_name: user.display_name,
                    avatar_url: user.avatar_path.map(|p| format!("/uploads/{}", p)),
                    status: serde_json::to_string(&user.status)
                        .unwrap_or_else(|_| "offline".to_string())
                        .trim_matches('"')
                        .to_string(),
                    is_online,
                })),
            )
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(None)),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(None)),
    }
}

#[derive(Deserialize)]
pub struct UpdateProfileRequest {
    pub display_name: Option<String>,
    pub avatar_data: Option<String>, // Base64 encoded image
}

#[derive(Serialize)]
pub struct UpdateProfileResponse {
    pub success: bool,
    pub user: Option<UserResponse>,
    pub error: Option<String>,
}

/// POST /api/users/profile
pub async fn update_profile(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Json(req): Json<UpdateProfileRequest>,
) -> (StatusCode, Json<UpdateProfileResponse>) {
    let mut avatar_path: Option<String> = None;

    // Handle avatar upload
    if let Some(avatar_data) = req.avatar_data {
        // Decode base64
        let data = match base64::engine::general_purpose::STANDARD.decode(&avatar_data) {
            Ok(d) => d,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(UpdateProfileResponse {
                        success: false,
                        user: None,
                        error: Some(format!("Invalid avatar data: {}", e)),
                    }),
                );
            }
        };

        // Detect format and save
        let extension = if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            "jpg"
        } else if data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
            "png"
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(UpdateProfileResponse {
                    success: false,
                    user: None,
                    error: Some("Unsupported image format".to_string()),
                }),
            );
        };

        let filename = format!("avatars/{}_{}.{}", auth_user.user_id, chrono::Utc::now().timestamp(), extension);
        let full_path = format!("{}/{}", state.upload_dir, filename);

        // Create directory
        if let Err(e) = std::fs::create_dir_all(format!("{}/avatars", state.upload_dir)) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(UpdateProfileResponse {
                    success: false,
                    user: None,
                    error: Some(format!("Failed to create directory: {}", e)),
                }),
            );
        }

        // Save file
        if let Err(e) = std::fs::write(&full_path, &data) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(UpdateProfileResponse {
                    success: false,
                    user: None,
                    error: Some(format!("Failed to save avatar: {}", e)),
                }),
            );
        }

        avatar_path = Some(filename);
    }

    // Update profile
    if let Err(e) = state.users.update_profile(
        auth_user.user_id,
        req.display_name.as_deref(),
        avatar_path.as_deref(),
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(UpdateProfileResponse {
                success: false,
                user: None,
                error: Some(format!("Failed to update profile: {}", e)),
            }),
        );
    }

    // Get updated user
    match state.users.find_by_id(auth_user.user_id) {
        Ok(Some(user)) => {
            let is_online = futures::executor::block_on(state.is_user_online(user.id));

            (
                StatusCode::OK,
                Json(UpdateProfileResponse {
                    success: true,
                    user: Some(UserResponse {
                        id: user.id,
                        username: user.username,
                        display_name: user.display_name,
                        avatar_url: user.avatar_path.map(|p| format!("/uploads/{}", p)),
                        status: serde_json::to_string(&user.status)
                            .unwrap_or_else(|_| "offline".to_string())
                            .trim_matches('"')
                            .to_string(),
                        is_online,
                    }),
                    error: None,
                }),
            )
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(UpdateProfileResponse {
                success: false,
                user: None,
                error: Some("Failed to retrieve updated profile".to_string()),
            }),
        ),
    }
}
