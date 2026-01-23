use std::sync::Arc;

use axum::{extract::State, http::StatusCode, Json};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{hash_token, AuthUser, PasswordManager};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub success: bool,
    pub token: Option<String>,
    pub user: Option<UserResponse>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
}

/// POST /api/auth/register
pub async fn register(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterRequest>,
) -> (StatusCode, Json<AuthResponse>) {
    // Validate input
    if req.username.len() < 3 || req.username.len() > 32 {
        return (
            StatusCode::BAD_REQUEST,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some("Username must be 3-32 characters".to_string()),
            }),
        );
    }

    if req.password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some("Password must be at least 6 characters".to_string()),
            }),
        );
    }

    // Hash password
    let password_hash = match PasswordManager::hash_password(&req.password) {
        Ok(hash) => hash,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some(format!("Failed to hash password: {}", e)),
                }),
            );
        }
    };

    // Create user
    let user_id = Uuid::new_v4();
    let user = match state.users.create(user_id, &req.username, &password_hash) {
        Ok(user) => user,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    // Update display name if provided
    if let Some(display_name) = &req.display_name {
        let _ = state.users.update_profile(user_id, Some(display_name), None);
    }

    // Generate token
    let token = match state.jwt.generate_token(user_id) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some(format!("Failed to generate token: {}", e)),
                }),
            );
        }
    };

    // Store session
    let session_id = Uuid::new_v4();
    let token_hash = hash_token(&token);
    let expires_at = Utc::now() + Duration::days(7);

    if let Err(e) = state.sessions.create(session_id, user_id, &token_hash, expires_at) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some(format!("Failed to create session: {}", e)),
            }),
        );
    }

    (
        StatusCode::CREATED,
        Json(AuthResponse {
            success: true,
            token: Some(token),
            user: Some(UserResponse {
                id: user.id,
                username: user.username,
                display_name: req.display_name,
                avatar_url: None,
            }),
            error: None,
        }),
    )
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// POST /api/auth/login
pub async fn login(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoginRequest>,
) -> (StatusCode, Json<AuthResponse>) {
    // Get user
    let user = match state.users.find_by_username(&req.username) {
        Ok(Some(user)) => user,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some("Invalid username or password".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some(format!("Database error: {}", e)),
                }),
            );
        }
    };

    // Verify password
    let password_hash = match state.users.get_password_hash(&req.username) {
        Ok(Some(hash)) => hash,
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some("Invalid username or password".to_string()),
                }),
            );
        }
    };

    match PasswordManager::verify_password(&req.password, &password_hash) {
        Ok(true) => {}
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some("Invalid username or password".to_string()),
                }),
            );
        }
    }

    // Generate token
    let token = match state.jwt.generate_token(user.id) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuthResponse {
                    success: false,
                    token: None,
                    user: None,
                    error: Some(format!("Failed to generate token: {}", e)),
                }),
            );
        }
    };

    // Store session
    let session_id = Uuid::new_v4();
    let token_hash = hash_token(&token);
    let expires_at = Utc::now() + Duration::days(7);

    if let Err(e) = state.sessions.create(session_id, user.id, &token_hash, expires_at) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some(format!("Failed to create session: {}", e)),
            }),
        );
    }

    (
        StatusCode::OK,
        Json(AuthResponse {
            success: true,
            token: Some(token),
            user: Some(UserResponse {
                id: user.id,
                username: user.username,
                display_name: user.display_name,
                avatar_url: user.avatar_path,
            }),
            error: None,
        }),
    )
}

/// POST /api/auth/logout
pub async fn logout(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<serde_json::Value>) {
    // In a real implementation, we'd invalidate the specific token
    // For now, just return success
    (StatusCode::OK, Json(serde_json::json!({"success": true})))
}

/// GET /api/auth/me
pub async fn me(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<AuthResponse>) {
    match state.users.find_by_id(auth_user.user_id) {
        Ok(Some(user)) => (
            StatusCode::OK,
            Json(AuthResponse {
                success: true,
                token: None,
                user: Some(UserResponse {
                    id: user.id,
                    username: user.username,
                    display_name: user.display_name,
                    avatar_url: user.avatar_path,
                }),
                error: None,
            }),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some("User not found".to_string()),
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthResponse {
                success: false,
                token: None,
                user: None,
                error: Some(format!("{}", e)),
            }),
        ),
    }
}
