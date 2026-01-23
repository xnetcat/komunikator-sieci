use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use komunikator_core::{
    ContactAcceptedPayload, ContactRequestPayload, User, WsEnvelope, WsMessageType,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::state::AppState;

#[derive(Serialize)]
pub struct ContactResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    pub contact_id: Uuid,
    pub status: String,
    pub user: Option<UserInfo>,
}

#[derive(Serialize)]
pub struct UserInfo {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub status: String,
    pub is_online: bool,
}

impl UserInfo {
    fn from_user(user: &User, is_online: bool) -> Self {
        Self {
            id: user.id,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            avatar_url: user.avatar_path.as_ref().map(|p| format!("/uploads/{}", p)),
            status: serde_json::to_string(&user.status)
                .unwrap_or_else(|_| "offline".to_string())
                .trim_matches('"')
                .to_string(),
            is_online,
        }
    }
}

#[derive(Serialize)]
pub struct ContactsListResponse {
    pub contacts: Vec<ContactResponse>,
}

#[derive(Serialize)]
pub struct ApiResponse {
    pub success: bool,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
pub struct AddContactRequest {
    pub username: String,
}

#[derive(Deserialize)]
pub struct SearchUserQuery {
    pub username: String,
}

#[derive(Serialize)]
pub struct SearchUserResponse {
    pub user: Option<UserInfo>,
}

/// POST /api/contacts/add - Add contact by username
pub async fn add_contact(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Json(req): Json<AddContactRequest>,
) -> (StatusCode, Json<ApiResponse>) {
    // Find user by username
    let contact_user = match state.users.find_by_username(&req.username) {
        Ok(Some(user)) => user,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiResponse {
                    success: false,
                    message: None,
                    error: Some("User not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse {
                    success: false,
                    message: None,
                    error: Some(format!("Database error: {}", e)),
                }),
            );
        }
    };

    // Can't add yourself
    if contact_user.id == auth_user.user_id {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse {
                success: false,
                message: None,
                error: Some("Cannot add yourself as a contact".to_string()),
            }),
        );
    }

    // Check if already contacts or pending
    if let Ok(Some(_)) = state.contacts.find_contact(auth_user.user_id, contact_user.id) {
        return (
            StatusCode::CONFLICT,
            Json(ApiResponse {
                success: false,
                message: None,
                error: Some("Contact already exists or request pending".to_string()),
            }),
        );
    }

    // Check if there's a pending request from the other user
    if let Ok(Some(existing)) = state.contacts.find_contact(contact_user.id, auth_user.user_id) {
        if existing.status == komunikator_core::ContactStatus::Pending {
            // Auto-accept if there's already a pending request from them
            if let Err(e) = state.contacts.accept_contact(auth_user.user_id, contact_user.id) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse {
                        success: false,
                        message: None,
                        error: Some(format!("Failed to accept contact: {}", e)),
                    }),
                );
            }

            // Notify both users
            if let Ok(Some(current_user)) = state.users.find_by_id(auth_user.user_id) {
                if let Ok(Some(contact)) =
                    state.contacts.find_contact(auth_user.user_id, contact_user.id)
                {
                    let envelope = WsEnvelope::new(
                        WsMessageType::ContactAccepted,
                        ContactAcceptedPayload {
                            user: current_user.clone(),
                            contact: contact.clone(),
                        },
                    );
                    let msg_str = serde_json::to_string(&envelope).unwrap();
                    futures::executor::block_on(state.send_to_user(contact_user.id, &msg_str));

                    let envelope2 = WsEnvelope::new(
                        WsMessageType::ContactAccepted,
                        ContactAcceptedPayload {
                            user: contact_user,
                            contact,
                        },
                    );
                    let msg_str2 = serde_json::to_string(&envelope2).unwrap();
                    futures::executor::block_on(state.send_to_user(auth_user.user_id, &msg_str2));
                }
            }

            return (
                StatusCode::OK,
                Json(ApiResponse {
                    success: true,
                    message: Some("Contact accepted".to_string()),
                    error: None,
                }),
            );
        }
    }

    // Create contact request
    let contact = match state.contacts.add_contact(auth_user.user_id, contact_user.id) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse {
                    success: false,
                    message: None,
                    error: Some(format!("Failed to add contact: {}", e)),
                }),
            );
        }
    };

    // Send WebSocket notification to the contact
    if let Ok(Some(from_user)) = state.users.find_by_id(auth_user.user_id) {
        let envelope = WsEnvelope::new(
            WsMessageType::ContactRequest,
            ContactRequestPayload {
                from_user,
                contact,
            },
        );
        let msg_str = serde_json::to_string(&envelope).unwrap();
        futures::executor::block_on(state.send_to_user(contact_user.id, &msg_str));
    }

    (
        StatusCode::OK,
        Json(ApiResponse {
            success: true,
            message: Some("Contact request sent".to_string()),
            error: None,
        }),
    )
}

/// POST /api/contacts/accept/:id - Accept contact request
pub async fn accept_contact(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(contact_id): Path<Uuid>,
) -> (StatusCode, Json<ApiResponse>) {
    // Verify there's a pending request from this user
    match state.contacts.find_contact(contact_id, auth_user.user_id) {
        Ok(Some(contact)) => {
            if contact.status != komunikator_core::ContactStatus::Pending {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ApiResponse {
                        success: false,
                        message: None,
                        error: Some("No pending request from this user".to_string()),
                    }),
                );
            }
        }
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiResponse {
                    success: false,
                    message: None,
                    error: Some("Contact request not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse {
                    success: false,
                    message: None,
                    error: Some(format!("Database error: {}", e)),
                }),
            );
        }
    }

    // Accept the contact
    if let Err(e) = state.contacts.accept_contact(auth_user.user_id, contact_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                success: false,
                message: None,
                error: Some(format!("Failed to accept contact: {}", e)),
            }),
        );
    }

    // Notify the original requester
    if let Ok(Some(current_user)) = state.users.find_by_id(auth_user.user_id) {
        if let Ok(Some(contact)) = state.contacts.find_contact(contact_id, auth_user.user_id) {
            let envelope = WsEnvelope::new(
                WsMessageType::ContactAccepted,
                ContactAcceptedPayload {
                    user: current_user,
                    contact,
                },
            );
            let msg_str = serde_json::to_string(&envelope).unwrap();
            futures::executor::block_on(state.send_to_user(contact_id, &msg_str));
        }
    }

    (
        StatusCode::OK,
        Json(ApiResponse {
            success: true,
            message: Some("Contact accepted".to_string()),
            error: None,
        }),
    )
}

/// POST /api/contacts/block/:id - Block a contact
pub async fn block_contact(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(contact_id): Path<Uuid>,
) -> (StatusCode, Json<ApiResponse>) {
    if let Err(e) = state.contacts.block_contact(auth_user.user_id, contact_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                success: false,
                message: None,
                error: Some(format!("Failed to block contact: {}", e)),
            }),
        );
    }

    (
        StatusCode::OK,
        Json(ApiResponse {
            success: true,
            message: Some("Contact blocked".to_string()),
            error: None,
        }),
    )
}

/// DELETE /api/contacts/:id - Remove a contact
pub async fn remove_contact(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(contact_id): Path<Uuid>,
) -> (StatusCode, Json<ApiResponse>) {
    if let Err(e) = state.contacts.remove_contact(auth_user.user_id, contact_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse {
                success: false,
                message: None,
                error: Some(format!("Failed to remove contact: {}", e)),
            }),
        );
    }

    // Notify the other user
    let envelope = WsEnvelope::new(
        WsMessageType::ContactRemoved,
        komunikator_core::ContactRemovedPayload {
            user_id: auth_user.user_id,
            contact_id,
        },
    );
    let msg_str = serde_json::to_string(&envelope).unwrap();
    futures::executor::block_on(state.send_to_user(contact_id, &msg_str));

    (
        StatusCode::OK,
        Json(ApiResponse {
            success: true,
            message: Some("Contact removed".to_string()),
            error: None,
        }),
    )
}

/// GET /api/contacts - List accepted contacts
pub async fn list_contacts(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<ContactsListResponse>) {
    match state.contacts.list_contacts(auth_user.user_id) {
        Ok(contacts) => {
            let online_users = futures::executor::block_on(state.get_online_users());

            let contact_responses: Vec<ContactResponse> = contacts
                .into_iter()
                .map(|c| {
                    let user_info = state
                        .users
                        .find_by_id(c.contact_id)
                        .ok()
                        .flatten()
                        .map(|u| UserInfo::from_user(&u, online_users.contains(&u.id)));

                    ContactResponse {
                        id: c.id,
                        user_id: c.user_id,
                        contact_id: c.contact_id,
                        status: serde_json::to_string(&c.status)
                            .unwrap_or_else(|_| "pending".to_string())
                            .trim_matches('"')
                            .to_string(),
                        user: user_info,
                    }
                })
                .collect();

            (
                StatusCode::OK,
                Json(ContactsListResponse {
                    contacts: contact_responses,
                }),
            )
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ContactsListResponse { contacts: vec![] }),
        ),
    }
}

/// GET /api/contacts/pending - List pending contact requests
pub async fn list_pending(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<ContactsListResponse>) {
    match state.contacts.list_pending(auth_user.user_id) {
        Ok(contacts) => {
            let online_users = futures::executor::block_on(state.get_online_users());

            let contact_responses: Vec<ContactResponse> = contacts
                .into_iter()
                .map(|c| {
                    // For pending requests, show the user who sent the request (user_id)
                    let user_info = state
                        .users
                        .find_by_id(c.user_id)
                        .ok()
                        .flatten()
                        .map(|u| UserInfo::from_user(&u, online_users.contains(&u.id)));

                    ContactResponse {
                        id: c.id,
                        user_id: c.user_id,
                        contact_id: c.contact_id,
                        status: serde_json::to_string(&c.status)
                            .unwrap_or_else(|_| "pending".to_string())
                            .trim_matches('"')
                            .to_string(),
                        user: user_info,
                    }
                })
                .collect();

            (
                StatusCode::OK,
                Json(ContactsListResponse {
                    contacts: contact_responses,
                }),
            )
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ContactsListResponse { contacts: vec![] }),
        ),
    }
}

/// GET /api/users/search?username=xxx - Search user by exact username
pub async fn search_user(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Query(query): Query<SearchUserQuery>,
) -> (StatusCode, Json<SearchUserResponse>) {
    match state.users.find_by_username(&query.username) {
        Ok(Some(user)) => {
            let is_online = futures::executor::block_on(state.is_user_online(user.id));
            (
                StatusCode::OK,
                Json(SearchUserResponse {
                    user: Some(UserInfo::from_user(&user, is_online)),
                }),
            )
        }
        Ok(None) => (StatusCode::OK, Json(SearchUserResponse { user: None })),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SearchUserResponse { user: None }),
        ),
    }
}
