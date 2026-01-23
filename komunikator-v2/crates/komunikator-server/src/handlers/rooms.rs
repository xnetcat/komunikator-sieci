use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use komunikator_core::RoomType;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::state::AppState;

#[derive(Serialize)]
pub struct RoomResponse {
    pub id: Uuid,
    pub name: String,
    pub room_type: String,
    pub members: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct RoomsListResponse {
    pub rooms: Vec<RoomResponse>,
}

/// GET /api/rooms
pub async fn list_rooms(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
) -> (StatusCode, Json<RoomsListResponse>) {
    match state.rooms.list_for_user(auth_user.user_id) {
        Ok(rooms) => {
            let room_responses: Vec<RoomResponse> = rooms
                .into_iter()
                .map(|r| RoomResponse {
                    id: r.id,
                    name: r.name,
                    room_type: serde_json::to_string(&r.room_type)
                        .unwrap_or_else(|_| "group".to_string())
                        .trim_matches('"')
                        .to_string(),
                    members: r.members,
                    created_at: r.created_at,
                })
                .collect();

            (StatusCode::OK, Json(RoomsListResponse { rooms: room_responses }))
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(RoomsListResponse { rooms: vec![] }),
        ),
    }
}

#[derive(Deserialize)]
pub struct CreateRoomRequest {
    pub name: String,
    pub room_type: Option<String>,
    pub members: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct CreateRoomResponse {
    pub success: bool,
    pub room: Option<RoomResponse>,
    pub error: Option<String>,
}

/// POST /api/rooms
pub async fn create_room(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Json(req): Json<CreateRoomRequest>,
) -> (StatusCode, Json<CreateRoomResponse>) {
    let room_type = match req.room_type.as_deref() {
        Some("direct") => RoomType::Direct,
        _ => RoomType::Group,
    };

    let room_id = Uuid::new_v4();

    // Create room
    let room = match state.rooms.create(room_id, &req.name, room_type) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CreateRoomResponse {
                    success: false,
                    room: None,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    // Add creator as member
    if let Err(e) = state.rooms.add_member(room_id, auth_user.user_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some(format!("Failed to add creator: {}", e)),
            }),
        );
    }

    // Add other members
    for member_id in req.members {
        let _ = state.rooms.add_member(room_id, member_id);
    }

    // Get room with members
    match state.rooms.find_by_id(room_id) {
        Ok(Some(room)) => (
            StatusCode::CREATED,
            Json(CreateRoomResponse {
                success: true,
                room: Some(RoomResponse {
                    id: room.id,
                    name: room.name,
                    room_type: serde_json::to_string(&room.room_type)
                        .unwrap_or_else(|_| "group".to_string())
                        .trim_matches('"')
                        .to_string(),
                    members: room.members,
                    created_at: room.created_at,
                }),
                error: None,
            }),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Failed to retrieve created room".to_string()),
            }),
        ),
    }
}

/// GET /api/rooms/:id
pub async fn get_room(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(id): Path<Uuid>,
) -> (StatusCode, Json<Option<RoomResponse>>) {
    match state.rooms.find_by_id(id) {
        Ok(Some(room)) => (
            StatusCode::OK,
            Json(Some(RoomResponse {
                id: room.id,
                name: room.name,
                room_type: serde_json::to_string(&room.room_type)
                    .unwrap_or_else(|_| "group".to_string())
                    .trim_matches('"')
                    .to_string(),
                members: room.members,
                created_at: room.created_at,
            })),
        ),
        Ok(None) => (StatusCode::NOT_FOUND, Json(None)),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(None)),
    }
}

#[derive(Deserialize)]
pub struct MessagesQuery {
    pub before: Option<DateTime<Utc>>,
    pub limit: Option<u32>,
}

#[derive(Serialize)]
pub struct MessageResponse {
    pub id: Uuid,
    pub room_id: Uuid,
    pub sender_id: Uuid,
    pub message_type: String,
    pub content: String,
    pub reply_to: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub edited_at: Option<DateTime<Utc>>,
    pub reactions: Vec<ReactionResponse>,
    pub attachments: Vec<AttachmentResponse>,
    pub read_by: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct ReactionResponse {
    pub emoji: String,
    pub user_id: Uuid,
}

#[derive(Serialize)]
pub struct AttachmentResponse {
    pub id: Uuid,
    pub filename: String,
    pub file_size: u64,
    pub mime_type: String,
    pub url: String,
    pub thumbnail_url: Option<String>,
}

#[derive(Serialize)]
pub struct MessagesListResponse {
    pub messages: Vec<MessageResponse>,
    pub has_more: bool,
}

/// GET /api/rooms/:id/messages
pub async fn get_messages(
    State(state): State<Arc<AppState>>,
    _auth_user: AuthUser,
    Path(id): Path<Uuid>,
    Query(query): Query<MessagesQuery>,
) -> (StatusCode, Json<MessagesListResponse>) {
    let limit = query.limit.unwrap_or(50).min(100);

    match state.messages.list_for_room(id, query.before, limit) {
        Ok(messages) => {
            let has_more = messages.len() == limit as usize;

            let message_responses: Vec<MessageResponse> = messages
                .into_iter()
                .map(|m| MessageResponse {
                    id: m.id,
                    room_id: m.room_id,
                    sender_id: m.sender_id,
                    message_type: serde_json::to_string(&m.message_type)
                        .unwrap_or_else(|_| "text".to_string())
                        .trim_matches('"')
                        .to_string(),
                    content: m.content,
                    reply_to: m.reply_to,
                    created_at: m.created_at,
                    edited_at: m.edited_at,
                    reactions: m
                        .reactions
                        .into_iter()
                        .map(|r| ReactionResponse {
                            emoji: r.emoji,
                            user_id: r.user_id,
                        })
                        .collect(),
                    attachments: m
                        .attachments
                        .into_iter()
                        .map(|a| AttachmentResponse {
                            id: a.id,
                            filename: a.filename,
                            file_size: a.file_size,
                            mime_type: a.mime_type.clone(),
                            url: format!("/api/files/{}", a.id),
                            thumbnail_url: if a.mime_type.starts_with("image/") {
                                Some(format!("/api/files/{}/thumbnail", a.id))
                            } else {
                                None
                            },
                        })
                        .collect(),
                    read_by: m.read_by,
                })
                .collect();

            (
                StatusCode::OK,
                Json(MessagesListResponse {
                    messages: message_responses,
                    has_more,
                }),
            )
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MessagesListResponse {
                messages: vec![],
                has_more: false,
            }),
        ),
    }
}

/// POST /api/rooms/dm/:user_id - Get or create DM room
pub async fn get_or_create_dm(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(user_id): Path<Uuid>,
) -> (StatusCode, Json<CreateRoomResponse>) {
    // Check if DM already exists
    if let Ok(Some(room)) = state.rooms.find_direct_room(auth_user.user_id, user_id) {
        return (
            StatusCode::OK,
            Json(CreateRoomResponse {
                success: true,
                room: Some(RoomResponse {
                    id: room.id,
                    name: room.name,
                    room_type: "direct".to_string(),
                    members: room.members,
                    created_at: room.created_at,
                }),
                error: None,
            }),
        );
    }

    // Get other user's name for room name
    let other_user = match state.users.find_by_id(user_id) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(CreateRoomResponse {
                    success: false,
                    room: None,
                    error: Some("User not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CreateRoomResponse {
                    success: false,
                    room: None,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    let room_name = other_user.display_name.unwrap_or(other_user.username);
    let room_id = Uuid::new_v4();

    // Create room
    if let Err(e) = state.rooms.create(room_id, &room_name, RoomType::Direct) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some(format!("{}", e)),
            }),
        );
    }

    // Add both users
    let _ = state.rooms.add_member(room_id, auth_user.user_id);
    let _ = state.rooms.add_member(room_id, user_id);

    // Get room with members
    match state.rooms.find_by_id(room_id) {
        Ok(Some(room)) => (
            StatusCode::CREATED,
            Json(CreateRoomResponse {
                success: true,
                room: Some(RoomResponse {
                    id: room.id,
                    name: room.name,
                    room_type: "direct".to_string(),
                    members: room.members,
                    created_at: room.created_at,
                }),
                error: None,
            }),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Failed to retrieve created room".to_string()),
            }),
        ),
    }
}

// ============================================================================
// Group Management Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub members: Vec<Uuid>,
}

/// POST /api/rooms/group - Create a group with initial members
pub async fn create_group(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Json(req): Json<CreateGroupRequest>,
) -> (StatusCode, Json<CreateRoomResponse>) {
    let room_id = Uuid::new_v4();

    // Create room
    if let Err(e) = state.rooms.create(room_id, &req.name, RoomType::Group) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some(format!("{}", e)),
            }),
        );
    }

    // Add creator as admin
    if let Err(e) = state.rooms.add_member_with_role(room_id, auth_user.user_id, "admin") {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some(format!("Failed to add creator: {}", e)),
            }),
        );
    }

    // Add other members
    for member_id in req.members {
        if member_id != auth_user.user_id {
            let _ = state.rooms.add_member(room_id, member_id);
        }
    }

    // Get room with members
    match state.rooms.find_by_id(room_id) {
        Ok(Some(room)) => (
            StatusCode::CREATED,
            Json(CreateRoomResponse {
                success: true,
                room: Some(RoomResponse {
                    id: room.id,
                    name: room.name,
                    room_type: "group".to_string(),
                    members: room.members,
                    created_at: room.created_at,
                }),
                error: None,
            }),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Failed to retrieve created room".to_string()),
            }),
        ),
    }
}

#[derive(Deserialize)]
pub struct AddMembersRequest {
    pub members: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct GenericResponse {
    pub success: bool,
    pub error: Option<String>,
}

/// POST /api/rooms/:id/members - Add members to a group
pub async fn add_members(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
    Json(req): Json<AddMembersRequest>,
) -> (StatusCode, Json<GenericResponse>) {
    // Check if room exists and is a group
    let room_type = match state.rooms.get_room_type(room_id) {
        Ok(Some(rt)) => rt,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(GenericResponse {
                    success: false,
                    error: Some("Room not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(GenericResponse {
                    success: false,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    if room_type != RoomType::Group {
        return (
            StatusCode::BAD_REQUEST,
            Json(GenericResponse {
                success: false,
                error: Some("Cannot add members to a direct chat".to_string()),
            }),
        );
    }

    // Check if user is admin or member (for now, allow members to add)
    if !state.rooms.is_member(room_id, auth_user.user_id).unwrap_or(false) {
        return (
            StatusCode::FORBIDDEN,
            Json(GenericResponse {
                success: false,
                error: Some("Not a member of this room".to_string()),
            }),
        );
    }

    // Add members
    for member_id in req.members {
        let _ = state.rooms.add_member(room_id, member_id);
    }

    (
        StatusCode::OK,
        Json(GenericResponse {
            success: true,
            error: None,
        }),
    )
}

/// DELETE /api/rooms/:id/members/:user_id - Remove a member from a group
pub async fn remove_member(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path((room_id, user_id)): Path<(Uuid, Uuid)>,
) -> (StatusCode, Json<GenericResponse>) {
    // Check if room exists and is a group
    let room_type = match state.rooms.get_room_type(room_id) {
        Ok(Some(rt)) => rt,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(GenericResponse {
                    success: false,
                    error: Some("Room not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(GenericResponse {
                    success: false,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    if room_type != RoomType::Group {
        return (
            StatusCode::BAD_REQUEST,
            Json(GenericResponse {
                success: false,
                error: Some("Cannot remove members from a direct chat".to_string()),
            }),
        );
    }

    // Only admins can remove others, but users can remove themselves
    let is_admin = state.rooms.is_admin(room_id, auth_user.user_id).unwrap_or(false);
    let is_removing_self = user_id == auth_user.user_id;

    if !is_admin && !is_removing_self {
        return (
            StatusCode::FORBIDDEN,
            Json(GenericResponse {
                success: false,
                error: Some("Only admins can remove other members".to_string()),
            }),
        );
    }

    // Remove member
    if let Err(e) = state.rooms.remove_member(room_id, user_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(GenericResponse {
                success: false,
                error: Some(format!("{}", e)),
            }),
        );
    }

    (
        StatusCode::OK,
        Json(GenericResponse {
            success: true,
            error: None,
        }),
    )
}

#[derive(Deserialize)]
pub struct UpdateRoomRequest {
    pub name: Option<String>,
    pub avatar_url: Option<String>,
}

/// PUT /api/rooms/:id - Update room name/avatar
pub async fn update_room(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
    Json(req): Json<UpdateRoomRequest>,
) -> (StatusCode, Json<CreateRoomResponse>) {
    // Check if room exists and is a group
    let room_type = match state.rooms.get_room_type(room_id) {
        Ok(Some(rt)) => rt,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(CreateRoomResponse {
                    success: false,
                    room: None,
                    error: Some("Room not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CreateRoomResponse {
                    success: false,
                    room: None,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    if room_type != RoomType::Group {
        return (
            StatusCode::BAD_REQUEST,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Cannot update a direct chat".to_string()),
            }),
        );
    }

    // Check if user is admin
    if !state.rooms.is_admin(room_id, auth_user.user_id).unwrap_or(false) {
        return (
            StatusCode::FORBIDDEN,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Only admins can update room settings".to_string()),
            }),
        );
    }

    // Update room
    if let Err(e) = state.rooms.update_room(room_id, req.name.as_deref(), req.avatar_url.as_deref()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some(format!("{}", e)),
            }),
        );
    }

    // Return updated room
    match state.rooms.find_by_id(room_id) {
        Ok(Some(room)) => (
            StatusCode::OK,
            Json(CreateRoomResponse {
                success: true,
                room: Some(RoomResponse {
                    id: room.id,
                    name: room.name,
                    room_type: "group".to_string(),
                    members: room.members,
                    created_at: room.created_at,
                }),
                error: None,
            }),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateRoomResponse {
                success: false,
                room: None,
                error: Some("Failed to retrieve updated room".to_string()),
            }),
        ),
    }
}

/// DELETE /api/rooms/:id/leave - Leave a group
pub async fn leave_room(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
) -> (StatusCode, Json<GenericResponse>) {
    // Check if room exists and is a group
    let room_type = match state.rooms.get_room_type(room_id) {
        Ok(Some(rt)) => rt,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(GenericResponse {
                    success: false,
                    error: Some("Room not found".to_string()),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(GenericResponse {
                    success: false,
                    error: Some(format!("{}", e)),
                }),
            );
        }
    };

    if room_type != RoomType::Group {
        return (
            StatusCode::BAD_REQUEST,
            Json(GenericResponse {
                success: false,
                error: Some("Cannot leave a direct chat".to_string()),
            }),
        );
    }

    // Remove user from room
    if let Err(e) = state.rooms.remove_member(room_id, auth_user.user_id) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(GenericResponse {
                success: false,
                error: Some(format!("{}", e)),
            }),
        );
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
pub struct RoomMember {
    pub user_id: Uuid,
    pub role: String,
}

#[derive(Serialize)]
pub struct RoomMembersResponse {
    pub success: bool,
    pub members: Vec<RoomMember>,
    pub error: Option<String>,
}

/// GET /api/rooms/:id/members - Get room members with roles
pub async fn get_members_list(
    State(state): State<Arc<AppState>>,
    auth_user: AuthUser,
    Path(room_id): Path<Uuid>,
) -> (StatusCode, Json<RoomMembersResponse>) {
    // Check if user is a member
    if !state.rooms.is_member(room_id, auth_user.user_id).unwrap_or(false) {
        return (
            StatusCode::FORBIDDEN,
            Json(RoomMembersResponse {
                success: false,
                members: vec![],
                error: Some("Not a member of this room".to_string()),
            }),
        );
    }

    match state.rooms.list_members(room_id) {
        Ok(members) => (
            StatusCode::OK,
            Json(RoomMembersResponse {
                success: true,
                members: members
                    .into_iter()
                    .map(|(user_id, role)| RoomMember { user_id, role })
                    .collect(),
                error: None,
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(RoomMembersResponse {
                success: false,
                members: vec![],
                error: Some(format!("{}", e)),
            }),
        ),
    }
}
