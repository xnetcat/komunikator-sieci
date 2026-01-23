use std::sync::Arc;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt};
use komunikator_core::{
    AuthPayload, AuthResponsePayload, ChatHistoryPayload, ChatHistoryResponsePayload,
    ChatMessagePayload, Message as ChatMessage, MessageReadPayload, MessageSentPayload,
    MessageType, PresenceStatus, PresenceUpdatePayload, ReactionPayload, RoomCreatePayload,
    RoomJoinPayload, RoomLeavePayload, RoomListPayload, RoomMembersPayload, SearchRequestPayload,
    SearchResultsPayload, TypingPayload, UserListPayload, WsEnvelope, WsMessageType,
    WebrtcSignalPayload, WebrtcSignalRelayPayload, KeyExchangePayload, KeyExchangeRelayPayload,
    KeyRequestPayload, KeyRequestRelayPayload,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::state::AppState;

/// WebSocket connection wrapper
pub struct WsConnection {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    tx: mpsc::Sender<String>,
}

impl WsConnection {
    pub async fn send(&self, message: String) {
        let _ = self.tx.send(message).await;
    }
}

#[derive(Deserialize)]
pub struct WsQuery {
    token: Option<String>,
}

/// WebSocket upgrade handler
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<WsQuery>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state, query.token))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>, token: Option<String>) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<String>(100);

    let conn_id = Uuid::new_v4();
    let conn = Arc::new(WsConnection {
        id: conn_id,
        user_id: None,
        tx: tx.clone(),
    });

    info!("WebSocket connected: {}", conn_id);

    // Spawn sender task
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if sender.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
    });

    // Try to authenticate immediately if token provided
    let mut user_id: Option<Uuid> = None;
    if let Some(token) = token {
        if let Ok(uid) = state.jwt.validate_token(&token) {
            user_id = Some(uid);

            // Create connection with user_id
            let conn = Arc::new(WsConnection {
                id: conn_id,
                user_id: Some(uid),
                tx: tx.clone(),
            });

            state.register_ws_connection(uid, conn).await;

            // Send auth success
            let response = WsEnvelope::new(
                WsMessageType::AuthResponse,
                AuthResponsePayload {
                    success: true,
                    user: state.users.find_by_id(uid).ok().flatten(),
                    error: None,
                },
            );
            let _ = tx.send(serde_json::to_string(&response).unwrap()).await;

            // Update presence
            let _ = state.users.update_status(uid, PresenceStatus::Online);

            info!("WebSocket authenticated: {} for user {}", conn_id, uid);
        }
    }

    // Handle incoming messages
    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => {
                if let Err(e) = handle_message(&state, &tx, &mut user_id, conn_id, &text).await {
                    warn!("Error handling message: {}", e);
                }
            }
            Message::Binary(_) => {
                warn!("Binary messages not supported");
            }
            Message::Ping(data) => {
                let _ = tx.send(String::from_utf8_lossy(&data).to_string()).await;
            }
            Message::Pong(_) => {}
            Message::Close(_) => {
                break;
            }
        }
    }

    // Cleanup
    if let Some(uid) = user_id {
        state.unregister_ws_connection(uid, conn_id).await;
        let _ = state.users.update_status(uid, PresenceStatus::Offline);
        info!("WebSocket disconnected: {} (user {})", conn_id, uid);
    } else {
        info!("WebSocket disconnected: {} (unauthenticated)", conn_id);
    }

    send_task.abort();
}

async fn handle_message(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: &mut Option<Uuid>,
    conn_id: Uuid,
    text: &str,
) -> anyhow::Result<()> {
    let envelope: WsEnvelope = serde_json::from_str(text)?;

    debug!("Received message type: {:?}", envelope.msg_type);

    match envelope.msg_type {
        WsMessageType::Auth => {
            let payload: AuthPayload = serde_json::from_value(envelope.payload)?;
            handle_auth(state, tx, user_id, conn_id, &payload.token).await?;
        }

        WsMessageType::ChatMessage => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: ChatMessagePayload = serde_json::from_value(envelope.payload)?;
            handle_chat_message(state, uid, payload).await?;
        }

        WsMessageType::ChatHistory => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: ChatHistoryPayload = serde_json::from_value(envelope.payload)?;
            handle_chat_history(state, tx, uid, payload).await?;
        }

        WsMessageType::TypingStart => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: TypingPayload = serde_json::from_value(envelope.payload)?;
            handle_typing(state, uid, payload.room_id, true).await?;
        }

        WsMessageType::TypingStop => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: TypingPayload = serde_json::from_value(envelope.payload)?;
            handle_typing(state, uid, payload.room_id, false).await?;
        }

        WsMessageType::MessageRead => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: MessageReadPayload = serde_json::from_value(envelope.payload)?;
            handle_message_read(state, uid, payload).await?;
        }

        WsMessageType::RoomJoin => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: RoomJoinPayload = serde_json::from_value(envelope.payload)?;
            handle_room_join(state, tx, uid, payload.room_id).await?;
        }

        WsMessageType::RoomLeave => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: RoomLeavePayload = serde_json::from_value(envelope.payload)?;
            handle_room_leave(state, uid, payload.room_id).await?;
        }

        WsMessageType::RoomCreate => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: RoomCreatePayload = serde_json::from_value(envelope.payload)?;
            handle_room_create(state, tx, uid, payload).await?;
        }

        WsMessageType::RoomList => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            handle_room_list(state, tx, uid).await?;
        }

        WsMessageType::PresenceUpdate => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: PresenceUpdatePayload = serde_json::from_value(envelope.payload)?;
            handle_presence_update(state, uid, payload.status).await?;
        }

        WsMessageType::PresenceQuery => {
            let _uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            handle_presence_query(state, tx).await?;
        }

        WsMessageType::ReactionAdd => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: ReactionPayload = serde_json::from_value(envelope.payload)?;
            handle_reaction(state, uid, payload, true).await?;
        }

        WsMessageType::ReactionRemove => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: ReactionPayload = serde_json::from_value(envelope.payload)?;
            handle_reaction(state, uid, payload, false).await?;
        }

        WsMessageType::SearchRequest => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: SearchRequestPayload = serde_json::from_value(envelope.payload)?;
            handle_search(state, tx, uid, payload).await?;
        }

        WsMessageType::UserList => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            handle_user_list(state, tx, uid).await?;
        }

        WsMessageType::Ping => {
            let pong = WsEnvelope::new(WsMessageType::Pong, serde_json::Value::Null);
            tx.send(serde_json::to_string(&pong)?).await?;
        }

        WsMessageType::WebrtcSignal => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: WebrtcSignalPayload = serde_json::from_value(envelope.payload)?;
            handle_webrtc_signal(state, uid, payload).await?;
        }

        WsMessageType::KeyExchange => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: KeyExchangePayload = serde_json::from_value(envelope.payload)?;
            handle_key_exchange(state, uid, payload).await?;
        }

        WsMessageType::KeyRequest => {
            let uid = user_id.ok_or_else(|| anyhow::anyhow!("Not authenticated"))?;
            let payload: KeyRequestPayload = serde_json::from_value(envelope.payload)?;
            handle_key_request(state, uid, payload).await?;
        }

        _ => {
            warn!("Unhandled message type: {:?}", envelope.msg_type);
        }
    }

    Ok(())
}

async fn handle_auth(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: &mut Option<Uuid>,
    conn_id: Uuid,
    token: &str,
) -> anyhow::Result<()> {
    match state.jwt.validate_token(token) {
        Ok(uid) => {
            *user_id = Some(uid);

            // Create and register connection
            let conn = Arc::new(WsConnection {
                id: conn_id,
                user_id: Some(uid),
                tx: tx.clone(),
            });
            state.register_ws_connection(uid, conn).await;

            // Update presence
            let _ = state.users.update_status(uid, PresenceStatus::Online);

            // Send success response
            let response = WsEnvelope::new(
                WsMessageType::AuthResponse,
                AuthResponsePayload {
                    success: true,
                    user: state.users.find_by_id(uid).ok().flatten(),
                    error: None,
                },
            );
            tx.send(serde_json::to_string(&response)?).await?;

            info!("User {} authenticated via WebSocket", uid);
        }
        Err(e) => {
            let response = WsEnvelope::new(
                WsMessageType::AuthResponse,
                AuthResponsePayload {
                    success: false,
                    user: None,
                    error: Some(format!("Authentication failed: {}", e)),
                },
            );
            tx.send(serde_json::to_string(&response)?).await?;
        }
    }

    Ok(())
}

async fn handle_chat_message(
    state: &Arc<AppState>,
    sender_id: Uuid,
    payload: ChatMessagePayload,
) -> anyhow::Result<()> {
    // Create message in database
    let message_id = Uuid::new_v4();
    let message = state.messages.create(
        message_id,
        payload.room_id,
        sender_id,
        payload.message_type,
        &payload.content,
        payload.reply_to,
    )?;

    // Link any attachments
    for attachment in &payload.attachments {
        state.attachments.link_to_message(attachment.file_id, message_id)?;
    }

    // Broadcast to room members
    let envelope = WsEnvelope::new(
        WsMessageType::MessageSent,
        MessageSentPayload {
            message: message.clone(),
        },
    );
    let msg_str = serde_json::to_string(&envelope)?;
    state.send_to_room(payload.room_id, &msg_str, None).await;

    info!(
        "Message {} sent to room {} by user {}",
        message_id, payload.room_id, sender_id
    );

    Ok(())
}

async fn handle_chat_history(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    _user_id: Uuid,
    payload: ChatHistoryPayload,
) -> anyhow::Result<()> {
    let limit = payload.limit.unwrap_or(50).min(100);
    let messages = state.messages.list_for_room(payload.room_id, payload.before, limit)?;

    let has_more = messages.len() == limit as usize;

    let response = WsEnvelope::new(
        WsMessageType::ChatHistory,
        ChatHistoryResponsePayload {
            room_id: payload.room_id,
            messages,
            has_more,
        },
    );
    tx.send(serde_json::to_string(&response)?).await?;

    Ok(())
}

async fn handle_typing(
    state: &Arc<AppState>,
    user_id: Uuid,
    room_id: Uuid,
    is_typing: bool,
) -> anyhow::Result<()> {
    let msg_type = if is_typing {
        WsMessageType::TypingStart
    } else {
        WsMessageType::TypingStop
    };

    let envelope = WsEnvelope::new(
        msg_type,
        TypingPayload { room_id, user_id },
    );
    let msg_str = serde_json::to_string(&envelope)?;

    // Send to all room members except the sender
    state.send_to_room(room_id, &msg_str, Some(user_id)).await;

    Ok(())
}

async fn handle_message_read(
    state: &Arc<AppState>,
    user_id: Uuid,
    payload: MessageReadPayload,
) -> anyhow::Result<()> {
    // Mark messages as read
    for msg_id in &payload.message_ids {
        state.messages.mark_read(*msg_id, user_id)?;
    }

    // Notify room members
    let envelope = WsEnvelope::new(
        WsMessageType::MessageRead,
        MessageReadPayload {
            message_ids: payload.message_ids,
            room_id: payload.room_id,
            read_by: user_id,
            read_at: chrono::Utc::now(),
        },
    );
    let msg_str = serde_json::to_string(&envelope)?;
    state.send_to_room(payload.room_id, &msg_str, Some(user_id)).await;

    Ok(())
}

async fn handle_room_join(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: Uuid,
    room_id: Uuid,
) -> anyhow::Result<()> {
    state.rooms.add_member(room_id, user_id)?;

    // Get room details and members
    if let Some(room) = state.rooms.find_by_id(room_id)? {
        let members: Vec<_> = room
            .members
            .iter()
            .filter_map(|id| state.users.find_by_id(*id).ok().flatten())
            .collect();

        let response = WsEnvelope::new(
            WsMessageType::RoomMembers,
            RoomMembersPayload {
                room_id,
                members,
            },
        );
        tx.send(serde_json::to_string(&response)?).await?;
    }

    info!("User {} joined room {}", user_id, room_id);
    Ok(())
}

async fn handle_room_leave(
    state: &Arc<AppState>,
    user_id: Uuid,
    room_id: Uuid,
) -> anyhow::Result<()> {
    state.rooms.remove_member(room_id, user_id)?;
    info!("User {} left room {}", user_id, room_id);
    Ok(())
}

async fn handle_room_create(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: Uuid,
    payload: RoomCreatePayload,
) -> anyhow::Result<()> {
    let room_id = Uuid::new_v4();
    let room = state.rooms.create(room_id, &payload.name, payload.room_type)?;

    // Add creator as member
    state.rooms.add_member(room_id, user_id)?;

    // Add other members
    for member_id in payload.members {
        state.rooms.add_member(room_id, member_id)?;
    }

    // Get updated room with members
    let room = state.rooms.find_by_id(room_id)?.unwrap();

    let response = WsEnvelope::new(WsMessageType::RoomUpdate, room);
    tx.send(serde_json::to_string(&response)?).await?;

    info!("Room {} created by user {}", room_id, user_id);
    Ok(())
}

async fn handle_room_list(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: Uuid,
) -> anyhow::Result<()> {
    let rooms = state.rooms.list_for_user(user_id)?;

    let response = WsEnvelope::new(WsMessageType::RoomList, RoomListPayload { rooms });
    tx.send(serde_json::to_string(&response)?).await?;

    Ok(())
}

async fn handle_presence_update(
    state: &Arc<AppState>,
    user_id: Uuid,
    status: PresenceStatus,
) -> anyhow::Result<()> {
    state.users.update_status(user_id, status)?;

    // Broadcast presence update
    let envelope = WsEnvelope::new(
        WsMessageType::PresenceUpdate,
        PresenceUpdatePayload {
            user_id,
            status,
            last_seen: Some(chrono::Utc::now()),
        },
    );
    let msg_str = serde_json::to_string(&envelope)?;
    state.broadcast(&msg_str).await;

    Ok(())
}

async fn handle_presence_query(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
) -> anyhow::Result<()> {
    let online_users = state.get_online_users().await;

    for user_id in online_users {
        if let Some(user) = state.users.find_by_id(user_id)? {
            let envelope = WsEnvelope::new(
                WsMessageType::PresenceUpdate,
                PresenceUpdatePayload {
                    user_id,
                    status: user.status,
                    last_seen: user.last_seen_at,
                },
            );
            tx.send(serde_json::to_string(&envelope)?).await?;
        }
    }

    Ok(())
}

async fn handle_reaction(
    state: &Arc<AppState>,
    user_id: Uuid,
    payload: ReactionPayload,
    is_add: bool,
) -> anyhow::Result<()> {
    if is_add {
        state.messages.add_reaction(payload.message_id, user_id, &payload.emoji)?;
    } else {
        state.messages.remove_reaction(payload.message_id, user_id, &payload.emoji)?;
    }

    // Get the message to find the room
    if let Some(message) = state.messages.find_by_id(payload.message_id)? {
        let msg_type = if is_add {
            WsMessageType::ReactionAdd
        } else {
            WsMessageType::ReactionRemove
        };

        let envelope = WsEnvelope::new(msg_type, payload);
        let msg_str = serde_json::to_string(&envelope)?;
        state.send_to_room(message.room_id, &msg_str, None).await;
    }

    Ok(())
}

async fn handle_search(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    _user_id: Uuid,
    payload: SearchRequestPayload,
) -> anyhow::Result<()> {
    let limit = payload.limit.unwrap_or(50).min(100);
    let messages = state.messages.search(&payload.query, payload.room_id, limit)?;

    let response = WsEnvelope::new(
        WsMessageType::SearchResults,
        SearchResultsPayload {
            query: payload.query,
            total_count: messages.len() as u32,
            messages,
        },
    );
    tx.send(serde_json::to_string(&response)?).await?;

    Ok(())
}

async fn handle_user_list(
    state: &Arc<AppState>,
    tx: &mpsc::Sender<String>,
    user_id: Uuid,
) -> anyhow::Result<()> {
    // Get only contacts for this user
    let contact_ids = state.contacts.get_contact_ids(user_id)?;

    let mut users = Vec::new();
    for contact_id in contact_ids {
        if let Ok(Some(user)) = state.users.find_by_id(contact_id) {
            users.push(user);
        }
    }

    let response = WsEnvelope::new(WsMessageType::UserList, UserListPayload { users });
    tx.send(serde_json::to_string(&response)?).await?;

    Ok(())
}

async fn handle_webrtc_signal(
    state: &Arc<AppState>,
    from_id: Uuid,
    payload: WebrtcSignalPayload,
) -> anyhow::Result<()> {
    // Get sender's display name
    let from_name = state
        .users
        .find_by_id(from_id)?
        .map(|u| u.display_name.unwrap_or(u.username));

    // Relay the signal to the target user
    let relay_payload = WebrtcSignalRelayPayload {
        from_id,
        from_name,
        signal_type: payload.signal_type.clone(),
        data: payload.data,
    };

    let envelope = WsEnvelope::new(WsMessageType::WebrtcSignal, relay_payload);
    let msg_str = serde_json::to_string(&envelope)?;

    state.send_to_user(payload.target_id, &msg_str).await;

    debug!(
        "WebRTC signal {} from {} to {}",
        payload.signal_type, from_id, payload.target_id
    );

    Ok(())
}

async fn handle_key_exchange(
    state: &Arc<AppState>,
    from_id: Uuid,
    payload: KeyExchangePayload,
) -> anyhow::Result<()> {
    // Relay the public key to the target user
    let relay_payload = KeyExchangeRelayPayload {
        from_id,
        public_key: payload.public_key,
    };

    let envelope = WsEnvelope::new(WsMessageType::KeyExchange, relay_payload);
    let msg_str = serde_json::to_string(&envelope)?;

    state.send_to_user(payload.target_id, &msg_str).await;

    debug!("E2EE key exchange from {} to {}", from_id, payload.target_id);

    Ok(())
}

async fn handle_key_request(
    state: &Arc<AppState>,
    from_id: Uuid,
    payload: KeyRequestPayload,
) -> anyhow::Result<()> {
    // Relay the key request to the target user
    let relay_payload = KeyRequestRelayPayload { from_id };

    let envelope = WsEnvelope::new(WsMessageType::KeyRequest, relay_payload);
    let msg_str = serde_json::to_string(&envelope)?;

    state.send_to_user(payload.user_id, &msg_str).await;

    debug!("E2EE key request from {} for {}", from_id, payload.user_id);

    Ok(())
}
