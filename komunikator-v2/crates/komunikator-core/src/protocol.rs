use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{
    Attachment, Contact, Message, MessageType, PresenceStatus, Room, RoomType, User, VoiceMessage,
};

/// WebSocket message envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEnvelope {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub msg_type: WsMessageType,
    pub ts: DateTime<Utc>,
    pub payload: serde_json::Value,
}

impl WsEnvelope {
    pub fn new<T: Serialize>(msg_type: WsMessageType, payload: T) -> Self {
        Self {
            id: Uuid::new_v4(),
            msg_type,
            ts: Utc::now(),
            payload: serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
        }
    }
}

/// WebSocket message types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsMessageType {
    // Auth
    Auth,
    AuthResponse,

    // Chat
    ChatMessage,
    ChatHistory,
    MessageSent,
    MessageDelivered,
    MessageRead,

    // Typing
    TypingStart,
    TypingStop,

    // Presence
    PresenceUpdate,
    PresenceQuery,

    // Room management
    RoomJoin,
    RoomLeave,
    RoomCreate,
    RoomUpdate,
    RoomList,
    RoomMembers,

    // File transfer
    FileUploadStart,
    FileUploadChunk,
    FileUploadComplete,
    FileUploadProgress,
    FileUploadError,
    FileDownloadRequest,

    // Voice
    VoiceMessageUpload,
    VoiceMessageReady,

    // Reactions
    ReactionAdd,
    ReactionRemove,

    // Search
    SearchRequest,
    SearchResults,

    // User
    UserProfile,
    UserUpdate,
    UserList,

    // System
    Error,
    Ping,
    Pong,

    // WebRTC signaling
    WebrtcSignal,

    // E2EE key exchange
    KeyExchange,
    KeyRequest,
    KeyResponse,

    // Contacts/Friends
    ContactRequest,
    ContactAccepted,
    ContactRemoved,
    ContactBlocked,
    ContactList,
    ContactPending,
}

// ============================================================================
// Auth Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPayload {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponsePayload {
    pub success: bool,
    pub user: Option<User>,
    pub error: Option<String>,
}

// ============================================================================
// Chat Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessagePayload {
    pub room_id: Uuid,
    pub content: String,
    pub message_type: MessageType,
    pub reply_to: Option<Uuid>,
    #[serde(default)]
    pub attachments: Vec<AttachmentPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentPayload {
    pub file_id: Uuid,
    pub filename: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatHistoryPayload {
    pub room_id: Uuid,
    pub before: Option<DateTime<Utc>>,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatHistoryResponsePayload {
    pub room_id: Uuid,
    pub messages: Vec<Message>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageSentPayload {
    pub message: Message,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageDeliveredPayload {
    pub message_id: Uuid,
    pub delivered_to: Uuid,
    pub delivered_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageReadPayload {
    pub message_ids: Vec<Uuid>,
    pub room_id: Uuid,
    pub read_by: Uuid,
    pub read_at: DateTime<Utc>,
}

// ============================================================================
// Typing Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypingPayload {
    pub room_id: Uuid,
    pub user_id: Uuid,
}

// ============================================================================
// Presence Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceUpdatePayload {
    pub user_id: Uuid,
    pub status: PresenceStatus,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceQueryPayload {
    pub user_ids: Vec<Uuid>,
}

// ============================================================================
// Room Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomJoinPayload {
    pub room_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomLeavePayload {
    pub room_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomCreatePayload {
    pub name: String,
    pub room_type: RoomType,
    pub members: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomUpdatePayload {
    pub room_id: Uuid,
    pub name: Option<String>,
    pub add_members: Option<Vec<Uuid>>,
    pub remove_members: Option<Vec<Uuid>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomListPayload {
    pub rooms: Vec<Room>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMembersPayload {
    pub room_id: Uuid,
    pub members: Vec<User>,
}

// ============================================================================
// File Transfer Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadStartPayload {
    pub filename: String,
    pub file_size: u64,
    pub mime_type: String,
    pub checksum: String,
    pub room_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadStartResponsePayload {
    pub transfer_id: Uuid,
    pub file_id: Uuid,
    pub chunk_size: u32,
    pub total_chunks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadChunkPayload {
    pub transfer_id: Uuid,
    pub chunk_index: u32,
    pub data: String, // base64 encoded
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadProgressPayload {
    pub transfer_id: Uuid,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub bytes_uploaded: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadCompletePayload {
    pub transfer_id: Uuid,
    pub file_id: Uuid,
    pub attachment: Attachment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadErrorPayload {
    pub transfer_id: Uuid,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDownloadRequestPayload {
    pub file_id: Uuid,
}

// ============================================================================
// Voice Message Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceMessageUploadPayload {
    pub room_id: Uuid,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
    pub data: String, // base64 encoded audio
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceMessageReadyPayload {
    pub message: Message,
    pub voice_metadata: VoiceMessage,
}

// ============================================================================
// Reaction Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReactionPayload {
    pub message_id: Uuid,
    pub emoji: String,
}

// ============================================================================
// Search Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchRequestPayload {
    pub query: String,
    pub room_id: Option<Uuid>,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResultsPayload {
    pub query: String,
    pub messages: Vec<Message>,
    pub total_count: u32,
}

// ============================================================================
// User Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfilePayload {
    pub user: User,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserUpdatePayload {
    pub display_name: Option<String>,
    pub avatar_data: Option<String>, // base64 encoded image
    pub status: Option<PresenceStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserListPayload {
    pub users: Vec<User>,
}

// ============================================================================
// System Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

// ============================================================================
// WebRTC Signaling Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebrtcSignalPayload {
    pub target_id: Uuid,
    pub signal_type: String,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebrtcSignalRelayPayload {
    pub from_id: Uuid,
    pub from_name: Option<String>,
    pub signal_type: String,
    pub data: serde_json::Value,
}

// ============================================================================
// E2EE Key Exchange Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangePayload {
    pub target_id: Uuid,
    pub public_key: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangeRelayPayload {
    pub from_id: Uuid,
    pub public_key: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRequestPayload {
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRequestRelayPayload {
    pub from_id: Uuid,
}

// ============================================================================
// Contact Payloads
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRequestPayload {
    pub from_user: User,
    pub contact: Contact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactAcceptedPayload {
    pub user: User,
    pub contact: Contact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRemovedPayload {
    pub user_id: Uuid,
    pub contact_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactBlockedPayload {
    pub blocker_id: Uuid,
    pub blocked_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactListPayload {
    pub contacts: Vec<ContactWithUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactPendingPayload {
    pub pending: Vec<ContactWithUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactWithUser {
    pub contact: Contact,
    pub user: User,
}

// ============================================================================
// P2P Protocol (TCP between backends)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2PMessage {
    pub id: Uuid,
    pub origin_node: Uuid,
    pub ttl: u8,
    pub msg_type: P2PMessageType,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2PMessageType {
    // Discovery
    NodeAnnounce,
    NodeQuery,
    NodeList,

    // Chat relay
    ChatRelay,
    PresenceRelay,

    // File transfer
    FileChunk,
    FileRequest,

    // Sync
    SyncRequest,
    SyncResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAnnouncePayload {
    pub node_id: Uuid,
    pub address: String,
    pub port: u16,
    pub users: Vec<Uuid>,
}

// ============================================================================
// UDP Discovery Protocol
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpDiscoveryMessage {
    pub msg_type: UdpMessageType,
    pub node_id: Uuid,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpMessageType {
    Announce,
    Query,
    Response,
    PresenceBroadcast,
    TypingIndicator,
}
