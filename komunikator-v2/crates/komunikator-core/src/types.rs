use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// User presence status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresenceStatus {
    Online,
    Away,
    Busy,
    Offline,
}

impl Default for PresenceStatus {
    fn default() -> Self {
        Self::Offline
    }
}

/// User information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_path: Option<String>,
    pub status: PresenceStatus,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// Room type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoomType {
    Direct,
    Group,
}

/// Chat room
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Room {
    pub id: Uuid,
    pub name: String,
    pub room_type: RoomType,
    pub members: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Message type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageType {
    Text,
    Voice,
    File,
    Image,
    Video,
    System,
}

/// Chat message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub room_id: Uuid,
    pub sender_id: Uuid,
    pub message_type: MessageType,
    pub content: String,
    pub reply_to: Option<Uuid>,
    pub reactions: Vec<MessageReaction>,
    pub attachments: Vec<Attachment>,
    pub voice_message: Option<VoiceMessage>,
    pub created_at: DateTime<Utc>,
    pub edited_at: Option<DateTime<Utc>>,
    pub read_by: Vec<Uuid>,
}

/// Message reaction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageReaction {
    pub emoji: String,
    pub user_id: Uuid,
    pub created_at: DateTime<Utc>,
}

/// File attachment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub id: Uuid,
    pub filename: String,
    pub file_path: String,
    pub file_size: u64,
    pub mime_type: String,
    pub checksum: String,
    pub thumbnail_path: Option<String>,
}

/// File transfer status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

/// File transfer progress
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTransfer {
    pub id: Uuid,
    pub file_id: Uuid,
    pub filename: String,
    pub total_size: u64,
    pub transferred_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub current_chunk: u32,
    pub status: TransferStatus,
    pub checksum: Option<String>,
}

/// Voice message metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceMessage {
    pub id: Uuid,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
    pub file_path: String,
}

/// Link preview metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkPreview {
    pub url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub image_url: Option<String>,
    pub site_name: Option<String>,
}

/// Contact status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContactStatus {
    Pending,
    Accepted,
    Blocked,
}

impl Default for ContactStatus {
    fn default() -> Self {
        Self::Pending
    }
}

/// Contact/Friend relationship
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub id: Uuid,
    pub user_id: Uuid,
    pub contact_id: Uuid,
    pub status: ContactStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Theme mode for user settings
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Light,
    Dark,
    System,
}

impl Default for ThemeMode {
    fn default() -> Self {
        Self::System
    }
}

/// Accent color options
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccentColor {
    Cyan,
    Violet,
    Pink,
    Emerald,
    Amber,
    Rose,
}

impl Default for AccentColor {
    fn default() -> Self {
        Self::Cyan
    }
}

/// Message permission levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessagePermission {
    Everyone,
    Contacts,
    Nobody,
}

impl Default for MessagePermission {
    fn default() -> Self {
        Self::Everyone
    }
}

/// User settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSettings {
    pub user_id: Uuid,
    pub theme_mode: ThemeMode,
    pub accent_color: AccentColor,
    pub message_permission: MessagePermission,
    pub show_online_status: bool,
    pub show_read_receipts: bool,
    pub message_notifications: bool,
    pub call_notifications: bool,
    pub sound_enabled: bool,
    pub updated_at: DateTime<Utc>,
}

impl UserSettings {
    pub fn default_for_user(user_id: Uuid) -> Self {
        Self {
            user_id,
            theme_mode: ThemeMode::default(),
            accent_color: AccentColor::default(),
            message_permission: MessagePermission::default(),
            show_online_status: true,
            show_read_receipts: true,
            message_notifications: true,
            call_notifications: true,
            sound_enabled: true,
            updated_at: Utc::now(),
        }
    }
}

/// Room encryption settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomEncryptionSettings {
    pub room_id: Uuid,
    pub user_id: Uuid,
    pub e2ee_enabled: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub public_key_fingerprint: Option<String>,
    pub updated_at: DateTime<Utc>,
}
