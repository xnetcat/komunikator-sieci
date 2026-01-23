use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use komunikator_core::{
    AccentColor, Attachment, Contact, ContactStatus, Message, MessagePermission, MessageReaction,
    MessageType, PresenceStatus, Room, RoomEncryptionSettings, RoomType, ThemeMode, User,
    UserSettings, VoiceMessage,
};

use crate::{DbError, DbResult};

fn timestamp_to_datetime(ts: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(ts, 0).unwrap()
}

fn datetime_to_timestamp(dt: DateTime<Utc>) -> i64 {
    dt.timestamp()
}

// ============================================================================
// User Repository
// ============================================================================

pub struct UserRepository {
    conn: Arc<Mutex<Connection>>,
}

impl UserRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(&self, id: Uuid, username: &str, password_hash: &str) -> DbResult<User> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let ts = datetime_to_timestamp(now);

        conn.execute(
            "INSERT INTO users (id, username, password_hash, status, created_at) VALUES (?1, ?2, ?3, 'offline', ?4)",
            params![id.to_string(), username, password_hash, ts],
        ).map_err(|e| {
            if let rusqlite::Error::SqliteFailure(err, _) = &e {
                if err.extended_code == 2067 { // UNIQUE constraint
                    return DbError::DuplicateEntry(format!("Username '{}' already exists", username));
                }
            }
            DbError::Sqlite(e)
        })?;

        Ok(User {
            id,
            username: username.to_string(),
            display_name: None,
            avatar_path: None,
            status: PresenceStatus::Offline,
            created_at: now,
            last_seen_at: None,
        })
    }

    pub fn find_by_id(&self, id: Uuid) -> DbResult<Option<User>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, display_name, avatar_path, status, created_at, last_seen_at FROM users WHERE id = ?1",
            params![id.to_string()],
            |row| Ok(Self::row_to_user(row)),
        )
        .optional()
        .map_err(DbError::Sqlite)?
        .transpose()
    }

    pub fn find_by_username(&self, username: &str) -> DbResult<Option<User>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, display_name, avatar_path, status, created_at, last_seen_at FROM users WHERE username = ?1",
            params![username],
            |row| Ok(Self::row_to_user(row)),
        )
        .optional()
        .map_err(DbError::Sqlite)?
        .transpose()
    }

    pub fn get_password_hash(&self, username: &str) -> DbResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT password_hash FROM users WHERE username = ?1",
            params![username],
            |row| row.get(0),
        )
        .optional()
        .map_err(DbError::Sqlite)
    }

    pub fn update_status(&self, id: Uuid, status: PresenceStatus) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let status_str = serde_json::to_string(&status).unwrap().trim_matches('"').to_string();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "UPDATE users SET status = ?1, last_seen_at = ?2 WHERE id = ?3",
            params![status_str, now, id.to_string()],
        )?;
        Ok(())
    }

    pub fn update_profile(
        &self,
        id: Uuid,
        display_name: Option<&str>,
        avatar_path: Option<&str>,
    ) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET display_name = COALESCE(?1, display_name), avatar_path = COALESCE(?2, avatar_path) WHERE id = ?3",
            params![display_name, avatar_path, id.to_string()],
        )?;
        Ok(())
    }

    pub fn list_all(&self) -> DbResult<Vec<User>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, username, display_name, avatar_path, status, created_at, last_seen_at FROM users ORDER BY username",
        )?;

        let users = stmt
            .query_map([], |row| Ok(Self::row_to_user(row)))?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        Ok(users)
    }

    fn row_to_user(row: &Row) -> DbResult<User> {
        let id_str: String = row.get(0)?;
        let status_str: String = row.get(4)?;
        let created_at: i64 = row.get(5)?;
        let last_seen_at: Option<i64> = row.get(6)?;

        Ok(User {
            id: Uuid::parse_str(&id_str).unwrap(),
            username: row.get(1)?,
            display_name: row.get(2)?,
            avatar_path: row.get(3)?,
            status: serde_json::from_str(&format!("\"{}\"", status_str))
                .unwrap_or(PresenceStatus::Offline),
            created_at: timestamp_to_datetime(created_at),
            last_seen_at: last_seen_at.map(timestamp_to_datetime),
        })
    }
}

// ============================================================================
// Session Repository
// ============================================================================

pub struct SessionRepository {
    conn: Arc<Mutex<Connection>>,
}

impl SessionRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(
        &self,
        id: Uuid,
        user_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());
        let expires = datetime_to_timestamp(expires_at);

        conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id.to_string(), user_id.to_string(), token_hash, now, expires],
        )?;
        Ok(())
    }

    pub fn validate(&self, token_hash: &str) -> DbResult<Option<Uuid>> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.query_row(
            "SELECT user_id FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
            params![token_hash, now],
            |row| {
                let id_str: String = row.get(0)?;
                Ok(Uuid::parse_str(&id_str).unwrap())
            },
        )
        .optional()
        .map_err(DbError::Sqlite)
    }

    pub fn delete(&self, token_hash: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![token_hash])?;
        Ok(())
    }

    pub fn delete_expired(&self) -> DbResult<u64> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());
        let count = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
        Ok(count as u64)
    }
}

// ============================================================================
// Room Repository
// ============================================================================

pub struct RoomRepository {
    conn: Arc<Mutex<Connection>>,
}

impl RoomRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(&self, id: Uuid, name: &str, room_type: RoomType) -> DbResult<Room> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let ts = datetime_to_timestamp(now);
        let type_str = serde_json::to_string(&room_type).unwrap().trim_matches('"').to_string();

        conn.execute(
            "INSERT INTO rooms (id, name, room_type, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id.to_string(), name, type_str, ts],
        )?;

        Ok(Room {
            id,
            name: name.to_string(),
            room_type,
            members: vec![],
            created_at: now,
        })
    }

    pub fn find_by_id(&self, id: Uuid) -> DbResult<Option<Room>> {
        let conn = self.conn.lock().unwrap();
        let room = conn
            .query_row(
                "SELECT id, name, room_type, created_at FROM rooms WHERE id = ?1",
                params![id.to_string()],
                |row| Ok(Self::row_to_room_partial(row)),
            )
            .optional()
            .map_err(DbError::Sqlite)?
            .transpose()?;

        if let Some(mut room) = room {
            room.members = self.get_members_internal(&conn, room.id)?;
            Ok(Some(room))
        } else {
            Ok(None)
        }
    }

    pub fn add_member(&self, room_id: Uuid, user_id: Uuid) -> DbResult<()> {
        self.add_member_with_role(room_id, user_id, "member")
    }

    pub fn add_member_with_role(&self, room_id: Uuid, user_id: Uuid, role: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT OR IGNORE INTO room_members (room_id, user_id, role, joined_at) VALUES (?1, ?2, ?3, ?4)",
            params![room_id.to_string(), user_id.to_string(), role, now],
        )?;
        Ok(())
    }

    pub fn remove_member(&self, room_id: Uuid, user_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM room_members WHERE room_id = ?1 AND user_id = ?2",
            params![room_id.to_string(), user_id.to_string()],
        )?;
        Ok(())
    }

    pub fn get_members(&self, room_id: Uuid) -> DbResult<Vec<Uuid>> {
        let conn = self.conn.lock().unwrap();
        self.get_members_internal(&conn, room_id)
    }

    /// Get members with their roles
    pub fn list_members(&self, room_id: Uuid) -> DbResult<Vec<(Uuid, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT user_id, COALESCE(role, 'member') FROM room_members WHERE room_id = ?1"
        )?;
        let members = stmt
            .query_map(params![room_id.to_string()], |row| {
                let id_str: String = row.get(0)?;
                let role: String = row.get(1)?;
                Ok((Uuid::parse_str(&id_str).unwrap(), role))
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(members)
    }

    /// Check if a user is an admin of a room
    pub fn is_admin(&self, room_id: Uuid, user_id: Uuid) -> DbResult<bool> {
        let conn = self.conn.lock().unwrap();
        let role: Option<String> = conn
            .query_row(
                "SELECT role FROM room_members WHERE room_id = ?1 AND user_id = ?2",
                params![room_id.to_string(), user_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(role.map(|r| r == "admin").unwrap_or(false))
    }

    /// Check if a user is a member of a room
    pub fn is_member(&self, room_id: Uuid, user_id: Uuid) -> DbResult<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM room_members WHERE room_id = ?1 AND user_id = ?2",
            params![room_id.to_string(), user_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Update room name and/or avatar
    pub fn update_room(&self, room_id: Uuid, name: Option<&str>, avatar_url: Option<&str>) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        if let Some(name) = name {
            conn.execute(
                "UPDATE rooms SET name = ?1 WHERE id = ?2",
                params![name, room_id.to_string()],
            )?;
        }
        if let Some(avatar_url) = avatar_url {
            conn.execute(
                "UPDATE rooms SET avatar_url = ?1 WHERE id = ?2",
                params![avatar_url, room_id.to_string()],
            )?;
        }
        Ok(())
    }

    /// Delete a room
    pub fn delete_room(&self, room_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM rooms WHERE id = ?1", params![room_id.to_string()])?;
        Ok(())
    }

    /// Get room type
    pub fn get_room_type(&self, room_id: Uuid) -> DbResult<Option<RoomType>> {
        let conn = self.conn.lock().unwrap();
        let type_str: Option<String> = conn
            .query_row(
                "SELECT room_type FROM rooms WHERE id = ?1",
                params![room_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(type_str.map(|s| {
            serde_json::from_str(&format!("\"{}\"", s)).unwrap_or(RoomType::Group)
        }))
    }

    fn get_members_internal(&self, conn: &Connection, room_id: Uuid) -> DbResult<Vec<Uuid>> {
        let mut stmt = conn.prepare("SELECT user_id FROM room_members WHERE room_id = ?1")?;
        let members = stmt
            .query_map(params![room_id.to_string()], |row| {
                let id_str: String = row.get(0)?;
                Ok(Uuid::parse_str(&id_str).unwrap())
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(members)
    }

    pub fn list_for_user(&self, user_id: Uuid) -> DbResult<Vec<Room>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.id, r.name, r.room_type, r.created_at FROM rooms r
             INNER JOIN room_members rm ON r.id = rm.room_id
             WHERE rm.user_id = ?1
             ORDER BY r.name",
        )?;

        let rooms: Vec<Room> = stmt
            .query_map(params![user_id.to_string()], |row| {
                Ok(Self::row_to_room_partial(row))
            })?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        // Get members for each room
        let mut result = Vec::with_capacity(rooms.len());
        for mut room in rooms {
            room.members = self.get_members_internal(&conn, room.id)?;
            result.push(room);
        }

        Ok(result)
    }

    pub fn find_direct_room(&self, user1: Uuid, user2: Uuid) -> DbResult<Option<Room>> {
        let conn = self.conn.lock().unwrap();

        // Find a direct room that has exactly these two members
        let room_id: Option<String> = conn
            .query_row(
                "SELECT r.id FROM rooms r
                 WHERE r.room_type = 'direct'
                 AND (SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = r.id) = 2
                 AND EXISTS (SELECT 1 FROM room_members rm WHERE rm.room_id = r.id AND rm.user_id = ?1)
                 AND EXISTS (SELECT 1 FROM room_members rm WHERE rm.room_id = r.id AND rm.user_id = ?2)
                 LIMIT 1",
                params![user1.to_string(), user2.to_string()],
                |row| row.get(0),
            )
            .optional()?;

        drop(conn);

        if let Some(id_str) = room_id {
            let id = Uuid::parse_str(&id_str).unwrap();
            self.find_by_id(id)
        } else {
            Ok(None)
        }
    }

    fn row_to_room_partial(row: &Row) -> DbResult<Room> {
        let id_str: String = row.get(0)?;
        let type_str: String = row.get(2)?;
        let created_at: i64 = row.get(3)?;

        Ok(Room {
            id: Uuid::parse_str(&id_str).unwrap(),
            name: row.get(1)?,
            room_type: serde_json::from_str(&format!("\"{}\"", type_str))
                .unwrap_or(RoomType::Group),
            members: vec![],
            created_at: timestamp_to_datetime(created_at),
        })
    }
}

// ============================================================================
// Message Repository
// ============================================================================

pub struct MessageRepository {
    conn: Arc<Mutex<Connection>>,
}

impl MessageRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(
        &self,
        id: Uuid,
        room_id: Uuid,
        sender_id: Uuid,
        message_type: MessageType,
        content: &str,
        reply_to: Option<Uuid>,
    ) -> DbResult<Message> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now();
        let ts = datetime_to_timestamp(now);
        let type_str = serde_json::to_string(&message_type).unwrap().trim_matches('"').to_string();

        conn.execute(
            "INSERT INTO messages (id, room_id, sender_id, message_type, content, reply_to, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id.to_string(),
                room_id.to_string(),
                sender_id.to_string(),
                type_str,
                content,
                reply_to.map(|r| r.to_string()),
                ts
            ],
        )?;

        Ok(Message {
            id,
            room_id,
            sender_id,
            message_type,
            content: content.to_string(),
            reply_to,
            reactions: vec![],
            attachments: vec![],
            voice_message: None,
            created_at: now,
            edited_at: None,
            read_by: vec![],
        })
    }

    pub fn find_by_id(&self, id: Uuid) -> DbResult<Option<Message>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, room_id, sender_id, message_type, content, reply_to, created_at, edited_at FROM messages WHERE id = ?1",
            params![id.to_string()],
            |row| Ok(Self::row_to_message_partial(row)),
        )
        .optional()
        .map_err(DbError::Sqlite)?
        .transpose()
    }

    pub fn list_for_room(
        &self,
        room_id: Uuid,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> DbResult<Vec<Message>> {
        let conn = self.conn.lock().unwrap();

        let messages: Vec<Message> = if let Some(before) = before {
            let ts = datetime_to_timestamp(before);
            let mut stmt = conn.prepare(
                "SELECT id, room_id, sender_id, message_type, content, reply_to, created_at, edited_at
                 FROM messages WHERE room_id = ?1 AND created_at < ?2
                 ORDER BY created_at DESC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![room_id.to_string(), ts, limit], |row| {
                Ok(Self::row_to_message_partial(row))
            })?;
            let result: Vec<Message> = rows
                .filter_map(|r| r.ok())
                .filter_map(|r| r.ok())
                .collect();
            result
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, room_id, sender_id, message_type, content, reply_to, created_at, edited_at
                 FROM messages WHERE room_id = ?1
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![room_id.to_string(), limit], |row| {
                Ok(Self::row_to_message_partial(row))
            })?;
            let result: Vec<Message> = rows
                .filter_map(|r| r.ok())
                .filter_map(|r| r.ok())
                .collect();
            result
        };

        // Load reactions, attachments, and voice messages for each message
        let mut result = Vec::with_capacity(messages.len());
        for mut msg in messages {
            msg.reactions = self.get_reactions_internal(&conn, msg.id)?;
            msg.attachments = self.get_attachments_internal(&conn, msg.id)?;
            msg.read_by = self.get_read_by_internal(&conn, msg.id)?;
            // Fetch voice message for voice type messages
            if msg.message_type == MessageType::Voice {
                msg.voice_message = self.get_voice_message_internal(&conn, msg.id)?;
            }
            result.push(msg);
        }

        // Reverse to get chronological order
        result.reverse();
        Ok(result)
    }

    pub fn mark_read(&self, message_id: Uuid, user_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT OR IGNORE INTO message_reads (message_id, user_id, read_at) VALUES (?1, ?2, ?3)",
            params![message_id.to_string(), user_id.to_string(), now],
        )?;
        Ok(())
    }

    pub fn add_reaction(&self, message_id: Uuid, user_id: Uuid, emoji: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT OR IGNORE INTO message_reactions (id, message_id, user_id, emoji, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id.to_string(), message_id.to_string(), user_id.to_string(), emoji, now],
        )?;
        Ok(())
    }

    pub fn remove_reaction(&self, message_id: Uuid, user_id: Uuid, emoji: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM message_reactions WHERE message_id = ?1 AND user_id = ?2 AND emoji = ?3",
            params![message_id.to_string(), user_id.to_string(), emoji],
        )?;
        Ok(())
    }

    pub fn search(&self, query: &str, room_id: Option<Uuid>, limit: u32) -> DbResult<Vec<Message>> {
        let conn = self.conn.lock().unwrap();

        let messages: Vec<Message> = if let Some(room_id) = room_id {
            let mut stmt = conn.prepare(
                "SELECT m.id, m.room_id, m.sender_id, m.message_type, m.content, m.reply_to, m.created_at, m.edited_at
                 FROM messages m
                 INNER JOIN messages_fts fts ON m.rowid = fts.rowid
                 WHERE messages_fts MATCH ?1 AND m.room_id = ?2
                 ORDER BY m.created_at DESC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![query, room_id.to_string(), limit], |row| {
                Ok(Self::row_to_message_partial(row))
            })?;
            let result: Vec<Message> = rows
                .filter_map(|r| r.ok())
                .filter_map(|r| r.ok())
                .collect();
            result
        } else {
            let mut stmt = conn.prepare(
                "SELECT m.id, m.room_id, m.sender_id, m.message_type, m.content, m.reply_to, m.created_at, m.edited_at
                 FROM messages m
                 INNER JOIN messages_fts fts ON m.rowid = fts.rowid
                 WHERE messages_fts MATCH ?1
                 ORDER BY m.created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![query, limit], |row| {
                Ok(Self::row_to_message_partial(row))
            })?;
            let result: Vec<Message> = rows
                .filter_map(|r| r.ok())
                .filter_map(|r| r.ok())
                .collect();
            result
        };

        Ok(messages)
    }

    fn get_reactions_internal(&self, conn: &Connection, message_id: Uuid) -> DbResult<Vec<MessageReaction>> {
        let mut stmt = conn.prepare(
            "SELECT user_id, emoji, created_at FROM message_reactions WHERE message_id = ?1",
        )?;

        let reactions = stmt
            .query_map(params![message_id.to_string()], |row| {
                let user_id_str: String = row.get(0)?;
                let created_at: i64 = row.get(2)?;
                Ok(MessageReaction {
                    user_id: Uuid::parse_str(&user_id_str).unwrap(),
                    emoji: row.get(1)?,
                    created_at: timestamp_to_datetime(created_at),
                })
            })?
            .filter_map(|r| r.ok())
            .collect();

        Ok(reactions)
    }

    fn get_attachments_internal(&self, conn: &Connection, message_id: Uuid) -> DbResult<Vec<Attachment>> {
        let mut stmt = conn.prepare(
            "SELECT id, filename, file_path, file_size, mime_type, checksum, thumbnail_path FROM attachments WHERE message_id = ?1",
        )?;

        let attachments = stmt
            .query_map(params![message_id.to_string()], |row| {
                let id_str: String = row.get(0)?;
                Ok(Attachment {
                    id: Uuid::parse_str(&id_str).unwrap(),
                    filename: row.get(1)?,
                    file_path: row.get(2)?,
                    file_size: row.get(3)?,
                    mime_type: row.get(4)?,
                    checksum: row.get(5)?,
                    thumbnail_path: row.get(6)?,
                })
            })?
            .filter_map(|r| r.ok())
            .collect();

        Ok(attachments)
    }

    fn get_read_by_internal(&self, conn: &Connection, message_id: Uuid) -> DbResult<Vec<Uuid>> {
        let mut stmt = conn.prepare("SELECT user_id FROM message_reads WHERE message_id = ?1")?;
        let read_by = stmt
            .query_map(params![message_id.to_string()], |row| {
                let id_str: String = row.get(0)?;
                Ok(Uuid::parse_str(&id_str).unwrap())
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(read_by)
    }

    fn get_voice_message_internal(&self, conn: &Connection, message_id: Uuid) -> DbResult<Option<VoiceMessage>> {
        let mut stmt = conn.prepare(
            "SELECT id, duration_ms, waveform, file_path FROM voice_messages WHERE message_id = ?1"
        )?;

        let result = stmt.query_row(params![message_id.to_string()], |row| {
            let id_str: String = row.get(0)?;
            Ok(VoiceMessage {
                id: Uuid::parse_str(&id_str).unwrap(),
                duration_ms: row.get(1)?,
                waveform: row.get(2)?,
                file_path: row.get(3)?,
            })
        });

        match result {
            Ok(vm) => Ok(Some(vm)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(DbError::Sqlite(e)),
        }
    }

    fn row_to_message_partial(row: &Row) -> DbResult<Message> {
        let id_str: String = row.get(0)?;
        let room_id_str: String = row.get(1)?;
        let sender_id_str: String = row.get(2)?;
        let type_str: String = row.get(3)?;
        let reply_to_str: Option<String> = row.get(5)?;
        let created_at: i64 = row.get(6)?;
        let edited_at: Option<i64> = row.get(7)?;

        Ok(Message {
            id: Uuid::parse_str(&id_str).unwrap(),
            room_id: Uuid::parse_str(&room_id_str).unwrap(),
            sender_id: Uuid::parse_str(&sender_id_str).unwrap(),
            message_type: serde_json::from_str(&format!("\"{}\"", type_str))
                .unwrap_or(MessageType::Text),
            content: row.get(4)?,
            reply_to: reply_to_str.map(|s| Uuid::parse_str(&s).unwrap()),
            reactions: vec![],
            attachments: vec![],
            voice_message: None,
            created_at: timestamp_to_datetime(created_at),
            edited_at: edited_at.map(timestamp_to_datetime),
            read_by: vec![],
        })
    }
}

// ============================================================================
// Attachment Repository
// ============================================================================

pub struct AttachmentRepository {
    conn: Arc<Mutex<Connection>>,
}

impl AttachmentRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(
        &self,
        id: Uuid,
        message_id: Option<Uuid>,
        filename: &str,
        file_path: &str,
        file_size: u64,
        mime_type: &str,
        checksum: &str,
        thumbnail_path: Option<&str>,
    ) -> DbResult<Attachment> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT INTO attachments (id, message_id, filename, file_path, file_size, mime_type, checksum, thumbnail_path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id.to_string(),
                message_id.map(|m| m.to_string()),
                filename,
                file_path,
                file_size as i64,
                mime_type,
                checksum,
                thumbnail_path,
                now
            ],
        )?;

        Ok(Attachment {
            id,
            filename: filename.to_string(),
            file_path: file_path.to_string(),
            file_size,
            mime_type: mime_type.to_string(),
            checksum: checksum.to_string(),
            thumbnail_path: thumbnail_path.map(String::from),
        })
    }

    pub fn find_by_id(&self, id: Uuid) -> DbResult<Option<Attachment>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, filename, file_path, file_size, mime_type, checksum, thumbnail_path FROM attachments WHERE id = ?1",
            params![id.to_string()],
            |row| {
                let id_str: String = row.get(0)?;
                Ok(Attachment {
                    id: Uuid::parse_str(&id_str).unwrap(),
                    filename: row.get(1)?,
                    file_path: row.get(2)?,
                    file_size: row.get(3)?,
                    mime_type: row.get(4)?,
                    checksum: row.get(5)?,
                    thumbnail_path: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(DbError::Sqlite)
    }

    pub fn link_to_message(&self, attachment_id: Uuid, message_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE attachments SET message_id = ?1 WHERE id = ?2",
            params![message_id.to_string(), attachment_id.to_string()],
        )?;
        Ok(())
    }
}

// ============================================================================
// Voice Message Repository
// ============================================================================

pub struct VoiceMessageRepository {
    conn: Arc<Mutex<Connection>>,
}

impl VoiceMessageRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    pub fn create(
        &self,
        id: Uuid,
        message_id: Uuid,
        duration_ms: u32,
        waveform: &[u8],
        file_path: &str,
    ) -> DbResult<VoiceMessage> {
        let conn = self.conn.lock().unwrap();

        conn.execute(
            "INSERT INTO voice_messages (id, message_id, duration_ms, waveform, file_path) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id.to_string(), message_id.to_string(), duration_ms, waveform, file_path],
        )?;

        Ok(VoiceMessage {
            id,
            duration_ms,
            waveform: waveform.to_vec(),
            file_path: file_path.to_string(),
        })
    }

    pub fn find_by_message_id(&self, message_id: Uuid) -> DbResult<Option<VoiceMessage>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, duration_ms, waveform, file_path FROM voice_messages WHERE message_id = ?1",
            params![message_id.to_string()],
            |row| {
                let id_str: String = row.get(0)?;
                Ok(VoiceMessage {
                    id: Uuid::parse_str(&id_str).unwrap(),
                    duration_ms: row.get(1)?,
                    waveform: row.get(2)?,
                    file_path: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(DbError::Sqlite)
    }
}

// ============================================================================
// Contact Repository
// ============================================================================

pub struct ContactRepository {
    conn: Arc<Mutex<Connection>>,
}

impl ContactRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Add a contact request (pending status)
    pub fn add_contact(&self, user_id: Uuid, contact_id: Uuid) -> DbResult<Contact> {
        let conn = self.conn.lock().unwrap();
        let id = Uuid::new_v4();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT INTO contacts (id, user_id, contact_id, status, created_at, updated_at) VALUES (?1, ?2, ?3, 'pending', ?4, ?4)",
            params![id.to_string(), user_id.to_string(), contact_id.to_string(), now],
        ).map_err(|e| {
            if let rusqlite::Error::SqliteFailure(err, _) = &e {
                if err.extended_code == 2067 { // UNIQUE constraint
                    return DbError::DuplicateEntry("Contact already exists".to_string());
                }
            }
            DbError::Sqlite(e)
        })?;

        Ok(Contact {
            id,
            user_id,
            contact_id,
            status: ContactStatus::Pending,
            created_at: timestamp_to_datetime(now),
            updated_at: timestamp_to_datetime(now),
        })
    }

    /// Accept a contact request
    pub fn accept_contact(&self, user_id: Uuid, contact_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        // Update the existing request from contact_id to user_id
        let updated = conn.execute(
            "UPDATE contacts SET status = 'accepted', updated_at = ?1 WHERE user_id = ?2 AND contact_id = ?3 AND status = 'pending'",
            params![now, contact_id.to_string(), user_id.to_string()],
        )?;

        if updated == 0 {
            return Err(DbError::UserNotFound("Contact request not found".to_string()));
        }

        // Create the reverse relationship (mutual friendship)
        conn.execute(
            "INSERT OR IGNORE INTO contacts (id, user_id, contact_id, status, created_at, updated_at) VALUES (?1, ?2, ?3, 'accepted', ?4, ?4)",
            params![Uuid::new_v4().to_string(), user_id.to_string(), contact_id.to_string(), now],
        )?;

        Ok(())
    }

    /// Block a contact
    pub fn block_contact(&self, user_id: Uuid, contact_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        // Check if contact exists, if so update, otherwise insert
        let existing = conn.query_row(
            "SELECT id FROM contacts WHERE user_id = ?1 AND contact_id = ?2",
            params![user_id.to_string(), contact_id.to_string()],
            |row| row.get::<_, String>(0),
        ).optional()?;

        if existing.is_some() {
            conn.execute(
                "UPDATE contacts SET status = 'blocked', updated_at = ?1 WHERE user_id = ?2 AND contact_id = ?3",
                params![now, user_id.to_string(), contact_id.to_string()],
            )?;
        } else {
            conn.execute(
                "INSERT INTO contacts (id, user_id, contact_id, status, created_at, updated_at) VALUES (?1, ?2, ?3, 'blocked', ?4, ?4)",
                params![Uuid::new_v4().to_string(), user_id.to_string(), contact_id.to_string(), now],
            )?;
        }

        Ok(())
    }

    /// Remove a contact (both directions)
    pub fn remove_contact(&self, user_id: Uuid, contact_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();

        conn.execute(
            "DELETE FROM contacts WHERE (user_id = ?1 AND contact_id = ?2) OR (user_id = ?2 AND contact_id = ?1)",
            params![user_id.to_string(), contact_id.to_string()],
        )?;

        Ok(())
    }

    /// List accepted contacts for a user
    pub fn list_contacts(&self, user_id: Uuid) -> DbResult<Vec<Contact>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, contact_id, status, created_at, updated_at FROM contacts WHERE user_id = ?1 AND status = 'accepted' ORDER BY created_at DESC",
        )?;

        let contacts = stmt
            .query_map(params![user_id.to_string()], |row| {
                Ok(Self::row_to_contact(row))
            })?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        Ok(contacts)
    }

    /// List pending contact requests received by user
    pub fn list_pending(&self, user_id: Uuid) -> DbResult<Vec<Contact>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, contact_id, status, created_at, updated_at FROM contacts WHERE contact_id = ?1 AND status = 'pending' ORDER BY created_at DESC",
        )?;

        let contacts = stmt
            .query_map(params![user_id.to_string()], |row| {
                Ok(Self::row_to_contact(row))
            })?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        Ok(contacts)
    }

    /// List pending contact requests sent by user
    pub fn list_sent_pending(&self, user_id: Uuid) -> DbResult<Vec<Contact>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, contact_id, status, created_at, updated_at FROM contacts WHERE user_id = ?1 AND status = 'pending' ORDER BY created_at DESC",
        )?;

        let contacts = stmt
            .query_map(params![user_id.to_string()], |row| {
                Ok(Self::row_to_contact(row))
            })?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        Ok(contacts)
    }

    /// Find contact relationship between two users
    pub fn find_contact(&self, user_id: Uuid, contact_id: Uuid) -> DbResult<Option<Contact>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, user_id, contact_id, status, created_at, updated_at FROM contacts WHERE user_id = ?1 AND contact_id = ?2",
            params![user_id.to_string(), contact_id.to_string()],
            |row| Ok(Self::row_to_contact(row)),
        )
        .optional()
        .map_err(DbError::Sqlite)?
        .transpose()
    }

    /// Check if two users are contacts (accepted in either direction)
    pub fn are_contacts(&self, user1: Uuid, user2: Uuid) -> DbResult<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM contacts WHERE user_id = ?1 AND contact_id = ?2 AND status = 'accepted'",
            params![user1.to_string(), user2.to_string()],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Get contact IDs for a user (accepted contacts only)
    pub fn get_contact_ids(&self, user_id: Uuid) -> DbResult<Vec<Uuid>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT contact_id FROM contacts WHERE user_id = ?1 AND status = 'accepted'",
        )?;

        let ids = stmt
            .query_map(params![user_id.to_string()], |row| {
                let id_str: String = row.get(0)?;
                Ok(Uuid::parse_str(&id_str).unwrap())
            })?
            .filter_map(|r| r.ok())
            .collect();

        Ok(ids)
    }

    fn row_to_contact(row: &Row) -> DbResult<Contact> {
        let id_str: String = row.get(0)?;
        let user_id_str: String = row.get(1)?;
        let contact_id_str: String = row.get(2)?;
        let status_str: String = row.get(3)?;
        let created_at: i64 = row.get(4)?;
        let updated_at: i64 = row.get(5)?;

        Ok(Contact {
            id: Uuid::parse_str(&id_str).unwrap(),
            user_id: Uuid::parse_str(&user_id_str).unwrap(),
            contact_id: Uuid::parse_str(&contact_id_str).unwrap(),
            status: serde_json::from_str(&format!("\"{}\"", status_str))
                .unwrap_or(ContactStatus::Pending),
            created_at: timestamp_to_datetime(created_at),
            updated_at: timestamp_to_datetime(updated_at),
        })
    }
}

// ============================================================================
// User Settings Repository
// ============================================================================

pub struct UserSettingsRepository {
    conn: Arc<Mutex<Connection>>,
}

impl UserSettingsRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Get user settings, creating default if not exists
    pub fn get(&self, user_id: Uuid) -> DbResult<UserSettings> {
        let conn = self.conn.lock().unwrap();

        let result = conn.query_row(
            "SELECT user_id, theme_mode, accent_color, message_permission, show_online_status,
             show_read_receipts, message_notifications, call_notifications, sound_enabled, updated_at
             FROM user_settings WHERE user_id = ?1",
            params![user_id.to_string()],
            |row| Ok(Self::row_to_settings(row)),
        );

        match result {
            Ok(settings) => settings,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                // Create default settings
                drop(conn);
                self.create_default(user_id)
            }
            Err(e) => Err(DbError::Sqlite(e)),
        }
    }

    /// Create default settings for a user
    fn create_default(&self, user_id: Uuid) -> DbResult<UserSettings> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT OR IGNORE INTO user_settings (user_id, updated_at) VALUES (?1, ?2)",
            params![user_id.to_string(), now],
        )?;

        Ok(UserSettings::default_for_user(user_id))
    }

    /// Update user settings
    pub fn update(&self, settings: &UserSettings) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        let theme_str = serde_json::to_string(&settings.theme_mode)
            .unwrap_or_else(|_| "\"system\"".to_string())
            .trim_matches('"')
            .to_string();
        let accent_str = serde_json::to_string(&settings.accent_color)
            .unwrap_or_else(|_| "\"cyan\"".to_string())
            .trim_matches('"')
            .to_string();
        let permission_str = serde_json::to_string(&settings.message_permission)
            .unwrap_or_else(|_| "\"everyone\"".to_string())
            .trim_matches('"')
            .to_string();

        conn.execute(
            "INSERT INTO user_settings (user_id, theme_mode, accent_color, message_permission,
             show_online_status, show_read_receipts, message_notifications, call_notifications,
             sound_enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(user_id) DO UPDATE SET
             theme_mode = excluded.theme_mode,
             accent_color = excluded.accent_color,
             message_permission = excluded.message_permission,
             show_online_status = excluded.show_online_status,
             show_read_receipts = excluded.show_read_receipts,
             message_notifications = excluded.message_notifications,
             call_notifications = excluded.call_notifications,
             sound_enabled = excluded.sound_enabled,
             updated_at = excluded.updated_at",
            params![
                settings.user_id.to_string(),
                theme_str,
                accent_str,
                permission_str,
                settings.show_online_status as i32,
                settings.show_read_receipts as i32,
                settings.message_notifications as i32,
                settings.call_notifications as i32,
                settings.sound_enabled as i32,
                now
            ],
        )?;

        Ok(())
    }

    fn row_to_settings(row: &Row) -> DbResult<UserSettings> {
        let user_id_str: String = row.get(0)?;
        let theme_str: String = row.get(1)?;
        let accent_str: String = row.get(2)?;
        let permission_str: String = row.get(3)?;
        let show_online: i32 = row.get(4)?;
        let show_receipts: i32 = row.get(5)?;
        let msg_notif: i32 = row.get(6)?;
        let call_notif: i32 = row.get(7)?;
        let sound: i32 = row.get(8)?;
        let updated_at: i64 = row.get(9)?;

        Ok(UserSettings {
            user_id: Uuid::parse_str(&user_id_str).unwrap(),
            theme_mode: serde_json::from_str(&format!("\"{}\"", theme_str))
                .unwrap_or(ThemeMode::System),
            accent_color: serde_json::from_str(&format!("\"{}\"", accent_str))
                .unwrap_or(AccentColor::Cyan),
            message_permission: serde_json::from_str(&format!("\"{}\"", permission_str))
                .unwrap_or(MessagePermission::Everyone),
            show_online_status: show_online != 0,
            show_read_receipts: show_receipts != 0,
            message_notifications: msg_notif != 0,
            call_notifications: call_notif != 0,
            sound_enabled: sound != 0,
            updated_at: timestamp_to_datetime(updated_at),
        })
    }
}

// ============================================================================
// Room Encryption Settings Repository
// ============================================================================

pub struct RoomEncryptionRepository {
    conn: Arc<Mutex<Connection>>,
}

impl RoomEncryptionRepository {
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Get encryption settings for a room/user pair
    pub fn get(&self, room_id: Uuid, user_id: Uuid) -> DbResult<Option<RoomEncryptionSettings>> {
        let conn = self.conn.lock().unwrap();

        conn.query_row(
            "SELECT room_id, user_id, e2ee_enabled, verified_at, public_key_fingerprint, updated_at
             FROM room_encryption_settings WHERE room_id = ?1 AND user_id = ?2",
            params![room_id.to_string(), user_id.to_string()],
            |row| Ok(Self::row_to_settings(row)),
        )
        .optional()
        .map_err(DbError::Sqlite)?
        .transpose()
    }

    /// Get all encryption settings for a user (all rooms)
    pub fn list_for_user(&self, user_id: Uuid) -> DbResult<Vec<RoomEncryptionSettings>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT room_id, user_id, e2ee_enabled, verified_at, public_key_fingerprint, updated_at
             FROM room_encryption_settings WHERE user_id = ?1",
        )?;

        let settings = stmt
            .query_map(params![user_id.to_string()], |row| Ok(Self::row_to_settings(row)))?
            .filter_map(|r| r.ok())
            .filter_map(|r| r.ok())
            .collect();

        Ok(settings)
    }

    /// Set E2EE enabled for a room
    pub fn set_e2ee_enabled(&self, room_id: Uuid, user_id: Uuid, enabled: bool) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT INTO room_encryption_settings (room_id, user_id, e2ee_enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(room_id, user_id) DO UPDATE SET
             e2ee_enabled = excluded.e2ee_enabled,
             updated_at = excluded.updated_at",
            params![room_id.to_string(), user_id.to_string(), enabled as i32, now],
        )?;

        Ok(())
    }

    /// Mark a room as verified
    pub fn mark_verified(&self, room_id: Uuid, user_id: Uuid, fingerprint: &str) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "INSERT INTO room_encryption_settings (room_id, user_id, e2ee_enabled, verified_at, public_key_fingerprint, updated_at)
             VALUES (?1, ?2, 1, ?3, ?4, ?3)
             ON CONFLICT(room_id, user_id) DO UPDATE SET
             verified_at = excluded.verified_at,
             public_key_fingerprint = excluded.public_key_fingerprint,
             updated_at = excluded.updated_at",
            params![room_id.to_string(), user_id.to_string(), now, fingerprint],
        )?;

        Ok(())
    }

    /// Clear verification for a room
    pub fn clear_verification(&self, room_id: Uuid, user_id: Uuid) -> DbResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = datetime_to_timestamp(Utc::now());

        conn.execute(
            "UPDATE room_encryption_settings SET verified_at = NULL, public_key_fingerprint = NULL, updated_at = ?1
             WHERE room_id = ?2 AND user_id = ?3",
            params![now, room_id.to_string(), user_id.to_string()],
        )?;

        Ok(())
    }

    fn row_to_settings(row: &Row) -> DbResult<RoomEncryptionSettings> {
        let room_id_str: String = row.get(0)?;
        let user_id_str: String = row.get(1)?;
        let e2ee_enabled: i32 = row.get(2)?;
        let verified_at: Option<i64> = row.get(3)?;
        let fingerprint: Option<String> = row.get(4)?;
        let updated_at: i64 = row.get(5)?;

        Ok(RoomEncryptionSettings {
            room_id: Uuid::parse_str(&room_id_str).unwrap(),
            user_id: Uuid::parse_str(&user_id_str).unwrap(),
            e2ee_enabled: e2ee_enabled != 0,
            verified_at: verified_at.map(timestamp_to_datetime),
            public_key_fingerprint: fingerprint,
            updated_at: timestamp_to_datetime(updated_at),
        })
    }
}
