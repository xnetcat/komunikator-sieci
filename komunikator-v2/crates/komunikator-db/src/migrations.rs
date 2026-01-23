use rusqlite::Connection;

use crate::{schema::SCHEMA, DbResult};

/// Run all database migrations
pub fn run_all(conn: &Connection) -> DbResult<()> {
    // Create schema version table
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)",
        [],
    )?;

    // Get current version
    let current_version: i32 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    // Run migrations
    if current_version < 1 {
        tracing::info!("Running migration v1: initial schema");
        conn.execute_batch(SCHEMA)?;
        conn.execute("INSERT INTO schema_version (version) VALUES (1)", [])?;
    }

    if current_version < 2 {
        tracing::info!("Running migration v2: add role column to room_members and avatar_url to rooms");
        // Add role column to room_members (default 'member')
        let _ = conn.execute(
            "ALTER TABLE room_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'",
            [],
        );
        // Add avatar_url column to rooms
        let _ = conn.execute(
            "ALTER TABLE rooms ADD COLUMN avatar_url TEXT",
            [],
        );
        conn.execute("INSERT INTO schema_version (version) VALUES (2)", [])?;
    }

    if current_version < 3 {
        tracing::info!("Running migration v3: contacts table");
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS contacts (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                contact_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(user_id, contact_id)
            );

            CREATE INDEX IF NOT EXISTS idx_contacts_user_id ON contacts(user_id);
            CREATE INDEX IF NOT EXISTS idx_contacts_contact_id ON contacts(contact_id);
            CREATE INDEX IF NOT EXISTS idx_contacts_status ON contacts(status);
            "#,
        )?;
        conn.execute("INSERT INTO schema_version (version) VALUES (3)", [])?;
    }

    if current_version < 4 {
        tracing::info!("Running migration v4: user_settings table");
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS user_settings (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                theme_mode TEXT DEFAULT 'system',
                accent_color TEXT DEFAULT 'cyan',
                message_permission TEXT DEFAULT 'everyone',
                show_online_status INTEGER DEFAULT 1,
                show_read_receipts INTEGER DEFAULT 1,
                message_notifications INTEGER DEFAULT 1,
                call_notifications INTEGER DEFAULT 1,
                sound_enabled INTEGER DEFAULT 1,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS room_encryption_settings (
                room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                e2ee_enabled INTEGER DEFAULT 0,
                verified INTEGER DEFAULT 0,
                verified_at INTEGER,
                fingerprint TEXT,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (room_id, user_id)
            );
            "#,
        )?;
        conn.execute("INSERT INTO schema_version (version) VALUES (4)", [])?;
    }

    tracing::info!("Database migrations complete");
    Ok(())
}
