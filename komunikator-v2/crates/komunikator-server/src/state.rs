use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use komunikator_db::{
    AttachmentRepository, ContactRepository, Database, MessageRepository, RoomEncryptionRepository,
    RoomRepository, SessionRepository, UserRepository, UserSettingsRepository, VoiceMessageRepository,
};
use komunikator_media::ThumbnailGenerator;
use komunikator_transport::{FileTransferManager, LanDiscovery, TcpMesh, UdpService};
use tokio::sync::{broadcast, RwLock};
use tracing::info;
use uuid::Uuid;

use crate::auth::JwtManager;
use crate::websocket::WsConnection;

/// Application state shared across all handlers
pub struct AppState {
    // Database
    pub db: Database,

    // Repositories
    pub users: UserRepository,
    pub sessions: SessionRepository,
    pub rooms: RoomRepository,
    pub messages: MessageRepository,
    pub attachments: AttachmentRepository,
    pub voice_messages: VoiceMessageRepository,
    pub contacts: ContactRepository,
    pub user_settings: UserSettingsRepository,
    pub room_encryption: RoomEncryptionRepository,

    // Auth
    pub jwt: JwtManager,

    // File handling
    pub file_transfers: FileTransferManager,
    pub thumbnails: ThumbnailGenerator,
    pub upload_dir: String,

    // WebSocket connections (user_id -> connections)
    pub ws_connections: RwLock<HashMap<Uuid, Vec<Arc<WsConnection>>>>,

    // P2P networking
    pub node_id: Uuid,
    pub tcp_mesh: Arc<TcpMesh>,
    pub udp_service: Arc<UdpService>,
    pub discovery: Arc<LanDiscovery>,

    // Broadcast channel for internal events
    pub event_tx: broadcast::Sender<AppEvent>,
}

#[derive(Clone, Debug)]
pub enum AppEvent {
    UserOnline(Uuid),
    UserOffline(Uuid),
    NewMessage {
        room_id: Uuid,
        message_id: Uuid,
    },
    TypingStart {
        room_id: Uuid,
        user_id: Uuid,
    },
    TypingStop {
        room_id: Uuid,
        user_id: Uuid,
    },
}

impl AppState {
    pub fn new(db_path: &str, upload_dir: &str, jwt_secret: &str) -> Result<Self> {
        // Create parent directory for database
        if let Some(parent) = std::path::Path::new(db_path).parent() {
            std::fs::create_dir_all(parent)?;
        }

        let db = Database::open(db_path)?;
        let conn = db.connection();

        let node_id = Uuid::new_v4();
        let tcp_port = 45679u16;
        let udp_port = 45678u16;

        let tcp_addr: SocketAddr = format!("0.0.0.0:{}", tcp_port).parse()?;

        // Create tokio runtime for async initialization
        let udp_service = futures::executor::block_on(async {
            UdpService::new(node_id, udp_port).await
        })?;
        let udp_service = Arc::new(udp_service);

        let tcp_mesh = Arc::new(TcpMesh::new(node_id, tcp_addr));
        let discovery = Arc::new(LanDiscovery::new(node_id, tcp_port, udp_service.clone()));

        let (event_tx, _) = broadcast::channel(1000);

        let thumbnail_dir = format!("{}/thumbnails", upload_dir);

        Ok(Self {
            db,
            users: UserRepository::new(conn.clone()),
            sessions: SessionRepository::new(conn.clone()),
            rooms: RoomRepository::new(conn.clone()),
            messages: MessageRepository::new(conn.clone()),
            attachments: AttachmentRepository::new(conn.clone()),
            voice_messages: VoiceMessageRepository::new(conn.clone()),
            contacts: ContactRepository::new(conn.clone()),
            user_settings: UserSettingsRepository::new(conn.clone()),
            room_encryption: RoomEncryptionRepository::new(conn),
            jwt: JwtManager::new(jwt_secret),
            file_transfers: FileTransferManager::new(upload_dir),
            thumbnails: ThumbnailGenerator::new(&thumbnail_dir),
            upload_dir: upload_dir.to_string(),
            ws_connections: RwLock::new(HashMap::new()),
            node_id,
            tcp_mesh,
            udp_service,
            discovery,
            event_tx,
        })
    }

    /// Start P2P and discovery services
    pub async fn start_services(&self) -> Result<()> {
        // Start TCP mesh
        self.tcp_mesh.start().await?;
        info!("TCP mesh started");

        // Start UDP service
        self.udp_service.start()?;
        info!("UDP service started");

        // Start LAN discovery
        self.discovery.start(vec![])?;
        info!("LAN discovery started");

        Ok(())
    }

    /// Register a WebSocket connection
    pub async fn register_ws_connection(&self, user_id: Uuid, conn: Arc<WsConnection>) {
        let mut connections = self.ws_connections.write().await;
        connections.entry(user_id).or_insert_with(Vec::new).push(conn);

        let _ = self.event_tx.send(AppEvent::UserOnline(user_id));
    }

    /// Unregister a WebSocket connection
    pub async fn unregister_ws_connection(&self, user_id: Uuid, conn_id: Uuid) {
        let mut connections = self.ws_connections.write().await;

        if let Some(user_conns) = connections.get_mut(&user_id) {
            user_conns.retain(|c| c.id != conn_id);

            if user_conns.is_empty() {
                connections.remove(&user_id);
                let _ = self.event_tx.send(AppEvent::UserOffline(user_id));
            }
        }
    }

    /// Send message to all connections of a user
    pub async fn send_to_user(&self, user_id: Uuid, message: &str) {
        let connections = self.ws_connections.read().await;

        if let Some(user_conns) = connections.get(&user_id) {
            for conn in user_conns {
                conn.send(message.to_string()).await;
            }
        }
    }

    /// Send message to all members of a room
    pub async fn send_to_room(&self, room_id: Uuid, message: &str, exclude_user: Option<Uuid>) {
        if let Ok(members) = self.rooms.get_members(room_id) {
            let connections = self.ws_connections.read().await;

            for member_id in members {
                if exclude_user.map(|e| e == member_id).unwrap_or(false) {
                    continue;
                }

                if let Some(user_conns) = connections.get(&member_id) {
                    for conn in user_conns {
                        conn.send(message.to_string()).await;
                    }
                }
            }
        }
    }

    /// Broadcast message to all connected users
    pub async fn broadcast(&self, message: &str) {
        let connections = self.ws_connections.read().await;

        for user_conns in connections.values() {
            for conn in user_conns {
                conn.send(message.to_string()).await;
            }
        }
    }

    /// Check if user is online
    pub async fn is_user_online(&self, user_id: Uuid) -> bool {
        let connections = self.ws_connections.read().await;
        connections.contains_key(&user_id)
    }

    /// Get online user IDs
    pub async fn get_online_users(&self) -> Vec<Uuid> {
        let connections = self.ws_connections.read().await;
        connections.keys().cloned().collect()
    }

    /// Subscribe to app events
    pub fn subscribe_events(&self) -> broadcast::Receiver<AppEvent> {
        self.event_tx.subscribe()
    }
}
