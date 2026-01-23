use std::net::SocketAddr;
use std::sync::Arc;

use komunikator_core::{UdpDiscoveryMessage, UdpMessageType};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::{TransportError, TransportResult};

const MAX_UDP_SIZE: usize = 65535;
const BROADCAST_PORT: u16 = 45678;

/// UDP service for real-time communications (presence, typing, discovery)
pub struct UdpService {
    node_id: Uuid,
    socket: Arc<UdpSocket>,
    broadcast_addr: SocketAddr,
    message_tx: broadcast::Sender<(UdpDiscoveryMessage, SocketAddr)>,
}

impl UdpService {
    /// Create a new UDP service bound to the given port
    pub async fn new(node_id: Uuid, port: u16) -> TransportResult<Self> {
        let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse().unwrap();
        let socket = UdpSocket::bind(bind_addr).await?;

        // Enable broadcast
        socket.set_broadcast(true)?;

        let broadcast_addr: SocketAddr = format!("255.255.255.255:{}", BROADCAST_PORT)
            .parse()
            .unwrap();

        let (message_tx, _) = broadcast::channel(1000);

        info!("UDP service listening on port {}", port);

        Ok(Self {
            node_id,
            socket: Arc::new(socket),
            broadcast_addr,
            message_tx,
        })
    }

    /// Start receiving UDP messages
    pub fn start(&self) -> TransportResult<()> {
        let socket = self.socket.clone();
        let message_tx = self.message_tx.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_SIZE];

            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, addr)) => {
                        let data = &buf[..len];

                        match serde_json::from_slice::<UdpDiscoveryMessage>(data) {
                            Ok(message) => {
                                debug!("Received UDP message from {}: {:?}", addr, message.msg_type);
                                let _ = message_tx.send((message, addr));
                            }
                            Err(e) => {
                                warn!("Invalid UDP message from {}: {}", addr, e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("UDP receive error: {}", e);
                    }
                }
            }
        });

        Ok(())
    }

    /// Subscribe to incoming UDP messages
    pub fn subscribe(&self) -> broadcast::Receiver<(UdpDiscoveryMessage, SocketAddr)> {
        self.message_tx.subscribe()
    }

    /// Broadcast a message to the LAN
    pub async fn broadcast(&self, msg_type: UdpMessageType, payload: serde_json::Value) -> TransportResult<()> {
        let message = UdpDiscoveryMessage {
            msg_type,
            node_id: self.node_id,
            payload,
        };

        let data = serde_json::to_vec(&message)?;
        self.socket.send_to(&data, self.broadcast_addr).await?;

        debug!("Broadcast UDP message: {:?}", msg_type);
        Ok(())
    }

    /// Send a message to a specific address
    pub async fn send_to(
        &self,
        addr: SocketAddr,
        msg_type: UdpMessageType,
        payload: serde_json::Value,
    ) -> TransportResult<()> {
        let message = UdpDiscoveryMessage {
            msg_type,
            node_id: self.node_id,
            payload,
        };

        let data = serde_json::to_vec(&message)?;
        self.socket.send_to(&data, addr).await?;

        debug!("Sent UDP message to {}: {:?}", addr, msg_type);
        Ok(())
    }

    /// Get the local address
    pub fn local_addr(&self) -> TransportResult<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

/// Typing indicator state manager
pub struct TypingManager {
    udp: Arc<UdpService>,
    typing_users: Arc<RwLock<std::collections::HashMap<(Uuid, Uuid), tokio::time::Instant>>>,
}

impl TypingManager {
    pub fn new(udp: Arc<UdpService>) -> Self {
        Self {
            udp,
            typing_users: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// Send typing indicator
    pub async fn send_typing(&self, room_id: Uuid, user_id: Uuid) -> TransportResult<()> {
        let payload = serde_json::json!({
            "room_id": room_id,
            "user_id": user_id,
        });

        self.udp
            .broadcast(UdpMessageType::TypingIndicator, payload)
            .await
    }

    /// Update typing state from received indicator
    pub async fn update_typing(&self, room_id: Uuid, user_id: Uuid) {
        let mut typing = self.typing_users.write().await;
        typing.insert((room_id, user_id), tokio::time::Instant::now());
    }

    /// Get currently typing users for a room
    pub async fn get_typing_users(&self, room_id: Uuid) -> Vec<Uuid> {
        let typing = self.typing_users.read().await;
        let threshold = tokio::time::Instant::now() - std::time::Duration::from_secs(3);

        typing
            .iter()
            .filter(|((rid, _), instant)| *rid == room_id && **instant > threshold)
            .map(|((_, uid), _)| *uid)
            .collect()
    }

    /// Clean up stale typing indicators
    pub async fn cleanup(&self) {
        let mut typing = self.typing_users.write().await;
        let threshold = tokio::time::Instant::now() - std::time::Duration::from_secs(5);

        typing.retain(|_, instant| *instant > threshold);
    }
}

/// Presence broadcast state manager
pub struct PresenceManager {
    udp: Arc<UdpService>,
    presence: Arc<RwLock<std::collections::HashMap<Uuid, (komunikator_core::PresenceStatus, tokio::time::Instant)>>>,
}

impl PresenceManager {
    pub fn new(udp: Arc<UdpService>) -> Self {
        Self {
            udp,
            presence: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// Broadcast our presence
    pub async fn broadcast_presence(&self, user_id: Uuid, status: komunikator_core::PresenceStatus) -> TransportResult<()> {
        let payload = serde_json::json!({
            "user_id": user_id,
            "status": status,
        });

        self.udp
            .broadcast(UdpMessageType::PresenceBroadcast, payload)
            .await
    }

    /// Update presence from received broadcast
    pub async fn update_presence(&self, user_id: Uuid, status: komunikator_core::PresenceStatus) {
        let mut presence = self.presence.write().await;
        presence.insert(user_id, (status, tokio::time::Instant::now()));
    }

    /// Get user presence
    pub async fn get_presence(&self, user_id: Uuid) -> Option<komunikator_core::PresenceStatus> {
        let presence = self.presence.read().await;
        let threshold = tokio::time::Instant::now() - std::time::Duration::from_secs(30);

        presence.get(&user_id).and_then(|(status, instant)| {
            if *instant > threshold {
                Some(*status)
            } else {
                None
            }
        })
    }

    /// Get all online users
    pub async fn get_online_users(&self) -> Vec<(Uuid, komunikator_core::PresenceStatus)> {
        let presence = self.presence.read().await;
        let threshold = tokio::time::Instant::now() - std::time::Duration::from_secs(30);

        presence
            .iter()
            .filter(|(_, (_, instant))| *instant > threshold)
            .map(|(uid, (status, _))| (*uid, *status))
            .collect()
    }

    /// Clean up stale presence
    pub async fn cleanup(&self) {
        let mut presence = self.presence.write().await;
        let threshold = tokio::time::Instant::now() - std::time::Duration::from_secs(60);

        presence.retain(|_, (_, instant)| *instant > threshold);
    }
}
