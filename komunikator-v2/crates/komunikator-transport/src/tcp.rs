use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use futures::SinkExt;
use komunikator_core::{P2PMessage, P2PMessageType};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, RwLock};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::{TransportError, TransportResult};

const MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024; // 10MB

/// P2P TCP mesh network manager
pub struct TcpMesh {
    node_id: Uuid,
    listen_addr: SocketAddr,
    peers: Arc<RwLock<HashMap<Uuid, PeerConnection>>>,
    message_tx: broadcast::Sender<P2PMessage>,
    seen_messages: Arc<RwLock<lru::LruCache<Uuid, ()>>>,
}

struct PeerConnection {
    addr: SocketAddr,
    tx: mpsc::Sender<P2PMessage>,
}

// Simple LRU cache implementation
mod lru {
    use std::collections::{HashMap, VecDeque};

    pub struct LruCache<K, V> {
        capacity: usize,
        map: HashMap<K, V>,
        order: VecDeque<K>,
    }

    impl<K: Clone + Eq + std::hash::Hash, V> LruCache<K, V> {
        pub fn new(capacity: usize) -> Self {
            Self {
                capacity,
                map: HashMap::new(),
                order: VecDeque::new(),
            }
        }

        pub fn contains(&self, key: &K) -> bool {
            self.map.contains_key(key)
        }

        pub fn put(&mut self, key: K, value: V) {
            if self.map.len() >= self.capacity {
                if let Some(old_key) = self.order.pop_front() {
                    self.map.remove(&old_key);
                }
            }
            self.map.insert(key.clone(), value);
            self.order.push_back(key);
        }
    }
}

impl TcpMesh {
    pub fn new(node_id: Uuid, listen_addr: SocketAddr) -> Self {
        let (message_tx, _) = broadcast::channel(1000);

        Self {
            node_id,
            listen_addr,
            peers: Arc::new(RwLock::new(HashMap::new())),
            message_tx,
            seen_messages: Arc::new(RwLock::new(lru::LruCache::new(10000))),
        }
    }

    /// Start listening for incoming P2P connections
    pub async fn start(&self) -> TransportResult<()> {
        let listener = TcpListener::bind(self.listen_addr).await?;
        info!("P2P TCP mesh listening on {}", self.listen_addr);

        let peers = self.peers.clone();
        let message_tx = self.message_tx.clone();
        let seen_messages = self.seen_messages.clone();
        let node_id = self.node_id;

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        info!("New P2P connection from {}", addr);
                        let peers = peers.clone();
                        let message_tx = message_tx.clone();
                        let seen_messages = seen_messages.clone();

                        tokio::spawn(async move {
                            if let Err(e) =
                                Self::handle_connection(stream, addr, peers, message_tx, seen_messages, node_id).await
                            {
                                error!("P2P connection error from {}: {}", addr, e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Failed to accept P2P connection: {}", e);
                    }
                }
            }
        });

        Ok(())
    }

    /// Connect to a peer
    pub async fn connect(&self, peer_id: Uuid, addr: SocketAddr) -> TransportResult<()> {
        // Check if already connected
        {
            let peers = self.peers.read().await;
            if peers.contains_key(&peer_id) {
                debug!("Already connected to peer {}", peer_id);
                return Ok(());
            }
        }

        info!("Connecting to peer {} at {}", peer_id, addr);
        let stream = TcpStream::connect(addr).await?;

        let (tx, rx) = mpsc::channel(100);

        // Store peer connection
        {
            let mut peers = self.peers.write().await;
            peers.insert(peer_id, PeerConnection { addr, tx });
        }

        // Spawn writer task
        let peers = self.peers.clone();
        tokio::spawn(async move {
            if let Err(e) = Self::writer_loop(stream, rx, peer_id, peers).await {
                error!("Writer error for peer {}: {}", peer_id, e);
            }
        });

        Ok(())
    }

    /// Broadcast a message to all peers
    pub async fn broadcast(&self, message: P2PMessage) -> TransportResult<()> {
        // Mark as seen
        {
            let mut seen = self.seen_messages.write().await;
            seen.put(message.id, ());
        }

        // Send to all peers
        let peers = self.peers.read().await;
        for (peer_id, conn) in peers.iter() {
            if let Err(e) = conn.tx.send(message.clone()).await {
                warn!("Failed to send to peer {}: {}", peer_id, e);
            }
        }

        Ok(())
    }

    /// Subscribe to incoming messages
    pub fn subscribe(&self) -> broadcast::Receiver<P2PMessage> {
        self.message_tx.subscribe()
    }

    /// Get connected peer count
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    async fn handle_connection(
        stream: TcpStream,
        addr: SocketAddr,
        peers: Arc<RwLock<HashMap<Uuid, PeerConnection>>>,
        message_tx: broadcast::Sender<P2PMessage>,
        seen_messages: Arc<RwLock<lru::LruCache<Uuid, ()>>>,
        _node_id: Uuid,
    ) -> TransportResult<()> {
        let (reader, writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let mut peer_id: Option<Uuid> = None;
        let mut writer_opt: Option<tokio::net::tcp::OwnedWriteHalf> = Some(writer);
        let mut writer_task: Option<tokio::task::JoinHandle<()>> = None;

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break; // Connection closed
            }

            if line.len() > MAX_MESSAGE_SIZE {
                warn!("Message too large from {}", addr);
                continue;
            }

            let message: P2PMessage = match serde_json::from_str(&line) {
                Ok(m) => m,
                Err(e) => {
                    warn!("Invalid message from {}: {}", addr, e);
                    continue;
                }
            };

            // Store peer ID from first message and spawn writer task
            if peer_id.is_none() && message.msg_type == P2PMessageType::NodeAnnounce {
                peer_id = Some(message.origin_node);
                let (tx, mut rx) = mpsc::channel::<P2PMessage>(100);

                {
                    let mut peers_guard = peers.write().await;
                    peers_guard.insert(message.origin_node, PeerConnection { addr, tx });
                }

                // Spawn task to forward outgoing messages (takes ownership of writer)
                if let Some(mut owned_writer) = writer_opt.take() {
                    writer_task = Some(tokio::spawn(async move {
                        while let Some(msg) = rx.recv().await {
                            let data = serde_json::to_string(&msg).unwrap() + "\n";
                            if owned_writer.write_all(data.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    }));
                }
            }

            // Check if already seen (deduplication)
            {
                let seen = seen_messages.read().await;
                if seen.contains(&message.id) {
                    continue;
                }
            }

            // Mark as seen
            {
                let mut seen = seen_messages.write().await;
                seen.put(message.id, ());
            }

            // Broadcast to local subscribers
            let _ = message_tx.send(message.clone());

            // Relay to other peers (flood with TTL)
            if message.ttl > 0 {
                let relay_message = P2PMessage {
                    ttl: message.ttl - 1,
                    ..message
                };

                let peers_guard = peers.read().await;
                for (pid, conn) in peers_guard.iter() {
                    // Don't send back to sender
                    if peer_id.map(|id| id == *pid).unwrap_or(false) {
                        continue;
                    }
                    let _ = conn.tx.send(relay_message.clone()).await;
                }
            }
        }

        // Clean up peer on disconnect
        if let Some(pid) = peer_id {
            let mut peers_guard = peers.write().await;
            peers_guard.remove(&pid);
            info!("Peer {} disconnected", pid);
        }

        // Wait for writer task to complete
        if let Some(task) = writer_task {
            let _ = task.await;
        }

        Ok(())
    }

    async fn writer_loop(
        mut stream: TcpStream,
        mut rx: mpsc::Receiver<P2PMessage>,
        peer_id: Uuid,
        peers: Arc<RwLock<HashMap<Uuid, PeerConnection>>>,
    ) -> TransportResult<()> {
        while let Some(message) = rx.recv().await {
            let data = serde_json::to_string(&message)? + "\n";
            if let Err(e) = stream.write_all(data.as_bytes()).await {
                error!("Failed to write to peer {}: {}", peer_id, e);
                break;
            }
        }

        // Clean up
        let mut peers = peers.write().await;
        peers.remove(&peer_id);

        Ok(())
    }
}

/// Create a P2P message for sending
pub fn create_p2p_message<T: serde::Serialize>(
    origin_node: Uuid,
    msg_type: P2PMessageType,
    payload: T,
) -> P2PMessage {
    P2PMessage {
        id: Uuid::new_v4(),
        origin_node,
        ttl: 3, // Default TTL
        msg_type,
        payload: serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
    }
}
