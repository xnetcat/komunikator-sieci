use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use komunikator_core::UdpMessageType;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::udp::UdpService;
use crate::TransportResult;

/// Discovered peer information
#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub node_id: Uuid,
    pub address: SocketAddr,
    pub tcp_port: u16,
    pub users: Vec<Uuid>,
    pub last_seen: tokio::time::Instant,
}

/// LAN peer discovery service using UDP broadcast
pub struct LanDiscovery {
    node_id: Uuid,
    tcp_port: u16,
    udp: Arc<UdpService>,
    peers: Arc<RwLock<HashMap<Uuid, DiscoveredPeer>>>,
}

impl LanDiscovery {
    pub fn new(node_id: Uuid, tcp_port: u16, udp: Arc<UdpService>) -> Self {
        Self {
            node_id,
            tcp_port,
            udp,
            peers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Start the discovery service
    pub fn start(&self, users: Vec<Uuid>) -> TransportResult<()> {
        // Start periodic announcements
        let udp = self.udp.clone();
        let node_id = self.node_id;
        let tcp_port = self.tcp_port;
        let users_clone = users.clone();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));

            loop {
                interval.tick().await;

                let payload = serde_json::json!({
                    "node_id": node_id,
                    "tcp_port": tcp_port,
                    "users": users_clone,
                });

                if let Err(e) = udp.broadcast(UdpMessageType::Announce, payload).await {
                    warn!("Failed to broadcast discovery: {}", e);
                }
            }
        });

        // Listen for discovery messages
        let mut rx = self.udp.subscribe();
        let peers = self.peers.clone();
        let node_id = self.node_id;

        tokio::spawn(async move {
            while let Ok((message, addr)) = rx.recv().await {
                // Ignore our own messages
                if message.node_id == node_id {
                    continue;
                }

                match message.msg_type {
                    UdpMessageType::Announce | UdpMessageType::Response => {
                        if let Ok(announce) = serde_json::from_value::<AnnouncePayload>(message.payload) {
                            let peer = DiscoveredPeer {
                                node_id: message.node_id,
                                address: SocketAddr::new(addr.ip(), announce.tcp_port),
                                tcp_port: announce.tcp_port,
                                users: announce.users,
                                last_seen: tokio::time::Instant::now(),
                            };

                            let mut peers = peers.write().await;
                            let is_new = !peers.contains_key(&message.node_id);
                            peers.insert(message.node_id, peer);

                            if is_new {
                                info!("Discovered new peer: {} at {}", message.node_id, addr);
                            }
                        }
                    }
                    UdpMessageType::Query => {
                        // Respond to discovery queries
                        debug!("Received discovery query from {}", addr);
                    }
                    _ => {}
                }
            }
        });

        // Start cleanup task
        let peers = self.peers.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));

            loop {
                interval.tick().await;

                let mut peers = peers.write().await;
                let threshold = tokio::time::Instant::now() - Duration::from_secs(30);

                peers.retain(|id, peer| {
                    let keep = peer.last_seen > threshold;
                    if !keep {
                        info!("Peer {} timed out", id);
                    }
                    keep
                });
            }
        });

        Ok(())
    }

    /// Get all discovered peers
    pub async fn get_peers(&self) -> Vec<DiscoveredPeer> {
        let peers = self.peers.read().await;
        peers.values().cloned().collect()
    }

    /// Get a specific peer by node ID
    pub async fn get_peer(&self, node_id: Uuid) -> Option<DiscoveredPeer> {
        let peers = self.peers.read().await;
        peers.get(&node_id).cloned()
    }

    /// Find peer by user ID
    pub async fn find_peer_for_user(&self, user_id: Uuid) -> Option<DiscoveredPeer> {
        let peers = self.peers.read().await;
        peers
            .values()
            .find(|p| p.users.contains(&user_id))
            .cloned()
    }
}

#[derive(serde::Deserialize)]
struct AnnouncePayload {
    tcp_port: u16,
    users: Vec<Uuid>,
}

/// mDNS (DNS-SD) discovery service
pub struct MdnsDiscovery {
    node_id: Uuid,
    tcp_port: u16,
    service_name: String,
}

impl MdnsDiscovery {
    pub fn new(node_id: Uuid, tcp_port: u16) -> Self {
        Self {
            node_id,
            tcp_port,
            service_name: format!("_komunikator._tcp.local."),
        }
    }

    /// Start mDNS service registration and discovery
    pub async fn start(&self) -> TransportResult<()> {
        use mdns_sd::{ServiceDaemon, ServiceInfo};

        let mdns = ServiceDaemon::new().map_err(|e| {
            crate::TransportError::InvalidMessage(format!("Failed to create mDNS daemon: {}", e))
        })?;

        // Register our service
        let instance_name = format!("komunikator-{}", &self.node_id.to_string()[..8]);
        let host_name = format!("{}.local.", hostname::get().unwrap_or_default().to_string_lossy());

        let service_info = ServiceInfo::new(
            &self.service_name,
            &instance_name,
            &host_name,
            "",
            self.tcp_port,
            None,
        )
        .map_err(|e| {
            crate::TransportError::InvalidMessage(format!("Failed to create service info: {}", e))
        })?;

        mdns.register(service_info).map_err(|e| {
            crate::TransportError::InvalidMessage(format!("Failed to register mDNS service: {}", e))
        })?;

        info!(
            "Registered mDNS service: {} on port {}",
            instance_name, self.tcp_port
        );

        // Browse for other services
        let receiver = mdns.browse(&self.service_name).map_err(|e| {
            crate::TransportError::InvalidMessage(format!("Failed to browse mDNS: {}", e))
        })?;

        let node_id = self.node_id;
        tokio::spawn(async move {
            while let Ok(event) = receiver.recv() {
                match event {
                    mdns_sd::ServiceEvent::ServiceResolved(info) => {
                        // Skip our own service
                        if info.get_fullname().contains(&node_id.to_string()[..8]) {
                            continue;
                        }

                        info!(
                            "Discovered mDNS peer: {} at {:?}:{}",
                            info.get_fullname(),
                            info.get_addresses(),
                            info.get_port()
                        );
                    }
                    mdns_sd::ServiceEvent::ServiceRemoved(_, name) => {
                        info!("mDNS peer removed: {}", name);
                    }
                    _ => {}
                }
            }
        });

        Ok(())
    }
}
