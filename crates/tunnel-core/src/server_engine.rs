//! Multi-peer server data path.
//!
//! The engine owns no socket, device, thread, or clock. A runtime feeds it
//! datagrams and tunnel packets and sends whatever it returns, which keeps the
//! protocol behaviour deterministic under test.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    BlockList, CryptoError, Metrics, PacketType, ReceivedInitiation, ServerIdentity, SessionId,
    TunnelPacket,
    flow_filter::{FlowFilter, Verdict},
    inner_reply::refuse_ipv6,
    session_link::SessionLink,
    tunnel_ipv6, validate_inner_ip_packet,
};

/// A session without authenticated traffic for this long is removed.
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_mins(1);
/// A session must have been replaced by a new handshake before this age.
pub const SESSION_MAX_AGE: Duration = Duration::from_mins(70);
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);
/// Accepted difference between the client's and the server's clock.
const MAX_CLOCK_SKEW: Duration = Duration::from_mins(10);
const HANDSHAKES_PER_SECOND: u32 = 50;
const HANDSHAKES_PER_SOURCE_PER_SECOND: u32 = 5;

/// The approval that a handshake is matched against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovedPeer {
    pub peer_id: u64,
    pub ipv4: Ipv4Addr,
}

/// Authorization and session bookkeeping owned by the control plane.
pub trait PeerDirectory {
    fn approved_peer(&self, public_key: &[u8; 32], now: SystemTime) -> Option<ApprovedPeer>;
    fn is_active(&self, peer_id: u64, public_key: &[u8; 32], now: SystemTime) -> bool;
    fn session_opened(&mut self, session_id: SessionId, peer_id: u64);
    /// False once the control plane terminated the session.
    fn has_session(&self, session_id: SessionId) -> bool;
    fn session_closed(&mut self, session_id: SessionId);
    /// Destinations that clients must not reach.
    fn block_list(&self) -> Arc<BlockList>;
}

/// Inner network settings enforced on every packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerEngineConfig {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub server_address: Ipv4Addr,
    /// Largest inner packet that fits one datagram.
    pub inner_mtu: usize,
}

/// What the runtime must do with the result of one datagram.
#[derive(Debug, Eq, PartialEq)]
pub enum ServerOutput {
    Nothing,
    /// Send this datagram to the endpoint.
    Reply(Vec<u8>, SocketAddr),
    /// Write this inner packet to the tunnel device.
    Deliver(Vec<u8>),
    /// The server answered an inner packet itself.
    Answer {
        /// Send this datagram to the endpoint.
        reply: Option<(Vec<u8>, SocketAddr)>,
        /// Write this inner packet to the tunnel device.
        deliver: Option<Vec<u8>>,
    },
}

struct Session {
    link: SessionLink,
    peer_id: u64,
    public_key: [u8; 32],
    ipv4: Ipv4Addr,
    endpoint: SocketAddr,
    created: Instant,
    last_received: Instant,
    filter: FlowFilter,
}

#[derive(Default)]
struct HandshakeBudget {
    window: Option<Instant>,
    total: u32,
    sources: HashMap<IpAddr, u32>,
}

impl HandshakeBudget {
    /// Bounds the public-key work that unauthenticated senders can cause.
    fn allow(&mut self, source: IpAddr, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1))
        {
            self.window = Some(now);
            self.total = 0;
            self.sources.clear();
        }
        if self.total >= HANDSHAKES_PER_SECOND {
            return false;
        }
        let used = self.sources.entry(source).or_default();
        if *used >= HANDSHAKES_PER_SOURCE_PER_SECOND {
            return false;
        }
        *used += 1;
        self.total += 1;
        true
    }
}

/// Server-side protocol state for every connected peer.
pub struct ServerEngine {
    identity: ServerIdentity,
    config: ServerEngineConfig,
    metrics: Metrics,
    /// Sessions that have proven possession of their keys.
    sessions: HashMap<SessionId, Session>,
    /// Answered handshakes waiting for the first authenticated datagram.
    pending: HashMap<SessionId, Session>,
    routes: HashMap<Ipv4Addr, SessionId>,
    /// Newest initiation timestamp seen from each peer key.
    initiations: HashMap<[u8; 32], u64>,
    budget: HandshakeBudget,
}

impl ServerEngine {
    #[must_use]
    pub fn new(identity: ServerIdentity, config: ServerEngineConfig, metrics: Metrics) -> Self {
        Self {
            identity,
            config,
            metrics,
            sessions: HashMap::new(),
            pending: HashMap::new(),
            routes: HashMap::new(),
            initiations: HashMap::new(),
            budget: HandshakeBudget::default(),
        }
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Processes one datagram received from the network.
    pub fn handle_datagram(
        &mut self,
        directory: &mut impl PeerDirectory,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
        wall: SystemTime,
    ) -> ServerOutput {
        let Ok(packet) = TunnelPacket::decode(datagram) else {
            self.metrics.record_packet_error();
            return ServerOutput::Nothing;
        };
        match packet.header.packet_type {
            PacketType::HandshakeInitiation => {
                self.handle_initiation(directory, source, &packet, now, wall)
            }
            PacketType::TransportData | PacketType::Keepalive | PacketType::SessionTermination => {
                self.handle_session_packet(directory, source, &packet, datagram.len(), now, wall)
            }
            _ => {
                self.metrics.record_packet_error();
                ServerOutput::Nothing
            }
        }
    }

    /// Encrypts a packet read from the tunnel device for the peer that owns
    /// its destination address.
    pub fn handle_tunnel_packet(
        &mut self,
        directory: &mut impl PeerDirectory,
        packet: &[u8],
        wall: SystemTime,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        // Other address families are expected from the host stack and dropped.
        let info = validate_inner_ip_packet(packet, self.config.inner_mtu, false).ok()?;
        let block_list = directory.block_list();
        let IpAddr::V4(destination) = info.destination else {
            return None;
        };
        let session_id = *self.routes.get(&destination)?;
        // `tick` removes the session and notifies the peer.
        if !self.is_still_authorized(directory, session_id, wall) {
            return None;
        }
        let session = self.sessions.get_mut(&session_id)?;
        if session.filter.blocks_inbound(&block_list, packet) {
            return None;
        }
        let datagram = session.link.seal(PacketType::TransportData, packet)?;
        self.metrics
            .record_tx_for(session_id, datagram.len() as u64);
        Some((datagram, session.endpoint))
    }

    /// Removes expired and revoked sessions. Returns termination notices for
    /// peers whose session was ended.
    pub fn tick(
        &mut self,
        directory: &mut impl PeerDirectory,
        now: Instant,
        wall: SystemTime,
    ) -> Vec<(Vec<u8>, SocketAddr)> {
        self.pending
            .retain(|_, session| now.saturating_duration_since(session.created) < PENDING_TIMEOUT);

        let ended: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(id, session)| {
                now.saturating_duration_since(session.last_received) >= SESSION_IDLE_TIMEOUT
                    || now.saturating_duration_since(session.created) >= SESSION_MAX_AGE
                    || !directory.has_session(**id)
                    || !directory.is_active(session.peer_id, &session.public_key, wall)
            })
            .map(|(id, _)| *id)
            .collect();

        ended
            .into_iter()
            .filter_map(|session_id| {
                let mut session = self.remove(directory, session_id)?;
                let notice = session.link.seal(PacketType::SessionTermination, &[])?;
                Some((notice, session.endpoint))
            })
            .collect()
    }

    /// Ends every session, returning termination notices.
    pub fn shutdown(&mut self, directory: &mut impl PeerDirectory) -> Vec<(Vec<u8>, SocketAddr)> {
        self.pending.clear();
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        ids.into_iter()
            .filter_map(|session_id| {
                let mut session = self.remove(directory, session_id)?;
                let notice = session.link.seal(PacketType::SessionTermination, &[])?;
                Some((notice, session.endpoint))
            })
            .collect()
    }

    fn handle_initiation(
        &mut self,
        directory: &mut impl PeerDirectory,
        source: SocketAddr,
        packet: &TunnelPacket,
        now: Instant,
        wall: SystemTime,
    ) -> ServerOutput {
        if !self.budget.allow(source.ip(), now) {
            return ServerOutput::Nothing;
        }
        let Ok(initiation) = ReceivedInitiation::read(&self.identity, packet) else {
            self.metrics.record_handshake_failure();
            return ServerOutput::Nothing;
        };
        let public_key = initiation.peer_public_key;
        let timestamp = initiation.timestamp_millis;
        let Some(peer) = directory.approved_peer(&public_key, wall) else {
            self.metrics.record_authentication_failure();
            return ServerOutput::Nothing;
        };
        if !fresh_timestamp(timestamp, wall)
            || self
                .initiations
                .get(&public_key)
                .is_some_and(|newest| timestamp <= *newest)
        {
            self.metrics.record_replay_rejection();
            return ServerOutput::Nothing;
        }
        let Some(session_id) = self.unused_session_id() else {
            return ServerOutput::Nothing;
        };
        let Ok((ciphers, reply)) = initiation.respond(session_id) else {
            self.metrics.record_handshake_failure();
            return ServerOutput::Nothing;
        };
        self.initiations.insert(public_key, timestamp);
        // One unconfirmed handshake per peer bounds the pending table.
        self.pending
            .retain(|_, session| session.public_key != public_key);
        self.pending.insert(
            session_id,
            Session {
                link: SessionLink::new(ciphers),
                peer_id: peer.peer_id,
                public_key,
                ipv4: peer.ipv4,
                endpoint: source,
                created: now,
                last_received: now,
                filter: FlowFilter::default(),
            },
        );
        ServerOutput::Reply(reply, source)
    }

    fn handle_session_packet(
        &mut self,
        directory: &mut impl PeerDirectory,
        source: SocketAddr,
        packet: &TunnelPacket,
        datagram_length: usize,
        now: Instant,
        wall: SystemTime,
    ) -> ServerOutput {
        let session_id = packet.header.session_id;
        let confirmed = self.sessions.contains_key(&session_id);
        if confirmed && !self.is_still_authorized(directory, session_id, wall) {
            return ServerOutput::Nothing;
        }
        let table = if confirmed {
            &mut self.sessions
        } else {
            &mut self.pending
        };
        let Some(session) = table.get_mut(&session_id) else {
            return ServerOutput::Nothing;
        };
        let plaintext = match session.link.open(packet) {
            Ok(plaintext) => plaintext,
            Err(CryptoError::Replay) => {
                self.metrics.record_replay_rejection();
                return ServerOutput::Nothing;
            }
            Err(_) => {
                self.metrics.record_authentication_failure();
                return ServerOutput::Nothing;
            }
        };
        // Only an authenticated, new datagram may move the peer's endpoint.
        session.endpoint = source;
        session.last_received = now;

        if !confirmed && !self.confirm(directory, session_id, wall) {
            return ServerOutput::Nothing;
        }

        match packet.header.packet_type {
            PacketType::SessionTermination => {
                self.remove(directory, session_id);
                ServerOutput::Nothing
            }
            PacketType::Keepalive => self
                .sessions
                .get_mut(&session_id)
                .and_then(|session| session.link.seal(PacketType::Keepalive, &[]))
                .map_or(ServerOutput::Nothing, |reply| {
                    ServerOutput::Reply(reply, source)
                }),
            _ => self.accept_inner_packet(
                &directory.block_list(),
                session_id,
                plaintext,
                datagram_length,
                now,
            ),
        }
    }

    /// Checks that a client packet may leave the tunnel. IPv6 has no route
    /// out of this server, so it is refused here instead of leaking past the
    /// VPN on the client.
    fn accept_inner_packet(
        &mut self,
        block_list: &BlockList,
        session_id: SessionId,
        packet: Vec<u8>,
        datagram_length: usize,
        now: Instant,
    ) -> ServerOutput {
        let Some(session) = self.sessions.get(&session_id) else {
            return ServerOutput::Nothing;
        };
        let address = session.ipv4;
        let source = validate_inner_ip_packet(&packet, self.config.inner_mtu, true)
            .ok()
            .filter(|info| match (info.source, info.destination) {
                (IpAddr::V4(source), IpAddr::V4(destination)) => {
                    source == address
                        && (destination == self.config.server_address
                            || !self.is_tunnel_address(destination))
                }
                (IpAddr::V6(source), _) => source == tunnel_ipv6(address),
                (IpAddr::V4(_), IpAddr::V6(_)) => false,
            })
            .map(|info| info.source);
        let Some(source) = source else {
            self.metrics.record_packet_error();
            return ServerOutput::Nothing;
        };
        self.metrics
            .record_rx_for(session_id, datagram_length as u64);
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return ServerOutput::Nothing;
        };
        let verdict = if source.is_ipv6() {
            Verdict::Answer {
                reply: refuse_ipv6(&packet),
                forward: None,
            }
        } else {
            session
                .filter
                .outbound(block_list, self.config.server_address, packet, now)
        };
        match verdict {
            Verdict::Forward(packet) => ServerOutput::Deliver(packet),
            Verdict::Answer { reply, forward } => ServerOutput::Answer {
                reply: reply.and_then(|packet| {
                    let datagram = session.link.seal(PacketType::TransportData, &packet)?;
                    self.metrics
                        .record_tx_for(session_id, datagram.len() as u64);
                    Some((datagram, session.endpoint))
                }),
                deliver: forward,
            },
        }
    }

    /// Promotes a pending session and retires the peer's previous one.
    fn confirm(
        &mut self,
        directory: &mut impl PeerDirectory,
        session_id: SessionId,
        wall: SystemTime,
    ) -> bool {
        let Some(session) = self.pending.remove(&session_id) else {
            return false;
        };
        if !directory.is_active(session.peer_id, &session.public_key, wall) {
            return false;
        }
        let replaced: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, other)| other.peer_id == session.peer_id || other.ipv4 == session.ipv4)
            .map(|(id, _)| *id)
            .collect();
        for old in replaced {
            self.remove(directory, old);
        }
        directory.session_opened(session_id, session.peer_id);
        self.routes.insert(session.ipv4, session_id);
        self.sessions.insert(session_id, session);
        true
    }

    fn is_still_authorized(
        &self,
        directory: &impl PeerDirectory,
        session_id: SessionId,
        wall: SystemTime,
    ) -> bool {
        self.sessions.get(&session_id).is_some_and(|session| {
            directory.has_session(session_id)
                && directory.is_active(session.peer_id, &session.public_key, wall)
        })
    }

    fn remove(
        &mut self,
        directory: &mut impl PeerDirectory,
        session_id: SessionId,
    ) -> Option<Session> {
        let session = self.sessions.remove(&session_id)?;
        if self.routes.get(&session.ipv4) == Some(&session_id) {
            self.routes.remove(&session.ipv4);
        }
        directory.session_closed(session_id);
        Some(session)
    }

    fn is_tunnel_address(&self, address: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.config.prefix))
            .unwrap_or(0);
        u32::from(address) & mask == u32::from(self.config.network) & mask
    }

    fn unused_session_id(&self) -> Option<SessionId> {
        (0..8).find_map(|_| {
            let id = SessionId::random()?;
            (!self.sessions.contains_key(&id) && !self.pending.contains_key(&id)).then_some(id)
        })
    }
}

fn fresh_timestamp(timestamp_millis: u64, wall: SystemTime) -> bool {
    let Ok(now) = wall.duration_since(UNIX_EPOCH) else {
        return false;
    };
    now.abs_diff(Duration::from_millis(timestamp_millis)) <= MAX_CLOCK_SKEW
}
