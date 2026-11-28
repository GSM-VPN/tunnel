//! Single-server client data path. Like the server engine it owns no I/O or
//! clock.

use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use crate::{
    ClientHandshake, PacketType, SessionId, TunnelPacket, session_link::SessionLink, tunnel_ipv6,
    validate_inner_ip_packet,
};

/// Delay before an unanswered initiation is sent again.
pub const HANDSHAKE_RETRY: Duration = Duration::from_secs(2);
/// Interval between keepalives, which also confirm that the server is alive.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// A session with no authenticated datagram for this long is replaced.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(35);
/// Age at which a fresh handshake replaces the session keys.
pub const REKEY_AFTER: Duration = Duration::from_hours(1);

/// Keys and addresses for one connection.
pub struct ClientEngineConfig {
    pub private_key: Zeroizing<[u8; 32]>,
    pub server_public_key: [u8; 32],
    /// Address assigned to this client inside the tunnel.
    pub address: Ipv4Addr,
    pub inner_mtu: usize,
}

/// What the runtime must do with the result of one datagram.
#[derive(Debug, Eq, PartialEq)]
pub enum ClientOutput {
    Nothing,
    /// Send this datagram to the server.
    Send(Vec<u8>),
    /// Write this inner packet to the tunnel device.
    Deliver(Vec<u8>),
}

struct Established {
    link: SessionLink,
    created: Instant,
    last_received: Instant,
    last_keepalive: Instant,
}

struct Attempt {
    handshake: ClientHandshake,
    datagram_sent: Instant,
}

/// Client-side protocol state.
pub struct ClientEngine {
    config: ClientEngineConfig,
    session: Option<Established>,
    attempt: Option<Attempt>,
    last_timestamp: u64,
    lost_sessions: u64,
}

impl ClientEngine {
    #[must_use]
    pub const fn new(config: ClientEngineConfig) -> Self {
        Self {
            config,
            session: None,
            attempt: None,
            last_timestamp: 0,
            lost_sessions: 0,
        }
    }

    /// Whether data can currently be exchanged.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    /// How many established sessions timed out or were ended by the server. A
    /// change shows an interruption even if a new session already replaced it.
    #[must_use]
    pub const fn lost_sessions(&self) -> u64 {
        self.lost_sessions
    }

    /// Returns the datagrams that are due: handshakes and keepalives.
    pub fn poll(&mut self, now: Instant, wall_millis: u64) -> Vec<Vec<u8>> {
        let mut outgoing = Vec::new();
        if self.session.as_ref().is_some_and(|session| {
            now.saturating_duration_since(session.last_received) >= PEER_TIMEOUT
        }) {
            self.session = None;
            self.lost_sessions += 1;
        }

        if let Some(session) = self.session.as_mut()
            && now.saturating_duration_since(session.last_keepalive) >= KEEPALIVE_INTERVAL
            && let Some(datagram) = session.link.seal(PacketType::Keepalive, &[])
        {
            session.last_keepalive = now;
            outgoing.push(datagram);
        }

        let needs_handshake = self
            .session
            .as_ref()
            .is_none_or(|session| now.saturating_duration_since(session.created) >= REKEY_AFTER);
        let due = self.attempt.as_ref().is_none_or(|attempt| {
            now.saturating_duration_since(attempt.datagram_sent) >= HANDSHAKE_RETRY
        });
        if needs_handshake
            && due
            && let Some(datagram) = self.begin_handshake(now, wall_millis)
        {
            outgoing.push(datagram);
        }
        outgoing
    }

    /// Processes one datagram received from the server.
    pub fn handle_datagram(&mut self, datagram: &[u8], now: Instant) -> ClientOutput {
        let Ok(packet) = TunnelPacket::decode(datagram) else {
            return ClientOutput::Nothing;
        };
        if packet.header.packet_type == PacketType::HandshakeResponse {
            return self.finish_handshake(&packet, now);
        }
        let Some(session) = self.session.as_mut() else {
            return ClientOutput::Nothing;
        };
        if packet.header.session_id != session.link.session_id() {
            return ClientOutput::Nothing;
        }
        let Ok(plaintext) = session.link.open(&packet) else {
            return ClientOutput::Nothing;
        };
        session.last_received = now;
        match packet.header.packet_type {
            PacketType::TransportData
                if validate_inner_ip_packet(&plaintext, self.config.inner_mtu, true)
                    .is_ok_and(|info| is_own_address(self.config.address, info.destination)) =>
            {
                ClientOutput::Deliver(plaintext)
            }
            PacketType::SessionTermination => {
                self.session = None;
                self.lost_sessions += 1;
                ClientOutput::Nothing
            }
            _ => ClientOutput::Nothing,
        }
    }

    /// Encrypts a packet read from the tunnel device.
    pub fn handle_tunnel_packet(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let info = validate_inner_ip_packet(packet, self.config.inner_mtu, true).ok()?;
        if !is_own_address(self.config.address, info.source) {
            return None;
        }
        self.session
            .as_mut()?
            .link
            .seal(PacketType::TransportData, packet)
    }

    /// Ends the session, returning the notice to send to the server.
    pub fn close(&mut self) -> Option<Vec<u8>> {
        self.attempt = None;
        self.session
            .take()?
            .link
            .seal(PacketType::SessionTermination, &[])
    }

    fn begin_handshake(&mut self, now: Instant, wall_millis: u64) -> Option<Vec<u8>> {
        // The server requires strictly increasing timestamps, even if the
        // system clock steps backwards.
        let timestamp = wall_millis.max(self.last_timestamp.saturating_add(1));
        let (handshake, datagram) = ClientHandshake::start(
            &self.config.private_key,
            &self.config.server_public_key,
            SessionId::random()?,
            timestamp,
        )
        .ok()?;
        self.last_timestamp = timestamp;
        self.attempt = Some(Attempt {
            handshake,
            datagram_sent: now,
        });
        Some(datagram)
    }

    fn finish_handshake(&mut self, packet: &TunnelPacket, now: Instant) -> ClientOutput {
        // A stray or forged response must not discard the attempt in flight.
        if self
            .attempt
            .as_ref()
            .is_none_or(|attempt| attempt.handshake.local_id() != packet.header.session_id)
        {
            return ClientOutput::Nothing;
        }
        let Some(attempt) = self.attempt.take() else {
            return ClientOutput::Nothing;
        };
        let Ok(ciphers) = attempt.handshake.finish(packet) else {
            return ClientOutput::Nothing;
        };
        let mut link = SessionLink::new(ciphers);
        // The server switches to the new session when it sees this datagram.
        let Some(confirmation) = link.seal(PacketType::Keepalive, &[]) else {
            return ClientOutput::Nothing;
        };
        self.session = Some(Established {
            link,
            created: now,
            last_received: now,
            last_keepalive: now,
        });
        ClientOutput::Send(confirmation)
    }
}

/// The client owns its IPv4 address and the IPv6 address derived from it.
fn is_own_address(address: Ipv4Addr, candidate: IpAddr) -> bool {
    candidate == IpAddr::V4(address) || candidate == IpAddr::V6(tunnel_ipv6(address))
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    use zeroize::Zeroizing;

    use super::{
        ClientEngine, ClientEngineConfig, ClientOutput, KEEPALIVE_INTERVAL, PEER_TIMEOUT,
        REKEY_AFTER,
    };
    use crate::{
        ManagementRequest, ManagementService, Metrics, OPERATION_INITIALIZE, OPERATION_REMOVE_PEER,
        OPERATION_START, OPERATION_TERMINATE_SESSION, PeerRegistrationPayload,
        SESSION_IDLE_TIMEOUT, ServerEngine, ServerEngineConfig, ServerIdentity, ServerOutput,
        encode_peer_registration, encode_peer_removal, ipv4_header_checksum,
    };

    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 80, 0, 1);

    struct Peer {
        engine: ClientEngine,
        address: Ipv4Addr,
        endpoint: SocketAddr,
    }

    struct Network {
        server: ServerEngine,
        service: ManagementService,
        server_public_key: [u8; 32],
        now: Instant,
        wall: SystemTime,
        request_id: u64,
    }

    impl Network {
        fn new() -> Self {
            let identity = ServerIdentity::generate().unwrap();
            let server_public_key = identity.public_key();
            let mut network = Self {
                server: ServerEngine::new(
                    identity,
                    ServerEngineConfig {
                        network: Ipv4Addr::new(10, 80, 0, 0),
                        prefix: 16,
                        server_address: SERVER,
                        inner_mtu: 1_360,
                    },
                    Metrics::default(),
                ),
                service: ManagementService::new(8, Metrics::default()),
                server_public_key,
                now: Instant::now(),
                wall: UNIX_EPOCH + Duration::from_hours(500_000),
                request_id: 0,
            };
            network.manage(OPERATION_INITIALIZE, Vec::new());
            network.manage(OPERATION_START, Vec::new());
            network
        }

        fn manage(&mut self, operation: u16, payload: Vec<u8>) {
            self.request_id += 1;
            let response = self.service.handle(
                &ManagementRequest {
                    version: 1,
                    request_id: self.request_id,
                    operation,
                    payload,
                },
                self.wall,
            );
            assert_eq!(response.status, 200, "operation {operation}");
        }

        fn peer(&mut self, id: u8) -> Peer {
            let key = ServerIdentity::generate().unwrap();
            let address = Ipv4Addr::new(10, 80, 0, id + 1);
            let expires_at_unix = self.wall.duration_since(UNIX_EPOCH).unwrap().as_secs() + 7_200;
            let registration = encode_peer_registration(&PeerRegistrationPayload {
                peer_id: u64::from(id),
                user_id: format!("user-{id}"),
                public_key: key.public_key(),
                ipv4: Some(address.octets()),
                ipv6: None,
                expires_at_unix,
            })
            .unwrap();
            self.manage(crate::OPERATION_REGISTER_PEER, registration);
            Peer {
                engine: ClientEngine::new(ClientEngineConfig {
                    private_key: Zeroizing::new(*key.private_key()),
                    server_public_key: self.server_public_key,
                    address,
                    inner_mtu: 1_360,
                }),
                address,
                endpoint: SocketAddr::from(([192, 0, 2, id], 40_000)),
            }
        }

        fn wall_millis(&self) -> u64 {
            u64::try_from(self.wall.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
        }

        fn advance(&mut self, duration: Duration) {
            self.now += duration;
            self.wall += duration;
        }

        fn send_to_server(&mut self, peer: &Peer, datagram: &[u8]) -> ServerOutput {
            self.server.handle_datagram(
                &mut self.service,
                peer.endpoint,
                datagram,
                self.now,
                self.wall,
            )
        }

        /// Runs the due client datagrams and every reply until both are quiet.
        fn exchange(&mut self, peer: &mut Peer) {
            let mut queue = peer.engine.poll(self.now, self.wall_millis());
            while let Some(datagram) = queue.pop() {
                if let ServerOutput::Reply(reply, _) = self.send_to_server(peer, &datagram)
                    && let ClientOutput::Send(next) = peer.engine.handle_datagram(&reply, self.now)
                {
                    queue.push(next);
                }
            }
        }

        fn forward_to_peer(&mut self, packet: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
            self.server
                .handle_tunnel_packet(&mut self.service, packet, self.wall)
        }
    }

    fn ipv4(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        let checksum = ipv4_header_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    const INTERNET: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    #[test]
    fn two_peers_exchange_packets_without_crossing() {
        let mut network = Network::new();
        let mut first = network.peer(1);
        let mut second = network.peer(2);
        network.exchange(&mut first);
        network.exchange(&mut second);
        assert_eq!(network.server.session_count(), 2);

        for peer in [&mut first, &mut second] {
            let outbound = ipv4(peer.address, INTERNET);
            let datagram = peer.engine.handle_tunnel_packet(&outbound).unwrap();
            assert_eq!(
                network.send_to_server(peer, &datagram),
                ServerOutput::Deliver(outbound)
            );

            let inbound = ipv4(INTERNET, peer.address);
            let (datagram, endpoint) = network.forward_to_peer(&inbound).unwrap();
            assert_eq!(endpoint, peer.endpoint);
            assert_eq!(
                peer.engine.handle_datagram(&datagram, network.now),
                ClientOutput::Deliver(inbound)
            );
        }
    }

    #[test]
    fn ipv6_is_refused_inside_the_tunnel() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        // A UDP datagram toward an internet address.
        let source = crate::tunnel_ipv6(peer.address);
        let mut packet = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&[0xc3, 0x50, 0, 53, 0, 8, 0, 0]);

        let datagram = peer.engine.handle_tunnel_packet(&packet).unwrap();
        let ServerOutput::Answer {
            reply: Some((reply, endpoint)),
            deliver: None,
        } = network.send_to_server(&peer, &datagram)
        else {
            panic!("IPv6 was not refused");
        };
        assert_eq!(endpoint, peer.endpoint);
        let ClientOutput::Deliver(error) = peer.engine.handle_datagram(&reply, network.now) else {
            panic!("the refusal did not reach the client");
        };
        assert_eq!(error[6], 58, "ICMPv6");
        assert_eq!(&error[24..40], &source.octets());
        assert_eq!((error[40], error[41]), (1, 0), "no route");

        // Another source address is dropped.
        packet[23] ^= 1;
        assert!(peer.engine.handle_tunnel_packet(&packet).is_none());
    }

    #[test]
    fn the_block_list_from_the_control_plane_is_enforced() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        let mut payload = 0_u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&1_u32.to_be_bytes());
        payload.extend_from_slice(&INTERNET.octets());
        payload.push(32);
        network.manage(crate::OPERATION_SET_BLOCK_LIST, payload);

        let outbound = ipv4(peer.address, INTERNET);
        let datagram = peer.engine.handle_tunnel_packet(&outbound).unwrap();
        assert!(matches!(
            network.send_to_server(&peer, &datagram),
            ServerOutput::Answer { deliver: None, .. }
        ));
        assert!(
            network
                .forward_to_peer(&ipv4(INTERNET, peer.address))
                .is_none()
        );

        network.manage(crate::OPERATION_SET_BLOCK_LIST, vec![0; 8]);
        let datagram = peer.engine.handle_tunnel_packet(&outbound).unwrap();
        assert_eq!(
            network.send_to_server(&peer, &datagram),
            ServerOutput::Deliver(outbound)
        );
    }

    #[test]
    fn an_unapproved_key_gets_no_answer() {
        let mut network = Network::new();
        let stranger_key = ServerIdentity::generate().unwrap();
        let mut stranger = ClientEngine::new(ClientEngineConfig {
            private_key: Zeroizing::new(*stranger_key.private_key()),
            server_public_key: network.server_public_key,
            address: Ipv4Addr::new(10, 80, 0, 9),
            inner_mtu: 1_360,
        });
        let initiation = stranger.poll(network.now, network.wall_millis()).remove(0);
        let output = network.server.handle_datagram(
            &mut network.service,
            SocketAddr::from(([192, 0, 2, 9], 1)),
            &initiation,
            network.now,
            network.wall,
        );
        assert_eq!(output, ServerOutput::Nothing);
    }

    #[test]
    fn replayed_datagrams_are_ignored_and_cannot_move_the_endpoint() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        let initiation = peer
            .engine
            .poll(network.now, network.wall_millis())
            .remove(0);
        let ServerOutput::Reply(reply, _) = network.send_to_server(&peer, &initiation) else {
            panic!("initiation was not answered");
        };
        assert_eq!(
            network.send_to_server(&peer, &initiation),
            ServerOutput::Nothing
        );
        let ClientOutput::Send(confirmation) = peer.engine.handle_datagram(&reply, network.now)
        else {
            panic!("response was not accepted");
        };
        network.send_to_server(&peer, &confirmation);

        let data = peer
            .engine
            .handle_tunnel_packet(&ipv4(peer.address, INTERNET))
            .unwrap();
        network.send_to_server(&peer, &data);
        let genuine = peer.endpoint;
        peer.endpoint = SocketAddr::from(([203, 0, 113, 5], 5));
        assert_eq!(network.send_to_server(&peer, &data), ServerOutput::Nothing);
        let (_, endpoint) = network
            .forward_to_peer(&ipv4(INTERNET, peer.address))
            .unwrap();
        assert_eq!(endpoint, genuine);
    }

    #[test]
    fn a_peer_cannot_spoof_or_reach_another_peer() {
        let mut network = Network::new();
        let mut first = network.peer(1);
        let second = network.peer(2);
        network.exchange(&mut first);

        // The client engine refuses a foreign source, so bypass it by building
        // the packet toward another peer instead.
        assert!(
            first
                .engine
                .handle_tunnel_packet(&ipv4(second.address, INTERNET))
                .is_none()
        );
        let sideways = first
            .engine
            .handle_tunnel_packet(&ipv4(first.address, second.address))
            .unwrap();
        assert_eq!(
            network.send_to_server(&first, &sideways),
            ServerOutput::Nothing
        );

        let to_server = ipv4(first.address, SERVER);
        let datagram = first.engine.handle_tunnel_packet(&to_server).unwrap();
        assert_eq!(
            network.send_to_server(&first, &datagram),
            ServerOutput::Deliver(to_server)
        );
    }

    #[test]
    fn revoking_a_peer_stops_traffic_and_notifies_the_client() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        let data = peer
            .engine
            .handle_tunnel_packet(&ipv4(peer.address, INTERNET))
            .unwrap();

        network.manage(OPERATION_REMOVE_PEER, encode_peer_removal(1));

        assert_eq!(network.send_to_server(&peer, &data), ServerOutput::Nothing);
        assert!(
            network
                .forward_to_peer(&ipv4(INTERNET, peer.address))
                .is_none()
        );
        let notices = network
            .server
            .tick(&mut network.service, network.now, network.wall);
        assert_eq!(notices.len(), 1);
        peer.engine.handle_datagram(&notices[0].0, network.now);
        assert!(!peer.engine.is_connected());
        assert_eq!(network.server.session_count(), 0);
    }

    #[test]
    fn the_control_plane_can_terminate_one_session() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        let session_id = *network.service.session_ids().first().unwrap();
        let mut payload = session_id.to_be_bytes().to_vec();
        payload.extend_from_slice(&1_u64.to_be_bytes());
        network.manage(OPERATION_TERMINATE_SESSION, payload);
        assert!(
            network
                .forward_to_peer(&ipv4(INTERNET, peer.address))
                .is_none()
        );
    }

    #[test]
    fn client_disconnect_removes_the_server_session() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        let notice = peer.engine.close().unwrap();
        network.send_to_server(&peer, &notice);
        assert_eq!(network.server.session_count(), 0);
    }

    #[test]
    fn a_silent_session_expires_on_both_sides() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);

        network.advance(PEER_TIMEOUT);
        let outgoing = peer.engine.poll(network.now, network.wall_millis());
        assert!(!peer.engine.is_connected());
        assert_eq!(peer.engine.lost_sessions(), 1);
        assert_eq!(outgoing.len(), 1, "a new handshake starts");

        network.advance(SESSION_IDLE_TIMEOUT);
        network
            .server
            .tick(&mut network.service, network.now, network.wall);
        assert_eq!(network.server.session_count(), 0);
    }

    #[test]
    fn keys_are_replaced_without_dropping_the_connection() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        let first_session = *network.service.session_ids().first().unwrap();

        let steps = REKEY_AFTER.as_secs() / KEEPALIVE_INTERVAL.as_secs() + 1;
        for _ in 0..steps {
            network.advance(KEEPALIVE_INTERVAL);
            network.exchange(&mut peer);
            network
                .server
                .tick(&mut network.service, network.now, network.wall);
            assert!(peer.engine.is_connected());
        }

        assert_eq!(peer.engine.lost_sessions(), 0, "a rekey is not a loss");
        assert_eq!(network.server.session_count(), 1);
        assert_ne!(
            *network.service.session_ids().first().unwrap(),
            first_session
        );
        let data = ipv4(peer.address, INTERNET);
        let datagram = peer.engine.handle_tunnel_packet(&data).unwrap();
        assert_eq!(
            network.send_to_server(&peer, &datagram),
            ServerOutput::Deliver(data)
        );
    }

    #[test]
    fn an_endpoint_change_is_followed_after_authentication() {
        let mut network = Network::new();
        let mut peer = network.peer(1);
        network.exchange(&mut peer);
        peer.endpoint = SocketAddr::from(([203, 0, 113, 8], 8));
        network.advance(KEEPALIVE_INTERVAL);
        network.exchange(&mut peer);
        let (_, endpoint) = network
            .forward_to_peer(&ipv4(INTERNET, peer.address))
            .unwrap();
        assert_eq!(endpoint.ip(), IpAddr::from([203, 0, 113, 8]));
    }
}
