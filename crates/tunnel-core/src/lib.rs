//! Foundational types and codecs for the GSM Tunnel data plane.

mod address_pool;
mod block_list;
mod client_engine;
mod client_network;
mod codec;
mod crypto;
mod device;
mod dns;
mod encrypted_engine;
mod engine;
mod flow_filter;
mod handshake;
mod inner_reply;
mod protocol;
mod rate_limit;
mod server_engine;
mod server_runtime;
mod session;
mod session_endpoint;
mod session_link;
mod session_table;
mod sniff;
mod throughput;
mod transport;

#[cfg(target_os = "linux")]
mod linux_device;

#[cfg(target_os = "windows")]
mod wintun_device;

mod identity;
mod ip_packet;
mod key_rotation;
mod management;
#[cfg(unix)]
mod management_server;
mod metrics;
mod network;
mod noise;
mod peer;
#[cfg(target_os = "windows")]
mod windows_management_server;

pub use address_pool::{AddressPoolError, ClientAddressPool, ClientAddresses};
pub use block_list::BlockList;
pub use client_engine::{
    ClientEngine, ClientEngineConfig, ClientOutput, HANDSHAKE_RETRY, KEEPALIVE_INTERVAL,
    PEER_TIMEOUT, REKEY_AFTER,
};
pub use client_network::{
    ClientNetworkSettings, ExceptionRoute, Ipv4Route, PhysicalRoute, parse_linux_route,
    parse_windows_route,
};
pub use codec::{TunnelHeader, TunnelPacket};
pub use crypto::{ConcurrentReplayWindow, CryptoError, ReplayWindow, SessionCipher};
pub use device::{DeviceError, MemoryDevice, TunnelDevice};
pub use dns::{
    DnsCache, DnsCommand, DnsConfigError, DnsPolicy, DnsResolutionError, DnsResolverPolicy,
    DnsSecureUpstream, DnsSnapshot, DnsTransport, DnsUpstream, DnsUpstreamMetrics,
    DnsUpstreamSelector, LinuxDnsPlan,
};
pub use encrypted_engine::{EncryptedTunnel, EncryptedTunnelError};
pub use engine::{PlainTunnel, TunnelError};
pub use handshake::{
    ClientHandshake, DIRECTION_CLIENT_TO_SERVER, DIRECTION_SERVER_TO_CLIENT, HandshakeError,
    ReceivedInitiation, SessionCiphers,
};
pub use identity::{IdentityConfigError, ServerIdentity, decode_key};
pub use ip_packet::{
    InnerIpPacketError, InnerIpPacketInfo, InnerIpVersion, PeerSourcePolicy, ipv4_header_checksum,
    is_tunnel_ipv4_address, tunnel_ipv6, validate_inner_ip_packet,
    validate_inner_ip_packet_from_peer, validate_inner_ip_packet_from_tunnel,
};
pub use key_rotation::{KeyRotationPolicy, RotationReason};
#[cfg(target_os = "linux")]
pub use linux_device::LinuxTunDevice;
pub use management::{DataPlaneStarter, EngineState, ManagedSession};
pub use management::{
    MAX_MANAGEMENT_FRAME_SIZE, ManagementError, ManagementRequest, ManagementResponse,
    ManagementService, OPERATION_CREATE_SESSION, OPERATION_GET_HEALTH, OPERATION_GET_SESSION,
    OPERATION_GET_STATISTICS, OPERATION_INITIALIZE, OPERATION_LIST_SESSIONS,
    OPERATION_REGISTER_PEER, OPERATION_REMOVE_PEER, OPERATION_SET_BLOCK_LIST, OPERATION_START,
    OPERATION_STOP, OPERATION_TERMINATE_SESSION, OPERATION_UPDATE_CONFIGURATION,
    PeerRegistrationPayload, STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_FORBIDDEN,
    STATUS_NOT_FOUND, STATUS_NOT_IMPLEMENTED, STATUS_OK, STATUS_UNAVAILABLE,
    decode_peer_registration, decode_peer_removal, encode_peer_registration, encode_peer_removal,
};
#[cfg(unix)]
pub use management_server::UnixManagementServer;
pub use metrics::{Metrics, MetricsSnapshot, RecoveryMetricsSnapshot, SessionMetricsSnapshot};
pub use network::{
    LinuxClientNetworkPlan, LinuxClientRoutePlan, LinuxExternalRouteProbe, LinuxKillSwitchPlan,
    LinuxNetworkPlan, LinuxRouteSnapshot, LinuxRouteState, MtuBudget, NetworkCommand,
    NetworkConfigError, PathMtuObservation, TunnelNetworkConfig, WindowsClientNetworkPlan,
    WindowsKillSwitchPlan,
};
pub use noise::{
    NOISE_IK_PARAMS, NoiseHandshake, NoiseHandshakeError, NoiseTransport, SessionKeys,
};
pub use peer::{PeerAuthorization, PeerRegistry, PeerRegistryError, PeerSummary};
pub use protocol::{
    AEAD_TAG_SIZE, KeyGeneration, MAX_ENCRYPTED_PAYLOAD_SIZE, MAX_PACKET_SIZE, MAX_PAYLOAD_SIZE,
    PROTOCOL_NAME, PROTOCOL_VERSION, PacketType, ProtocolError, ProtocolVersion, SequenceNumber,
    SessionId, SessionState,
};
pub use rate_limit::{PeerRateLimiter, RateLimitKind, RateLimitPolicy};
pub use server_engine::{
    ApprovedPeer, PeerDirectory, SESSION_IDLE_TIMEOUT, SESSION_MAX_AGE, ServerEngine,
    ServerEngineConfig, ServerOutput,
};
pub use server_runtime::{
    DeviceFactory, DevicePair, DiscardDevice, inner_mtu, install_server_data_plane,
};
pub use session::{
    IdleAction, LifecycleState, ReconnectDataPolicy, ReconnectMeasurement, SessionError,
    SessionEvent, SessionMachine, SessionPolicy, SessionTransitionLog, Transition,
};
pub use session_endpoint::{SessionEndpointError, SessionEndpointTable};
pub use session_table::{SessionTable, SessionTableError};
pub use throughput::{FairByteRateLimiter, ThroughputMeter, ThroughputPolicy, ThroughputSample};
pub use transport::{DatagramQueue, DatagramQueueError, TransportError, UdpTransport};
#[cfg(target_os = "windows")]
pub use windows_management_server::WindowsManagementServer;
#[cfg(target_os = "windows")]
pub use wintun_device::{WintunDevice, WintunReader};
