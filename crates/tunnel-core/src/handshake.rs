//! Handshake datagrams that turn a Noise IK exchange into a data session.
//!
//! 1. Initiation: the header carries a client-chosen session ID. The Noise
//!    payload carries a millisecond timestamp so that a server can reject
//!    replayed initiations.
//! 2. Response: the header echoes the client's ID. The encrypted Noise payload
//!    carries the session ID that the server assigned to the data session.

use zeroize::Zeroizing;

use crate::{
    KeyGeneration, NoiseHandshake, NoiseHandshakeError, PROTOCOL_VERSION, PacketType,
    ProtocolError, SequenceNumber, ServerIdentity, SessionCipher, SessionId, SessionKeys,
    TunnelHeader, TunnelPacket,
};

/// Nonce direction of datagrams sent by the client.
pub const DIRECTION_CLIENT_TO_SERVER: u8 = 1;
/// Nonce direction of datagrams sent by the server.
pub const DIRECTION_SERVER_TO_CLIENT: u8 = 2;

/// Errors returned while building or reading handshake datagrams.
#[derive(Debug)]
pub enum HandshakeError {
    Noise(NoiseHandshakeError),
    Protocol(ProtocolError),
    UnexpectedPacket,
    InvalidPayload,
}

impl From<NoiseHandshakeError> for HandshakeError {
    fn from(error: NoiseHandshakeError) -> Self {
        Self::Noise(error)
    }
}

impl From<ProtocolError> for HandshakeError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// Ciphers for one established data session.
pub struct SessionCiphers {
    pub session_id: SessionId,
    pub send: SessionCipher,
    pub receive: SessionCipher,
}

impl SessionCiphers {
    fn new(
        session_id: SessionId,
        send_key: &Zeroizing<[u8; 32]>,
        send_direction: u8,
        receive_key: &Zeroizing<[u8; 32]>,
        receive_direction: u8,
    ) -> Self {
        let generation = KeyGeneration(0);
        Self {
            session_id,
            send: SessionCipher::new(**send_key, session_id, generation, send_direction),
            receive: SessionCipher::new(**receive_key, session_id, generation, receive_direction),
        }
    }
}

/// A client handshake waiting for the server's response.
pub struct ClientHandshake {
    noise: NoiseHandshake,
    local_id: SessionId,
}

impl ClientHandshake {
    /// Builds the initiation datagram.
    ///
    /// # Errors
    ///
    /// Returns an error when a key is unusable or the datagram cannot be
    /// encoded.
    pub fn start(
        client_private_key: &[u8; 32],
        server_public_key: &[u8; 32],
        local_id: SessionId,
        timestamp_millis: u64,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let mut noise = NoiseHandshake::initiator(client_private_key, server_public_key)?;
        let message = noise.write_message(&timestamp_millis.to_be_bytes())?;
        let datagram = encode(PacketType::HandshakeInitiation, local_id, message)?;
        Ok((Self { noise, local_id }, datagram))
    }

    #[must_use]
    pub const fn local_id(&self) -> SessionId {
        self.local_id
    }

    /// Reads the server's response and derives the session ciphers.
    ///
    /// # Errors
    ///
    /// Returns an error for a datagram that is not the authenticated response
    /// to this handshake. The handshake is consumed in either case.
    pub fn finish(mut self, packet: &TunnelPacket) -> Result<SessionCiphers, HandshakeError> {
        if packet.header.packet_type != PacketType::HandshakeResponse
            || packet.header.session_id != self.local_id
        {
            return Err(HandshakeError::UnexpectedPacket);
        }
        let payload = self.noise.read_message(&packet.payload)?;
        let session_id = SessionId::new(u32::from_be_bytes(
            payload
                .as_slice()
                .try_into()
                .map_err(|_| HandshakeError::InvalidPayload)?,
        ))?;
        let keys = self.noise.into_session_keys()?;
        Ok(SessionCiphers::new(
            session_id,
            &keys.initiator_to_responder,
            DIRECTION_CLIENT_TO_SERVER,
            &keys.responder_to_initiator,
            DIRECTION_SERVER_TO_CLIENT,
        ))
    }
}

/// An authenticated initiation that has not been answered yet.
pub struct ReceivedInitiation {
    noise: NoiseHandshake,
    remote_id: SessionId,
    pub peer_public_key: [u8; 32],
    pub timestamp_millis: u64,
}

impl ReceivedInitiation {
    /// Authenticates an initiation datagram.
    ///
    /// The caller decides whether `peer_public_key` is approved before calling
    /// [`Self::respond`].
    ///
    /// # Errors
    ///
    /// Returns an error when the datagram was not made for this server.
    pub fn read(identity: &ServerIdentity, packet: &TunnelPacket) -> Result<Self, HandshakeError> {
        if packet.header.packet_type != PacketType::HandshakeInitiation {
            return Err(HandshakeError::UnexpectedPacket);
        }
        let mut noise = NoiseHandshake::responder_discovering_peer(identity)?;
        let payload = noise.read_message(&packet.payload)?;
        let timestamp_millis = u64::from_be_bytes(
            payload
                .as_slice()
                .try_into()
                .map_err(|_| HandshakeError::InvalidPayload)?,
        );
        let peer_public_key = noise
            .remote_static()
            .ok_or(HandshakeError::InvalidPayload)?;
        Ok(Self {
            noise,
            remote_id: packet.header.session_id,
            peer_public_key,
            timestamp_millis,
        })
    }

    /// Builds the response datagram and the server side of the session.
    ///
    /// # Errors
    ///
    /// Returns an error when the response cannot be built.
    pub fn respond(
        mut self,
        session_id: SessionId,
    ) -> Result<(SessionCiphers, Vec<u8>), HandshakeError> {
        let message = self.noise.write_message(&session_id.0.to_be_bytes())?;
        let datagram = encode(PacketType::HandshakeResponse, self.remote_id, message)?;
        let keys: SessionKeys = self.noise.into_session_keys()?;
        let ciphers = SessionCiphers::new(
            session_id,
            &keys.responder_to_initiator,
            DIRECTION_SERVER_TO_CLIENT,
            &keys.initiator_to_responder,
            DIRECTION_CLIENT_TO_SERVER,
        );
        Ok((ciphers, datagram))
    }
}

fn encode(
    packet_type: PacketType,
    session_id: SessionId,
    payload: Vec<u8>,
) -> Result<Vec<u8>, HandshakeError> {
    let header = TunnelHeader {
        version: PROTOCOL_VERSION,
        packet_type,
        flags: 0,
        session_id,
        sequence_number: SequenceNumber(0),
        key_generation: KeyGeneration(0),
    };
    Ok(TunnelPacket::new(header, payload)?.encode()?)
}
