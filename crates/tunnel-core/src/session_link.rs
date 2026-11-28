//! One direction-aware encrypted link shared by the client and server engines.

use crate::{
    CryptoError, KeyGeneration, PROTOCOL_VERSION, PacketType, SequenceNumber, SessionCiphers,
    SessionId, TunnelHeader, TunnelPacket,
};

/// Established session keys plus the sender's sequence counter.
///
/// The counter is owned here so that a nonce can never be used twice with the
/// same key.
pub(crate) struct SessionLink {
    ciphers: SessionCiphers,
    next_sequence: u64,
}

impl SessionLink {
    pub(crate) const fn new(ciphers: SessionCiphers) -> Self {
        Self {
            ciphers,
            next_sequence: 0,
        }
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.ciphers.session_id
    }

    /// Encrypts one datagram. `None` means the counter is exhausted or the
    /// payload does not fit, and nothing may be sent.
    pub(crate) fn seal(&mut self, packet_type: PacketType, payload: &[u8]) -> Option<Vec<u8>> {
        let following = self.next_sequence.checked_add(1)?;
        let header = TunnelHeader {
            version: PROTOCOL_VERSION,
            packet_type,
            flags: 0,
            session_id: self.ciphers.session_id,
            sequence_number: SequenceNumber(self.next_sequence),
            key_generation: KeyGeneration(0),
        };
        let datagram = self
            .ciphers
            .send
            .seal(header, payload)
            .ok()?
            .encode()
            .ok()?;
        self.next_sequence = following;
        Some(datagram)
    }

    pub(crate) fn open(&mut self, packet: &TunnelPacket) -> Result<Vec<u8>, CryptoError> {
        self.ciphers.receive.open(packet)
    }
}
