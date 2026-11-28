//! Inner packets that the VPN server writes itself, in answer to a client.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{ip_packet::checksum, ipv4_header_checksum};

pub(crate) const PROTOCOL_ICMP: u8 = 1;
pub(crate) const PROTOCOL_TCP: u8 = 6;
pub(crate) const PROTOCOL_UDP: u8 = 17;
const PROTOCOL_ICMPV6: u8 = 58;

pub(crate) const TCP_FIN: u8 = 0x01;
pub(crate) const TCP_SYN: u8 = 0x02;
pub(crate) const TCP_RST: u8 = 0x04;
pub(crate) const TCP_PSH: u8 = 0x08;
pub(crate) const TCP_ACK: u8 = 0x10;

pub(crate) const ICMP_PORT_UNREACHABLE: u8 = 3;
pub(crate) const ICMP_PROHIBITED: u8 = 13;
const ICMP_ECHO_REQUEST: u8 = 8;
/// The largest `ICMPv6` error that every IPv6 link must carry.
const IPV6_MINIMUM_MTU: usize = 1_280;

/// One end of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Peer {
    pub address: Ipv4Addr,
    pub port: u16,
}

/// The parts of a received TCP segment that an answer depends on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Segment<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Option<Self> {
        let header = data.first_chunk::<20>()?;
        let offset = usize::from(header[12] >> 4) * 4;
        if offset < 20 {
            return None;
        }
        Some(Self {
            source_port: u16::from_be_bytes([header[0], header[1]]),
            destination_port: u16::from_be_bytes([header[2], header[3]]),
            sequence: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            acknowledgment: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
            flags: header[13],
            payload: data.get(offset..)?,
        })
    }

    pub(crate) const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// The sequence number that follows this segment.
    pub(crate) fn end(&self) -> u32 {
        let payload = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        self.sequence
            .wrapping_add(payload)
            .wrapping_add(u32::from(self.has(TCP_SYN)))
            .wrapping_add(u32::from(self.has(TCP_FIN)))
    }
}

pub(crate) struct TcpReply<'a> {
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u8,
    /// Announced only on a `SYN`.
    pub maximum_segment_size: Option<u16>,
    pub payload: &'a [u8],
}

pub(crate) fn tcp(source: Peer, destination: Peer, reply: &TcpReply<'_>) -> Vec<u8> {
    let options: Vec<u8> = reply.maximum_segment_size.map_or_else(Vec::new, |size| {
        let [high, low] = size.to_be_bytes();
        vec![2, 4, high, low]
    });
    let header_length = 20 + options.len();
    let mut segment = Vec::with_capacity(header_length + reply.payload.len());
    segment.extend_from_slice(&source.port.to_be_bytes());
    segment.extend_from_slice(&destination.port.to_be_bytes());
    segment.extend_from_slice(&reply.sequence.to_be_bytes());
    segment.extend_from_slice(&reply.acknowledgment.to_be_bytes());
    segment.push(u8::try_from(header_length / 4).unwrap_or(5) << 4);
    segment.push(reply.flags);
    segment.extend_from_slice(&u16::MAX.to_be_bytes()); // window
    segment.extend_from_slice(&[0; 4]); // checksum, urgent pointer
    segment.extend(options);
    segment.extend_from_slice(reply.payload);
    let sum = transport_checksum(source.address, destination.address, PROTOCOL_TCP, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4(source.address, destination.address, PROTOCOL_TCP, &segment)
}

pub(crate) fn udp(source: Peer, destination: Peer, payload: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::with_capacity(8 + payload.len());
    datagram.extend_from_slice(&source.port.to_be_bytes());
    datagram.extend_from_slice(&destination.port.to_be_bytes());
    let length = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    datagram.extend_from_slice(&length.to_be_bytes());
    datagram.extend_from_slice(&[0; 2]);
    datagram.extend_from_slice(payload);
    let sum = transport_checksum(source.address, destination.address, PROTOCOL_UDP, &datagram);
    // Zero means "no checksum" in UDP.
    let sum = if sum == 0 { u16::MAX } else { sum };
    datagram[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv4(source.address, destination.address, PROTOCOL_UDP, &datagram)
}

/// An `ICMP` destination-unreachable answer to a valid IPv4 packet. Errors are
/// never answered with errors.
pub(crate) fn icmp_unreachable(original: &[u8], header_length: usize, code: u8) -> Option<Vec<u8>> {
    let header = original.first_chunk::<20>()?;
    let source = Ipv4Addr::new(header[12], header[13], header[14], header[15]);
    let destination = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
    if destination.is_multicast() || destination.is_broadcast() {
        return None;
    }
    if header[9] == PROTOCOL_ICMP && original.get(header_length) != Some(&ICMP_ECHO_REQUEST) {
        return None;
    }
    let mut message = vec![3, code, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(&original[..original.len().min(header_length + 8)]);
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    Some(ipv4(destination, source, PROTOCOL_ICMP, &message))
}

/// Refuses a valid IPv6 packet so that the sender falls back to IPv4 at once:
/// a reset for TCP, and an `ICMPv6` unreachable error for anything else.
pub(crate) fn refuse_ipv6(original: &[u8]) -> Option<Vec<u8>> {
    let header = original.first_chunk::<40>()?;
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&header[24..40]).ok()?);
    if destination.is_multicast() {
        return None;
    }
    let body = &original[40..];
    match header[6] {
        PROTOCOL_TCP => {
            let segment = Segment::parse(body)?;
            if segment.has(TCP_RST) {
                return None;
            }
            let (sequence, acknowledgment, flags) = if segment.has(TCP_ACK) {
                (segment.acknowledgment, 0, TCP_RST)
            } else {
                (0, segment.end(), TCP_RST | TCP_ACK)
            };
            let mut reset = Vec::with_capacity(20);
            reset.extend_from_slice(&segment.destination_port.to_be_bytes());
            reset.extend_from_slice(&segment.source_port.to_be_bytes());
            reset.extend_from_slice(&sequence.to_be_bytes());
            reset.extend_from_slice(&acknowledgment.to_be_bytes());
            reset.extend_from_slice(&[0x50, flags, 0, 0, 0, 0, 0, 0]);
            let sum = ipv6_checksum(destination, source, PROTOCOL_TCP, &reset);
            reset[16..18].copy_from_slice(&sum.to_be_bytes());
            Some(ipv6(destination, source, PROTOCOL_TCP, &reset))
        }
        // `ICMPv6` types below 128 are errors.
        PROTOCOL_ICMPV6 if body.first().is_none_or(|kind| *kind < 128) => None,
        _ => {
            let mut message = vec![1, 0, 0, 0, 0, 0, 0, 0]; // no route
            let room = IPV6_MINIMUM_MTU - 40 - message.len();
            message.extend_from_slice(&original[..original.len().min(room)]);
            let sum = ipv6_checksum(destination, source, PROTOCOL_ICMPV6, &message);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
            Some(ipv6(destination, source, PROTOCOL_ICMPV6, &message))
        }
    }
}

fn ipv4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
    let mut packet = Vec::with_capacity(usize::from(total));
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]); // do not fragment
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    let sum = ipv4_header_checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn ipv6(source: Ipv6Addr, destination: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut packet = Vec::with_capacity(40 + payload.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[next_header, 64]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(payload);
    packet
}

pub(crate) fn transport_checksum(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    segment: &[u8],
) -> u16 {
    let length = u16::try_from(segment.len()).unwrap_or(u16::MAX);
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&[0, protocol]);
    pseudo.extend_from_slice(&length.to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

pub(crate) fn ipv6_checksum(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut pseudo = Vec::with_capacity(40 + payload.len());
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&length.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_header]);
    pseudo.extend_from_slice(payload);
    checksum(&pseudo)
}
