//! Applies the block list to one client's IPv4 traffic.
//!
//! A blocked web request is answered by the server: plain HTTP receives
//! `404 Not Found`. Encrypted connections are reset, because a page cannot be
//! returned over TLS without a certificate that the client trusts.
//!
//! Plain DNS lookups of blocked names resolve to the server itself, which
//! covers every protocol. Connections made with an address learned elsewhere
//! are recognised by their HTTP `Host` or TLS server name.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use crate::BlockList;
use crate::inner_reply::{
    ICMP_PORT_UNREACHABLE, ICMP_PROHIBITED, PROTOCOL_TCP, PROTOCOL_UDP, Peer, Segment, TCP_ACK,
    TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpReply, icmp_unreachable, tcp, udp,
};
use crate::sniff::{
    Sniffed, dns_question, http_host, starts_client_hello, starts_http_request, tls_server_name,
};

const HTTP_PORT: u16 = 80;
const ALTERNATIVE_HTTP_PORT: u16 = 8_080;
const HTTPS_PORT: u16 = 443;
const DNS_PORT: u16 = 53;
const DNS_OVER_TLS_PORT: u16 = 853;
const DNS_TYPE_A: u16 = 1;
const DNS_TTL_SECONDS: u32 = 60;
const DNS_NO_SUCH_NAME: u8 = 3;
/// Largest segment that fits the tunnel MTU.
const SEGMENT_SIZE: u16 = 1_320;
const MAX_BLOCKED_FLOWS: usize = 512;
const MAX_PARTIAL_FLOWS: usize = 64;
/// Enough for a request header or a `ClientHello` with large key shares.
const MAX_PARTIAL_BYTES: usize = 16 * 1024;
const FLOW_LIFETIME: Duration = Duration::from_mins(2);

const PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\">\
<title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>";

/// What the server does with one packet from a client.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Verdict {
    /// Pass the packet on.
    Forward(Vec<u8>),
    /// Keep the packet. `reply` goes back to the client; `forward`, if any,
    /// ends the connection to the real destination.
    Answer {
        reply: Option<Vec<u8>>,
        forward: Option<Vec<u8>>,
    },
}

const DROP: Verdict = Verdict::Answer {
    reply: None,
    forward: None,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    client_port: u16,
    server: Ipv4Addr,
    server_port: u16,
}

#[derive(Clone, Copy)]
enum Refusal {
    /// The 404 response starts at this sequence number.
    NotFound {
        sequence: u32,
        head_only: bool,
    },
    Reset,
}

struct Blocked {
    refusal: Refusal,
    since: Instant,
}

/// The beginning of a request that has not named its destination yet.
struct Partial {
    next_sequence: u32,
    data: Vec<u8>,
    since: Instant,
}

/// Connection state of one session.
#[derive(Default)]
pub(crate) struct FlowFilter {
    blocked: HashMap<FlowKey, Blocked>,
    partial: HashMap<FlowKey, Partial>,
}

struct Packet<'a> {
    client: Ipv4Addr,
    destination: Ipv4Addr,
    header_length: usize,
    data: &'a [u8],
}

impl FlowFilter {
    /// Judges a valid IPv4 packet sent by the client. `server` is the VPN
    /// server's tunnel address, which blocked names resolve to.
    pub(crate) fn outbound(
        &mut self,
        list: &BlockList,
        server: Ipv4Addr,
        packet: Vec<u8>,
        now: Instant,
    ) -> Verdict {
        if list.is_empty() && self.blocked.is_empty() {
            return Verdict::Forward(packet);
        }
        let header_length = usize::from(packet[0] & 0x0f) * 4;
        let parsed = Packet {
            client: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            header_length,
            data: &packet,
        };
        let address_blocked =
            parsed.destination != server && list.blocks_address(parsed.destination);
        // More fragments follow, or this is not the first one.
        let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
        let verdict = match packet[9] {
            _ if fragment => address_blocked.then_some(DROP),
            PROTOCOL_TCP => self.tcp(list, server, &parsed, address_blocked, now),
            PROTOCOL_UDP => Self::udp(list, server, &parsed, address_blocked),
            _ => address_blocked.then(|| answer(parsed.unreachable(ICMP_PROHIBITED))),
        };
        verdict.unwrap_or(Verdict::Forward(packet))
    }

    /// Whether a packet arriving for the client must be discarded.
    pub(crate) fn blocks_inbound(&self, list: &BlockList, packet: &[u8]) -> bool {
        if packet.len() < 20 {
            return false;
        }
        let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        if list.blocks_address(source) {
            return true;
        }
        let header_length = usize::from(packet[0] & 0x0f) * 4;
        packet[9] == PROTOCOL_TCP
            && packet
                .get(header_length..header_length + 4)
                .is_some_and(|ports| {
                    self.blocked.contains_key(&FlowKey {
                        client_port: u16::from_be_bytes([ports[2], ports[3]]),
                        server: source,
                        server_port: u16::from_be_bytes([ports[0], ports[1]]),
                    })
                })
    }

    /// `None` forwards the packet.
    fn tcp(
        &mut self,
        list: &BlockList,
        server: Ipv4Addr,
        packet: &Packet<'_>,
        address_blocked: bool,
        now: Instant,
    ) -> Option<Verdict> {
        let segment = Segment::parse(&packet.data[packet.header_length..])?;
        let key = FlowKey {
            client_port: segment.source_port,
            server: packet.destination,
            server_port: segment.destination_port,
        };
        let opening = segment.has(TCP_SYN) && !segment.has(TCP_ACK);
        if opening {
            // A new connection may reuse the ports of an earlier one.
            self.blocked.remove(&key);
            self.partial.remove(&key);
        } else if let Some(refusal) = self.blocked.get(&key).map(|blocked| blocked.refusal) {
            if segment.has(TCP_RST) {
                self.blocked.remove(&key);
                return Some(DROP);
            }
            return Some(answer(packet.continue_refused(&segment, refusal)));
        }

        let sinkhole = packet.destination == server && list.has_domains();
        if sinkhole || address_blocked {
            return Some(self.refuse_destination(packet, &segment, key, now));
        }
        if list.has_domains() && segment.destination_port == DNS_OVER_TLS_PORT {
            return Some(answer(packet.reset(&segment)));
        }
        if !list.has_domains()
            || segment.payload.is_empty()
            || !matches!(segment.destination_port, HTTP_PORT | HTTPS_PORT)
        {
            return None;
        }
        self.inspect(list, packet, &segment, key, now)
    }

    /// Reads the destination name at the start of a request.
    fn inspect(
        &mut self,
        list: &BlockList,
        packet: &Packet<'_>,
        segment: &Segment<'_>,
        key: FlowKey,
        now: Instant,
    ) -> Option<Verdict> {
        let encrypted = segment.destination_port == HTTPS_PORT;
        let data = match self.partial.remove(&key) {
            Some(mut partial) if partial.next_sequence == segment.sequence => {
                partial.data.extend_from_slice(segment.payload);
                partial.data
            }
            partial => {
                let starts = if encrypted {
                    starts_client_hello(segment.payload)
                } else {
                    starts_http_request(segment.payload)
                };
                if !starts {
                    // Keeps waiting if this was a retransmission.
                    if let Some(partial) = partial {
                        self.partial.insert(key, partial);
                    }
                    return None;
                }
                segment.payload.to_vec()
            }
        };
        let sniffed = if encrypted {
            tls_server_name(&data)
        } else {
            http_host(&data)
        };
        match sniffed {
            Sniffed::Name(name) if list.blocks_name(&name) || list.blocks_resolver(&name) => {
                let (reply, refusal) = if encrypted {
                    (packet.reset(segment), Refusal::Reset)
                } else {
                    let head_only = data.starts_with(b"HEAD ");
                    let refusal = Refusal::NotFound {
                        sequence: segment.acknowledgment,
                        head_only,
                    };
                    (
                        packet.not_found(segment, segment.acknowledgment, head_only),
                        refusal,
                    )
                };
                self.remember(key, refusal, now);
                // The destination expects exactly this sequence number next.
                Some(Verdict::Answer {
                    reply: Some(reply),
                    forward: Some(packet.abort(segment)),
                })
            }
            Sniffed::Incomplete if data.len() <= MAX_PARTIAL_BYTES => {
                make_room(&mut self.partial, MAX_PARTIAL_FLOWS, now, |flow| flow.since);
                self.partial.insert(
                    key,
                    Partial {
                        next_sequence: segment.end(),
                        data,
                        since: now,
                    },
                );
                None
            }
            _ => None,
        }
    }

    /// Plays the part of a destination that must not be reached.
    fn refuse_destination(
        &mut self,
        packet: &Packet<'_>,
        segment: &Segment<'_>,
        key: FlowKey,
        now: Instant,
    ) -> Verdict {
        let web = matches!(segment.destination_port, HTTP_PORT | ALTERNATIVE_HTTP_PORT);
        if segment.has(TCP_RST) {
            return DROP;
        }
        if segment.has(TCP_SYN) {
            return answer(if web {
                packet.accept(segment)
            } else {
                packet.reset(segment)
            });
        }
        if !segment.payload.is_empty() {
            let (reply, refusal) = if web && starts_http_request(segment.payload) {
                let head_only = segment.payload.starts_with(b"HEAD ");
                let refusal = Refusal::NotFound {
                    sequence: segment.acknowledgment,
                    head_only,
                };
                (
                    packet.not_found(segment, segment.acknowledgment, head_only),
                    refusal,
                )
            } else {
                (packet.reset(segment), Refusal::Reset)
            };
            self.remember(key, refusal, now);
            return answer(reply);
        }
        if segment.has(TCP_FIN) {
            // The client gave up before asking anything.
            return answer(packet.segment(
                segment,
                segment.acknowledgment,
                segment.end(),
                TCP_FIN | TCP_ACK,
                &[],
            ));
        }
        DROP
    }

    fn udp(
        list: &BlockList,
        server: Ipv4Addr,
        packet: &Packet<'_>,
        address_blocked: bool,
    ) -> Option<Verdict> {
        if address_blocked {
            return Some(answer(packet.unreachable(ICMP_PROHIBITED)));
        }
        if !list.has_domains() {
            return None;
        }
        let data = &packet.data[packet.header_length..];
        let header = data.first_chunk::<8>()?;
        let source = u16::from_be_bytes([header[0], header[1]]);
        match u16::from_be_bytes([header[2], header[3]]) {
            DNS_PORT => {
                let response = dns_answer(list, server, &data[8..])?;
                Some(answer(udp(
                    Peer {
                        address: packet.destination,
                        port: DNS_PORT,
                    },
                    Peer {
                        address: packet.client,
                        port: source,
                    },
                    &response,
                )))
            }
            // QUIC hides the server name. Refusing it makes clients use TCP.
            HTTPS_PORT | DNS_OVER_TLS_PORT => {
                Some(answer(packet.unreachable(ICMP_PORT_UNREACHABLE)))
            }
            _ => None,
        }
    }

    fn remember(&mut self, key: FlowKey, refusal: Refusal, now: Instant) {
        self.partial.remove(&key);
        make_room(&mut self.blocked, MAX_BLOCKED_FLOWS, now, |flow| flow.since);
        self.blocked.insert(
            key,
            Blocked {
                refusal,
                since: now,
            },
        );
    }
}

impl Packet<'_> {
    /// A segment from the destination back to the client.
    fn segment(
        &self,
        received: &Segment<'_>,
        sequence: u32,
        acknowledgment: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        tcp(
            Peer {
                address: self.destination,
                port: received.destination_port,
            },
            Peer {
                address: self.client,
                port: received.source_port,
            },
            &TcpReply {
                sequence,
                acknowledgment,
                flags,
                maximum_segment_size: (flags & TCP_SYN != 0).then_some(SEGMENT_SIZE),
                payload,
            },
        )
    }

    fn accept(&self, received: &Segment<'_>) -> Vec<u8> {
        // The same answer for a repeated SYN, without keeping state.
        let sequence = received.sequence.rotate_left(16) ^ 0x4753_4d56;
        self.segment(received, sequence, received.end(), TCP_SYN | TCP_ACK, &[])
    }

    fn reset(&self, received: &Segment<'_>) -> Vec<u8> {
        let sequence = if received.has(TCP_ACK) {
            received.acknowledgment
        } else {
            0
        };
        self.segment(received, sequence, received.end(), TCP_RST | TCP_ACK, &[])
    }

    /// The reset that closes the client's connection at the destination.
    fn abort(&self, received: &Segment<'_>) -> Vec<u8> {
        tcp(
            Peer {
                address: self.client,
                port: received.source_port,
            },
            Peer {
                address: self.destination,
                port: received.destination_port,
            },
            &TcpReply {
                sequence: received.sequence,
                acknowledgment: received.acknowledgment,
                flags: TCP_RST | TCP_ACK,
                maximum_segment_size: None,
                payload: &[],
            },
        )
    }

    /// The whole response in one segment, followed by the end of the stream.
    fn not_found(&self, received: &Segment<'_>, sequence: u32, head_only: bool) -> Vec<u8> {
        let response = response(head_only);
        self.segment(
            received,
            sequence,
            received.end(),
            TCP_PSH | TCP_FIN | TCP_ACK,
            response.as_bytes(),
        )
    }

    /// Finishes a connection that was already refused.
    fn continue_refused(&self, received: &Segment<'_>, refusal: Refusal) -> Vec<u8> {
        let Refusal::NotFound {
            sequence,
            head_only,
        } = refusal
        else {
            return self.reset(received);
        };
        let length = u32::try_from(response(head_only).len()).unwrap_or(u32::MAX);
        // The end of stream takes one sequence number.
        let end = sequence.wrapping_add(length).wrapping_add(1);
        if received.acknowledgment == sequence {
            // The response was lost.
            return self.not_found(received, sequence, head_only);
        }
        if received.payload.is_empty() && !received.has(TCP_FIN) {
            // Nothing to acknowledge; an empty packet is ignored by the client.
            return Vec::new();
        }
        self.segment(received, end, received.end(), TCP_ACK, &[])
    }

    fn unreachable(&self, code: u8) -> Vec<u8> {
        icmp_unreachable(self.data, self.header_length, code).unwrap_or_default()
    }
}

fn answer(reply: Vec<u8>) -> Verdict {
    Verdict::Answer {
        reply: (!reply.is_empty()).then_some(reply),
        forward: None,
    }
}

fn response(head_only: bool) -> String {
    let body = if head_only { "" } else { PAGE };
    format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        PAGE.len()
    )
}

/// The server's own answer to a lookup, or `None` to let it through.
fn dns_answer(list: &BlockList, server: Ipv4Addr, message: &[u8]) -> Option<Vec<u8>> {
    let question = dns_question(message)?;
    let resolver = list.blocks_resolver(&question.name);
    if !resolver && !list.blocks_name(&question.name) {
        return None;
    }
    let code = if resolver { DNS_NO_SUCH_NAME } else { 0 };
    // Other record types get no data, which also withholds the records that
    // would let a browser hide the server name.
    let address = !resolver && question.record_type == DNS_TYPE_A;
    let mut response = question.id.to_vec();
    response.push(0x80 | u8::from(question.recursion_desired));
    response.push(0x80 | code); // recursion available
    response.extend_from_slice(&[0, 1, 0, u8::from(address), 0, 0, 0, 0]);
    response.extend_from_slice(question.section);
    if address {
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]); // name, A, IN
        response.extend_from_slice(&DNS_TTL_SECONDS.to_be_bytes());
        response.extend_from_slice(&[0, 4]);
        response.extend_from_slice(&server.octets());
    }
    Some(response)
}

/// Drops expired entries, then the oldest ones, until one more fits.
fn make_room<T>(
    flows: &mut HashMap<FlowKey, T>,
    capacity: usize,
    now: Instant,
    since: impl Fn(&T) -> Instant,
) {
    if flows.len() < capacity {
        return;
    }
    flows.retain(|_, flow| now.saturating_duration_since(since(flow)) < FLOW_LIFETIME);
    while flows.len() >= capacity {
        let Some(oldest) = flows
            .iter()
            .min_by_key(|(_, flow)| since(flow))
            .map(|(key, _)| *key)
        else {
            return;
        };
        flows.remove(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Instant};

    use super::{FlowFilter, Verdict};
    use crate::inner_reply::{
        PROTOCOL_ICMP, PROTOCOL_TCP, PROTOCOL_UDP, Peer, Segment, TCP_ACK, TCP_FIN, TCP_PSH,
        TCP_RST, TCP_SYN, TcpReply, tcp, transport_checksum, udp,
    };
    use crate::sniff::tests::client_hello;
    use crate::{BlockList, Ipv4Route, validate_inner_ip_packet};

    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 80, 0, 1);
    const CLIENT: Peer = Peer {
        address: Ipv4Addr::new(10, 80, 0, 2),
        port: 50_000,
    };
    const SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn list() -> BlockList {
        BlockList::new(
            ["blocked.test".to_owned()],
            vec![Ipv4Route::parse("203.0.113.0/24").unwrap()],
        )
    }

    fn at(address: Ipv4Addr, port: u16) -> Peer {
        Peer { address, port }
    }

    fn segment(to: Peer, sequence: u32, acknowledgment: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        tcp(
            CLIENT,
            to,
            &TcpReply {
                sequence,
                acknowledgment,
                flags,
                maximum_segment_size: None,
                payload: data,
            },
        )
    }

    /// Checks both checksums and returns the TCP segment.
    fn read(packet: &[u8]) -> (Ipv4Addr, Segment<'_>) {
        let info = validate_inner_ip_packet(packet, 1_360, false).unwrap();
        let (std::net::IpAddr::V4(source), std::net::IpAddr::V4(destination)) =
            (info.source, info.destination)
        else {
            panic!("not IPv4");
        };
        assert_eq!(destination, CLIENT.address);
        assert_eq!(
            transport_checksum(source, destination, PROTOCOL_TCP, &packet[20..]),
            // A segment carrying a correct checksum sums to zero, and the
            // helper does not clear the field.
            0
        );
        (source, Segment::parse(&packet[20..]).unwrap())
    }

    fn judge(filter: &mut FlowFilter, packet: Vec<u8>) -> Verdict {
        filter.outbound(&list(), SERVER, packet, Instant::now())
    }

    fn reply_of(verdict: Verdict) -> Vec<u8> {
        match verdict {
            Verdict::Answer {
                reply: Some(reply), ..
            } => reply,
            other => panic!("no reply: {other:?}"),
        }
    }

    #[test]
    fn a_blocked_host_receives_404_and_the_real_connection_is_reset() {
        let mut filter = FlowFilter::default();
        let site = at(SITE, 80);
        let request = b"GET / HTTP/1.1\r\nHost: www.blocked.test\r\n\r\n";
        let packet = segment(site, 1_000, 9_000, TCP_PSH | TCP_ACK, request);
        let Verdict::Answer {
            reply: Some(reply),
            forward: Some(abort),
        } = judge(&mut filter, packet.clone())
        else {
            panic!("request was not blocked");
        };
        let (source, answer) = read(&reply);
        assert_eq!(source, SITE);
        assert_eq!(answer.sequence, 9_000);
        assert_eq!(
            answer.acknowledgment,
            1_000 + u32::try_from(request.len()).unwrap()
        );
        assert!(answer.has(TCP_FIN));
        assert!(answer.payload.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
        let reset = Segment::parse(&abort[20..]).unwrap();
        assert!(reset.has(TCP_RST));
        assert_eq!(reset.sequence, 1_000);

        // A retransmitted request gets the same response and goes nowhere.
        let again = judge(&mut filter, packet);
        assert_eq!(reply_of(again), reply);

        // The client closes; the server acknowledges.
        let end = 9_000 + u32::try_from(answer.payload.len()).unwrap() + 1;
        let close = segment(site, answer.acknowledgment, end, TCP_FIN | TCP_ACK, &[]);
        let last = reply_of(judge(&mut filter, close));
        let (_, last) = read(&last);
        assert_eq!(last.sequence, end);
        assert_eq!(last.acknowledgment, answer.acknowledgment + 1);

        // Late data from the real server does not reach the client.
        let late = tcp(
            site,
            CLIENT,
            &TcpReply {
                sequence: 9_000,
                acknowledgment: 1_000,
                flags: TCP_ACK,
                maximum_segment_size: None,
                payload: b"late",
            },
        );
        assert!(filter.blocks_inbound(&list(), &late));
    }

    #[test]
    fn allowed_traffic_passes_unchanged() {
        let mut filter = FlowFilter::default();
        for packet in [
            segment(
                at(SITE, 80),
                1,
                2,
                TCP_ACK,
                b"GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n",
            ),
            segment(at(SITE, 443), 1, 2, TCP_ACK, &client_hello("ok.test", 10)),
            segment(at(SITE, 22), 1, 0, TCP_SYN, &[]),
            udp(CLIENT, at(SITE, 53), &query("ok.test", 1)),
            udp(CLIENT, at(SITE, 123), b"time"),
        ] {
            assert_eq!(judge(&mut filter, packet.clone()), Verdict::Forward(packet));
        }
        let quic = udp(CLIENT, at(SITE, 443), b"quic");
        assert_eq!(
            filter.outbound(&BlockList::default(), SERVER, quic.clone(), Instant::now()),
            Verdict::Forward(quic)
        );
    }

    #[test]
    fn a_server_name_split_over_two_segments_is_reset() {
        let mut filter = FlowFilter::default();
        let site = at(SITE, 443);
        let hello = client_hello("blocked.test", 1_500);
        let (first, second) = hello.split_at(1_280);
        let packet = segment(site, 100, 200, TCP_ACK, first);
        assert_eq!(judge(&mut filter, packet.clone()), Verdict::Forward(packet));
        let packet = segment(site, 100 + 1_280, 200, TCP_PSH | TCP_ACK, second);
        let Verdict::Answer {
            reply: Some(reply),
            forward: Some(abort),
        } = judge(&mut filter, packet)
        else {
            panic!("handshake was not blocked");
        };
        assert!(read(&reply).1.has(TCP_RST));
        assert_eq!(Segment::parse(&abort[20..]).unwrap().sequence, 1_380);
    }

    #[test]
    fn a_blocked_address_answers_web_requests_itself() {
        for address in [SERVER, Ipv4Addr::new(203, 0, 113, 9)] {
            let mut filter = FlowFilter::default();
            let web = at(address, 80);
            let accept = reply_of(judge(&mut filter, segment(web, 10, 0, TCP_SYN, &[])));
            let (source, accept) = read(&accept);
            assert_eq!(source, address);
            assert_eq!(accept.flags, TCP_SYN | TCP_ACK);
            assert_eq!(accept.acknowledgment, 11);
            let next = accept.sequence.wrapping_add(1);
            assert_eq!(
                judge(&mut filter, segment(web, 11, next, TCP_ACK, &[])),
                super::DROP
            );
            let request = segment(web, 11, next, TCP_ACK, b"GET / HTTP/1.1\r\n");
            let Verdict::Answer {
                reply: Some(page),
                forward: None,
            } = judge(&mut filter, request)
            else {
                panic!("request left the server");
            };
            assert!(read(&page).1.payload.starts_with(b"HTTP/1.1 404"));

            let refused = reply_of(judge(
                &mut filter,
                segment(at(address, 443), 10, 0, TCP_SYN, &[]),
            ));
            assert!(read(&refused).1.has(TCP_RST));
        }
    }

    fn query(name: &str, record_type: u16) -> Vec<u8> {
        let mut message = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(u8::try_from(label.len()).unwrap());
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&record_type.to_be_bytes());
        message.extend_from_slice(&[0, 1]);
        message
    }

    #[test]
    fn blocked_names_resolve_to_the_server() {
        let resolver = Ipv4Addr::new(1, 1, 1, 1);
        let ask = |name: &str, record_type| {
            let packet = udp(CLIENT, at(resolver, 53), &query(name, record_type));
            let reply = reply_of(judge(&mut FlowFilter::default(), packet));
            assert_eq!(&reply[12..16], &resolver.octets());
            assert_eq!(
                transport_checksum(resolver, CLIENT.address, PROTOCOL_UDP, &reply[20..]),
                0
            );
            reply[28..].to_vec()
        };
        let address = ask("a.blocked.test", 1);
        assert_eq!(&address[..4], &[0xab, 0xcd, 0x81, 0x80]);
        assert_eq!(address[7], 1);
        assert!(address.ends_with(&SERVER.octets()));
        for record_type in [28, 65] {
            let empty = ask("blocked.test", record_type);
            assert_eq!((empty[3], empty[7]), (0x80, 0));
        }
        let canary = ask("use-application-dns.net", 1);
        assert_eq!((canary[3], canary[7]), (0x83, 0));
    }

    #[test]
    fn encrypted_lookups_and_blocked_addresses_are_refused() {
        let mut filter = FlowFilter::default();
        for packet in [
            udp(CLIENT, at(SITE, 443), b"quic"),
            udp(CLIENT, at(Ipv4Addr::new(203, 0, 113, 1), 9), b"game"),
        ] {
            let reply = reply_of(judge(&mut filter, packet));
            assert_eq!(reply[9], PROTOCOL_ICMP);
            assert_eq!(crate::ip_packet::checksum(&reply[20..]), 0);
        }
        let tls = segment(at(SITE, 853), 1, 0, TCP_SYN, &[]);
        assert!(read(&reply_of(judge(&mut filter, tls))).1.has(TCP_RST));
        let hello = client_hello("chrome.cloudflare-dns.com", 10);
        let doh = segment(at(SITE, 443), 1, 2, TCP_ACK, &hello);
        assert!(read(&reply_of(judge(&mut filter, doh))).1.has(TCP_RST));
    }

    #[test]
    fn flow_state_is_bounded() {
        let mut filter = FlowFilter::default();
        for port in 1..=2_000 {
            let source = at(CLIENT.address, port);
            let packet = tcp(
                source,
                at(SITE, 443),
                &TcpReply {
                    sequence: 1,
                    acknowledgment: 2,
                    flags: TCP_ACK,
                    maximum_segment_size: None,
                    payload: &client_hello("blocked.test", 900)[..100],
                },
            );
            judge(&mut filter, packet);
        }
        assert!(filter.partial.len() <= super::MAX_PARTIAL_FLOWS);
    }
}
