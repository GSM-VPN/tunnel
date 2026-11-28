//! Reads the destination name from DNS queries, HTTP requests, and TLS
//! `ClientHello` messages. Every parser is bounded by its input.

/// What the first bytes of a connection say about its destination.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Sniffed {
    Name(String),
    /// The message is complete and names no destination.
    Nameless,
    /// More bytes are needed.
    Incomplete,
}

const HTTP_METHODS: [&[u8]; 7] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME_EXTENSION: u16 = 0;

pub(crate) fn starts_http_request(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| data.starts_with(method))
}

pub(crate) fn starts_client_hello(data: &[u8]) -> bool {
    matches!(data, [TLS_HANDSHAKE_RECORD, 3, _, ..])
        && data.get(5).is_none_or(|kind| *kind == CLIENT_HELLO)
}

/// The `Host` of an HTTP/1.x request.
pub(crate) fn http_host(data: &[u8]) -> Sniffed {
    let mut rest = data;
    let mut request_line = true;
    while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
        let line = &rest[..end];
        rest = &rest[end + 2..];
        if request_line {
            request_line = false;
            continue;
        }
        if line.is_empty() {
            return Sniffed::Nameless;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if !line[..colon].eq_ignore_ascii_case(b"host") {
            continue;
        }
        let Ok(value) = std::str::from_utf8(&line[colon + 1..]) else {
            return Sniffed::Nameless;
        };
        let host = value.trim();
        // Drops the port. A bracketed IPv6 literal is not a domain name.
        let host = host.split_once(':').map_or(host, |(name, _)| name);
        return Sniffed::Name(host.to_owned());
    }
    Sniffed::Incomplete
}

/// The server name indication of a TLS `ClientHello`, which may span several
/// records and TCP segments.
pub(crate) fn tls_server_name(data: &[u8]) -> Sniffed {
    let mut message = Vec::new();
    let mut records = data;
    while let [TLS_HANDSHAKE_RECORD, _, _, high, low, body @ ..] = records {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let available = length.min(body.len());
        message.extend_from_slice(&body[..available]);
        records = &body[available..];
        if available < length {
            break;
        }
    }
    let Some(header) = message.first_chunk::<4>() else {
        return Sniffed::Incomplete;
    };
    if header[0] != CLIENT_HELLO {
        return Sniffed::Nameless;
    }
    let length =
        usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
    let complete = message.len() - 4 >= length;
    match server_name(&message[4..message.len().min(4 + length)]) {
        Some(name) => Sniffed::Name(name),
        None if complete => Sniffed::Nameless,
        None => Sniffed::Incomplete,
    }
}

fn server_name(hello: &[u8]) -> Option<String> {
    let mut reader = Reader(hello);
    reader.skip(2 + 32)?; // version and random
    let session = usize::from(reader.u8()?);
    reader.skip(session)?;
    let ciphers = usize::from(reader.u16()?);
    reader.skip(ciphers)?;
    let compression = usize::from(reader.u8()?);
    reader.skip(compression)?;
    reader.skip(2)?; // total extension length
    loop {
        let kind = reader.u16()?;
        let length = usize::from(reader.u16()?);
        if kind != SERVER_NAME_EXTENSION {
            reader.skip(length)?;
            continue;
        }
        let mut extension = Reader(reader.take(length)?);
        extension.skip(2)?; // list length
        if extension.u8()? != 0 {
            return None;
        }
        let length = usize::from(extension.u16()?);
        return std::str::from_utf8(extension.take(length)?)
            .ok()
            .map(str::to_owned);
    }
}

/// A DNS question that the server can answer itself.
pub(crate) struct DnsQuestion<'a> {
    pub id: [u8; 2],
    pub recursion_desired: bool,
    /// The question section exactly as sent.
    pub section: &'a [u8],
    pub name: String,
    pub record_type: u16,
}

/// Parses a standard query with exactly one internet-class question.
pub(crate) fn dns_question(message: &[u8]) -> Option<DnsQuestion<'_>> {
    let header = message.first_chunk::<12>()?;
    let is_standard_query = header[2] & 0xf8 == 0;
    if !is_standard_query || u16::from_be_bytes([header[4], header[5]]) != 1 {
        return None;
    }
    let mut reader = Reader(&message[12..]);
    let mut name = String::new();
    loop {
        let length = usize::from(reader.u8()?);
        if length == 0 {
            break;
        }
        // Queries carry no compression pointers.
        if length > 63 || name.len() + length > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(reader.take(length)?).ok()?);
    }
    let record_type = reader.u16()?;
    if reader.u16()? != 1 {
        return None;
    }
    let end = message.len() - reader.0.len();
    Some(DnsQuestion {
        id: [header[0], header[1]],
        recursion_desired: header[2] & 1 != 0,
        section: &message[12..end],
        name,
        record_type,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(head)
    }

    fn skip(&mut self, length: usize) -> Option<()> {
        self.take(length).map(|_| ())
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Sniffed, dns_question, http_host, starts_client_hello, tls_server_name};

    /// A `ClientHello` with a large extension before the server name, as sent
    /// by browsers that offer post-quantum key shares.
    pub(crate) fn client_hello(name: &str, padding: usize) -> Vec<u8> {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0033_u16.to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(padding).unwrap().to_be_bytes());
        extensions.extend(std::iter::repeat_n(0xaa, padding));
        let name_length = u16::try_from(name.len()).unwrap();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(name_length + 5).to_be_bytes());
        extensions.extend_from_slice(&(name_length + 3).to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&name_length.to_be_bytes());
        extensions.extend_from_slice(name.as_bytes());

        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend(extensions);
        let mut message = vec![1, 0];
        message.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        message.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
        record.extend(message);
        record
    }

    #[test]
    fn reads_the_server_name_across_segments() {
        let hello = client_hello("blocked.test", 1_500);
        assert!(starts_client_hello(&hello));
        assert_eq!(tls_server_name(&hello[..1_300]), Sniffed::Incomplete);
        assert_eq!(
            tls_server_name(&hello),
            Sniffed::Name("blocked.test".to_owned())
        );
        assert_eq!(tls_server_name(&hello[..3]), Sniffed::Incomplete);
    }

    #[test]
    fn reads_the_http_host() {
        let request = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHoSt:  blocked.test:80\r\n\r\n";
        assert_eq!(http_host(request), Sniffed::Name("blocked.test".to_owned()));
        assert_eq!(http_host(&request[..25]), Sniffed::Incomplete);
        assert_eq!(http_host(b"GET / HTTP/1.0\r\n\r\n"), Sniffed::Nameless);
    }

    #[test]
    fn rejects_compressed_or_truncated_questions() {
        let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(*b"\x04site\x04test\x00\x00\x01\x00\x01");
        let question = dns_question(&query).unwrap();
        assert_eq!(question.name, "site.test");
        assert_eq!(question.record_type, 1);
        assert!(dns_question(&query[..query.len() - 1]).is_none());
        query[12] = 0xc0;
        assert!(dns_question(&query).is_none());
    }

    proptest! {
        #[test]
        fn parsers_accept_any_bytes(data in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = http_host(&data);
            let _ = tls_server_name(&data);
            let _ = dns_question(&data);
        }

        #[test]
        fn a_damaged_client_hello_never_panics(
            index in 0_usize..200, value in any::<u8>(), cut in 0_usize..200,
        ) {
            let mut hello = client_hello("a.test", 100);
            let length = hello.len();
            hello[index % length] = value;
            let _ = tls_server_name(&hello[..cut.min(length)]);
        }
    }
}
