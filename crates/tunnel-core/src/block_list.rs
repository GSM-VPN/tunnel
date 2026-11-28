//! The destinations that the VPN server refuses to reach.

use std::{collections::HashSet, net::Ipv4Addr};

use crate::Ipv4Route;

/// Encrypted DNS resolvers. While names are blocked, clients must keep using
/// plain DNS through the tunnel, so these are refused as well.
const ENCRYPTED_RESOLVERS: [&str; 7] = [
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.google",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
];
/// Answering this name with "does not exist" turns off Firefox's default
/// encrypted DNS.
const RESOLVER_CANARY: &str = "use-application-dns.net";

/// Blocked domain names and IPv4 networks.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BlockList {
    domains: HashSet<String>,
    networks: Vec<Ipv4Route>,
}

impl BlockList {
    #[must_use]
    pub fn new(domains: impl IntoIterator<Item = String>, networks: Vec<Ipv4Route>) -> Self {
        Self {
            domains: domains
                .into_iter()
                .map(|domain| normalize(&domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
            networks,
        }
    }

    /// Decodes the management payload: a `u32` count of domains, each a `u16`
    /// length and the name, followed by a `u32` count of IPv4 networks, each
    /// four address bytes and a prefix length. Integers are big-endian.
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut reader = payload;
        let mut domains = Vec::new();
        for _ in 0..u32::from_be_bytes(take(&mut reader)?) {
            let length = usize::from(u16::from_be_bytes(take(&mut reader)?));
            let (name, rest) = reader.split_at_checked(length)?;
            reader = rest;
            domains.push(std::str::from_utf8(name).ok()?.to_owned());
        }
        let mut networks = Vec::new();
        for _ in 0..u32::from_be_bytes(take(&mut reader)?) {
            let address: [u8; 4] = take(&mut reader)?;
            let [prefix] = take(&mut reader)?;
            if prefix > 32 {
                return None;
            }
            networks.push(Ipv4Route {
                network: Ipv4Addr::from(address),
                prefix,
            });
        }
        reader.is_empty().then(|| Self::new(domains, networks))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.networks.is_empty()
    }

    #[must_use]
    pub fn has_domains(&self) -> bool {
        !self.domains.is_empty()
    }

    /// Whether the name or one of its parent domains is blocked.
    #[must_use]
    pub fn blocks_name(&self, name: &str) -> bool {
        let name = normalize(name);
        suffixes(&name).any(|suffix| self.domains.contains(suffix))
    }

    /// Whether the name belongs to an encrypted DNS service that would let a
    /// client look names up without the server seeing them.
    #[must_use]
    pub fn blocks_resolver(&self, name: &str) -> bool {
        let name = normalize(name);
        self.has_domains()
            && suffixes(&name)
                .any(|suffix| suffix == RESOLVER_CANARY || ENCRYPTED_RESOLVERS.contains(&suffix))
    }

    #[must_use]
    pub fn blocks_address(&self, address: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `a.b.c`, `b.c`, `c`.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| {
        name.split_once('.').map(|(_, parent)| parent)
    })
}

fn take<const N: usize>(reader: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = reader.split_first_chunk::<N>()?;
    *reader = rest;
    Some(*head)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::BlockList;
    use crate::Ipv4Route;

    #[test]
    fn a_domain_covers_its_subdomains_only() {
        let list = BlockList::new(["Example.com".to_owned()], Vec::new());
        assert!(list.blocks_name("example.com"));
        assert!(list.blocks_name("WWW.example.COM."));
        assert!(!list.blocks_name("notexample.com"));
        assert!(!list.blocks_name("example.com.evil.test"));
        assert!(list.blocks_resolver("chrome.cloudflare-dns.com"));
        assert!(!BlockList::default().blocks_resolver("dns.google"));
    }

    #[test]
    fn decodes_the_management_payload() {
        let mut payload = 1_u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&6_u16.to_be_bytes());
        payload.extend_from_slice(b"a.test");
        payload.extend_from_slice(&1_u32.to_be_bytes());
        payload.extend_from_slice(&[203, 0, 113, 0, 24]);
        let list = BlockList::decode(&payload).unwrap();
        assert_eq!(
            list,
            BlockList::new(
                ["a.test".to_owned()],
                vec![Ipv4Route::parse("203.0.113.0/24").unwrap()]
            )
        );
        assert!(list.blocks_address(Ipv4Addr::new(203, 0, 113, 200)));
        assert!(!list.blocks_address(Ipv4Addr::new(203, 0, 114, 1)));

        assert!(BlockList::decode(&payload[..payload.len() - 1]).is_none());
        payload.push(0);
        assert!(BlockList::decode(&payload).is_none());
        assert!(BlockList::decode(&[255; 8]).is_none());
    }
}
