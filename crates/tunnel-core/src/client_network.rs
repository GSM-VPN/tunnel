//! Host network changes made by the tunnel client, expressed as argv commands
//! so that they can be tested without changing the machine.

use std::net::Ipv4Addr;

use crate::NetworkCommand;

/// An IPv4 prefix sent through the tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Route {
    /// Parses `address/prefix`. A bare address is a host route.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = value.trim().split_once('/').unwrap_or((value.trim(), "32"));
        let prefix: u8 = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
        Some(Self {
            network: address.parse().ok()?,
            prefix,
        })
    }

    #[must_use]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix))
            .unwrap_or(0);
        u32::from(address) & mask == u32::from(self.network) & mask
    }
}

impl std::fmt::Display for Ipv4Route {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

/// How the host reached the VPN endpoint before the tunnel existed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalRoute {
    /// `0.0.0.0` (Windows) or `None` (Linux) means the endpoint is on-link.
    pub gateway: Option<Ipv4Addr>,
    /// Interface index on Windows, interface name on Linux.
    pub interface: String,
}

/// Settings applied to the host while the tunnel is up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientNetworkSettings {
    pub interface: String,
    pub address: Ipv4Addr,
    pub routes: Vec<Ipv4Route>,
    pub dns: Vec<Ipv4Addr>,
    pub endpoint: Ipv4Addr,
    pub mtu: usize,
}

impl ClientNetworkSettings {
    /// Whether encrypted datagrams would be routed back into the tunnel
    /// unless the endpoint gets its own route.
    #[must_use]
    pub fn needs_endpoint_route(&self) -> bool {
        self.routes
            .iter()
            .any(|route| route.contains(self.endpoint))
    }

    /// Commands that configure Windows through `netsh`. The endpoint route
    /// comes first so that no datagram can loop into the tunnel.
    #[must_use]
    pub fn windows_apply(&self, physical: Option<&PhysicalRoute>) -> Vec<NetworkCommand> {
        let name = format!("name={}", self.interface);
        let mut commands = Vec::new();
        if let Some(physical) = physical {
            commands.push(self.windows_endpoint_route("add", physical));
        }
        commands.push(netsh([
            "interface",
            "ipv4",
            "set",
            "address",
            &name,
            "source=static",
            &format!("address={}", self.address),
            "mask=255.255.255.255",
        ]));
        for route in &self.routes {
            commands.push(netsh([
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("prefix={route}"),
                &format!("interface={}", self.interface),
                "nexthop=0.0.0.0",
                "metric=1",
                "store=active",
            ]));
        }
        for (index, server) in self.dns.iter().enumerate() {
            let address = format!("address={server}");
            commands.push(if index == 0 {
                netsh([
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &name,
                    "source=static",
                    &address,
                    "register=none",
                    "validate=no",
                ])
            } else {
                netsh([
                    "interface",
                    "ipv4",
                    "add",
                    "dnsservers",
                    &name,
                    &address,
                    &format!("index={}", index + 1),
                    "validate=no",
                ])
            });
        }
        commands
    }

    /// Commands that undo what outlives the Windows adapter. Routes and DNS on
    /// the adapter disappear with it.
    #[must_use]
    pub fn windows_rollback(&self, physical: Option<&PhysicalRoute>) -> Vec<NetworkCommand> {
        physical
            .map(|physical| self.windows_endpoint_route("delete", physical))
            .into_iter()
            .collect()
    }

    /// Commands that configure Linux through `ip`.
    #[must_use]
    pub fn linux_apply(&self, physical: Option<&PhysicalRoute>) -> Vec<NetworkCommand> {
        let mut commands = Vec::new();
        if let Some(physical) = physical {
            commands.push(self.linux_endpoint_route("add", physical));
        }
        commands.push(ip([
            "addr",
            "add",
            &format!("{}/32", self.address),
            "dev",
            &self.interface,
        ]));
        commands.push(ip([
            "link",
            "set",
            "dev",
            &self.interface,
            "mtu",
            &self.mtu.to_string(),
            "up",
        ]));
        for route in &self.routes {
            commands.push(ip([
                "route",
                "add",
                &route.to_string(),
                "dev",
                &self.interface,
            ]));
        }
        commands
    }

    /// Commands that undo what outlives the Linux interface.
    #[must_use]
    pub fn linux_rollback(&self, physical: Option<&PhysicalRoute>) -> Vec<NetworkCommand> {
        physical
            .map(|physical| self.linux_endpoint_route("del", physical))
            .into_iter()
            .collect()
    }

    fn windows_endpoint_route(&self, action: &str, physical: &PhysicalRoute) -> NetworkCommand {
        let mut args = vec![
            "interface".to_owned(),
            "ipv4".to_owned(),
            action.to_owned(),
            "route".to_owned(),
            format!("prefix={}/32", self.endpoint),
            format!("interface={}", physical.interface),
            format!(
                "nexthop={}",
                physical.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
            ),
        ];
        if action == "add" {
            args.push("metric=1".to_owned());
        }
        args.push("store=active".to_owned());
        NetworkCommand {
            program: "netsh".to_owned(),
            args,
        }
    }

    fn linux_endpoint_route(&self, action: &str, physical: &PhysicalRoute) -> NetworkCommand {
        let mut args = vec![
            "route".to_owned(),
            action.to_owned(),
            format!("{}/32", self.endpoint),
        ];
        if let Some(gateway) = physical.gateway {
            args.extend(["via".to_owned(), gateway.to_string()]);
        }
        args.extend(["dev".to_owned(), physical.interface.clone()]);
        NetworkCommand {
            program: "ip".to_owned(),
            args,
        }
    }
}

/// Parses the `via` and `dev` fields of `ip -4 route get` output.
#[must_use]
pub fn parse_linux_route(output: &str) -> Option<PhysicalRoute> {
    let words: Vec<&str> = output.split_whitespace().collect();
    let value_after = |key: &str| {
        words
            .iter()
            .position(|word| *word == key)
            .and_then(|index| words.get(index + 1))
            .copied()
    };
    Some(PhysicalRoute {
        gateway: value_after("via").and_then(|gateway| gateway.parse().ok()),
        interface: value_after("dev")?.to_owned(),
    })
}

/// Parses `<next hop> <interface index>` printed by the Windows route query.
#[must_use]
pub fn parse_windows_route(output: &str) -> Option<PhysicalRoute> {
    let mut words = output.split_whitespace();
    let gateway: Ipv4Addr = words.next()?.parse().ok()?;
    let interface: u32 = words.next()?.parse().ok()?;
    Some(PhysicalRoute {
        gateway: Some(gateway),
        interface: interface.to_string(),
    })
}

fn netsh<const N: usize>(args: [&str; N]) -> NetworkCommand {
    command("netsh", args)
}

fn ip<const N: usize>(args: [&str; N]) -> NetworkCommand {
    command("ip", args)
}

fn command<const N: usize>(program: &str, args: [&str; N]) -> NetworkCommand {
    NetworkCommand {
        program: program.to_owned(),
        args: args.into_iter().map(str::to_owned).collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        ClientNetworkSettings, Ipv4Route, PhysicalRoute, parse_linux_route, parse_windows_route,
    };

    fn settings(routes: &[&str]) -> ClientNetworkSettings {
        ClientNetworkSettings {
            interface: "GSMVPN".to_owned(),
            address: Ipv4Addr::new(10, 80, 0, 2),
            routes: routes
                .iter()
                .map(|route| Ipv4Route::parse(route).unwrap())
                .collect(),
            dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            endpoint: Ipv4Addr::new(203, 0, 113, 10),
            mtu: 1_360,
        }
    }

    #[test]
    fn only_routes_covering_the_endpoint_require_an_exception() {
        assert!(settings(&["0.0.0.0/1", "128.0.0.0/1"]).needs_endpoint_route());
        assert!(settings(&["0.0.0.0/0"]).needs_endpoint_route());
        assert!(!settings(&["10.80.0.0/16"]).needs_endpoint_route());
        assert!(Ipv4Route::parse("10.0.0.0/33").is_none());
        assert!(Ipv4Route::parse("::/0").is_none());
    }

    #[test]
    fn endpoint_exception_precedes_tunnel_routes() {
        let physical = PhysicalRoute {
            gateway: Some(Ipv4Addr::new(192, 168, 0, 1)),
            interface: "7".to_owned(),
        };
        let settings = settings(&["0.0.0.0/1"]);
        let apply = settings.windows_apply(Some(&physical));
        assert!(apply[0].args.contains(&"prefix=203.0.113.10/32".to_owned()));
        assert!(apply[0].args.contains(&"interface=7".to_owned()));
        assert_eq!(settings.windows_rollback(Some(&physical)).len(), 1);
        assert!(settings.windows_rollback(None).is_empty());
        assert_eq!(
            settings.linux_apply(Some(&physical))[0].args,
            [
                "route",
                "add",
                "203.0.113.10/32",
                "via",
                "192.168.0.1",
                "dev",
                "7"
            ]
        );
    }

    #[test]
    fn parses_route_queries() {
        let routed = parse_linux_route("203.0.113.10 via 10.0.0.1 dev eth0 src 10.0.0.2").unwrap();
        assert_eq!(routed.gateway, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(routed.interface, "eth0");
        let on_link = parse_linux_route("10.0.0.9 dev veth1 src 10.0.0.2").unwrap();
        assert_eq!(on_link.gateway, None);
        let windows = parse_windows_route("192.168.0.1 12\r\n").unwrap();
        assert_eq!(windows.interface, "12");
        assert!(parse_windows_route("").is_none());
    }
}
