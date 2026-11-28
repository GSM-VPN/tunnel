//! Host network changes made by the tunnel client, expressed as argv commands
//! so that they can be tested without changing the machine.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::NetworkCommand;

/// The two halves of the IPv6 address space. They are more specific than the
/// host's default route but leave link and local routes in place.
const IPV6_ROUTES: [&str; 2] = ["::/1", "8000::/1"];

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

    /// Whether the routes together capture all IPv4 traffic.
    #[must_use]
    pub fn cover_everything(routes: &[Self]) -> bool {
        let half = |first: u8| {
            routes
                .iter()
                .any(|route| route.prefix == 1 && route.network.octets()[0] & 0x80 == first)
        };
        routes.iter().any(|route| route.prefix == 0) || half(0) && half(0x80)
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

/// A host that keeps using the physical network while the tunnel is up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExceptionRoute {
    pub destination: Ipv4Addr,
    pub via: PhysicalRoute,
}

/// Settings applied to the host while the tunnel is up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientNetworkSettings {
    pub interface: String,
    pub address: Ipv4Addr,
    /// Set for a full tunnel: all IPv6 traffic then enters the tunnel too.
    pub ipv6: Option<Ipv6Addr>,
    pub routes: Vec<Ipv4Route>,
    pub dns: Vec<Ipv4Addr>,
    pub endpoint: Ipv4Addr,
    /// Further hosts that must stay reachable when the tunnel is down, such as
    /// the Gateway.
    pub bypass: Vec<Ipv4Addr>,
    pub mtu: usize,
}

impl ClientNetworkSettings {
    /// Hosts that the tunnel routes would capture and that therefore need
    /// their own route: the VPN endpoint, or its datagrams would loop, and the
    /// bypass hosts.
    #[must_use]
    pub fn exception_destinations(&self) -> Vec<Ipv4Addr> {
        let mut destinations: Vec<Ipv4Addr> = std::iter::once(self.endpoint)
            .chain(self.bypass.iter().copied())
            .filter(|address| self.routes.iter().any(|route| route.contains(*address)))
            .collect();
        destinations.sort_unstable();
        destinations.dedup();
        destinations
    }

    /// Commands that configure Windows through `netsh`. The endpoint route
    /// exceptions come first so that no datagram can loop into the tunnel.
    #[must_use]
    pub fn windows_apply(&self, exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
        let name = format!("name={}", self.interface);
        let mut commands: Vec<NetworkCommand> = exceptions
            .iter()
            .map(|exception| windows_exception("add", exception))
            .collect();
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
        if let Some(address) = self.ipv6 {
            commands.push(netsh([
                "interface",
                "ipv6",
                "add",
                "address",
                &format!("interface={}", self.interface),
                &format!("address={address}/128"),
                "store=active",
            ]));
            for route in IPV6_ROUTES {
                commands.push(netsh([
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    &format!("prefix={route}"),
                    &format!("interface={}", self.interface),
                    "nexthop=::",
                    "metric=1",
                    "store=active",
                ]));
            }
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
    pub fn windows_rollback(&self, exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
        exceptions
            .iter()
            .map(|exception| windows_exception("delete", exception))
            .collect()
    }

    /// Commands that configure Linux through `ip`.
    #[must_use]
    pub fn linux_apply(&self, exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
        let mut commands: Vec<NetworkCommand> = exceptions
            .iter()
            .map(|exception| linux_exception("add", exception))
            .collect();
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
        if let Some(address) = self.ipv6 {
            commands.push(ip([
                "-6",
                "addr",
                "add",
                &format!("{address}/128"),
                "dev",
                &self.interface,
                "nodad",
            ]));
            for route in IPV6_ROUTES {
                commands.push(ip(["-6", "route", "add", route, "dev", &self.interface]));
            }
        }
        commands
    }

    /// Commands that undo what outlives the Linux interface.
    #[must_use]
    pub fn linux_rollback(&self, exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
        exceptions
            .iter()
            .map(|exception| linux_exception("del", exception))
            .collect()
    }
}

fn windows_exception(action: &str, exception: &ExceptionRoute) -> NetworkCommand {
    let mut args = vec![
        "interface".to_owned(),
        "ipv4".to_owned(),
        action.to_owned(),
        "route".to_owned(),
        format!("prefix={}/32", exception.destination),
        format!("interface={}", exception.via.interface),
        format!(
            "nexthop={}",
            exception.via.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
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

fn linux_exception(action: &str, exception: &ExceptionRoute) -> NetworkCommand {
    let mut args = vec![
        "route".to_owned(),
        action.to_owned(),
        format!("{}/32", exception.destination),
    ];
    if let Some(gateway) = exception.via.gateway {
        args.extend(["via".to_owned(), gateway.to_string()]);
    }
    args.extend(["dev".to_owned(), exception.via.interface.clone()]);
    NetworkCommand {
        program: "ip".to_owned(),
        args,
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
        ClientNetworkSettings, ExceptionRoute, Ipv4Route, PhysicalRoute, parse_linux_route,
        parse_windows_route,
    };

    const ENDPOINT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    fn settings(routes: &[&str]) -> ClientNetworkSettings {
        ClientNetworkSettings {
            interface: "GSMVPN".to_owned(),
            address: Ipv4Addr::new(10, 80, 0, 2),
            ipv6: None,
            routes: routes
                .iter()
                .map(|route| Ipv4Route::parse(route).unwrap())
                .collect(),
            dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            endpoint: ENDPOINT,
            bypass: vec![GATEWAY, ENDPOINT],
            mtu: 1_360,
        }
    }

    #[test]
    fn only_hosts_captured_by_tunnel_routes_require_exceptions() {
        assert_eq!(
            settings(&["0.0.0.0/1", "128.0.0.0/1"]).exception_destinations(),
            [GATEWAY, ENDPOINT]
        );
        assert_eq!(settings(&["0.0.0.0/0"]).exception_destinations().len(), 2);
        assert!(
            settings(&["10.80.0.0/16"])
                .exception_destinations()
                .is_empty()
        );
        assert!(Ipv4Route::parse("10.0.0.0/33").is_none());
        assert!(Ipv4Route::parse("::/0").is_none());
    }

    #[test]
    fn a_full_tunnel_captures_ipv6() {
        let full = |routes: &[&str]| Ipv4Route::cover_everything(&settings(routes).routes);
        assert!(full(&["0.0.0.0/0"]));
        assert!(full(&["0.0.0.0/1", "128.0.0.0/1"]));
        assert!(!full(&["0.0.0.0/1"]));
        assert!(!full(&["10.80.0.0/16"]));

        let mut settings = settings(&["0.0.0.0/0"]);
        settings.ipv6 = Some(crate::tunnel_ipv6(settings.address));
        for commands in [settings.windows_apply(&[]), settings.linux_apply(&[])] {
            let lines: Vec<String> = commands.iter().map(|c| c.args.join(" ")).collect();
            assert!(
                lines
                    .iter()
                    .any(|line| line.contains("fd80:1234:5678::a50:2/128"))
            );
            assert!(lines.iter().any(|line| line.contains("::/1")));
            assert!(lines.iter().any(|line| line.contains("8000::/1")));
        }
    }

    #[test]
    fn exceptions_precede_tunnel_routes() {
        let exception = ExceptionRoute {
            destination: ENDPOINT,
            via: PhysicalRoute {
                gateway: Some(Ipv4Addr::new(192, 168, 0, 1)),
                interface: "7".to_owned(),
            },
        };
        let exceptions = std::slice::from_ref(&exception);
        let settings = settings(&["0.0.0.0/1"]);
        let apply = settings.windows_apply(exceptions);
        assert!(apply[0].args.contains(&"prefix=203.0.113.10/32".to_owned()));
        assert!(apply[0].args.contains(&"interface=7".to_owned()));
        assert_eq!(settings.windows_rollback(exceptions).len(), 1);
        assert!(settings.windows_rollback(&[]).is_empty());
        assert_eq!(
            settings.linux_apply(exceptions)[0].args,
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
