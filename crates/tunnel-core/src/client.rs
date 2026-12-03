//! Runtime of the `tunnel-client` binary.

use std::{
    io::{BufRead, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    process::Command,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tunnel_core::{
    ClientEngine, ClientEngineConfig, ClientNetworkSettings, ClientOutput, ExceptionRoute,
    Ipv4Route, MAX_PACKET_SIZE, NetworkCommand, PhysicalRoute,
};
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const COMMAND_ATTEMPTS: u32 = 5;
/// Inner packet size that fits one 1,400 byte tunnel datagram.
const DEFAULT_MTU: usize = 1_360;

/// A failure reported to the parent as `error <code> <detail>`.
pub struct ClientError {
    pub code: &'static str,
    pub detail: String,
}

impl ClientError {
    fn new(code: &'static str, detail: impl std::fmt::Display) -> Self {
        Self {
            code,
            detail: detail.to_string().replace(['\r', '\n'], " "),
        }
    }
}

/// Prints one status line. A closed pipe is not an error.
pub fn report(line: &str) {
    let mut output = std::io::stdout().lock();
    let _ = writeln!(output, "{line}");
    let _ = output.flush();
}

struct Settings {
    engine: ClientEngineConfig,
    endpoint: SocketAddr,
    network: ClientNetworkSettings,
    /// Handshake and keepalives only; no adapter and no host changes.
    no_device: bool,
    wintun_path: String,
}

pub fn run() -> Result<(), ClientError> {
    let settings = read_settings(&mut std::io::stdin().lock())?;
    let stop = watch_stdin();

    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| ClientError::new("socket", error))?;
    socket
        .connect(settings.endpoint)
        .map_err(|error| ClientError::new("socket", error))?;
    socket
        .set_read_timeout(Some(POLL_INTERVAL))
        .map_err(|error| ClientError::new("socket", error))?;
    let socket = Arc::new(socket);
    let engine = Arc::new(Mutex::new(ClientEngine::new(settings.engine)));

    report("state connecting");
    // The server must answer before any route on this machine changes.
    let started = Instant::now();
    let mut buffer = vec![0; MAX_PACKET_SIZE + 1];
    while !lock(&engine).is_connected() {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        if started.elapsed() >= CONNECT_TIMEOUT {
            return Err(ClientError::new(
                "handshake-timeout",
                "the VPN server did not answer",
            ));
        }
        drive(&engine, &socket, &mut buffer, &mut |_| {});
    }

    let mut device = if settings.no_device {
        None
    } else {
        Some(device::Device::open(
            &settings.network,
            &settings.wintun_path,
        )?)
    };
    let mut exceptions = match device.as_ref() {
        Some(_) => settings
            .network
            .exception_destinations()
            .into_iter()
            .map(|destination| {
                Ok(ExceptionRoute {
                    destination,
                    via: physical_route(destination)?,
                })
            })
            .collect::<Result<Vec<_>, ClientError>>()?,
        None => Vec::new(),
    };

    let result = serve(
        &engine,
        &socket,
        &mut buffer,
        &stop,
        &settings.network,
        &mut exceptions,
        device.as_mut(),
    );

    if let Some(notice) = lock(&engine).close() {
        let _ = socket.send(&notice);
    }
    if device.is_some() {
        for command in rollback_commands(&settings.network, &exceptions) {
            if let Err(error) = execute(&command) {
                report(&format!("error rollback {error}"));
            }
        }
    }
    if let Some(device) = device {
        device.close();
    }
    result
}

fn serve(
    engine: &Arc<Mutex<ClientEngine>>,
    socket: &Arc<UdpSocket>,
    buffer: &mut [u8],
    stop: &AtomicBool,
    network: &ClientNetworkSettings,
    exceptions: &mut Vec<ExceptionRoute>,
    mut device: Option<&mut device::Device>,
) -> Result<(), ClientError> {
    if let Some(device) = device.as_deref_mut() {
        // Removes an exception left behind by a client that was killed.
        for command in rollback_commands(network, exceptions) {
            let _ = execute(&command);
        }
        for command in apply_commands(network, exceptions) {
            execute_with_retry(&command).map_err(|error| ClientError::new("network", error))?;
        }
        device.start_reader(Arc::clone(engine), Arc::clone(socket))?;
    }

    report("state connected");
    let mut connected = true;
    let mut losses = lock(engine).lost_sessions();
    let mut next_route_refresh = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        drive(engine, socket, buffer, &mut |packet| {
            if let Some(device) = device.as_deref_mut() {
                device.write(packet);
            }
        });
        let (now_connected, now_losses) = {
            let engine = lock(engine);
            (engine.is_connected(), engine.lost_sessions())
        };
        // An interruption that already healed is still reported.
        if now_losses != losses {
            losses = now_losses;
            if connected {
                connected = false;
                report("state reconnecting");
            }
        }
        if now_connected != connected {
            connected = now_connected;
            report(if connected {
                "state connected"
            } else {
                "state reconnecting"
            });
            if !connected {
                next_route_refresh = Instant::now();
            }
        }
        // A Wi-Fi change can leave the endpoint exception route pinned to the
        // old interface. Re-resolve it while the tunnel is recovering so the
        // next handshake follows the new physical network.
        if !connected && Instant::now() >= next_route_refresh {
            let _ = refresh_exception_routes(network, exceptions);
            next_route_refresh = Instant::now() + Duration::from_secs(1);
        }
    }
    Ok(())
}

fn refresh_exception_routes(
    network: &ClientNetworkSettings,
    exceptions: &mut Vec<ExceptionRoute>,
) -> Result<(), ClientError> {
    // Remove the old exception before Find-NetRoute runs. Otherwise Windows
    // quite correctly reports that old static route instead of the new Wi-Fi
    // route we need to discover.
    for command in exception_rollback_commands(exceptions) {
        let _ = execute(&command);
    }
    let refreshed = match network
        .exception_destinations()
        .into_iter()
        .map(|destination| {
            Ok(ExceptionRoute {
                destination,
                via: physical_route(destination)?,
            })
        })
        .collect::<Result<Vec<_>, ClientError>>()
    {
        Ok(refreshed) => refreshed,
        Err(error) => {
            for command in exception_apply_commands(exceptions) {
                let _ = execute(&command);
            }
            return Err(error);
        }
    };
    if refreshed == *exceptions {
        for command in exception_apply_commands(exceptions) {
            let _ = execute(&command);
        }
        return Ok(());
    }

    for command in exception_apply_commands(&refreshed) {
        if let Err(error) = execute_with_retry(&command) {
            for command in exception_apply_commands(exceptions) {
                let _ = execute(&command);
            }
            return Err(ClientError::new("network", error));
        }
    }
    *exceptions = refreshed;
    Ok(())
}

fn exception_apply_commands(exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
    if cfg!(target_os = "windows") {
        exceptions
            .iter()
            .map(|exception| NetworkCommand {
                program: "netsh".to_owned(),
                args: vec![
                    "interface".to_owned(),
                    "ipv4".to_owned(),
                    "add".to_owned(),
                    "route".to_owned(),
                    format!("prefix={}/32", exception.destination),
                    format!("interface={}", exception.via.interface),
                    format!(
                        "nexthop={}",
                        exception.via.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED)
                    ),
                    "metric=1".to_owned(),
                    "store=active".to_owned(),
                ],
            })
            .collect()
    } else {
        exceptions
            .iter()
            .map(|exception| {
                let mut args = vec![
                    "route".to_owned(),
                    "add".to_owned(),
                    format!("{}/32", exception.destination),
                ];
                if let Some(gateway) = exception.via.gateway {
                    args.push("via".to_owned());
                    args.push(gateway.to_string());
                }
                args.push("dev".to_owned());
                args.push(exception.via.interface.clone());
                NetworkCommand {
                    program: "ip".to_owned(),
                    args,
                }
            })
            .collect()
    }
}

fn exception_rollback_commands(exceptions: &[ExceptionRoute]) -> Vec<NetworkCommand> {
    exception_apply_commands(exceptions)
        .into_iter()
        .map(|mut command| {
            if command.program == "netsh" {
                command.args[2] = "delete".to_owned();
            } else {
                command.args[1] = "del".to_owned();
            }
            command
        })
        .collect()
}

/// Sends due datagrams, then waits for at most one datagram from the server.
fn drive(
    engine: &Mutex<ClientEngine>,
    socket: &UdpSocket,
    buffer: &mut [u8],
    deliver: &mut impl FnMut(&[u8]),
) {
    let due = lock(engine).poll(Instant::now(), unix_millis());
    for datagram in due {
        // The network may be briefly unavailable; the engine retries.
        let _ = socket.send(&datagram);
    }
    match socket.recv(buffer) {
        Ok(length) => {
            let output = lock(engine).handle_datagram(&buffer[..length], Instant::now());
            match output {
                ClientOutput::Send(datagram) => {
                    let _ = socket.send(&datagram);
                }
                ClientOutput::Deliver(packet) => deliver(&packet),
                ClientOutput::Nothing => {}
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        // For example an ICMP port-unreachable. Avoid spinning on it.
        Err(_) => thread::sleep(POLL_INTERVAL),
    }
}

fn watch_stdin() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if !matches!(line.as_deref().map(str::trim), Ok(line) if line != "stop") {
                break;
            }
        }
        flag.store(true, Ordering::Relaxed);
    });
    stop
}

fn read_settings(input: &mut impl BufRead) -> Result<Settings, ClientError> {
    let mut values = std::collections::HashMap::new();
    loop {
        let mut line = Zeroizing::new(String::new());
        let read = input
            .read_line(&mut line)
            .map_err(|error| ClientError::new("config", error))?;
        let line = line.trim();
        if read == 0 || line.is_empty() {
            break;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| ClientError::new("config", "expected key=value"))?;
        values.insert(key.to_owned(), Zeroizing::new(value.to_owned()));
    }
    let required = |key: &str| {
        values
            .get(key)
            .map(|value| value.as_str())
            .ok_or_else(|| ClientError::new("config", format!("missing {key}")))
    };
    let optional = |key: &str| values.get(key).map(|value| value.as_str());
    let invalid = |key: &str| ClientError::new("config", format!("invalid {key}"));

    let private_key = Zeroizing::new(
        tunnel_core::decode_key(required("private_key")?).ok_or_else(|| invalid("private_key"))?,
    );
    let server_public_key = tunnel_core::decode_key(required("server_public_key")?)
        .ok_or_else(|| invalid("server_public_key"))?;
    let endpoint = required("endpoint")?
        .to_socket_addrs()
        .map_err(|error| ClientError::new("resolve", error))?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| ClientError::new("resolve", "the endpoint has no IPv4 address"))?;
    let SocketAddr::V4(endpoint_v4) = endpoint else {
        return Err(invalid("endpoint"));
    };
    let address = Ipv4Route::parse(required("address")?)
        .ok_or_else(|| invalid("address"))?
        .network;
    let routes = list(optional("routes").unwrap_or_default())
        .map(|route| Ipv4Route::parse(route).ok_or_else(|| invalid("routes")))
        .collect::<Result<Vec<_>, _>>()?;
    let dns = list(optional("dns").unwrap_or_default())
        .map(|server| server.parse().map_err(|_| invalid("dns")))
        .collect::<Result<Vec<_>, _>>()?;
    // Hosts (`name:port`) that stay outside the tunnel, with every address they
    // resolve to. One that cannot be resolved is skipped: it is not needed to
    // carry traffic.
    let bypass = list(optional("bypass").unwrap_or_default())
        .filter_map(|host| host.to_socket_addrs().ok())
        .flatten()
        .filter_map(|address| match address {
            SocketAddr::V4(address) => Some(*address.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect();
    let mtu = match optional("mtu") {
        Some(value) => value
            .parse()
            .ok()
            .filter(|mtu| (576..=DEFAULT_MTU).contains(mtu))
            .ok_or_else(|| invalid("mtu"))?,
        None => DEFAULT_MTU,
    };
    let interface = optional("interface").unwrap_or("GSMVPN").to_owned();
    if interface.is_empty()
        || interface.len() > 15
        || !interface.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(invalid("interface"));
    }

    Ok(Settings {
        engine: ClientEngineConfig {
            private_key,
            server_public_key,
            address,
            inner_mtu: mtu,
        },
        endpoint,
        network: ClientNetworkSettings {
            interface,
            address,
            ipv6: (Ipv4Route::cover_everything(&routes) && host_has_ipv6())
                .then(|| tunnel_core::tunnel_ipv6(address)),
            routes,
            dns,
            endpoint: *endpoint_v4.ip(),
            bypass,
            mtu,
        },
        no_device: optional("device") == Some("none"),
        wintun_path: optional("wintun").unwrap_or("wintun.dll").to_owned(),
    })
}

/// A host with IPv6 switched off cannot leak through it and cannot be given an
/// IPv6 address either.
fn host_has_ipv6() -> bool {
    UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn apply_commands(
    network: &ClientNetworkSettings,
    exceptions: &[ExceptionRoute],
) -> Vec<NetworkCommand> {
    if cfg!(target_os = "windows") {
        network.windows_apply(exceptions)
    } else {
        network.linux_apply(exceptions)
    }
}

fn rollback_commands(
    network: &ClientNetworkSettings,
    exceptions: &[ExceptionRoute],
) -> Vec<NetworkCommand> {
    if cfg!(target_os = "windows") {
        network.windows_rollback(exceptions)
    } else {
        network.linux_rollback(exceptions)
    }
}

/// Asks the host how it reaches the endpoint, before tunnel routes exist.
fn physical_route(endpoint: Ipv4Addr) -> Result<PhysicalRoute, ClientError> {
    let (command, parse): (NetworkCommand, fn(&str) -> Option<PhysicalRoute>) =
        if cfg!(target_os = "windows") {
            let script = format!(
                "$r = Find-NetRoute -RemoteIPAddress '{endpoint}' -ErrorAction Stop | \
                 Select-Object -Last 1; \"$($r.NextHop) $($r.InterfaceIndex)\""
            );
            (
                NetworkCommand {
                    program: "powershell.exe".to_owned(),
                    args: vec![
                        "-NoProfile".to_owned(),
                        "-NonInteractive".to_owned(),
                        "-Command".to_owned(),
                        script,
                    ],
                },
                tunnel_core::parse_windows_route,
            )
        } else {
            (
                NetworkCommand {
                    program: "ip".to_owned(),
                    args: vec![
                        "-4".to_owned(),
                        "route".to_owned(),
                        "get".to_owned(),
                        endpoint.to_string(),
                    ],
                },
                tunnel_core::parse_linux_route,
            )
        };
    let output = execute(&command).map_err(|error| ClientError::new("network", error))?;
    parse(&output).ok_or_else(|| ClientError::new("network", "no route to the VPN endpoint"))
}

fn execute(command: &NetworkCommand) -> Result<String, String> {
    let mut process = Command::new(&command.program);
    process.args(&command.args);
    let output = process
        .output()
        .map_err(|error| format!("{}: {error}", command.program))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let mut detail = String::from_utf8_lossy(&output.stderr).into_owned();
    if detail.trim().is_empty() {
        detail = String::from_utf8_lossy(&output.stdout).into_owned();
    }
    Err(format!(
        "{} {} failed: {}",
        command.program,
        command.args.join(" "),
        detail.trim().replace(['\r', '\n'], " ")
    ))
}

/// A newly created adapter may take a moment to accept configuration.
fn execute_with_retry(command: &NetworkCommand) -> Result<(), String> {
    let mut attempt = 1;
    loop {
        match execute(command) {
            Ok(_) => return Ok(()),
            Err(error) if attempt >= COMMAND_ATTEMPTS => return Err(error),
            Err(_) => {
                attempt += 1;
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(target_os = "windows")]
mod device {
    use std::{
        net::UdpSocket,
        sync::{Arc, Mutex},
        thread,
    };

    use tunnel_core::{ClientEngine, ClientNetworkSettings, TunnelDevice, WintunDevice};

    use super::{ClientError, lock};

    const RING_CAPACITY: u32 = 0x40_0000;

    pub struct Device {
        wintun: WintunDevice,
        reader: Option<thread::JoinHandle<()>>,
    }

    impl Device {
        pub fn open(network: &ClientNetworkSettings, dll: &str) -> Result<Self, ClientError> {
            let wintun = WintunDevice::create(
                dll,
                &network.interface,
                "GSM VPN",
                network.mtu,
                RING_CAPACITY,
            )
            .map_err(|error| ClientError::new("adapter", error))?;
            Ok(Self {
                wintun,
                reader: None,
            })
        }

        pub fn start_reader(
            &mut self,
            engine: Arc<Mutex<ClientEngine>>,
            socket: Arc<UdpSocket>,
        ) -> Result<(), ClientError> {
            let session = self
                .wintun
                .session()
                .map_err(|error| ClientError::new("adapter", error))?;
            self.reader = Some(thread::spawn(move || {
                // Ends when the session is shut down.
                while let Ok(packet) = session.receive_blocking() {
                    let datagram = lock(&engine).handle_tunnel_packet(packet.bytes());
                    if let Some(datagram) = datagram {
                        let _ = socket.send(&datagram);
                    }
                }
            }));
            Ok(())
        }

        pub fn write(&mut self, packet: &[u8]) {
            // A full ring drops the packet, as a congested link would.
            let _ = self.wintun.write_packet(packet);
        }

        pub fn close(mut self) {
            if let Ok(session) = self.wintun.session() {
                let _ = session.shutdown();
            }
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            let _ = self.wintun.close();
        }
    }
}

#[cfg(target_os = "linux")]
mod device {
    use std::{
        net::UdpSocket,
        sync::{Arc, Mutex},
        thread,
    };

    use tunnel_core::{ClientEngine, ClientNetworkSettings, LinuxTunDevice, TunnelDevice};

    use super::{ClientError, lock};

    pub struct Device {
        tun: LinuxTunDevice,
    }

    impl Device {
        pub fn open(network: &ClientNetworkSettings, _dll: &str) -> Result<Self, ClientError> {
            let tun = LinuxTunDevice::create(Some(&network.interface), network.mtu)
                .map_err(|error| ClientError::new("adapter", error))?;
            Ok(Self { tun })
        }

        pub fn start_reader(
            &mut self,
            engine: Arc<Mutex<ClientEngine>>,
            socket: Arc<UdpSocket>,
        ) -> Result<(), ClientError> {
            let mut reader = self
                .tun
                .try_clone()
                .map_err(|error| ClientError::new("adapter", error))?;
            // The blocking read ends with the process.
            thread::spawn(move || {
                let mut buffer = vec![0; usize::from(u16::MAX)];
                while let Ok(length) = reader.read_packet(&mut buffer) {
                    let datagram = lock(&engine).handle_tunnel_packet(&buffer[..length]);
                    if let Some(datagram) = datagram {
                        let _ = socket.send(&datagram);
                    }
                }
            });
            Ok(())
        }

        pub fn write(&mut self, packet: &[u8]) {
            let _ = self.tun.write_packet(packet);
        }

        pub fn close(mut self) {
            let _ = self.tun.close();
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod device {
    use std::{
        net::UdpSocket,
        sync::{Arc, Mutex},
    };

    use tunnel_core::{ClientEngine, ClientNetworkSettings};

    use super::ClientError;

    pub enum Device {}

    impl Device {
        pub fn open(_network: &ClientNetworkSettings, _dll: &str) -> Result<Self, ClientError> {
            Err(ClientError::new(
                "adapter",
                "this platform has no tunnel device support",
            ))
        }

        pub fn start_reader(
            &mut self,
            _engine: Arc<Mutex<ClientEngine>>,
            _socket: Arc<UdpSocket>,
        ) -> Result<(), ClientError> {
            match *self {}
        }

        pub fn write(&mut self, _packet: &[u8]) {
            match *self {}
        }

        pub fn close(self) {
            match self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_settings;

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    #[test]
    fn reads_settings_until_the_empty_line() {
        let input = format!(
            "private_key={KEY}\nserver_public_key={KEY}\nendpoint=192.0.2.1:51820\n\
             address=10.80.0.2/32\nroutes=0.0.0.0/1,128.0.0.0/1\ndns=1.1.1.1\ndevice=none\n\nstop\n"
        );
        let mut reader = input.as_bytes();
        let settings = read_settings(&mut reader).ok().unwrap();
        assert!(settings.no_device);
        assert_eq!(settings.network.routes.len(), 2);
        assert_eq!(reader, b"stop\n");
    }

    #[test]
    fn names_the_offending_key_without_echoing_secrets() {
        let input = "private_key=not-a-key\n\n";
        let error = read_settings(&mut input.as_bytes()).err().unwrap();
        assert_eq!(error.code, "config");
        assert_eq!(error.detail, "invalid private_key");
    }
}
