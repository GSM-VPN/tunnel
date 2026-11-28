//! Threads that connect [`ServerEngine`] to a UDP socket and a TUN device.

use std::{
    net::{Ipv4Addr, UdpSocket},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    thread,
    time::{Duration, Instant, SystemTime},
};

use crate::protocol::HEADER_SIZE;
use crate::{
    AEAD_TAG_SIZE, MAX_PACKET_SIZE, ManagementService, ServerEngine, ServerEngineConfig,
    ServerIdentity, ServerOutput, TunnelDevice, TunnelNetworkConfig,
};

const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// A tunnel device split into independent read and write handles.
pub struct DevicePair {
    /// `None` when the device never produces packets.
    pub reader: Option<Box<dyn TunnelDevice + Send>>,
    pub writer: Box<dyn TunnelDevice + Send>,
}

/// Creates the device once the network configuration is known.
pub type DeviceFactory =
    Box<dyn FnMut(&TunnelNetworkConfig) -> Result<DevicePair, String> + Send + 'static>;

/// A device that discards every packet. It lets the control plane and the
/// handshake run on hosts without TUN support; it forwards no traffic.
pub struct DiscardDevice {
    mtu: usize,
}

impl TunnelDevice for DiscardDevice {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet(&mut self, _buffer: &mut [u8]) -> Result<usize, crate::DeviceError> {
        Err(crate::DeviceError::WouldBlock)
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<usize, crate::DeviceError> {
        Ok(packet.len())
    }

    fn close(&mut self) -> Result<(), crate::DeviceError> {
        Ok(())
    }
}

impl DiscardDevice {
    #[must_use]
    pub fn pair(config: &TunnelNetworkConfig) -> DevicePair {
        DevicePair {
            reader: None,
            writer: Box::new(Self {
                mtu: inner_mtu(config),
            }),
        }
    }
}

/// Largest inner packet that fits one tunnel datagram.
#[must_use]
pub fn inner_mtu(config: &TunnelNetworkConfig) -> usize {
    config.mtu.min(MAX_PACKET_SIZE) - HEADER_SIZE - AEAD_TAG_SIZE
}

/// Makes `Start` on the management service begin forwarding packets.
///
/// The threads start once and then follow the service state: after `Stop`
/// every session is ended and datagrams are ignored until the next `Start`.
pub fn install_server_data_plane(
    service: &Arc<Mutex<ManagementService>>,
    identity: ServerIdentity,
    mut device_factory: DeviceFactory,
) {
    let weak = Arc::downgrade(service);
    let mut identity = Some(identity);
    let mut running_config: Option<TunnelNetworkConfig> = None;
    let starter = Box::new(move |config: &TunnelNetworkConfig| {
        if let Some(current) = &running_config {
            return if current == config {
                Ok(())
            } else {
                Err("restart the process to change the network configuration".to_owned())
            };
        }
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, config.udp_port))
            .map_err(|error| format!("bind UDP port {}: {error}", config.udp_port))?;
        socket
            .set_read_timeout(Some(POLL_INTERVAL))
            .map_err(|error| format!("configure UDP socket: {error}"))?;
        let device = device_factory(config)?;
        let identity = identity
            .take()
            .ok_or_else(|| "server identity is no longer available".to_owned())?;
        spawn(weak.clone(), identity, config, socket, device)?;
        running_config = Some(config.clone());
        Ok(())
    });
    lock(service).set_data_plane(starter);
}

fn spawn(
    service: Weak<Mutex<ManagementService>>,
    identity: ServerIdentity,
    config: &TunnelNetworkConfig,
    socket: UdpSocket,
    device: DevicePair,
) -> Result<(), String> {
    // `Start` holds the service lock here, so metrics are attached lazily by
    // the network thread.
    let engine_config = ServerEngineConfig {
        network: config.ipv4_network,
        prefix: config.ipv4_prefix,
        server_address: config.server_ipv4,
        inner_mtu: inner_mtu(config),
    };
    let socket = Arc::new(socket);
    let engine: Arc<Mutex<Option<ServerEngine>>> = Arc::new(Mutex::new(None));
    let DevicePair { reader, mut writer } = device;

    if let Some(mut reader) = reader {
        let engine = Arc::clone(&engine);
        let socket = Arc::clone(&socket);
        let service = service.clone();
        thread::Builder::new()
            .name("tun-reader".to_owned())
            .spawn(move || {
                let mut buffer = vec![0; usize::from(u16::MAX)];
                loop {
                    let length = match reader.read_packet(&mut buffer) {
                        Ok(length) => length,
                        Err(crate::DeviceError::Closed) => break,
                        Err(error) => {
                            eprintln!("tunnel device read failed: {error}");
                            thread::sleep(POLL_INTERVAL);
                            continue;
                        }
                    };
                    let Some(service) = service.upgrade() else {
                        break;
                    };
                    let outgoing = lock(&engine).as_mut().and_then(|engine| {
                        engine.handle_tunnel_packet(
                            &mut *lock(&service),
                            &buffer[..length],
                            SystemTime::now(),
                        )
                    });
                    if let Some((datagram, endpoint)) = outgoing {
                        // A single unreachable peer must not stop forwarding.
                        let _ = socket.send_to(&datagram, endpoint);
                    }
                }
            })
            .map_err(|error| format!("start tunnel reader: {error}"))?;
    }

    thread::Builder::new()
        .name("udp".to_owned())
        .spawn(move || {
            let metrics = match service.upgrade() {
                Some(service) => lock(&service).metrics(),
                None => return,
            };
            *lock(&engine) = Some(ServerEngine::new(identity, engine_config, metrics));
            // Room for an oversized datagram, so that it is rejected, not cut.
            let mut buffer = vec![0; MAX_PACKET_SIZE + 1];
            let mut last_tick = Instant::now();
            loop {
                let received = socket.recv_from(&mut buffer);
                let Some(service) = service.upgrade() else {
                    break;
                };
                if let Ok((length, source)) = received {
                    let output = lock(&engine).as_mut().map(|engine| {
                        engine.handle_datagram(
                            &mut *lock(&service),
                            source,
                            &buffer[..length],
                            Instant::now(),
                            SystemTime::now(),
                        )
                    });
                    match output {
                        Some(ServerOutput::Reply(datagram, endpoint)) => {
                            let _ = socket.send_to(&datagram, endpoint);
                        }
                        Some(ServerOutput::Deliver(packet)) => write(&mut *writer, &packet),
                        Some(ServerOutput::Answer { reply, deliver }) => {
                            if let Some((datagram, endpoint)) = reply {
                                let _ = socket.send_to(&datagram, endpoint);
                            }
                            if let Some(packet) = deliver {
                                write(&mut *writer, &packet);
                            }
                        }
                        Some(ServerOutput::Nothing) | None => {}
                    }
                }
                if last_tick.elapsed() >= POLL_INTERVAL {
                    last_tick = Instant::now();
                    let notices = lock(&engine).as_mut().map_or_else(Vec::new, |engine| {
                        engine.tick(&mut *lock(&service), last_tick, SystemTime::now())
                    });
                    for (datagram, endpoint) in notices {
                        let _ = socket.send_to(&datagram, endpoint);
                    }
                }
            }
        })
        .map_err(|error| format!("start UDP worker: {error}"))?;
    Ok(())
}

fn write(device: &mut (dyn TunnelDevice + Send), packet: &[u8]) {
    if let Err(error) = device.write_packet(packet) {
        eprintln!("tunnel device write failed: {error}");
    }
}

/// The protected state stays consistent across a panic in another thread
/// because every update is a single collection operation.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
