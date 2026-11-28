//! Rust Tunnel Core process entrypoint.

#[cfg(any(unix, target_os = "windows"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{Arc, Mutex};

    let identity = tunnel_core::ServerIdentity::from_env().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid SERVER_PRIVATE_KEY: {error:?}"),
        )
    })?;
    #[cfg(unix)]
    let socket_path = std::env::var("TUNNEL_CORE_IPC_SOCKET")
        .unwrap_or_else(|_| "/tmp/gsm-tunnel-core.sock".to_owned());
    #[cfg(target_os = "windows")]
    let socket_path =
        std::env::var("TUNNEL_CORE_IPC_SOCKET").unwrap_or_else(|_| "gsm-tunnel-core".to_owned());
    let max_peers = std::env::var("TUNNEL_CORE_MAX_PEERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(216);
    let service = Arc::new(Mutex::new(tunnel_core::ManagementService::new(
        max_peers,
        tunnel_core::Metrics::default(),
    )));
    tunnel_core::install_server_data_plane(&service, identity, device_factory());
    exit_with_parent();

    #[cfg(unix)]
    {
        let mut server = tunnel_core::UnixManagementServer::bind_shared(socket_path, service)?;
        loop {
            server.serve_once()?;
        }
    }
    #[cfg(target_os = "windows")]
    {
        let mut server = tunnel_core::WindowsManagementServer::bind_shared(&socket_path, service)?;
        loop {
            server.serve_once()?;
        }
    }
}

/// With `TUNNEL_CORE_EXIT_ON_STDIN_CLOSE`, ends the process when the parent's
/// end of standard input closes.
#[cfg(any(unix, target_os = "windows"))]
fn exit_with_parent() {
    if std::env::var_os("TUNNEL_CORE_EXIT_ON_STDIN_CLOSE").is_none() {
        return;
    }
    std::thread::spawn(|| {
        let mut input = std::io::stdin().lock();
        let _ = std::io::copy(&mut input, &mut std::io::sink());
        std::process::exit(0);
    });
}

/// `TUNNEL_CORE_DEVICE=discard` runs handshakes without forwarding traffic.
#[cfg(any(unix, target_os = "windows"))]
fn device_factory() -> tunnel_core::DeviceFactory {
    let discard = std::env::var("TUNNEL_CORE_DEVICE").is_ok_and(|value| value == "discard");
    Box::new(move |config| {
        if discard {
            eprintln!("TUNNEL_CORE_DEVICE=discard: no traffic will be forwarded");
            return Ok(tunnel_core::DiscardDevice::pair(config));
        }
        open_tun(config)
    })
}

#[cfg(target_os = "linux")]
fn open_tun(config: &tunnel_core::TunnelNetworkConfig) -> Result<tunnel_core::DevicePair, String> {
    use tunnel_core::TunnelDevice;

    let name = std::env::var("TUNNEL_CORE_TUN_NAME").unwrap_or_else(|_| "gsm0".to_owned());
    let mtu = tunnel_core::inner_mtu(config);
    let writer = tunnel_core::LinuxTunDevice::create(Some(&name), mtu)
        .map_err(|error| format!("create TUN device {name}: {error}"))?;
    let reader = writer
        .try_clone()
        .map_err(|error| format!("duplicate TUN device: {error}"))?;
    let address = format!("{}/{}", config.server_ipv4, config.ipv4_prefix);
    let interface = writer.name().to_owned();
    debug_assert_eq!(writer.mtu(), mtu);
    for args in [
        vec!["addr", "replace", &address, "dev", &interface],
        vec![
            "link",
            "set",
            "dev",
            &interface,
            "mtu",
            &mtu.to_string(),
            "up",
        ],
    ] {
        let status = std::process::Command::new("ip")
            .args(&args)
            .status()
            .map_err(|error| format!("run ip: {error}"))?;
        if !status.success() {
            return Err(format!("ip {} failed with {status}", args.join(" ")));
        }
    }
    Ok(tunnel_core::DevicePair {
        reader: Some(Box::new(reader)),
        writer: Box::new(writer),
    })
}

/// Creates the Wintun adapter and gives it the server's tunnel address.
/// Forwarding to the internet and NAT are host settings made by
/// `deploy/windows/setup-network.ps1`.
#[cfg(target_os = "windows")]
fn open_tun(config: &tunnel_core::TunnelNetworkConfig) -> Result<tunnel_core::DevicePair, String> {
    let name = std::env::var("TUNNEL_CORE_TUN_NAME").unwrap_or_else(|_| "gsm0".to_owned());
    let dll = match std::env::var_os("TUNNEL_CORE_WINTUN_DLL") {
        Some(path) => std::path::PathBuf::from(path),
        None => std::env::current_exe()
            .map_err(|error| format!("locate wintun.dll: {error}"))?
            .with_file_name("wintun.dll"),
    };
    let writer = tunnel_core::WintunDevice::create(
        &dll,
        &name,
        "GSM VPN Server",
        tunnel_core::inner_mtu(config),
        0x40_0000,
    )
    .map_err(|error| {
        format!(
            "create Wintun adapter {name} with {} (run as administrator): {error}",
            dll.display()
        )
    })?;
    let reader = writer
        .reader()
        .map_err(|error| format!("open Wintun reader: {error}"))?;
    let mask = u32::MAX
        .checked_shl(32 - u32::from(config.ipv4_prefix))
        .unwrap_or(0);
    for args in [
        vec![
            "interface".to_owned(),
            "ipv4".to_owned(),
            "set".to_owned(),
            "address".to_owned(),
            format!("name={name}"),
            "source=static".to_owned(),
            format!("address={}", config.server_ipv4),
            format!("mask={}", std::net::Ipv4Addr::from(mask)),
        ],
        vec![
            "interface".to_owned(),
            "ipv4".to_owned(),
            "set".to_owned(),
            "interface".to_owned(),
            format!("interface={name}"),
            "forwarding=enabled".to_owned(),
        ],
    ] {
        netsh(&args)?;
    }
    Ok(tunnel_core::DevicePair {
        reader: Some(Box::new(reader)),
        writer: Box::new(writer),
    })
}

/// A newly created adapter may take a moment to accept configuration.
#[cfg(target_os = "windows")]
fn netsh(args: &[String]) -> Result<(), String> {
    let mut attempt = 1;
    loop {
        let output = std::process::Command::new("netsh")
            .args(args)
            .output()
            .map_err(|error| format!("run netsh: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        if attempt == 5 {
            return Err(format!(
                "netsh {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout).trim()
            ));
        }
        attempt += 1;
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_tun(_config: &tunnel_core::TunnelNetworkConfig) -> Result<tunnel_core::DevicePair, String> {
    Err("the VPN server data plane requires Linux or Windows".to_owned())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn main() {
    eprintln!("tunnel-core currently requires a Unix Domain Socket platform");
    std::process::exit(1);
}
