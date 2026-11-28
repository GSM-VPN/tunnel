//! Unix Domain Socket server for the Rust Core management plane.

use std::{
    io,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};

const IPC_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

use crate::{
    MAX_MANAGEMENT_FRAME_SIZE, ManagementRequest, ManagementService, Metrics, server_runtime::lock,
};

/// Single-request Unix IPC server for the Rust Core.
pub struct UnixManagementServer {
    listener: UnixListener,
    socket_path: PathBuf,
    service: Arc<Mutex<ManagementService>>,
    owner_uid: u32,
    allow_mutations: bool,
}

impl UnixManagementServer {
    /// Binds a local Unix socket to the explicit management path.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the path cannot be removed or bound.
    pub fn bind(path: impl AsRef<Path>, service: ManagementService) -> io::Result<Self> {
        Self::bind_with_policy(path, service, true)
    }

    /// Binds a socket for a service that the data plane also uses.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the path cannot be removed or bound.
    pub fn bind_shared(
        path: impl AsRef<Path>,
        service: Arc<Mutex<ManagementService>>,
    ) -> io::Result<Self> {
        let mut server =
            Self::bind_with_policy(path, ManagementService::new(0, Metrics::default()), true)?;
        server.service = service;
        Ok(server)
    }

    /// Binds a socket with an explicit mutating-operation policy.
    ///
    /// Read-only mode still permits health, statistics, and session reads, but
    /// rejects engine, peer, session mutation, and configuration operations.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the path cannot be removed, bound, or inspected.
    pub fn bind_with_policy(
        path: impl AsRef<Path>,
        service: ManagementService,
        allow_mutations: bool,
    ) -> io::Result<Self> {
        let socket_path = path.as_ref().to_path_buf();
        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        let owner_uid = std::fs::metadata(&socket_path)?.uid();
        Ok(Self {
            listener,
            socket_path,
            service: Arc::new(Mutex::new(service)),
            owner_uid,
            allow_mutations,
        })
    }

    /// Accepts and handles one request, then returns to the caller.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for transport failures. Malformed requests are
    /// rejected by closing only the current connection.
    pub fn serve_once(&mut self) -> io::Result<()> {
        let (mut stream, _) = self.listener.accept()?;
        if !peer_is_owner(&stream, self.owner_uid)? {
            return Ok(());
        }
        stream.set_read_timeout(Some(IPC_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IPC_IO_TIMEOUT))?;
        let Ok(frame) = read_frame(&mut stream) else {
            return Ok(());
        };
        let Ok(request) = ManagementRequest::decode(&frame) else {
            return Ok(());
        };
        let response = lock(&self.service).handle_with_permissions(
            &request,
            SystemTime::now(),
            self.allow_mutations,
        );
        let encoded = response.encode().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "response exceeds IPC limit")
        })?;
        stream.write_all(&encoded)
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn peer_is_owner(stream: &UnixStream, owner_uid: u32) -> io::Result<bool> {
    use std::{mem::MaybeUninit, os::fd::AsRawFd};

    let mut credentials = MaybeUninit::<libc::ucred>::zeroed();
    let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "credential size overflow"))?;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let credentials = unsafe { credentials.assume_init() };
    Ok(credentials.uid == owner_uid)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn peer_is_owner(_stream: &UnixStream, _owner_uid: u32) -> io::Result<bool> {
    // The 0600 socket mode remains the authorization boundary on Unix hosts
    // without a stable standard-library peer-credential API.
    Ok(true)
}

impl Drop for UnixManagementServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_MANAGEMENT_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame too large",
        ));
    }
    let mut frame = vec![0; 4 + length];
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..])?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };

    use super::UnixManagementServer;
    use crate::{
        ManagementRequest, ManagementService, Metrics, OPERATION_GET_HEALTH, OPERATION_START,
        STATUS_FORBIDDEN,
    };

    #[test]
    fn serves_health_request_over_unix_socket() {
        let path =
            std::env::temp_dir().join(format!("gsm-tunnel-test-{}.sock", std::process::id()));
        let mut server =
            UnixManagementServer::bind(&path, ManagementService::new(4, Metrics::default()))
                .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let handle = std::thread::spawn(move || server.serve_once());
        let mut client = UnixStream::connect(&path).unwrap();
        let request = ManagementRequest {
            version: 1,
            request_id: 9,
            operation: OPERATION_GET_HEALTH,
            payload: Vec::new(),
        };
        client.write_all(&request.encode().unwrap()).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let response_length = u32::from_be_bytes(prefix) as usize;
        let mut response = vec![0; 4 + response_length];
        response[..4].copy_from_slice(&prefix);
        client.read_exact(&mut response[4..]).unwrap();
        let decoded = crate::ManagementResponse::decode(&response).unwrap();
        assert_eq!(decoded.request_id, 9);
        assert_eq!(decoded.status, 503);
        assert_eq!(decoded.payload, b"uninitialized");
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn read_only_socket_rejects_mutating_requests() {
        let path = std::env::temp_dir().join(format!(
            "gsm-tunnel-read-only-test-{}.sock",
            std::process::id()
        ));
        let mut server = UnixManagementServer::bind_with_policy(
            &path,
            ManagementService::new(4, Metrics::default()),
            false,
        )
        .unwrap();
        let handle = std::thread::spawn(move || server.serve_once());
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .write_all(
                &ManagementRequest {
                    version: 1,
                    request_id: 10,
                    operation: OPERATION_START,
                    payload: Vec::new(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();

        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let response_length = u32::from_be_bytes(prefix) as usize;
        let mut response = vec![0; 4 + response_length];
        response[..4].copy_from_slice(&prefix);
        client.read_exact(&mut response[4..]).unwrap();
        let decoded = crate::ManagementResponse::decode(&response).unwrap();
        assert_eq!(decoded.request_id, 10);
        assert_eq!(decoded.status, STATUS_FORBIDDEN);
        assert_eq!(decoded.payload, Vec::<u8>::new());
        handle.join().unwrap().unwrap();
    }
}
