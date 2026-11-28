//! Windows named-pipe server for the Rust Core management plane.

use std::{
    io,
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use interprocess::{
    local_socket::{GenericNamespaced, ListenerOptions, prelude::*},
    os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
};
use widestring::U16CString;

use crate::{
    MAX_MANAGEMENT_FRAME_SIZE, ManagementRequest, ManagementService, Metrics, server_runtime::lock,
};

/// Single-request named-pipe server for the Rust Core.
pub struct WindowsManagementServer {
    listener: LocalSocketListener,
    service: Arc<Mutex<ManagementService>>,
    allow_mutations: bool,
}

impl WindowsManagementServer {
    /// Binds a local named pipe. Access is limited to the pipe owner's token;
    /// run the Go Controller under the same service account.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe cannot be created.
    pub fn bind(name: &str, service: ManagementService) -> io::Result<Self> {
        Self::bind_with_policy(name, service, true)
    }

    /// Binds a pipe for a service that the data plane also uses.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe cannot be created.
    pub fn bind_shared(name: &str, service: Arc<Mutex<ManagementService>>) -> io::Result<Self> {
        let placeholder = ManagementService::new(0, Metrics::default());
        let mut server = Self::bind_with_policy(name, placeholder, true)?;
        server.service = service;
        Ok(server)
    }

    /// Binds a named pipe with an explicit mutating-operation policy.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe cannot be created.
    pub fn bind_with_policy(
        name: &str,
        service: ManagementService,
        allow_mutations: bool,
    ) -> io::Result<Self> {
        let name = name.to_ns_name::<GenericNamespaced>()?;
        let sddl = U16CString::from_str("D:P(A;;GA;;;OW)").map_err(io::Error::other)?;
        let descriptor = SecurityDescriptor::deserialize(sddl.as_ucstr())?;
        let listener = ListenerOptions::new()
            .name(name)
            .security_descriptor(descriptor)
            .create_sync()?;
        Ok(Self {
            listener,
            service: Arc::new(Mutex::new(service)),
            allow_mutations,
        })
    }

    /// Accepts and handles one request, then returns to the caller.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for transport failures.
    pub fn serve_once(&mut self) -> io::Result<()> {
        let mut stream = self.listener.accept()?;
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

fn read_frame(stream: &mut impl Read) -> io::Result<Vec<u8>> {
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
