#![cfg(target_os = "linux")]
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

use crate::{DeviceError, TunnelDevice};

const IFNAMSIZ: usize = 16;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; IFNAMSIZ],
    flags: libc::c_short,
}

/// Linux TUN device backed by `/dev/net/tun`.
pub struct LinuxTunDevice {
    file: Option<File>,
    name: String,
    mtu: usize,
}

impl LinuxTunDevice {
    /// Creates and attaches a TUN device without packet-information headers.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError::Io`] when the device cannot be opened or the
    /// kernel rejects the TUN ioctl.
    pub fn create(requested_name: Option<&str>, mtu: usize) -> Result<Self, DeviceError> {
        if mtu == 0 {
            return Err(DeviceError::Io(std::io::ErrorKind::InvalidInput));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|error| DeviceError::Io(error.kind()))?;

        let requested_name = requested_name.unwrap_or("gsm0");
        validate_interface_name(requested_name)?;
        let name = CString::new(requested_name)
            .map_err(|_| DeviceError::Io(std::io::ErrorKind::InvalidInput))?;
        let bytes = name.as_bytes_with_nul();

        let mut request = IfReq {
            name: [0; IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI,
        };
        for (destination, source) in request.name.iter_mut().zip(bytes) {
            *destination = (*source).cast_signed();
        }

        // SAFETY: `request` has the kernel-defined ifreq prefix layout and
        // remains valid for the duration of the ioctl call.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &request) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            return Err(DeviceError::Io(error.kind()));
        }

        let actual_name = request
            .name
            .iter()
            .take_while(|byte| **byte != 0)
            .map(|byte| (*byte).cast_unsigned())
            .collect::<Vec<_>>();
        let actual_name = String::from_utf8(actual_name)
            .map_err(|_| DeviceError::Io(std::io::ErrorKind::InvalidData))?;

        Ok(Self {
            file: Some(file),
            name: actual_name,
            mtu,
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns a second handle to the same interface, so that one thread can
    /// block on reads while another writes. The interface is removed when the
    /// last handle closes.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError`] when the device is closed or the descriptor
    /// cannot be duplicated.
    pub fn try_clone(&self) -> Result<Self, DeviceError> {
        let file = self
            .file
            .as_ref()
            .ok_or(DeviceError::Closed)?
            .try_clone()
            .map_err(|error| DeviceError::Io(error.kind()))?;
        Ok(Self {
            file: Some(file),
            name: self.name.clone(),
            mtu: self.mtu,
        })
    }

    /// Configures non-blocking packet I/O for event-loop based integrations.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceError::Io`] when the file descriptor flags cannot be
    /// read or updated.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), DeviceError> {
        let file = self.file.as_ref().ok_or(DeviceError::Closed)?;
        let descriptor = file.as_raw_fd();
        // SAFETY: `descriptor` is an open file descriptor owned by `file`.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
        if flags < 0 {
            return Err(DeviceError::Io(std::io::Error::last_os_error().kind()));
        }
        let updated = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        // SAFETY: `descriptor` remains valid while `file` is borrowed.
        if unsafe { libc::fcntl(descriptor, libc::F_SETFL, updated) } < 0 {
            return Err(DeviceError::Io(std::io::Error::last_os_error().kind()));
        }
        Ok(())
    }
}

fn validate_interface_name(name: &str) -> Result<(), DeviceError> {
    if name.is_empty() || name.as_bytes().contains(&0) || name.len() >= IFNAMSIZ {
        return Err(DeviceError::Io(std::io::ErrorKind::InvalidInput));
    }
    Ok(())
}

impl Drop for LinuxTunDevice {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl TunnelDevice for LinuxTunDevice {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet(&mut self, buffer: &mut [u8]) -> Result<usize, DeviceError> {
        let file = self.file.as_mut().ok_or(DeviceError::Closed)?;
        file.read(buffer)
            .map_err(|error| DeviceError::Io(error.kind()))
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<usize, DeviceError> {
        if packet.len() > self.mtu {
            return Err(DeviceError::PacketTooLarge {
                actual: packet.len(),
                mtu: self.mtu,
            });
        }
        let file = self.file.as_mut().ok_or(DeviceError::Closed)?;
        file.write(packet)
            .map_err(|error| DeviceError::Io(error.kind()))
    }

    fn close(&mut self) -> Result<(), DeviceError> {
        self.file.take();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::validate_interface_name;
    use crate::DeviceError;

    #[test]
    fn validates_linux_interface_name_before_ioctl() {
        assert!(matches!(
            validate_interface_name(""),
            Err(DeviceError::Io(std::io::ErrorKind::InvalidInput))
        ));
        assert!(matches!(
            validate_interface_name("bad\0name"),
            Err(DeviceError::Io(std::io::ErrorKind::InvalidInput))
        ));
        assert!(matches!(
            validate_interface_name("1234567890123456"),
            Err(DeviceError::Io(std::io::ErrorKind::InvalidInput))
        ));
        assert!(validate_interface_name("gsm0").is_ok());
    }
}
