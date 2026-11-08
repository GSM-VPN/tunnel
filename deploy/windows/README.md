# Windows deployment status

Windows named-pipe IPC is implemented for the Go Controller and Rust Core.
However, this repository is not ready to run as a VPN server on Windows yet.
The Wintun adapter exists, but end-to-end packet forwarding and a Windows
service entry point are not implemented. Do not install it as a production VPN
service.

## Install the language toolchains

Install Node.js/npm and Windows App Installer (which provides `winget`). From
the repository root, install both Go and Rust/Cargo with:

```powershell
npm run lang:install
```

Or install one toolchain:

```powershell
npm run lang:go
npm run lang:rust
```

Open a new terminal after installation so the updated `PATH` is loaded. These
commands install the language toolchains; they do not install a Windows VPN
service. The named pipe defaults to `gsm-tunnel-core` (Windows pipe path
`\\.\pipe\gsm-tunnel-core`). The Core and Controller must run under the same
Windows service account because pipe access is restricted to its owner.
