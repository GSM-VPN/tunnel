# Windows deployment status

This repository is not ready to run as a VPN server on Windows yet. The current
Go controller and Rust Core communicate through Unix domain sockets, and the
Core executable only starts on Unix. The Windows Wintun adapter is present, but
packet forwarding, controller IPC, and a Windows service entry point are not
implemented. Building Windows binaries alone would produce a Core that exits
at startup, so do not install it as a production service.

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
service. Once Windows IPC and the service/data-plane integration are complete,
the Windows deployment steps can be added here.
