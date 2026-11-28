<#
Builds a folder that can be copied to a Windows server and installed there.

  -WintunDll  path to the amd64 wintun.dll from https://www.wintun.net/
#>
param(
  [string]$Output = "",
  [string]$WintunDll = ""
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $Output) { $Output = Join-Path $root "dist\windows-server" }
New-Item -ItemType Directory -Force -Path $Output | Out-Null
Push-Location $root
try {
  # Linked statically so that the server needs no Visual C++ redistributable.
  $previousFlags = $env:RUSTFLAGS
  $env:RUSTFLAGS = "-C target-feature=+crt-static"
  cargo build --release --locked --package tunnel-core --bin tunnel-core
  $env:RUSTFLAGS = $previousFlags
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed." }
  $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
  Copy-Item (Join-Path $target "release\tunnel-core.exe") $Output -Force

  go build -trimpath -o (Join-Path $Output "gsm-vpn-server.exe") ./cmd/vpn-server
  if ($LASTEXITCODE -ne 0) { throw "go build failed." }

  foreach ($file in "setup-network.ps1", "install-service.ps1", "run-vpn-server.cmd", "gsm-vpn.env.example", "README.md") {
    Copy-Item (Join-Path $root "deploy\windows\$file") $Output -Force
  }
  if ($WintunDll) { Copy-Item $WintunDll (Join-Path $Output "wintun.dll") -Force }
} finally {
  Pop-Location
}

if (-not (Test-Path (Join-Path $Output "wintun.dll"))) {
  Write-Warning "Add wintun.dll (amd64, from https://www.wintun.net/) to $Output before installing."
}
Write-Host "Windows server folder: $Output"
