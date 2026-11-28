#Requires -RunAsAdministrator
<#
Installs the GSM VPN server from this folder and starts it at every boot as
SYSTEM. Run again to update. The installed .env and server key are kept.
#>
param(
  [string]$InstallDirectory = "C:\GSM-VPN",
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$taskName = "GSM VPN Server"

if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $taskName
}
# The Tunnel Core exits by itself when the server process ends.
Get-Process -Name "gsm-vpn-server" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2

if ($Uninstall) {
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "Removed the scheduled task. Files remain in $InstallDirectory."
  return
}

$files = "gsm-vpn-server.exe", "tunnel-core.exe", "wintun.dll", "setup-network.ps1", "run-vpn-server.cmd"
foreach ($file in $files) {
  if (-not (Test-Path (Join-Path $PSScriptRoot $file))) {
    throw "$file is missing from $PSScriptRoot."
  }
}
New-Item -ItemType Directory -Force -Path $InstallDirectory | Out-Null
# The directory holds the shared secret and the server key: SYSTEM and
# Administrators only. SIDs work on every display language.
& icacls $InstallDirectory /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict $InstallDirectory." }

$source = (Resolve-Path $PSScriptRoot).Path
$target = (Resolve-Path $InstallDirectory).Path
if ($source -ne $target) {
  foreach ($file in $files) {
    Copy-Item (Join-Path $source $file) $target -Force
  }
  $environment = Join-Path $target ".env"
  if (-not (Test-Path $environment)) {
    $prepared = Join-Path $source ".env"
    if (-not (Test-Path $prepared)) {
      throw "Create .env next to this script (see gsm-vpn.env.example) and run again."
    }
    Copy-Item $prepared $environment
  }
}
if (-not (Test-Path (Join-Path $target ".env"))) {
  throw "Create $target\.env (see gsm-vpn.env.example) and run again."
}

$action = New-ScheduledTaskAction -Execute (Join-Path $target "run-vpn-server.cmd") -WorkingDirectory $target
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal `
  -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host "Started '$taskName'. Log: $target\vpn-server.log"
