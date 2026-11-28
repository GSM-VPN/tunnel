#Requires -RunAsAdministrator
<#
Prepares a Windows host for the GSM VPN server: NAT for tunnel clients,
forwarding on the internet interface, and inbound firewall rules. Run once;
the settings persist. Safe to run again.

  -ReplaceExistingNat  remove other NetNat entries (Windows allows one NAT
                       network, so the former WireGuard NAT must go)
  -Remove              undo the NAT and firewall rules
#>
param(
  [int]$TcpPort = 0,
  [int]$UdpPort = 0,
  [string]$Network = "10.80.0.0/16",
  [string]$NatName = "gsm-tunnel",
  [switch]$ReplaceExistingNat,
  [switch]$Remove
)

$ErrorActionPreference = "Stop"
$tcpRule = "GSM VPN management (TCP)"
$udpRule = "GSM VPN tunnel (UDP)"

function Read-EnvPort {
  param([string]$Name, [int]$Fallback)
  $path = Join-Path $PSScriptRoot ".env"
  if (Test-Path $path) {
    $line = Get-Content $path | Where-Object { $_ -match "^\s*$Name\s*=" } | Select-Object -Last 1
    if ($line) { return [int](($line -split "=", 2)[1].Trim().Trim('"')) }
  }
  return $Fallback
}

Get-NetFirewallRule -DisplayName $tcpRule, $udpRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if ($Remove) {
  Get-NetNat -Name $NatName -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
  Write-Host "Removed NAT and firewall rules."
  return
}

if (-not $TcpPort) { $TcpPort = Read-EnvPort -Name "HTTP_PORT" -Fallback 8081 }
if (-not $UdpPort) { $UdpPort = Read-EnvPort -Name "INTERNAL_UDP_PORT" -Fallback 51820 }

$others = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne $NatName })
if ($others.Count -gt 0) {
  $list = ($others | ForEach-Object { "$($_.Name) ($($_.InternalIPInterfaceAddressPrefix))" }) -join ", "
  if (-not $ReplaceExistingNat) {
    throw "Another NAT exists: $list. If nothing else uses it (the former WireGuard server, Docker, Hyper-V), rerun with -ReplaceExistingNat."
  }
  Write-Host "Removing NAT: $list"
  $others | Remove-NetNat -Confirm:$false
}

$nat = Get-NetNat -Name $NatName -ErrorAction SilentlyContinue
if ($nat -and $nat.InternalIPInterfaceAddressPrefix -ne $Network) {
  $nat | Remove-NetNat -Confirm:$false
  $nat = $null
}
if (-not $nat) {
  New-NetNat -Name $NatName -InternalIPInterfaceAddressPrefix $Network | Out-Null
}

$route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" |
  Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
Set-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled

$parameters = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
$wasEnabled = (Get-ItemProperty $parameters).IPEnableRouter -eq 1
New-ItemProperty -Path $parameters -Name "IPEnableRouter" -Value 1 -PropertyType DWord -Force | Out-Null

New-NetFirewallRule -DisplayName $tcpRule -Direction Inbound -Protocol TCP -LocalPort $TcpPort -Action Allow | Out-Null
New-NetFirewallRule -DisplayName $udpRule -Direction Inbound -Protocol UDP -LocalPort $UdpPort -Action Allow | Out-Null

Write-Host "NAT '$NatName' for $Network, forwarding on '$($route.InterfaceAlias)', inbound TCP $TcpPort and UDP $UdpPort."
if (-not $wasEnabled) {
  Write-Warning "IP routing was just enabled. Restart Windows before testing."
}
