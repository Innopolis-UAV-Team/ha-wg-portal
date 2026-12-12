# client-win: switch between the plain WireGuard tunnel "lab" and the managed wgp-client service (run.ps1).
# Expects C:\Windows\Temp\wgp-client.exe and C:\Windows\Temp\wgp.conf for -Mode managed.
param([Parameter(Mandatory)][ValidateSet('managed', 'plain')][string]$Mode)
$ErrorActionPreference = 'Stop'
$wg = "$env:ProgramFiles\WireGuard\wireguard.exe"
$dir = "$env:ProgramData\wgp-client"
$nic = (Get-NetIPAddress -IPAddress 192.168.77.101).InterfaceIndex

if (Get-Service wgp-client -ErrorAction SilentlyContinue) {
    & "$dir\wgp-client.exe" uninstall
    if ($LASTEXITCODE) { throw 'wgp-client uninstall failed' }
}
if ($Mode -eq 'managed') {
    # both claim the VPN subnet
    if (Get-Service 'WireGuardTunnel$lab' -ErrorAction SilentlyContinue) { & $wg /uninstalltunnelservice lab; Start-Sleep -Seconds 3 }
    # the echo 198.18.0.50 sits behind infra: a default route via infra on the lab NIC, so "direct" (split tunnel)
    # reaches it too. WinRM uses the Default Switch subnet and is unaffected.
    Set-NetIPInterface -InterfaceIndex $nic -InterfaceMetric 1
    if (-not (Get-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -ErrorAction SilentlyContinue)) {
        New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -NextHop 192.168.77.50 -RouteMetric 0 | Out-Null
    }
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item C:\Windows\Temp\wgp-client.exe, C:\Windows\Temp\wgp.conf $dir -Force
    & "$dir\wgp-client.exe" install --config "$dir\wgp.conf"
    if ($LASTEXITCODE) { throw 'wgp-client install failed' }
} else {
    Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -Confirm:$false -ErrorAction SilentlyContinue
    if (-not (Get-Service 'WireGuardTunnel$lab' -ErrorAction SilentlyContinue)) {
        & $wg /installtunnelservice "$env:ProgramData\lab\lab.conf"
    }
}
"done $Mode"
