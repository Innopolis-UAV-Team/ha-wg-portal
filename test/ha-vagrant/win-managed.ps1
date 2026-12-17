# client-win: switch between the plain WireGuard tunnel "lab" and InnoAccess, the managed client (run.ps1).
# Expects C:\Windows\Temp\innoaccess.msi and C:\Windows\Temp\wgp.conf for -Mode managed.
param([Parameter(Mandatory)][ValidateSet('managed', 'plain')][string]$Mode)
$ErrorActionPreference = 'Stop'
$wg = "$env:ProgramFiles\WireGuard\wireguard.exe"
$dir = "$env:ProgramFiles\InnoAccess"
$nic = (Get-NetIPAddress -IPAddress 192.168.77.101).InterfaceIndex

function Msi($verb, $what) {
    $p = Start-Process msiexec.exe -ArgumentList $verb, $what, '/qn', 'DO_NOT_LAUNCH=1' -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "msiexec $verb failed: $($p.ExitCode)" }
}
# by product code: every build of the MSI has its own
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object DisplayName -eq 'InnoAccess' |
    ForEach-Object { Msi '/x' $_.PSChildName }
if ($Mode -eq 'managed') {
    # both claim the VPN subnet
    if (Get-Service 'WireGuardTunnel$lab' -ErrorAction SilentlyContinue) { & $wg /uninstalltunnelservice lab; Start-Sleep -Seconds 3 }
    # the echo 198.18.0.50 sits behind infra: a default route via infra on the lab NIC, so "direct" (split tunnel)
    # reaches it too. PowerShell Direct does not use the network.
    Set-NetIPInterface -InterfaceIndex $nic -InterfaceMetric 1
    if (-not (Get-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -ErrorAction SilentlyContinue)) {
        New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -NextHop 192.168.77.50 -RouteMetric 0 | Out-Null
    }
    Msi '/i' 'C:\Windows\Temp\innoaccess.msi'
    # it waits for the tray icon, which nobody logged on gets: not waited for
    Start-Process "$dir\innoaccess.exe" /installmanagerservice -RedirectStandardError C:\Windows\Temp\innoaccess.err -WindowStyle Hidden
    $ErrorActionPreference = 'Continue' # the CLI's stderr while the service starts
    for ($i = 0; $i -lt 30; $i++) { & "$dir\innoaccess-cli.exe" list 2>$null | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
    $ErrorActionPreference = 'Stop'
    & "$dir\innoaccess-cli.exe" import C:\Windows\Temp\wgp.conf
    if ($LASTEXITCODE) { throw 'innoaccess-cli import failed' }
    & "$dir\innoaccess-cli.exe" connect
    if ($LASTEXITCODE) { throw 'innoaccess-cli connect failed' }
} else {
    Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $nic -Confirm:$false -ErrorAction SilentlyContinue
    if (-not (Get-Service 'WireGuardTunnel$lab' -ErrorAction SilentlyContinue)) {
        & $wg /installtunnelservice "$env:ProgramData\lab\lab.conf"
    }
}
"done $Mode"
