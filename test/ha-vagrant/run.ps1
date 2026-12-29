<#
HA lab on Hyper-V VMs (see Vagrantfile; run setup-hyperv.ps1 once, elevated, first). Builds the wg-portal image (Docker in WSL) and the lab fakes,
brings the VMs up and runs the failover scenario against real Linux and Windows clients, then the routing scenario
(exit nodes, bypass and blackhole lists) against the Linux client.

  .\run.ps1               build if needed, vagrant up, run the scenarios (VMs keep running)
  .\run.ps1 -Rebuild      rebuild the wg-portal image and fakes (after code changes); existing VMs get them redeployed
                          in ~2 min. Changes to provision/*.sh or the Vagrantfile need -Destroy first
  .\run.ps1 -NoWindows    skip the Windows client VM
  .\run.ps1 -InnoAccess <dir>  the InnoAccess checkout whose MSI the Windows client gets (default: next to this
                              repository), built with its build.bat and installer\build.bat
  .\run.ps1 -Linux <dir>  the InnoAccess-linux checkout whose innoaccess runs the exits and the managed Linux client
                          (default: next to this repository), built against this checkout's core
  .\run.ps1 -SkipHa       skip the HA failover scenario, run only bootstrap and routing
  .\run.ps1 -Destroy      remove all lab VMs
#>
param([switch]$Rebuild, [switch]$NoWindows, [switch]$SkipHa, [switch]$Destroy,
    [string]$InnoAccess = "$PSScriptRoot\..\..\..\innoaccess", [string]$Linux = "$PSScriptRoot\..\..\..\innoaccess-linux")
$ErrorActionPreference = 'Stop'
$vagrant = 'C:\Program Files\Vagrant\bin\vagrant.exe'
$here = $PSScriptRoot
$repo = (Resolve-Path "$here\..\..").Path
$env:VAGRANT_CWD = $here
$env:LAB_WINDOWS = if ($NoWindows) { '0' } else { '1' }
$env:VAGRANT_DEFAULT_PROVIDER = 'hyperv'
$env:VAGRANT_EXPERIMENTAL = 'typed_triggers'

$api = 'http://192.168.77.10:8888/api/v1'
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(
            'admin@wgportal.local:lab-admin-api-token-123456')) }
# the routing endpoints and the exit check are v0 (UI API) only: session cookie plus CSRF header, no API token
$apiV0 = 'http://192.168.77.10:8888/api/v0'

function Log($msg) { Write-Host "`n== $msg" -ForegroundColor Cyan }
function Ok($msg) { Write-Host "ok: $msg" -ForegroundColor Green }
function Fail($msg) { Write-Host "FAIL: $msg" -ForegroundColor Red; exit 1 }
function Wait-For($timeoutSec, $what, [scriptblock]$check) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& { try { & $check } catch { $false } })) {
        if ($sw.Elapsed.TotalSeconds -gt $timeoutSec) { Fail "timeout after ${timeoutSec}s waiting for: $what" }
        Start-Sleep -Seconds 3
    }
    Ok "$what ($([int]$sw.Elapsed.TotalSeconds)s)"
}
# plain ssh to the lab IP: fast, and BatchMode/ConnectTimeout make a broken check fail instead of hang
$labIp = @{ 'infra' = '192.168.77.50'; 'orchestrator' = '192.168.77.10'; 'node-a' = '192.168.77.11'
    'node-b' = '192.168.77.12'; 'client-linux' = '192.168.77.100'; 'client-linux2' = '192.168.77.102'; 'client-linux3' = '192.168.77.103'; 'exit-a' = '192.168.77.20'; 'exit-b' = '192.168.77.21' }
$sshOpts = '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL',
    '-o', 'LogLevel=ERROR'
function Vssh($vm, $cmd) {
    (& ssh -n @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" "vagrant@$($labIp[$vm])" $cmd 2>$null) -join "`n"
}
function Vscp($vm, [string[]]$src, $dst) {
    & scp -q @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" @src "vagrant@$($labIp[$vm]):$dst"
    if ($LASTEXITCODE) { Fail "copy to $vm failed" }
}
# PowerShell Direct (run this script in pwsh): vagrant winrm fails to log in now and then after a reboot of the VM
$winVm = @{ VMName = 'wg-ha-lab-client-win'; Credential = [pscredential]::new('vagrant', (ConvertTo-SecureString 'vagrant' -AsPlainText -Force)) }
function Vwin($cmd) {
    (Invoke-Command @winVm -ErrorAction SilentlyContinue -ArgumentList $cmd { param($c) Invoke-Expression $c } 2>$null) -join "`n"
}
function Api-Up { try { [bool](Invoke-RestMethod "$api/ha/status" -Headers $auth) } catch { $false } }
function Node($id) { (Invoke-RestMethod "$api/ha/status" -Headers $auth).Nodes | Where-Object NodeId -eq $id }
# asked from infra: InnoAccess on the host locks its DNS to the tunnel's servers
function Resolve-Lab($name) { ((Vssh infra "dig +short +time=2 @192.168.77.53 $name A") -split "`n" | Where-Object { $_ }) -join ',' }
# the managed client's view: signed poll straight to the coordinator (never through the tunnel)
function Poll { Vssh client-linux '/tmp/innoaccess poll --config /tmp/managed.conf' | ConvertFrom-Json }
# policy.test through the node's DNS forwarder; a tunnel restart drops this link setting
$policyDns = 'sudo resolvectl dns wg0 10.11.12.1; sudo resolvectl domain wg0 ''~policy.test'''
# a plain client changes jumper by its endpoint name and a new session (what the managed client automates)
function Move-Linux($name) {
    Vssh client-linux ("sudo sed -i 's/^Endpoint = .*/Endpoint = ${name}:51820/' /etc/wireguard/wg0.conf && " +
        "sudo resolvectl flush-caches && sudo systemctl restart wg-quick@wg0; $policyDns") | Out-Null
}
# flush-caches: every try looks the name up again (through the node's DNS forwarder for policy.test)
function Egress-Linux($url = 'http://192.168.77.50:8080/') {
    (Vssh client-linux "sudo resolvectl flush-caches; curl -s --max-time 3 $url").Trim()
}
# rejected = fails fast: curl exit 7 (connection refused / unreachable), not 28 (timeout) or 6 (no DNS answer)
function Rejected-Linux($url) {
    (Vssh client-linux "sudo resolvectl flush-caches; curl -s --max-time 3 -o /dev/null $url; echo rc=`$?").Trim() -eq 'rc=7'
}
# a blackholed name has no address for a client of the nodes' DNS forwarder (no answer at all is SERVFAIL)
function NoAddress-Linux($name) {
    (Vssh client-linux "sudo resolvectl flush-caches; resolvectl query $name 2>&1") -match "$([regex]::Escape($name))' does not have any RR"
}
function V0-Login {
    $token = Invoke-RestMethod "$apiV0/csrf" -SessionVariable session
    Invoke-RestMethod -Method Post "$apiV0/auth/login" -WebSession $session -Headers @{ 'X-CSRF-TOKEN' = $token } `
        -ContentType 'application/json' -Body '{"username":"admin@wgportal.local","password":"lab-admin-password-123"}' |
        Out-Null
    $script:v0Session = $session
    $script:v0Csrf = Invoke-RestMethod "$apiV0/csrf" -WebSession $session # login starts a fresh session
}
function V0($method, $path, $body) {
    $req = @{ Method = $method; Uri = "$apiV0$path"; WebSession = $v0Session; Headers = @{ 'X-CSRF-TOKEN' = $v0Csrf } }
    if ($null -ne $body) { $req.Body = ConvertTo-Json -InputObject $body -Depth 5 -Compress; $req.ContentType = 'application/json' }
    Invoke-RestMethod @req
}
function Set-Exit($name) {
    V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = $(if ($name) { $exitId[$name] } else { '' }) } | Out-Null
}
# an exit is healthy while its innoaccess polls (fresh within 90s)
function ExitHealthy($vm) { [bool]((V0 GET '/routing/exits')[0].Candidates | Where-Object PeerIdentifier -eq $exitId[$vm]).Healthy }
function Assert-NodesHealthy($why) {
    Start-Sleep -Seconds 25 # a few probe intervals (10s)
    $s = Invoke-RestMethod "$api/ha/status" -Headers $auth
    $sick = @($s.Nodes | Where-Object { -not $_.LastProbeOk } | ForEach-Object { $_.NodeId })
    if ($sick) { Fail "nodes unhealthy ($why): $($sick -join ', ')" }
    Ok "all nodes healthy ($why)"
}
function Egress-Win {
    (Vwin "(Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 http://192.168.77.50:8080/).Content").Trim()
}

if ($Destroy) { & $vagrant destroy -f; exit $LASTEXITCODE }

if (-not (& { try { Get-VMSwitch -Name wg-ha-lab -ErrorAction Stop } catch { $null } })) {
    Fail 'no Hyper-V access or no wg-ha-lab switch: run setup-hyperv.ps1 elevated once, then sign out and in'
}

Log 'building wg-portal image and lab fakes'
New-Item -ItemType Directory -Force "$here\.cache" | Out-Null
if ($Rebuild -or -not (Test-Path "$here\.cache\wg-portal.tar.gz")) {
    $wslRepo = (wsl wslpath -a ($repo -replace '\\', '/')).Trim()
    wsl -e bash -lc "docker build -q -t wg-portal:ha-lab '$wslRepo' && docker save wg-portal:ha-lab | gzip > '$wslRepo/test/ha-vagrant/.cache/wg-portal.tar.gz'"
    if ($LASTEXITCODE) { Fail 'image build failed' }
}
if ($Rebuild -or -not (Test-Path "$here\.cache\fakes") -or -not (Test-Path "$here\.cache\innoaccess")) {
    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    go build -o "$here\.cache\fakes" "$repo\test\ha-lab\fakes\main.go"
    $fakesRc = $LASTEXITCODE
    # a workspace: the core is this checkout, whatever the Linux repo's go.mod points at
    [IO.File]::WriteAllText("$here\.cache\go.work", "go 1.27.0`n`nuse (`n`t$((Resolve-Path $Linux).Path)`n`t$repo`n)`n")
    $env:GOWORK = "$here\.cache\go.work"
    Push-Location $Linux; go build -ldflags '-X main.version=lab' -o "$here\.cache\innoaccess" ./cmd/innoaccess; $clientRc = $LASTEXITCODE; Pop-Location
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED, Env:GOWORK
    if ($fakesRc -or $clientRc) { Fail 'fakes or innoaccess build failed' }
}
if (-not $NoWindows) {
    $msi = Get-Item "$InnoAccess\installer\dist\innoaccess-amd64-*.msi" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $msi) { Fail "no InnoAccess MSI in $InnoAccess\installer\dist: build it, or use -NoWindows" }
}
# what the VMs get instead of a synced folder (uploaded and unpacked to /repo, C:\repo)
$tar = "$env:SystemRoot\System32\tar.exe"
& $tar -czf "$here\.cache\bundle-linux.tgz" -C $repo deploy/ha test/ha-vagrant/provision test/ha-vagrant/Corefile `
    test/ha-vagrant/policy.hosts test/ha-vagrant/lab.hosts test/ha-vagrant/orchestrator.override.yml test/ha-vagrant/node.override.yml `
    test/ha-vagrant/.cache/fakes test/ha-vagrant/.cache/wg-portal.tar.gz
if ($LASTEXITCODE) { Fail 'bundling failed' }
& $tar -czf "$here\.cache\bundle-win.tgz" -C $repo deploy/ha/clients
if ($LASTEXITCODE) { Fail 'bundling failed' }
Ok 'artifacts in .cache'

# the box servers drop long downloads; vagrant box add resumes, so retry
$boxes = @('generic/ubuntu2204') + $(if ($NoWindows) { @() } else { @('gusztavvargadr/windows-11') })
foreach ($box in $boxes) {
    for ($i = 1; -not ((& $vagrant box list) -match "^$([regex]::Escape($box))\s+\(hyperv"); $i++) {
        if ($i -gt 10) { Fail "downloading $box failed" }
        Log "downloading $box (attempt $i)"
        & $vagrant box add $box --provider hyperv --architecture amd64
    }
}

$existed = [bool](& { try { Get-VM -Name wg-ha-lab-orchestrator -ErrorAction Stop } catch { $null } })
Log 'vagrant up, all VMs in parallel (first run provisions everything: ~20 min; logs in .cache\up-<vm>.log)'
# Hyper-V has no parallel "vagrant up", so one process per VM; the provisioning scripts wait for each other
$vms = @('infra', 'orchestrator', 'node-a', 'node-b', 'exit-a', 'exit-b', 'client-linux', 'client-linux2', 'client-linux3') + $(if ($NoWindows) { @() } else { @('client-win') })
$up = @{}
foreach ($vm in $vms) {
    $up[$vm] = Start-Process -FilePath $vagrant -ArgumentList 'up', $vm -NoNewWindow -PassThru `
        -RedirectStandardOutput "$here\.cache\up-$vm.log" -RedirectStandardError "$here\.cache\up-$vm.err"
    $null = $up[$vm].Handle # keeps ExitCode readable after the process ends
    Start-Sleep -Seconds 2
}
$sw = [Diagnostics.Stopwatch]::StartNew()
$pending = [Collections.Generic.List[string]]$vms
while ($pending.Count) {
    Start-Sleep -Seconds 10
    foreach ($vm in @($pending)) {
        if (-not $up[$vm].HasExited) { continue }
        $pending.Remove($vm) | Out-Null
        if ($up[$vm].ExitCode) { Write-Host "FAILED: $vm" -ForegroundColor Red } else { Ok "$vm up ($([int]$sw.Elapsed.TotalMinutes) min)" }
    }
}
$failed = @($vms | Where-Object { $up[$_].ExitCode })
foreach ($vm in $failed) {
    Write-Host "`n--- $vm (.cache\up-$vm.log)" -ForegroundColor Red
    Get-Content "$here\.cache\up-$vm.log", "$here\.cache\up-$vm.err" -Tail 25 -ErrorAction SilentlyContinue
}
if ($failed) { Fail "vagrant up failed: $($failed -join ', ')" }
# Windows OpenSSH ignores keys that other users can read (inherited ACLs) and then waits for a password forever
Get-ChildItem "$here\.vagrant\machines\*\hyperv\private_key" | ForEach-Object {
    icacls $_.FullName /inheritance:r /grant:r "${env:USERNAME}:F" | Out-Null
}

# vagrant up does not provision existing VMs: hand them the new build instead of recreating them (~40 min)
if ($Rebuild -and $existed) {
    Log 'redeploy into the existing VMs: fakes, then orchestrator, then one node at a time'
    Vscp infra "$here\.cache\fakes" /tmp/fakes
    Vssh infra 'cmp -s /tmp/fakes /opt/lab/fakes || { sudo install -m 755 /tmp/fakes /opt/lab/fakes && sudo systemctl restart lab-fakes; }' | Out-Null
    foreach ($vm in 'orchestrator', 'node-a', 'node-b') {
        $files = if ($vm -eq 'orchestrator') { "$repo\deploy\ha\docker-compose.ha-orchestrator.yml", "$here\orchestrator.override.yml" }
        else { "$repo\deploy\ha\docker-compose.ha-node.yml", "$here\node.override.yml" }
        $names = $files | ForEach-Object { Split-Path $_ -Leaf }
        Vscp $vm (@("$here\.cache\wg-portal.tar.gz") + $files) /tmp/
        # nodes deployed with host networking left their interfaces on the host, holding the WireGuard port;
        # stop the old wg-portal first, or its reconciler re-creates them
        $hostIfaces = if ($vm -eq 'orchestrator') { '' }
        else {
            'cd /opt/wg-portal && sudo docker compose -f docker-compose.ha-node.yml -f node.override.yml stop wg-portal ' +
            '>/dev/null 2>&1; for i in $(sudo wg show interfaces); do sudo ip link del "$i"; done; '
        }
        $out = Vssh $vm ($hostIfaces + "gunzip -c /tmp/wg-portal.tar.gz | sudo docker load -q >/dev/null && cd /opt/wg-portal && " +
            "sudo cp $(($names | ForEach-Object { "/tmp/$_" }) -join ' ') . && " +
            "sudo docker compose $(($names | ForEach-Object { "-f $_" }) -join ' ') up -d >/dev/null 2>&1 && echo deployed")
        if ($out -notmatch 'deployed') { Fail "redeploy on $vm failed" }
        $t0 = (Get-Date).ToUniversalTime() # the new container is running from here on
        if ($vm -eq 'orchestrator') { Wait-For 120 'orchestrator API answers' { Api-Up } }
        else {
            Wait-For 180 "$vm reports in after redeploy" {
                $n = (Invoke-RestMethod "$api/ha/status" -Headers $auth).Nodes | Where-Object NodeId -eq $vm
                ([DateTime]$n.LastHeartbeat).ToUniversalTime() -gt $t0
            }
        }
    }
}
$clients = @('linux') + $(if ($NoWindows) { @() } else { @('win') })

Log 'lab DNS: static per-jumper names a/b.lab.test, the legacy vpn.lab.test stays on node-a'
Vscp infra @("$here\Corefile", "$here\lab.hosts") /tmp/
Vssh infra ('cmp -s /tmp/Corefile /srv/dns/Corefile && cmp -s /tmp/lab.hosts /srv/dns/lab.hosts || ' +
    '{ sudo cp /tmp/Corefile /tmp/lab.hosts /srv/dns/ && sudo docker restart coredns >/dev/null; }') | Out-Null
Wait-For 30 'a.lab.test -> .11, b.lab.test -> .12, vpn.lab.test -> .11' {
    (Resolve-Lab a.lab.test) -eq '192.168.77.11' -and (Resolve-Lab b.lab.test) -eq '192.168.77.12' -and
    (Resolve-Lab vpn.lab.test) -eq '192.168.77.11' }

Log 'reset routing from earlier runs: no active exit, no candidates, no lab lists'
V0-Login
Set-Exit ''
V0 PUT '/routing/exits/wg0/candidates' @() | Out-Null
$lists = V0 GET '/routing/lists'
foreach ($l in $lists) { if ($l.Name -like 'lab-*') { V0 DELETE "/routing/lists/$($l.Id)" | Out-Null } }
$exitId = @{}
foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) {
    if ($p.DisplayName -in 'exit-a', 'exit-b') { $exitId[$p.DisplayName] = $p.Identifier }
    if ($p.DisplayName -eq 'lab-legacy') { Invoke-RestMethod -Method Delete "$api/peer/by-id/$($p.Identifier)" -Headers $auth | Out-Null }
}
if ($exitId.Count -ne 2) { Fail 'peers exit-a/exit-b missing (orchestrator provisioning)' }
Ok 'routing reset'

Log 'CLIENT API: managed config, signed poll, wrong key rejected, caller IP'
$clientLinuxId = foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) {
    if ($p.DisplayName -eq 'client-linux') { $p.Identifier } # foreach: the JSON array arrives as one pipeline object
}
$managed = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($clientLinuxId))" -Headers $auth
if ($managed -notmatch '# wgp-coordinator-key = (\S+)') { Fail 'the downloaded config has no # wgp-coordinator lines' }
# a valid X25519 key that is not the coordinator's: the server's signature check must fail
$wrongKey = [regex]::Match($managed, '(?m)^PublicKey = (\S+)').Groups[1].Value
[IO.File]::WriteAllText("$here\.cache\managed.conf", $managed)
[IO.File]::WriteAllText("$here\.cache\managed-wrongkey.conf", $managed.Replace($Matches[1], $wrongKey))
Vscp client-linux @("$here\.cache\innoaccess", "$here\.cache\managed.conf", "$here\.cache\managed-wrongkey.conf") /tmp/
$poll = Vssh client-linux 'chmod +x /tmp/innoaccess && /tmp/innoaccess poll --config /tmp/managed.conf' | ConvertFrom-Json
if ($poll.Mode -ne 'client') { Fail "poll: mode $($poll.Mode), expected client" }
$jumpers = ($poll.Jumpers.NodeId | Sort-Object) -join ','
if ($jumpers -ne 'node-a,node-b') { Fail "poll: jumpers $jumpers, expected node-a,node-b" }
Ok "signed poll answered: mode client, jumpers $jumpers, jumper ip $($poll.JumperIp)"
$wrong = Vssh client-linux '/tmp/innoaccess poll --config /tmp/managed-wrongkey.conf 2>&1; echo rc=$?'
if ($wrong -notmatch '401' -or $wrong -notmatch 'rc=1') { Fail "poll with the wrong coordinator key was not rejected: $wrong" }
Ok 'poll with the wrong coordinator key rejected (401)'
$callerIp = (Vssh client-linux 'curl -s --max-time 5 http://192.168.77.10:8888/api/v1/client/ip').Trim()
if ($callerIp -ne '192.168.77.100') { Fail "client/ip answered '$callerIp', expected 192.168.77.100" }
Ok 'client/ip returns the caller IP'

Log 'EXITS: innoaccess (tunnel "exit") replaces wg-quick on exit-a and exit-b'
# wgp-client: what earlier runs of this script installed
$retireWgpClient = 'sudo systemctl disable --now wgp-client >/dev/null 2>&1; sudo rm -rf /etc/systemd/system/wgp-client.service /usr/local/bin/wgp-client /etc/wgp-client /var/lib/wgp-client; '
$exitTunnelIp = @{}
foreach ($vm in 'exit-a', 'exit-b') {
    $conf = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($exitId[$vm]))" -Headers $auth
    $exitTunnelIp[$vm] = [regex]::Match($conf, '(?m)^Address = ([0-9.]+)').Groups[1].Value
    [IO.File]::WriteAllText("$here\.cache\$vm.wgp.conf", $conf)
    Vscp $vm @("$here\.cache\innoaccess", "$here\.cache\$vm.wgp.conf") /tmp/
    $out = Vssh $vm ("sudo systemctl disable --now wg-quick@wg0 wg-reresolve@wg0.timer >/dev/null 2>&1; $retireWgpClient" +
        "chmod +x /tmp/innoaccess && sudo /tmp/innoaccess install --name exit --config /tmp/$vm.wgp.conf 2>&1 && echo deployed")
    if ($out -notmatch 'deployed') { Fail "innoaccess deploy on $vm failed: $out" }
}
Ok "innoaccess running on the exits (tunnel IPs $($exitTunnelIp['exit-a']), $($exitTunnelIp['exit-b']))"
# exit-set from the linux client's managed config (copied by the client API check)
function Client-Exit($exit) { Vssh client-linux "/tmp/innoaccess exit-set --config /tmp/managed.conf $exit >/dev/null && echo set" }

Log 'orchestrator MariaDB restart (like a host reboot: no ha-init): rejoins the cluster through the port mapping'
$galera = 'sudo docker exec wg-portal-mariadb-1 mariadb -uroot -plab-root-password -N -e "show status like ''wsrep_cluster_size''" 2>/dev/null | cut -f2'
Vssh orchestrator 'sudo docker restart wg-portal-mariadb-1' | Out-Null
Wait-For 120 'orchestrator back in a 3-member cluster' { (Vssh orchestrator $galera) -eq '3' }
Wait-For 60 'orchestrator API answers again' { Api-Up }

Log 'node-a MariaDB restart while the orchestrator is down: node-a joined first, it must have learned node-b'
Vssh orchestrator 'sudo docker stop wg-portal-mariadb-1' | Out-Null
Vssh node-a 'sudo docker restart wg-portal-mariadb-1' | Out-Null
Wait-For 120 'node-a back in the cluster, through node-b' { (Vssh node-a $galera) -eq '2' }
Vssh orchestrator 'sudo docker start wg-portal-mariadb-1' | Out-Null
Wait-For 120 'orchestrator back, 3 members' { (Vssh orchestrator $galera) -eq '3' }
Wait-For 60 'orchestrator API answers again' { Api-Up }

Log 'power loss at every site: all three MariaDB members killed at once, then started (pc.recovery + position recovery)'
$dbHosts = 'orchestrator', 'node-a', 'node-b'
# SIGKILL: seqno stays -1 in grastate.dat and gvwstate.dat stays, as after a power cut
$dbHosts | ForEach-Object { Vssh $_ 'sudo docker kill wg-portal-mariadb-1' | Out-Null }
$dbHosts | ForEach-Object { Vssh $_ 'sudo docker start wg-portal-mariadb-1' | Out-Null }
Wait-For 180 'all three back in one cluster' { (($dbHosts | ForEach-Object { Vssh $_ $galera }) -join ',') -eq '3,3,3' }
$uuid = Vssh node-a 'sudo docker exec wg-portal-mariadb-1 mariadb -uroot -plab-root-password -N -e "show status like ''wsrep_cluster_state_uuid''" 2>/dev/null | cut -f2'
if ($uuid -like '00000000-*') { Fail "cluster state UUID is ${uuid}: the members started without position recovery" }
Ok "cluster state UUID kept ($uuid)"
# a joiner must still be able to sync from this cluster (the old failure: SST from a zero-UUID donor)
Vssh orchestrator 'sudo docker restart wg-portal-mariadb-1' | Out-Null
Wait-For 120 'orchestrator rejoins after the power loss' { (Vssh orchestrator $galera) -eq '3' }
Wait-For 60 'orchestrator API answers again' { Api-Up }

Log 'ALL JUMPERS ACTIVE: both nodes serve, no promotion; the linux client uses the legacy vpn.lab.test (node-a)'
# a repeated run starts from a clean state: no block, client-linux on vpn.lab.test
# raw PREROUTING: Docker DNATs the published port to the node's container, so INPUT never sees the traffic
$unblock = 'while sudo iptables -t raw -D PREROUTING -p udp --dport 51820 -j DROP 2>/dev/null; do :; done; ' +
    'while sudo iptables -t raw -D PREROUTING -p udp -m multiport --dports 51820,51801 -j DROP 2>/dev/null; do :; done'
# blocks per client: plain WireGuard from one address only, so the health probes and other clients keep working
function Block-Plain($ip) { foreach ($vm in 'node-a', 'node-b') { Vssh $vm "sudo iptables -t raw -I PREROUTING -p udp --dport 51820 -s $ip -j DROP" | Out-Null } }
# a network that blocks UDP; packets to the nodes only, Windows also looks for names by multicast
function Block-Udp($ip) { foreach ($vm in 'node-a', 'node-b') { Vssh $vm "sudo iptables -t raw -I PREROUTING -p udp -m addrtype --dst-type LOCAL -s $ip -j DROP" | Out-Null } }
$unblockClients = 'for ip in 101 103; do for m in "-p udp --dport 51820" "-p udp --dport 51801" "-p udp -m addrtype --dst-type LOCAL" "-p tcp --dport 443"; do while sudo iptables -t raw -D PREROUTING $m -s 192.168.77.$ip -j DROP 2>/dev/null; do :; done; done; done'
# an aborted run may have left either node blocked (the managed scenarios block whichever jumper the client uses)
foreach ($vm in 'node-a', 'node-b') { Vssh $vm "$unblock; $unblockClients" | Out-Null }
# and client-win with InnoAccess instead of its plain tunnel
if ($clients -contains 'win') {
    Vwin 'if (Test-Path "$env:ProgramFiles\InnoAccess") { powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\win-managed.ps1 -Mode plain }' | Out-Null
}
if ((Vssh client-linux 'grep ^Endpoint /etc/wireguard/wg0.conf') -notmatch 'vpn\.lab\.test') { Move-Linux 'vpn.lab.test' }
Wait-For 120 'every node healthy' { -not @((Invoke-RestMethod "$api/ha/status" -Headers $auth).Nodes | Where-Object { -not $_.LastProbeOk }) }
Wait-For 60 'linux client egress via node-a (real NAT)' { (Egress-Linux) -eq '192.168.77.11' }
if ($clients -contains 'win') { Wait-For 120 'windows client egress via node-a' { (Egress-Win) -eq '192.168.77.11' } }

Log 'MESH: client-linux on node-a, client-linux2 (plain, pinned) on node-b, client<->client across the jumpers'
$peers = Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth
$linux2Id = foreach ($p in $peers) { if ($p.DisplayName -eq 'client-linux2') { $p.Identifier } }
if (-not $linux2Id) {
    $new = Invoke-RestMethod "$api/peer/prepare/wg0" -Headers $auth
    $new.DisplayName = 'client-linux2'
    $linux2Id = (Invoke-RestMethod -Method Post "$api/peer/new" -Headers $auth -ContentType 'application/json' `
            -Body (ConvertTo-Json -InputObject $new -Depth 10)).Identifier
}
$conf2 = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($linux2Id))" -Headers $auth
$ip2 = [regex]::Match($conf2, '(?m)^Address = ([0-9.]+)').Groups[1].Value
$ip1 = (Vssh client-linux "sudo sed -n 's/^Address = \([0-9.]*\).*/\1/p' /etc/wireguard/wg0.conf").Trim()
# pinned to node-b by its own name (no re-resolve); lab DNS for ~lab.test is not persistent across reboots
Vssh client-linux2 ('i=$(ip -o -4 addr show | awk ''/192\.168\.77\.102\//{print $2}''); ' +
    'sudo resolvectl dns $i 192.168.77.53; sudo resolvectl domain $i ''~lab.test''') | Out-Null
[IO.File]::WriteAllText("$here\.cache\client-linux2.conf", ($conf2 -replace '(?m)^Endpoint = .*$', 'Endpoint = b.lab.test:51820'))
Vscp client-linux2 "$here\.cache\client-linux2.conf" /tmp/
Vssh client-linux2 'sudo install -m 600 /tmp/client-linux2.conf /etc/wireguard/wg0.conf && sudo systemctl enable wg-quick@wg0 >/dev/null 2>&1; sudo systemctl restart wg-quick@wg0' | Out-Null
$overlay = 'sudo nsenter -n -t $(sudo docker inspect -f {{.State.Pid}} wg-portal-net-1) ip route show table 1459617792'
function Ping-From($vm, $ip) { (Vssh $vm "ping -c1 -W2 $ip >/dev/null && echo up") -eq 'up' }
Wait-For 60 "node-a routes client-linux2 ($ip2) over the mesh to node-b" { (Vssh node-a $overlay) -match "$([regex]::Escape($ip2)) dev wgm2" }
Wait-For 60 "node-b routes client-linux ($ip1) over the mesh to node-a" { (Vssh node-b $overlay) -match "$([regex]::Escape($ip1)) dev wgm1" }
Wait-For 30 'client-linux -> client-linux2 (node-a -> wgm -> node-b)' { Ping-From client-linux $ip2 }
Wait-For 30 'client-linux2 -> client-linux (node-b -> wgm -> node-a)' { Ping-From client-linux2 $ip1 }

Log 'MESH ROAMING: client-linux2 moves to node-a, then back'
# a move is a new session (tunnel restart, as the managed client does): with only `wg set endpoint` the old session
# stays, and the next packet node-b forwards over the mesh roams the client straight back to node-b (shared key)
function Move-Linux2($ip) {
    Vssh client-linux2 ("sudo sed -i 's/^Endpoint = .*/Endpoint = ${ip}:51820/' /etc/wireguard/wg0.conf && " +
        'sudo systemctl restart wg-quick@wg0 && ping -c1 -W2 10.11.12.1 >/dev/null') | Out-Null
}
Move-Linux2 'a.lab.test'
$moved = Get-Date
Wait-For 30 'same jumper: client-linux <-> client-linux2 on node-a' { (Ping-From client-linux $ip2) -and (Ping-From client-linux2 $ip1) }
Wait-For 60 'node-a: client-linux2 local again, node-b: routed to node-a' {
    (Vssh node-a $overlay) -notmatch "$([regex]::Escape($ip2)) dev wgm" -and (Vssh node-b $overlay) -match "$([regex]::Escape($ip2)) dev wgm1" }
Ok ("location followed the move in {0:N0}s" -f ((Get-Date) - $moved).TotalSeconds)
Move-Linux2 'b.lab.test'
Wait-For 60 'back on node-b: client-linux -> client-linux2 across the mesh' {
    (Vssh node-a $overlay) -match "$([regex]::Escape($ip2)) dev wgm2" -and (Ping-From client-linux $ip2) }

if (-not $SkipHa) {
    Log 'CONNECTIONS: the orchestrator shows the replicated statuses and the sessions each node sees'
    # parentheses: Invoke-RestMethod pipes a JSON array as one object
    $linuxId = ((Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth) | Where-Object DisplayName -eq 'client-linux').Identifier
    if (-not $linuxId) { Fail 'peer client-linux missing' }
    # d2cw = base64url("wg0"); stats are keyed by the peer identifier
    function LinuxStat($query = '') {
        $s = V0 GET "/peer/iface/d2cw/stats$query"
        if (-not $s.Enabled) { return $null }
        $s.Stats.PSObject.Properties[$linuxId].Value
    }
    # 1m data collection interval: sessions and statuses need up to one tick
    Wait-For 90 'orchestrator: stats enabled, linux client connected' { (LinuxStat).IsConnected -eq $true }
    Wait-For 90 'node-a sees the linux client' { (LinuxStat '?node=node-a').IsConnected -eq $true }
    # a handshake from an earlier run ages out after the 180s rekey timeout
    Wait-For 240 'node-b does not see the linux client' { -not (LinuxStat '?node=node-b') }
    Wait-For 90 '/ha/status: node-a has connected peers' {
        ((V0 GET '/ha/status').Nodes | Where-Object NodeId -eq 'node-a').ConnectedPeers -ge 1 }

    Log 'BLACKLISTED JUMPER: node-a drops all incoming WireGuard traffic; no promotion, node-b unaffected'
    # blocked on the node itself: a Windows Firewall rule on the client does not stop WireGuard for Windows
    # 51801 is AmneziaWG: the coordinator's probe uses it once wg0 offers it
    Vssh node-a 'sudo iptables -t raw -I PREROUTING -p udp -m multiport --dports 51820,51801 -j DROP' | Out-Null
    Wait-For 120 'node-a probe fails, node-b healthy' { (-not (Node node-a).LastProbeOk) -and (Node node-b).LastProbeOk }
    Wait-For 60 'poll: node-a unhealthy for managed clients' { -not ((Poll).Jumpers | Where-Object NodeId -eq 'node-a').Healthy }
    if ((Resolve-Lab vpn.lab.test) -ne '192.168.77.11') { Fail 'vpn.lab.test changed: nothing may update DNS any more' }
    Wait-For 30 'client-linux2 on node-b unaffected' { Ping-From client-linux2 10.11.12.1 }
    $start = Get-Date
    Move-Linux 'b.lab.test'
    Wait-For 60 'linux client moved to b.lab.test: egress via node-b' { (Egress-Linux) -eq '192.168.77.12' }
    Ok ("linux client served by node-b {0:N0}s after switching its endpoint" -f ((Get-Date) - $start).TotalSeconds)
    Wait-For 30 'client-linux <-> client-linux2, both on node-b' { (Ping-From client-linux $ip2) -and (Ping-From client-linux2 $ip1) }

    Log 'unblock: node-a recovers by itself, nothing to revert'
    Vssh node-a $unblock | Out-Null
    Wait-For 60 'node-a probe ok again' { (Node node-a).LastProbeOk }
    Move-Linux 'vpn.lab.test'
    Wait-For 60 'linux client back on node-a' { (Egress-Linux) -eq '192.168.77.11' }

    Log 'DRAIN: node-a draining with its own endpoint name; it keeps serving, only a draining node can be removed'
    $put = @{ Method = 'Put'; Headers = $auth; ContentType = 'application/json' }
    Invoke-RestMethod @put "$api/ha/nodes/node-a" -Body '{"Endpoint":"a.lab.test:51820","Draining":true}' | Out-Null
    $na = Node node-a
    if (-not $na.Draining -or $na.Endpoint -ne 'a.lab.test:51820') { Fail "node-a: Draining=$($na.Draining) Endpoint=$($na.Endpoint)" }
    if (-not ((Poll).Jumpers | Where-Object NodeId -eq 'node-a').Draining) { Fail 'poll: node-a not reported as draining' }
    Ok 'node-a draining, endpoint a.lab.test:51820, reported in the poll'
    if ((Egress-Linux) -ne '192.168.77.11') { Fail 'the draining node-a stopped serving' }
    Ok 'node-a still serves its clients'
    $code = try { V0 DELETE '/ha/nodes/node-b' | Out-Null; 200 } catch { [int]$_.Exception.Response.StatusCode }
    if ($code -ne 400) { Fail "removing node-b (not draining) answered $code, expected 400" }
    Ok 'removing a node that is not draining: 400'
    Invoke-RestMethod @put "$api/ha/nodes/node-a" -Body '{"Endpoint":"","Draining":false}' | Out-Null
    if ((Node node-a).Draining) { Fail 'node-a still draining' }
    Ok 'node-a undrained'
}

Log 'ROUTING: exit nodes, bypass and blackhole lists (linux client; the lab nodes reconcile every 5s)'
# every node is hot, so a client still on node-b keeps a fresh handshake there: restart it only then.
# The exits run innoaccess with a tunnel to every node, they need no re-resolve.
if ((Egress-Linux) -ne '192.168.77.11') { Vssh client-linux 'sudo systemctl restart wg-quick@wg0' | Out-Null }
Vssh client-linux $policyDns | Out-Null
Wait-For 90 'no exit: linux client egress via node-a' { (Egress-Linux) -eq '192.168.77.11' }

# no EgressIp any more: each exit's poll reports it
V0 PUT '/routing/exits/wg0/candidates' @(
    @{ PeerIdentifier = $exitId['exit-a'] }
    @{ PeerIdentifier = $exitId['exit-b'] }) | Out-Null
Set-Exit 'exit-a'
# the exits switch to exit mode at their next poll (30s), then handshake on wgx<slot>
Wait-For 150 'exit-a default: egress 192.168.77.20' { (Egress-Linux) -eq '192.168.77.20' }
Wait-For 60 'both exits report their egress IP' {
    $c = (V0 GET '/routing/exits')[0].Candidates
    (($c | ForEach-Object { $_.EgressIp } | Sort-Object) -join ',') -eq '192.168.77.20,192.168.77.21' }
$kernel = Vssh node-a 'sudo nsenter -n -t $(sudo docker inspect -f {{.State.Pid}} wg-portal-net-1) sh -c "ip -o link show type wireguard | grep -c wgx; ip rule | grep -c ^5100:"'
if ((($kernel -split "`n") -join ',') -ne '2,1') { Fail "node-a: expected 2 wgx interfaces and rule 5100, got $kernel" }
Ok 'node-a: wgx1, wgx2 and the overlay rule 5100'
foreach ($vm in 'exit-a', 'exit-b') {
    Wait-For 60 "linux client pings $vm's tunnel IP (overlay -> wgx -> connmark reply)" {
        (Vssh client-linux "ping -c1 -W2 $($exitTunnelIp[$vm]) >/dev/null && echo up") -eq 'up' }
}
Wait-For 60 'exit-a healthy (polling)' { ExitHealthy 'exit-a' }
Assert-NodesHealthy 'the node probes skip the exit'

Set-Exit 'exit-b'
Wait-For 90 'exit-b default: egress 192.168.77.21' { (Egress-Linux) -eq '192.168.77.21' }

Log 'CLIENT EXIT: the linux client picks its own exit (rule 5215) with innoaccess exit-set'
Set-Exit 'exit-a'
Wait-For 90 'exit-a default again' { (Egress-Linux) -eq '192.168.77.20' }
if ((Client-Exit $exitId['exit-b']) -ne 'set') { Fail 'exit-set exit-b failed' }
Wait-For 60 'own exit exit-b: egress 192.168.77.21' { (Egress-Linux) -eq '192.168.77.21' }
if ((Client-Exit 'none') -ne 'set') { Fail 'exit-set none failed' }
Wait-For 60 'own exit none: egress via node-a' { (Egress-Linux) -eq '192.168.77.11' }
if ((Client-Exit 'default') -ne 'set') { Fail 'exit-set default failed' }
Wait-For 60 'back to the default: egress 192.168.77.20' { (Egress-Linux) -eq '192.168.77.20' }

Set-Exit ''
Wait-For 90 'no exit: egress via node-a again' { (Egress-Linux) -eq '192.168.77.11' }

Set-Exit 'exit-a'
Wait-For 90 'exit-a active again' { (Egress-Linux) -eq '192.168.77.20' }
V0 POST '/routing/lists' @{ Name = 'lab-bypass'; Kind = 'bypass'; Enabled = $true
    Content = "192.168.77.57`ndirect.policy.test`nboth.policy.test" } | Out-Null
$block = @{ Name = 'lab-blackhole'; Kind = 'blackhole'; Enabled = $true
    Content = "192.168.77.58`nblocked.policy.test`nboth.policy.test" }
$blockId = (V0 POST '/routing/lists' $block).Id
Wait-For 90 'bypass 192.168.77.57: egress via node-a' { (Egress-Linux 'http://192.168.77.57:8080/') -eq '192.168.77.11' }
if ((Egress-Linux) -ne '192.168.77.20') { Fail 'other traffic no longer leaves through exit-a' }
Ok 'other traffic still via exit-a'
Wait-For 90 'blackhole 192.168.77.58: rejected' { Rejected-Linux 'http://192.168.77.58:8080/' }
Wait-For 90 'bypass direct.policy.test: egress via node-a' {
    (Egress-Linux 'http://direct.policy.test:8080/') -eq '192.168.77.11' }
Wait-For 90 'blackhole blocked.policy.test: no address' { NoAddress-Linux 'blocked.policy.test' }
Wait-For 90 'both.policy.test: no address (blackhole wins over bypass)' { NoAddress-Linux 'both.policy.test' }
# asked before the list, or from another DNS server: the addresses are rejected as well
foreach ($ip in '192.168.77.60', '192.168.77.61') { Wait-For 30 "the address of the blackholed name, ${ip}: rejected" { Rejected-Linux "http://${ip}:8080/" } }

$block.Enabled = $false
V0 PUT "/routing/lists/$blockId" $block | Out-Null
# 120s: reconcile plus the 60s minimum lifetime of a DNS set entry
Wait-For 120 'blackhole list disabled: blocked.policy.test via exit-a' {
    (Egress-Linux 'http://blocked.policy.test:8080/') -eq '192.168.77.20' }

Log 'exit-a goes down: the default falls back to exit-b, exit-a reported unhealthy, the nodes stay healthy'
Vssh exit-a 'sudo systemctl stop innoaccess@exit' | Out-Null
# usable = a wgx handshake younger than 180s
Wait-For 300 'fallback: egress via exit-b' { (Egress-Linux) -eq '192.168.77.21' }
Wait-For 120 'exit-a unhealthy (no poll for 90s)' { -not (ExitHealthy 'exit-a') }
Assert-NodesHealthy 'exit-a down'

Log 'both exits down: plain clients fail closed'
Vssh exit-b 'sudo systemctl stop innoaccess@exit' | Out-Null
Wait-For 300 'no usable exit: traffic rejected, not leaking via node-a' { Rejected-Linux 'http://192.168.77.50:8080/' }
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo systemctl start innoaccess@exit' | Out-Null }
Wait-For 120 'exits back: egress via exit-a' { (Egress-Linux) -eq '192.168.77.20' }
Wait-For 90 'exit-a healthy again' { ExitHealthy 'exit-a' }

Log 'JUMPER SWITCH WITH AN EXIT: node-a blacklisted while exit-a is the default; the client moves to node-b, keeps exit-a'
Vssh node-a 'sudo iptables -t raw -I PREROUTING -p udp --dport 51820 -j DROP' | Out-Null
Move-Linux 'b.lab.test'
# exit-a already has a tunnel to every jumper: no exit-side change needed
Wait-For 120 'linux client egress via node-b and exit-a' {
    (Egress-Linux) -eq '192.168.77.20' -and (Vssh client-linux 'sudo wg show wg0 endpoints') -match '192\.168\.77\.12:' }
if (-not (ExitHealthy 'exit-a')) { Fail 'exit-a unhealthy after the jumper switch' }
Ok 'exit-a still healthy'

Log 'unblock; the linux client back on vpn.lab.test for the next run'
Vssh node-a $unblock | Out-Null
Move-Linux 'vpn.lab.test'
Wait-For 90 'linux client egress through exit-a' { (Egress-Linux) -eq '192.168.77.20' }

Log 'MANAGED CLIENT: innoaccess (tunnel l3) on client-linux3 (full tunnel); echo at 198.18.0.50, off the lab LAN'
# the managed client keeps its own LAN direct, so the echo sits outside it: infra answers on 198.18.0.50, the client
# and the exits reach it via infra. Egress .20/.21 = through an exit, .103 = split tunnel (from the client itself).
Vssh infra 'sudo ip addr replace 198.18.0.50/32 dev lo' | Out-Null
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo ip route replace 198.18.0.50/32 via 192.168.77.50' | Out-Null }
Vssh client-linux3 ('i=$(ip -o -4 addr show | awk ''index($4, "192.168.77.103/") == 1 {print $2}''); ' +
    'sudo ip route replace default via 192.168.77.50 dev $i; sudo systemctl stop innoaccess@l3 2>/dev/null; ' +
    $retireWgpClient + 'sudo resolvectl dns $i 192.168.77.53; sudo resolvectl domain $i ''~lab.test''') | Out-Null
$l3Id = foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) {
    if ($p.DisplayName -eq 'client-linux3') { $p.Identifier } }
if (-not $l3Id) {
    $new = Invoke-RestMethod "$api/peer/prepare/wg0" -Headers $auth
    $new.DisplayName = 'client-linux3'
    $new.AllowedIPs = @{ Value = @('0.0.0.0/0'); Overridable = $false }
    $l3Id = (Invoke-RestMethod -Method Post "$api/peer/new" -Headers $auth -ContentType 'application/json' `
            -Body (ConvertTo-Json -InputObject $new -Depth 10)).Identifier
}
$conf3 = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($l3Id))" -Headers $auth
if ($conf3 -notmatch '(?m)^AllowedIPs = .*0\.0\.0\.0/0') { Fail 'client-linux3 config is not full tunnel' }
[IO.File]::WriteAllText("$here\.cache\client-linux3.wgp.conf", $conf3)
Vscp client-linux3 @("$here\.cache\innoaccess", "$here\.cache\client-linux3.wgp.conf") /tmp/
$out = Vssh client-linux3 'chmod +x /tmp/innoaccess && sudo /tmp/innoaccess install --name l3 --config /tmp/client-linux3.wgp.conf 2>&1 && echo deployed'
if ($out -notmatch 'deployed') { Fail "innoaccess deploy on client-linux3 failed: $out" }
# runs while exit-a and exit-b are candidates and exit-a the default (from the routing scenarios); clearing the
# candidates would turn the exits into managed clients and recreate every wgx
function Egress-L3 { (Vssh client-linux3 'curl -s --max-time 3 http://198.18.0.50:8080/').Trim() }
function Since-L3 { (Vssh client-linux3 'date "+%Y-%m-%d %H:%M:%S"').Trim() }
function Log-L3($since) { Vssh client-linux3 "sudo journalctl -u innoaccess@l3 --since '$since' --no-pager -o cat" }
function Jumper-L3 {
    if ((Vssh client-linux3 'sudo wg show ia-l3 endpoints') -match '192\.168\.77\.(11|12):') { @{ '11' = 'node-a'; '12' = 'node-b' }[$Matches[1]] }
}
function Other($node) { if ($node -eq 'node-a') { 'node-b' } else { 'node-a' } }
$exitIps = '192.168.77.20', '192.168.77.21'
Wait-For 90 'managed client up on a jumper' { Jumper-L3 }
# the first start picks a random exit; follow the interface default instead
Wait-For 60 'exit-set default' {
    (Vssh client-linux3 'sudo innoaccess exit-set default l3 >/dev/null && echo set') -eq 'set' }
# 180s: exits whose wgx was just recreated recover only at their next rekey (~2 min)
Wait-For 180 'full tunnel through exit-a' { (Egress-L3) -eq '192.168.77.20' }

Log 'MANAGED DRAIN: the managed client moves off a draining jumper at its next poll'
$put = @{ Method = 'Put'; Headers = $auth; ContentType = 'application/json' }
$j1 = Jumper-L3; $j2 = Other $j1; $since = Since-L3
Invoke-RestMethod @put "$api/ha/nodes/$j1" -Body '{"Endpoint":"","Draining":true}' | Out-Null
Wait-For 90 "moved off the draining $j1 to $j2" { (Jumper-L3) -eq $j2 }
if ((Log-L3 $since) -notmatch 'FAILOVER.*draining') { Fail 'no "FAILOVER ... draining" log line' }
Ok 'logged: FAILOVER ... is draining'
Invoke-RestMethod @put "$api/ha/nodes/$j1" -Body '{"Endpoint":"","Draining":false}' | Out-Null
Wait-For 30 'still full tunnel through exit-a' { (Egress-L3) -eq '192.168.77.20' }

Log "MANAGED FAILOVER: the managed client's jumper drops WireGuard; new session on the other jumper, no flap back"
$j1 = Jumper-L3; $j2 = Other $j1; $since = Since-L3
$port = (Vssh client-linux3 'sudo wg show ia-l3 listen-port').Trim()
# a download, on which the client sends nothing: the exit goes on answering over the old jumper, which passes it on
Vscp infra "$here\stream.py" /tmp/
Vssh infra 'pkill -f ''[s]tream.py''' | Out-Null # on its own: it would match a shell that starts it too
Vssh infra 'nohup python3 /tmp/stream.py >/dev/null 2>&1 </dev/null & echo' | Out-Null
function Ticks-L3 { [int](Vssh client-linux3 'grep -c tick /tmp/stream-l3') }
Vssh client-linux3 'nohup curl -sN --max-time 300 http://198.18.0.50:8090/ >/tmp/stream-l3 2>&1 </dev/null & echo' | Out-Null
Wait-For 20 'the download runs' { (Ticks-L3) -gt 3 }
Vssh $j1 'sudo iptables -t raw -I PREROUTING -p udp --dport 51820 -j DROP' | Out-Null
$start = Get-Date
Wait-For 60 "switched to $j2" { (Jumper-L3) -eq $j2 }
Ok ("failover {0:N0}s after blocking $j1" -f ((Get-Date) - $start).TotalSeconds)
if ((Vssh client-linux3 'sudo wg show ia-l3 listen-port').Trim() -eq $port) { Fail 'same listen port: the switch kept the old session' }
Ok 'new session (new listen port)'
if ((Log-L3 $since) -notmatch "FAILOVER jumper $j1") { Fail "no 'FAILOVER jumper $j1' log line" }
Ok 'logged: FAILOVER'
Wait-For 30 "full tunnel through exit-a via $j2" { (Egress-L3) -eq '192.168.77.20' }
$n = Ticks-L3 # TCP tries again later and later: about 30 s after a failover of 15 s
Wait-For 60 "the download goes on via $j2" { (Ticks-L3) -gt $n + 5 }
Vssh $j1 $unblock | Out-Null
Start-Sleep -Seconds 30
if ((Jumper-L3) -ne $j2) { Fail "flapped back to $j1 after the unblock" }
if ((Log-L3 $since) -match 'roamed') { Fail 'the endpoint roamed back to the old jumper' }
Ok "stays on $j2 after the unblock, no roaming"
# the plain client on the other jumper (client-linux on node-a, client-linux2 on node-b), so across the mesh
$peerIp = if ($j1 -eq 'node-a') { $ip1 } else { $ip2 }
Wait-For 60 "client-linux3 on $j2 -> the plain client on $j1 (mesh)" { Ping-From client-linux3 $peerIp }

Log 'COORDINATOR DOWN: the managed client keeps its configuration, also across a service restart'
$orch = 'cd /opt/wg-portal && sudo docker compose -f docker-compose.ha-orchestrator.yml -f orchestrator.override.yml'
$since = Since-L3
Vssh orchestrator "$orch stop wg-portal >/dev/null 2>&1" | Out-Null
Wait-For 90 'logged: poll failed, keeping the last known configuration' { (Log-L3 $since) -match 'poll failed, keeping' }
if ((Egress-L3) -ne '192.168.77.20') { Fail 'tunnel broken while the coordinator is down' }
Ok 'tunnel works with the coordinator down'
Vssh client-linux3 'sudo systemctl restart innoaccess@l3' | Out-Null
Wait-For 60 'restarted from the state cache: full tunnel through exit-a' { (Egress-L3) -eq '192.168.77.20' }
Vssh orchestrator "$orch start wg-portal >/dev/null 2>&1" | Out-Null
Wait-For 120 'orchestrator API answers again' { Api-Up }
V0-Login # the restart dropped the UI sessions

Log 'NO USABLE EXIT: the managed client falls back to split tunnel (traffic leaves from the client), then back'
$since = Since-L3
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo systemctl stop innoaccess@exit' | Out-Null }
Wait-For 300 'split tunnel: egress from the client itself' { (Egress-L3) -eq '192.168.77.103' }
if ((Log-L3 $since) -notmatch 'NO EXIT') { Fail 'no "NO EXIT" log line' }
Ok 'logged: NO EXIT'
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo systemctl start innoaccess@exit' | Out-Null }
# whichever exit handshakes first may become the client's own exit (exit failover), so either is fine
Wait-For 180 'full tunnel again through an exit' { (Egress-L3) -in $exitIps }
if ((Log-L3 $since) -notmatch 'full tunnel again') { Fail 'no "full tunnel again" log line' }
Ok 'logged: exit back, full tunnel again'

Log 'AUTO-HEAL: ia-l3 deleted under the running managed client'
Vssh client-linux3 'sudo ip link del ia-l3' | Out-Null
Wait-For 60 'ia-l3 recreated, full tunnel again' { (Egress-L3) -in $exitIps }

Log 'AWG: AmneziaWG on every node; the managed client gets through with plain WireGuard blocked'
$wg0 = Invoke-RestMethod "$api/interface/by-id/wg0" -Headers $auth
if (-not $wg0.Transports) {
    # padding needs room: MTU 1420 - S4 everywhere, peers first
    foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) {
        if ($p.Mtu.Value -eq 0 -or $p.Mtu.Value -gt 1404) {
            $p.Mtu.Value = 1404
            Invoke-RestMethod @put "$api/peer/by-id/$([uri]::EscapeDataString($p.Identifier))" -Body (ConvertTo-Json -InputObject $p -Depth 10) | Out-Null
        }
    }
    $key = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
    $wg0.Mtu = 1404; $wg0.PeerDefMtu = 1404
    $wg0 | Add-Member -Force Transports @(@{ Kind = 'awg'; Awg = @{ Jc = '4'; Jmin = '40'; Jmax = '200'; S1 = '30'; S2 = '40'
                S3 = '20'; S4 = '16'; HeaderProtectionKey = [Convert]::ToBase64String($key) } })
    $wg0 = Invoke-RestMethod @put "$api/interface/by-id/wg0" -Body (ConvertTo-Json -InputObject $wg0 -Depth 10)
}
$awgPort = @($wg0.Transports)[0].Port
Block-Plain 192.168.77.103
# a fresh config and no cache: the jumpers and the profile come from the config, as for a client behind a block
$conf3 = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($l3Id))" -Headers $auth
if ($conf3 -notmatch "# wgp-transport = awg $awgPort ") { Fail 'the config has no # wgp-transport line' }
[IO.File]::WriteAllText("$here\.cache\client-linux3.wgp.conf", $conf3)
Vscp client-linux3 "$here\.cache\client-linux3.wgp.conf" /tmp/
$since = Since-L3
Vssh client-linux3 ('sudo systemctl stop innoaccess@l3; sudo rm -f /var/lib/innoaccess/l3.json; ' +
    'sudo install -m 600 /tmp/client-linux3.wgp.conf /etc/innoaccess/l3.conf; sudo innoaccess transport-set awg l3; sudo systemctl start innoaccess@l3') | Out-Null
Wait-For 60 'plain WireGuard blocked on both nodes: full tunnel over AmneziaWG' { (Egress-L3) -in $exitIps }
# 200s: written once a minute, and a tick is lost when the ping checker saves the same row at the same moment
Wait-For 200 'the peer shows its real address and the transport' {
    $s = (V0 GET '/peer/iface/d2cw/stats').Stats.$l3Id; $s.Transport -eq 'awg' -and $s.EndpointAddress -match '^192\.168\.77\.103:' }
$j1 = if ((Log-L3 $since) -match '(?s).*using jumper (node-.)') { $Matches[1] }; $j2 = Other $j1
Vssh $j1 "sudo iptables -t raw -I PREROUTING -p udp --dport $awgPort -s 192.168.77.103 -j DROP" | Out-Null
Wait-For 60 "AmneziaWG blocked on ${j1}: moved to $j2, still over AmneziaWG" {
    (Log-L3 $since) -match "FAILOVER jumper $j1 .*-> $j2" -and (Egress-L3) -in $exitIps }
foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }
Vssh client-linux3 'sudo innoaccess transport-set plain l3' | Out-Null
Wait-For 60 'back on plain WireGuard' { (Jumper-L3) -and (Egress-L3) -in $exitIps }

Log 'TLS: WebSocket over TLS on every node; the managed client gets through with all UDP blocked'
$pki = "$here\.cache\pki"
if (-not (Test-Path "$pki\node-b.crt")) { # the lab has no public names: a CA of its own instead of Let's Encrypt
    New-Item -ItemType Directory -Force $pki | Out-Null
    Vssh orchestrator ('mkdir -p /tmp/pki && cd /tmp/pki && rm -f * && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=HA lab CA" -keyout ca.key -out ca.crt && ' +
        'for n in node-a node-b; do openssl req -newkey rsa:2048 -nodes -subj "/CN=www.$n.lab.test" -keyout $n.key -out $n.csr && ' +
        'printf "subjectAltName=DNS:www.$n.lab.test" > ext && openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out $n.crt; done') | Out-Null
    foreach ($f in 'ca.crt', 'node-a.key', 'node-a.crt', 'node-b.key', 'node-b.crt') {
        [IO.File]::WriteAllText("$pki\$f", (Vssh orchestrator "cat /tmp/pki/$f") + "`n") }
    Vssh orchestrator 'rm -rf /tmp/pki' | Out-Null
}
foreach ($vm in 'node-a', 'node-b') {
    Vscp $vm "$pki\$vm.crt", "$pki\$vm.key" /tmp/
    Vssh $vm "sudo mkdir -p /opt/wg-portal/data/ha/tls; sudo install -m 600 /tmp/$vm.crt /opt/wg-portal/data/ha/tls/cert.pem; sudo install -m 600 /tmp/$vm.key /opt/wg-portal/data/ha/tls/key.pem; rm /tmp/$vm.key" | Out-Null
    Invoke-RestMethod @put "$api/ha/nodes/$vm" -Body (@{ Endpoint = ''; TlsHost = "www.$vm.lab.test"; Draining = $false } | ConvertTo-Json) | Out-Null
}
Vscp client-linux3 "$pki\ca.crt" /tmp/lab-ca.crt
Vssh client-linux3 'sudo install -m 644 /tmp/lab-ca.crt /usr/local/share/ca-certificates/ha-lab.crt; sudo update-ca-certificates' | Out-Null
$wg0 = Invoke-RestMethod "$api/interface/by-id/wg0" -Headers $auth
if ('tls' -notin $wg0.Transports.Kind) {
    $wg0.Transports = @($wg0.Transports) + @{ Kind = 'tls' }
    $wg0 = Invoke-RestMethod @put "$api/interface/by-id/wg0" -Body (ConvertTo-Json -InputObject $wg0 -Depth 10)
}
$tlsPath = ($wg0.Transports | Where-Object Kind -eq tls).Path
if ($tlsPath -notmatch '^/\w{22,}$') { Fail "no secret path: $tlsPath" }
Block-Udp 192.168.77.103
$conf3 = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($l3Id))" -Headers $auth
if ($conf3 -notmatch "# wgp-transport = tls 443 $tlsPath" -or $conf3 -notmatch '# wgp-jumper = node-b \S+ www\.node-b\.lab\.test') {
    Fail 'the config has no tls transport or no TLS host' }
[IO.File]::WriteAllText("$here\.cache\client-linux3.wgp.conf", $conf3)
Vscp client-linux3 "$here\.cache\client-linux3.wgp.conf" /tmp/
# the web site, for everyone without the path (also with it, but without a WebSocket)
Wait-For 30 'both nodes are a web site to everyone else' { -not (11, 12 | Where-Object { $n = $_
    $site = Vssh client-linux3 "curl -sk --max-time 5 https://192.168.77.$n/; curl -sk --max-time 5 -o /dev/null -w 'photo=%{http_code}' https://192.168.77.$n/img/moss.jpg; curl -sk --max-time 5 -o /dev/null -w 'path=%{http_code}' https://192.168.77.$n$tlsPath"
    $site -notmatch 'Cats of the neighbourhood' -or $site -notmatch 'photo=200path=404' }) }
$since = Since-L3
Vssh client-linux3 ('sudo systemctl stop innoaccess@l3; sudo rm -f /var/lib/innoaccess/l3.json; ' +
    'sudo install -m 600 /tmp/client-linux3.wgp.conf /etc/innoaccess/l3.conf; sudo innoaccess transport-set tls l3') | Out-Null
foreach ($vm in 'node-a', 'node-b') { Vssh $vm 'sudo iptables -t raw -Z PREROUTING' | Out-Null }
Vssh client-linux3 'sudo systemctl start innoaccess@l3' | Out-Null
Wait-For 60 'all UDP blocked on both nodes: full tunnel over TLS' { (Egress-L3) -in $exitIps }
Wait-For 200 'the peer shows its real address and the transport tls' {
    $s = (V0 GET '/peer/iface/d2cw/stats').Stats.$l3Id; $s.Transport -eq 'tls' -and $s.EndpointAddress -match '^192\.168\.77\.103:' }
function Udp-Dropped($ip) { ('node-a', 'node-b' | ForEach-Object { [int](Vssh $_ "sudo iptables -t raw -nvxL PREROUTING | awk '/$ip/{s+=`$1} END{print s+0}'") } | Measure-Object -Sum).Sum }
if ($n = Udp-Dropped 192.168.77.103) { Fail "the client sent $n UDP packets to the nodes while TLS is chosen" }
Ok 'no UDP packet reached the nodes'
$j1 = if ((Log-L3 $since) -match '(?s).*using jumper (node-.)') { $Matches[1] }; $j2 = Other $j1
$n0 = Since-L3
Vssh $j1 'sudo docker restart wg-portal-wg-portal-1' | Out-Null
Wait-For 60 "wg-portal restarted on ${j1}: connected again" { (Log-L3 $n0) -match 'tls: connected' -and (Egress-L3) -in $exitIps }
$j1 = if ((Log-L3 $since) -match '(?s).*(?:using jumper|->) (node-.)') { $Matches[1] }; $j2 = Other $j1
$n0 = Since-L3
Vssh $j1 'sudo iptables -t raw -I PREROUTING -p tcp --dport 443 -s 192.168.77.103 -j DROP' | Out-Null
Wait-For 90 "TLS blocked on ${j1}: moved to $j2, still over TLS" {
    (Log-L3 $n0) -match "FAILOVER jumper $j1 .*-> $j2" -and (Egress-L3) -in $exitIps }
foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }
Vssh client-linux3 'sudo innoaccess transport-set plain l3' | Out-Null
Wait-For 60 'back on plain WireGuard after TLS' { (Jumper-L3) -and (Egress-L3) -in $exitIps }

Log 'AUTO: transport-set auto; plain WireGuard blocked, then all UDP: AmneziaWG, then TLS; a restart starts with TLS'
Vssh client-linux3 'sudo rm -f /var/lib/innoaccess/l3.transport; sudo innoaccess transport-set auto l3' | Out-Null
Wait-For 30 'auto: on plain WireGuard first' {
    (Vssh client-linux3 'sudo innoaccess status l3') -match 'transport: +plain\s+\(chosen automatically\)' -and (Jumper-L3) -and (Egress-L3) -in $exitIps }
$since = Since-L3
Block-Plain 192.168.77.103
# a full round: 3 failed pings 5 s apart on each of the two nodes
Wait-For 120 'auto: plain WireGuard blocked on both nodes, over AmneziaWG' {
    (Log-L3 $since) -match 'AUTO TRANSPORT: every jumper failed over plain, trying awg' -and (Egress-L3) -in $exitIps }
foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }
Block-Udp 192.168.77.103
Wait-For 120 'auto: all UDP blocked, over TLS' {
    (Log-L3 $since) -match 'every jumper failed over awg, trying tls' -and (Egress-L3) -in $exitIps }
Wait-For 30 'auto: TLS remembered' { (Vssh client-linux3 'sudo cat /var/lib/innoaccess/l3.transport').Trim() -eq 'tls' }
$since = Since-L3
Vssh client-linux3 'sudo systemctl restart innoaccess@l3' | Out-Null
Wait-For 60 'auto after a restart: over TLS at once' { (Egress-L3) -in $exitIps }
if ((Log-L3 $since) -match 'AUTO TRANSPORT') { Fail 'the restart did not start with the remembered TLS' }
Ok 'no round over plain and AmneziaWG after the restart'
foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }
Vssh client-linux3 'sudo innoaccess transport-set plain l3' | Out-Null
Wait-For 60 'back on plain WireGuard after auto' { (Jumper-L3) -and (Egress-L3) -in $exitIps }

Log 'EXTRA IPS: a second address on the jumper; its first one blocked, the client moves to the second, not to the other jumper'
$j1 = Jumper-L3
$jIp = @{ 'node-a' = '192.168.77.11'; 'node-b' = '192.168.77.12' }[$j1]
$xIp = $jIp -replace '\.1(\d)$', '.3$1'
Vssh $j1 "sudo ip addr add $xIp/24 dev `$(ip -o -4 addr show | awk '/ $jIp\//{print `$2}')" | Out-Null
Invoke-RestMethod @put "$api/ha/nodes/$j1" -Body (@{ Endpoint = ''; Draining = $false; ExtraIps = @($xIp) } | ConvertTo-Json) | Out-Null
Wait-For 60 'the client has the extra IP from a poll' { (Vssh client-linux3 'sudo cat /var/lib/innoaccess/l3.json') -match [regex]::Escape($xIp) }
$since = Since-L3
$blockMain = "-s 192.168.77.103 -d $jIp -p udp --dport 51820 -j DROP"
Vssh $j1 "sudo iptables -t raw -I PREROUTING $blockMain" | Out-Null
Wait-For 90 "on $j1 at $xIp" {
    (Vssh client-linux3 'sudo wg show ia-l3 endpoints') -match "$([regex]::Escape($xIp)):51820" -and (Egress-L3) -in $exitIps }
if ((Log-L3 $since) -notmatch 'FAILOVER address') { Fail 'no "FAILOVER address" in the log' }
if ((Log-L3 $since) -match 'FAILOVER jumper') { Fail "the client left $j1 although its extra IP answers" }
Ok "logged: FAILOVER address, and it stayed on $j1"
Vssh $j1 "sudo iptables -t raw -D PREROUTING $blockMain" | Out-Null
Invoke-RestMethod @put "$api/ha/nodes/$j1" -Body (@{ Endpoint = ''; Draining = $false; ExtraIps = @() } | ConvertTo-Json) | Out-Null
Wait-For 60 "back on $jIp once the extra IP is gone" { (Jumper-L3) -eq $j1 -and (Egress-L3) -in $exitIps }
Vssh $j1 "sudo ip addr del $xIp/24 dev `$(ip -o -4 addr show | awk '/ $xIp\//{print `$2}')" | Out-Null

Log 'COORDINATOR REDIAL: half of the connections to the coordinator are dropped for good (by source port), polls still succeed'
# as seen between Russia and one exit address (docs/design/exit-transports.md): per flow, so TCP's own retries never help.
# By a bit of the source port (value 8), not a range: Linux hands out rising ports, so a range catches every redial
# for a while, or none of them (2026-12-20)
$dropHalf = '-p tcp -s 192.168.77.103 --dport 8888 -m u32 --u32 "0>>22&0x3C@0>>16&0x8=0x8" -j DROP'
Vssh orchestrator "sudo iptables -t raw -I PREROUTING $dropHalf" | Out-Null
$n0 = Since-L3
# a new connection for every poll: the client keeps idle ones for 90 s
Vssh client-linux3 'for i in $(seq 9); do sudo ss -K state established dst 192.168.77.10 dport = 8888 >/dev/null 2>&1; sleep 20; done' | Out-Null
$dropped = (Vssh orchestrator "sudo iptables -t raw -nvxL PREROUTING | awk '/u32/{print `$1}'").Trim()
Vssh orchestrator "sudo iptables -t raw -D PREROUTING $dropHalf" | Out-Null
if ($dropped -in '', '0') { Fail 'no packet was dropped: the scenario tested nothing' }
$failed = ([regex]::Matches((Log-L3 $n0), 'poll failed')).Count
if ($failed -gt 1) { Fail "$failed polls failed in 3 minutes with half the connections dropped" }
Ok "3 minutes with half the connections dropped ($dropped packets): $failed failed polls"

Log 'EXIT LADDER: exit-a''s link to the client''s jumper loses its flow, then all UDP; a new port, then TLS'
Vscp exit-a "$pki\ca.crt" /tmp/lab-ca.crt
Vssh exit-a 'sudo install -m 644 /tmp/lab-ca.crt /usr/local/share/ca-certificates/ha-lab.crt; sudo update-ca-certificates >/dev/null' | Out-Null
if ((Vssh client-linux3 "sudo innoaccess exit-set $($exitId['exit-a']) l3 >/dev/null && echo set") -ne 'set') {
    Fail 'exit-set exit-a on client-linux3' }
Wait-For 120 'client-linux3 leaves from exit-a' { (Egress-L3) -eq '192.168.77.20' }
$j = Jumper-L3; $jIp = $labIp[$j]
# exit-a's link to $j: wgpj<n> with the endpoint <$j>:<51900 + slot>
$m = [regex]::Match((Vssh exit-a 'sudo wg show all endpoints'), "(?m)^(wgpj\d+)\s+\S+\s+$([regex]::Escape($jIp)):(\d+)\s*$")
if (-not $m.Success) { Fail "exit-a has no link to $j" }
$link = @{ If = $m.Groups[1].Value; Slot = [int]$m.Groups[2].Value - 51900 }
function ExitA-Endpoint { (Vssh exit-a "sudo wg show $($link.If) endpoints") -replace '^\S+\s+', '' }
function ExitA-Port { (Vssh exit-a "sudo wg show $($link.If) listen-port").Trim() }
$netNs = 'sudo nsenter -n -t $(sudo docker inspect -f {{.State.Pid}} wg-portal-net-1)'
function Wgx-Fresh { $t = (Vssh $j "$netNs wg show wgx$($link.Slot) latest-handshakes") -replace '^\S+\s+', ''
    $now = [int](Vssh $j 'date +%s'); [int]$t -gt 0 -and $now - [int]$t -lt 150 }
function ExitA-Log($since) { Vssh exit-a "sudo journalctl -u innoaccess@exit --since '$since' --no-pager -o cat" }
$port0 = ExitA-Port
$since = (Vssh exit-a 'date "+%Y-%m-%d %H:%M:%S"').Trim()
$dropFlow = "-p udp -s 192.168.77.20 --sport $port0 --dport $(51900 + $link.Slot) -j DROP"
Vssh $j "sudo iptables -t raw -I PREROUTING $dropFlow" | Out-Null
Wait-For 330 "exit-a's flow to $j dropped: a new listen port, $j's wgx$($link.Slot) handshakes again (the client may leave exit-a meanwhile)" {
    (ExitA-Port) -ne $port0 -and (ExitA-Endpoint) -match "^$([regex]::Escape($jIp)):" -and (Wgx-Fresh) }
if ((ExitA-Log $since) -notmatch 'exit link without handshake, next step.*step=2') { Fail 'no step 2 in the exit log' }
$port1 = ExitA-Port
$dropAll = '-p udp -s 192.168.77.20 -m addrtype --dst-type LOCAL -j DROP'
Vssh $j "sudo iptables -t raw -I PREROUTING $dropAll" | Out-Null
Wait-For 600 "all UDP from exit-a to $j dropped: another new port, then TLS, and it handshakes" {
    (ExitA-Endpoint) -match '^127\.0\.0\.1:' -and (ExitA-Port) -ne $port1 -and (Wgx-Fresh) }
# the managed client left exit-a while its link was dead (its pings failed): choose it again
Vssh client-linux3 "sudo innoaccess exit-set $($exitId['exit-a']) l3 >/dev/null" | Out-Null
Wait-For 120 "client-linux3 on $j leaves from exit-a over the TLS link" { (Jumper-L3) -eq $j -and (Egress-L3) -eq '192.168.77.20' }
Start-Sleep -Seconds 65
if ((ExitA-Endpoint) -notmatch '^127\.0\.0\.1:') { Fail 'the link left TLS within two polls' }
Ok 'still on TLS two polls later'
$other = Vssh exit-a 'sudo wg show all endpoints' | Out-String
if ($other -notmatch "$([regex]::Escape($labIp[(Other $j)])):519\d\d") { Fail "exit-a's link to $(Other $j) left plain: $other" }
Ok "exit-a's link to $(Other $j) stayed plain"
# reported, not asserted: whether the peer stats carry an exit's transport is not settled
$st = (V0 GET '/peer/iface/d2cw/stats').Stats.($exitId['exit-a'])
Write-Host "info: exit-a's peer stats: transport '$($st.Transport)', endpoint '$($st.EndpointAddress)'"
Vssh $j "sudo iptables -t raw -D PREROUTING $dropAll; sudo iptables -t raw -D PREROUTING $dropFlow" | Out-Null
# the coordinator probes through each node's WireGuard: without it, the poll answer marks $j unhealthy
$dropProbe = '-p udp -s 192.168.77.10 -m multiport --dports 51820,51801 -j DROP'
$n0 = (Vssh exit-a 'date "+%Y-%m-%d %H:%M:%S"').Trim()
Vssh $j "sudo iptables -t raw -I PREROUTING $dropProbe" | Out-Null
Wait-For 180 "$j unhealthy: exit-a's link back on plain" { (ExitA-Endpoint) -match "^$([regex]::Escape($jIp)):" }
Start-Sleep -Seconds 10
if ((Vssh exit-a "sudo journalctl -u innoaccess@exit --since '-8s' -o cat --no-pager | grep -c 'tls:'").Trim() -ne '0') { Fail 'the TLS processor still runs' }
Ok 'the TLS processor is closed'
Vssh $j "sudo iptables -t raw -D PREROUTING $dropProbe" | Out-Null
Wait-For 240 "$j healthy again: exit-a's plain link handshakes" { (Wgx-Fresh) -and (ExitA-Endpoint) -match "^$([regex]::Escape($jIp)):" }
Assert-NodesHealthy 'after the exit ladder'
# quiet for the next run: the routing reset and exit choices start from plain clients only
Vssh client-linux3 'sudo systemctl stop innoaccess@l3' | Out-Null

if ($clients -contains 'win') {
    Log 'WINDOWS MANAGED CLIENT: InnoAccess on client-win replaces the plain "lab" tunnel (full tunnel)'
    $winId = foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) {
        if ($p.DisplayName -eq 'client-win-managed') { $p.Identifier } }
    if (-not $winId) {
        $new = Invoke-RestMethod "$api/peer/prepare/wg0" -Headers $auth
        $new.DisplayName = 'client-win-managed'
        $new.AllowedIPs = @{ Value = @('0.0.0.0/0'); Overridable = $false }
        $winId = (Invoke-RestMethod -Method Post "$api/peer/new" -Headers $auth -ContentType 'application/json' `
                -Body (ConvertTo-Json -InputObject $new -Depth 10)).Identifier
    }
    $confW = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($winId))" -Headers $auth
    if ($confW -notmatch '# wgp-coordinator = ') { Fail 'client-win-managed config has no # wgp-coordinator lines' }
    [IO.File]::WriteAllText("$here\.cache\client-win-managed.conf", $confW)
    foreach ($f in @(@($msi.FullName, 'C:\Windows\Temp\innoaccess.msi'),
            @("$here\.cache\client-win-managed.conf", 'C:\Windows\Temp\wgp.conf'),
            @("$here\win-managed.ps1", 'C:\Windows\Temp\win-managed.ps1'))) {
        $session = New-PSSession @winVm
        Copy-Item $f[0] $f[1] -ToSession $session -Force
        Remove-PSSession $session
    }
    function Win-Mode($mode) { Vwin "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\win-managed.ps1 -Mode $mode" }
    $out = Win-Mode managed
    if ($out -notmatch 'done managed') { Fail "InnoAccess install on client-win failed: $out" }
    $wgw = '& "$env:ProgramFiles\WireGuard\wg.exe"'
    $cli = '& "$env:ProgramFiles\InnoAccess\innoaccess-cli.exe"'
    function Egress-WinM { (Vwin 'curl.exe -s --max-time 3 http://198.18.0.50:8080/').Trim() }
    function Jumper-Win { if ((Vwin "$cli status") -match 'node: +(node-.) ') { $Matches[1] } }
    function Port-Win { (Vwin "$wgw show wgp listen-port").Trim() }
    function Now-Win { (Vwin "Get-Date -Format 'yyyy-MM-dd HH:mm:ss.ffffff'").Trim() }
    function Log-Win($since) { Vwin "$cli log | Where-Object { `$_ -ge '$since' }" }
    Wait-For 120 'windows managed client up on a jumper' { Jumper-Win }
    Wait-For 60 'exit-set default' {
        (Vwin "$cli exit-set default; `"rc=`$LASTEXITCODE`"") -match 'rc=0' }
    Wait-For 180 'windows: full tunnel through exit-a' { (Egress-WinM) -eq '192.168.77.20' }

    Log 'WINDOWS MANAGED FAILOVER: new session in place (no new adapter), no flap back'
    $j1 = Jumper-Win; $j2 = Other $j1; $port = Port-Win; $n0 = Now-Win
    Vssh $j1 'sudo iptables -t raw -I PREROUTING -p udp --dport 51820 -j DROP' | Out-Null
    $start = Get-Date
    Wait-For 90 "windows switched to $j2" { (Jumper-Win) -eq $j2 }
    Ok ("windows failover {0:N0}s after blocking $j1" -f ((Get-Date) - $start).TotalSeconds)
    if ((Port-Win) -eq $port) { Fail 'same listen port after the switch: WireGuardNT kept the old session' }
    Ok 'new session (new listen port)'
    $log = Log-Win $n0
    if ($log -notmatch "FAILOVER jumper $j1") { Fail "no 'FAILOVER jumper $j1' in the windows log" }
    if ($log -match 'Creating') { Fail 'the switch made a new adapter instead of switching in place' }
    Ok 'logged: FAILOVER, switched in place'
    Wait-For 60 "windows: full tunnel through exit-a via $j2" { (Egress-WinM) -eq '192.168.77.20' }
    Vssh $j1 $unblock | Out-Null
    Start-Sleep -Seconds 30
    if ((Jumper-Win) -ne $j2) { Fail "windows flapped back to $j1" }
    Ok "windows stays on $j2 after the unblock"

    Log 'WINDOWS NO USABLE EXIT: split tunnel (egress from the client itself), then back'
    $n0 = Now-Win
    foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo systemctl stop innoaccess@exit' | Out-Null }
    Wait-For 300 'windows split tunnel: egress from client-win itself' { (Egress-WinM) -eq '192.168.77.101' }
    if ((Log-Win $n0) -notmatch 'NO EXIT') { Fail 'no "NO EXIT" in the windows log' }
    Ok 'logged: NO EXIT'
    foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo systemctl start innoaccess@exit' | Out-Null }
    Wait-For 180 'windows: full tunnel again through an exit' { (Egress-WinM) -in $exitIps }

    Log 'WINDOWS AUTO (the default): plain WireGuard blocked on both nodes, it moves to AmneziaWG by itself'
    if ((Vwin "$cli status") -notmatch 'chosen automatically') { Fail "windows: auto is not the default: $(Vwin "$cli status")" }
    $n0 = Now-Win
    Block-Plain 192.168.77.101
    Wait-For 120 'windows auto: over AmneziaWG' {
        (Vwin "$cli status") -match 'transport: +awg' -and (Egress-WinM) -in $exitIps }
    if ((Log-Win $n0) -notmatch 'AUTO TRANSPORT') { Fail 'no "AUTO TRANSPORT" in the windows log' }
    Ok 'logged: AUTO TRANSPORT'
    foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }

    Log 'WINDOWS AWG: plain WireGuard blocked on both nodes, transport-set awg gets through'
    Block-Plain 192.168.77.101
    Wait-For 30 'windows: transport-set awg' {
        (Vwin "$cli transport-set awg; `"rc=`$LASTEXITCODE`"") -match 'rc=0' }
    Wait-For 90 'windows: full tunnel over AmneziaWG' {
        (Vwin "$cli status") -match 'transport: +awg' -and (Egress-WinM) -in $exitIps }
    # Block-Plain's rules count what they drop: a keepalive of a peer added too early would show up here
    foreach ($vm in 'node-a', 'node-b') { Vssh $vm 'sudo iptables -t raw -Z PREROUTING' | Out-Null }
    Vwin "$cli disconnect; $cli connect" | Out-Null
    Wait-For 60 'windows: reconnected over AmneziaWG' { (Egress-WinM) -in $exitIps }
    foreach ($vm in 'node-a', 'node-b') {
        $n = (Vssh $vm "sudo iptables -t raw -nvxL PREROUTING | awk '/192.168.77.101/{print `$1}'").Trim()
        if ($n -ne '0') { Fail "windows sent plain WireGuard to $vm while AmneziaWG is chosen ($n packets)" }
    }
    Ok 'no plain WireGuard packet while connecting over AmneziaWG'
    foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }

    Log 'WINDOWS TLS: all UDP blocked on both nodes, transport-set tls gets through'
    $session = New-PSSession @winVm
    Copy-Item "$pki\ca.crt" 'C:\Windows\Temp\lab-ca.crt' -ToSession $session -Force
    Remove-PSSession $session
    Vwin 'Import-Certificate C:\Windows\Temp\lab-ca.crt -CertStoreLocation Cert:\LocalMachine\Root' | Out-Null
    Vwin "$cli disconnect; $cli transport-set tls" | Out-Null
    Block-Udp 192.168.77.101 # now, so that it only counts what the tls tunnel sends
    Vwin "$cli connect" | Out-Null
    Wait-For 90 'windows: full tunnel over TLS' {
        (Vwin "$cli status") -match 'transport: +tls' -and (Egress-WinM) -in $exitIps }
    if ($n = Udp-Dropped 192.168.77.101) { Fail "windows sent $n UDP packets to the nodes while TLS is chosen" }
    Ok 'windows: no UDP packet reached the nodes'
    foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblockClients | Out-Null }
    Vwin "$cli transport-set plain" | Out-Null
    Wait-For 60 'windows: back on plain WireGuard' { (Jumper-Win) -and (Egress-WinM) -in $exitIps }

    Log 'WINDOWS: back to the plain "lab" tunnel for the next run'
    $out = Win-Mode plain
    if ($out -notmatch 'done plain') { Fail "restoring the plain tunnel on client-win failed: $out" }
    if (Vwin 'Get-Service InnoAccess*, ''WireGuardTunnel$wgp'' -ErrorAction SilentlyContinue') { Fail 'the InnoAccess uninstall left a service behind' }
    Ok 'InnoAccess uninstalled: no service left'
    # exit-a is still the interface default here, so the plain client leaves through it
    Wait-For 120 'windows plain client works again (egress through exit-a)' { (Egress-Win) -eq '192.168.77.20' }
}

Log 'DETECTED DEFAULT ROUTE: a peer with 0.0.0.0/0 from before exit nodes (ignored by HA nodes), then adopted'
Set-Exit ''
V0 PUT '/routing/exits/wg0/candidates' @() | Out-Null
$legacy = Invoke-RestMethod "$api/peer/prepare/wg0" -Headers $auth
$legacy.DisplayName = 'lab-legacy'
$legacy.ExtraAllowedIPs = @('0.0.0.0/0')
$legacyId = (Invoke-RestMethod -Method Post "$api/peer/new" -Headers $auth -ContentType 'application/json' `
        -Body (ConvertTo-Json -InputObject $legacy -Depth 10)).Identifier
Wait-For 30 'reported as detected' { @((V0 GET '/routing/exits')[0].Detected.PeerIdentifier) -contains $legacyId }
# default routes on wg0 outside the exit tables (0x57000000 + ifindex): the wg-quick style route for ALL traffic
# in the node's network namespace (owned by its net container), not on the host
$wgQuickDefault = 'sudo nsenter -n -t $(sudo docker inspect -f {{.State.Pid}} wg-portal-net-1) ip -4 route show table all | awk ''/^default dev wg0 table/ && $5 < 1459617792 {n++} END {print n+0}'''
$legacyApplied = 'sudo nsenter -n -t $(sudo docker inspect -f {{.State.Pid}} wg-portal-net-1) wg show wg0 allowed-ips | grep -c 0.0.0.0/0'
# HA nodes never install it: wg-quick style it would also take the Galera traffic and split the cluster
Wait-For 90 'node-a: legacy peer applied, without a wg-quick style default route' {
    (Vssh node-a $legacyApplied) -eq '1' -and (Vssh node-a $wgQuickDefault) -eq '0' }
if ((Vssh node-a $galera) -ne '3') { Fail 'node-a left the Galera cluster after the default route peer appeared' }
V0 PUT '/routing/exits/wg0/candidates' @(@{ PeerIdentifier = $legacyId }) | Out-Null
# adopting makes it a candidate; the default exit is the admin's choice (only the one-shot upgrade migration turns a
# marker into the default)
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = $legacyId } | Out-Null
Wait-For 30 'adopted: default exit, no longer detected' {
    $x = (V0 GET '/routing/exits')[0]; $x.ActivePeerIdentifier -eq $legacyId -and @($x.Detected).Count -eq 0 }
# as the active exit it is routed through the exit table only, still no wg-quick style route
Wait-For 90 'node-a: still no wg-quick style default route' { (Vssh node-a $wgQuickDefault) -eq '0' }
Invoke-RestMethod -Method Delete "$api/peer/by-id/$legacyId" -Headers $auth | Out-Null
V0 PUT '/routing/exits/wg0/candidates' @() | Out-Null
Wait-For 90 'cleaned up: linux client egress via node-a' { (Egress-Linux) -eq '192.168.77.11' }

Log 'ALL SCENARIOS PASSED'
Write-Host 'UI: http://192.168.77.10:8888 (admin@wgportal.local / lab-admin-password-123). Remove with .\run.ps1 -Destroy'
