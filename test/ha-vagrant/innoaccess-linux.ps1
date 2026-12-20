<#
InnoAccess for Linux in the HA lab (its repo's docs/design.md, "Tests"). Runs after run.ps1 has brought the lab up
(exit-a the default exit, both nodes healthy), on client-linux3, whose tunnel l3 from run.ps1 it removes first (run.ps1
installs it again), and on exit-b, which it runs from the image for a while (deploy/ha/clients/docker-compose.exit.yml).

  .\innoaccess-linux.ps1                 build the binary and the image from the checkout next to this repository
  .\innoaccess-linux.ps1 -Linux <dir>    another checkout of InnoAccess-linux

The binary and the image are built from the working copies of both repositories (its go.mod may point at the pushed
core; here the core is always this checkout). Needs Docker in WSL, as run.ps1.
#>
param([string]$Linux = "$PSScriptRoot\..\..\..\innoaccess-linux")
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$repo = (Resolve-Path "$here\..\..").Path
$Linux = (Resolve-Path $Linux).Path
$api = 'http://192.168.77.10:8888/api/v1'
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(
            'admin@wgportal.local:lab-admin-api-token-123456')) }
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
$labIp = @{ 'infra' = '192.168.77.50'; 'exit-a' = '192.168.77.20'; 'node-a' = '192.168.77.11'; 'node-b' = '192.168.77.12'; 'client-linux3' = '192.168.77.103'; 'exit-b' = '192.168.77.21' }
$sshOpts = '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL',
    '-o', 'LogLevel=ERROR'
function Vssh($vm, $cmd) {
    (& ssh -n @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" "vagrant@$($labIp[$vm])" $cmd 2>$null) -join "`n"
}
function Vscp($vm, [string[]]$src, $dst) {
    & scp -q @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" @src "vagrant@$($labIp[$vm]):$dst"
    if ($LASTEXITCODE) { Fail "copy to $vm failed" }
}
function C($cmd) { Vssh client-linux3 $cmd }
function Ia($cmd) { C "sudo innoaccess $cmd 2>&1; echo rc=`$?" }
$exitIps = '192.168.77.20', '192.168.77.21'
function Egress { (C 'curl -s --max-time 3 http://198.18.0.50:8080/').Trim() }
function Status($t = 'lab') { C "sudo innoaccess status $t 2>&1" }
function Healthy($t = 'lab') { (C "sudo innoaccess status $t >/dev/null 2>&1 && echo yes") -eq 'yes' }
function Node-Of($iface) { if ((C "sudo wg show $iface endpoints") -match '192\.168\.77\.(11|12):') { @{ '11' = 'node-a'; '12' = 'node-b' }[$Matches[1]] } }
function Other($node) { if ($node -eq 'node-a') { 'node-b' } else { 'node-a' } }
$unblock = 'for m in "-p udp --dport 51820" "-p udp -m addrtype --dst-type LOCAL" "-p tcp --dport 443"; do while sudo iptables -t raw -D PREROUTING $m -s 192.168.77.103 -j DROP 2>/dev/null; do :; done; done'
function Unblock { foreach ($vm in 'node-a', 'node-b') { Vssh $vm $unblock | Out-Null } }
function Block($vm, $match) { Vssh $vm "sudo iptables -t raw -I PREROUTING $match -s 192.168.77.103 -j DROP" | Out-Null }
function Peer-Config($name) {
    $id = foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) { if ($p.DisplayName -eq $name) { $p.Identifier } }
    if (-not $id) {
        $new = Invoke-RestMethod "$api/peer/prepare/wg0" -Headers $auth
        $new.DisplayName = $name
        $new.AllowedIPs = @{ Value = @('0.0.0.0/0'); Overridable = $false }
        $id = (Invoke-RestMethod -Method Post "$api/peer/new" -Headers $auth -ContentType 'application/json' `
                -Body (ConvertTo-Json -InputObject $new -Depth 10)).Identifier
    }
    Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($id))" -Headers $auth
}
$apiV0 = 'http://192.168.77.10:8888/api/v0'
function V0($method, $path, $body) {
    if (-not $script:v0Session) {
        $token = Invoke-RestMethod "$apiV0/csrf" -SessionVariable session
        Invoke-RestMethod -Method Post "$apiV0/auth/login" -WebSession $session -Headers @{ 'X-CSRF-TOKEN' = $token } `
            -ContentType 'application/json' -Body '{"username":"admin@wgportal.local","password":"lab-admin-password-123"}' | Out-Null
        $script:v0Session = $session
        $script:v0Csrf = Invoke-RestMethod "$apiV0/csrf" -WebSession $session
    }
    $req = @{ Method = $method; Uri = "$apiV0$path"; WebSession = $v0Session; Headers = @{ 'X-CSRF-TOKEN' = $v0Csrf } }
    if ($null -ne $body) { $req.Body = ConvertTo-Json -InputObject $body -Depth 5 -Compress; $req.ContentType = 'application/json' }
    Invoke-RestMethod @req
}
# as run.ps1 sets it: the lab LAN through infra as the default route, the lab DNS; a reboot loses it
function Lab-Net {
    C ('i=$(ip -o -4 addr show | awk ''index($4, "192.168.77.103/") == 1 {print $2}''); ' +
        'sudo ip route replace default via 192.168.77.50 dev $i; sudo resolvectl dns $i 192.168.77.53; ' +
        'sudo resolvectl domain $i ''~lab.test''') | Out-Null
}
function Reboot {
    C 'sudo systemctl reboot' | Out-Null
    Start-Sleep -Seconds 10
    Wait-For 180 'client-linux3 back after a reboot' { (C 'echo up') -eq 'up' }
    Lab-Net
}

Log 'BUILD: the binary (amd64, arm64) and the image, from the working copies'
$cache = "$here\.cache\innoaccess-linux"
New-Item -ItemType Directory -Force $cache | Out-Null
$wsl = { param($p) (& wsl wslpath -a ($p -replace '\\', '/') 2>$null).Trim() }
$ctx = "$cache\ctx"
if (Test-Path $ctx) { Remove-Item -Recurse -Force $ctx }
# the image's build context: this repository's core next to the Linux repo, go.mod pointed at it
robocopy $Linux "$ctx" /E /XD .git dist /NFL /NDL /NJH /NJS /NP | Out-Null
robocopy "$repo\pkg" "$ctx\core\pkg" /E /NFL /NDL /NJH /NJS /NP | Out-Null
robocopy "$repo\internal" "$ctx\core\internal" /E /NFL /NDL /NJH /NJS /NP | Out-Null
Copy-Item "$repo\go.mod", "$repo\go.sum" "$ctx\core\"
$mod = (Get-Content "$ctx\go.mod" -Raw) -replace '(?m)^replace github.com/h44z/wg-portal => .*$', 'replace github.com/h44z/wg-portal => ./core'
[IO.File]::WriteAllText("$ctx\go.mod", $mod)
$build = @'
set -e
cd "$1"
docker run --rm -v "$1":/src -v wgp-gomod:/go/pkg/mod -v wgp-gocache:/root/.cache/go-build -w /src golang:1.27 sh -c '
  go mod tidy >/dev/null
  for a in amd64 arm64; do
    CGO_ENABLED=0 GOARCH=$a go build -trimpath -ldflags "-s -w -X main.version=lab" -o dist/innoaccess-linux-$a ./cmd/innoaccess
  done'
cp dist/innoaccess-linux-* "$2"/
docker build -q --build-arg VERSION=lab -t innoaccess:lab .
docker save innoaccess:lab | gzip -1 > "$2"/image.tar.gz
echo built
'@
[IO.File]::WriteAllText("$cache\build.sh", $build.Replace("`r`n", "`n"))
$out = (wsl -e bash (& $wsl "$cache\build.sh") (& $wsl $ctx) (& $wsl $cache) 2>&1) -join ' '
if ($out -notmatch 'built') { Fail "build: $out" }
Ok 'built'

Log 'SETUP: client-linux3 without tunnels; peers ia-host and ia-docker; a plain WireGuard server on exit-b'
C 'sudo docker rm -f ia >/dev/null 2>&1; for t in $(sudo ls /etc/innoaccess 2>/dev/null | sed -n "s/\.conf$//p"); do sudo innoaccess remove $t >/dev/null 2>&1; done; sudo rm -f /etc/modprobe.d/innoaccess-test.conf /etc/systemd/system/innoaccess@lab.service.d/userspace.conf; sudo systemctl daemon-reload; true' | Out-Null
Unblock
Lab-Net
Vssh infra 'sudo ip addr replace 198.18.0.50/32 dev lo' | Out-Null
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo ip route replace 198.18.0.50/32 via 192.168.77.50' | Out-Null }
# the exits, as run.ps1's routing scenario sets them (it clears them at its end)
$exitId = @{}
foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) { if ($p.DisplayName -in 'exit-a', 'exit-b') { $exitId[$p.DisplayName] = $p.Identifier } }
if ($exitId.Count -ne 2) { Fail 'peers exit-a/exit-b missing: run run.ps1 first' }
V0 PUT '/routing/exits/wg0/candidates' @(@{ PeerIdentifier = $exitId['exit-a'] }, @{ PeerIdentifier = $exitId['exit-b'] }) | Out-Null
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = $exitId['exit-a'] } | Out-Null
Wait-For 180 'exit-a and exit-b are exits and healthy' {
    $c = (V0 GET '/routing/exits')[0].Candidates
    @($c | Where-Object { $_.Healthy -and $_.EgressIp -in $exitIps }).Count -eq 2 }
$hostConf = Peer-Config 'ia-host'; $dockerConf = Peer-Config 'ia-docker'
# the lab interface sets no DNS; the container's config gets the lab DNS, to test that the container uses it
if ($dockerConf -notmatch '(?m)^DNS = ') { $dockerConf = $dockerConf -replace '(?m)^\[Interface\]\r?$', "[Interface]`nDNS = 192.168.77.53, lab.test" }
if ($hostConf -notmatch 'wgp-coordinator' -or $hostConf -notmatch '(?m)^AllowedIPs = .*0\.0\.0\.0/0') { Fail 'ia-host is not a managed full-tunnel config' }
[IO.File]::WriteAllText("$cache\lab.conf", $hostConf); [IO.File]::WriteAllText("$cache\docker.conf", $dockerConf)
# the second network: wg-quick on exit-b, 10.88.0.0/24, port 51888
$srvKey = Vssh exit-b 'wg genkey'; $cliKey = Vssh exit-b 'wg genkey'
$cliPub = Vssh exit-b "echo $cliKey | wg pubkey"; $srvPub = Vssh exit-b "echo $srvKey | wg pubkey"
Vssh exit-b ("sudo ip link del wg88 2>/dev/null; sudo ip link add wg88 type wireguard && echo $srvKey | sudo tee /tmp/k >/dev/null && " +
    "sudo wg set wg88 listen-port 51888 private-key /tmp/k peer $cliPub allowed-ips 10.88.0.2/32 && sudo rm /tmp/k && " +
    'sudo ip addr add 10.88.0.1/24 dev wg88 && sudo ip link set wg88 up') | Out-Null
$second = "[Interface]`nPrivateKey = $cliKey`nAddress = 10.88.0.2/32`n[Peer]`nPublicKey = $srvPub`nAllowedIPs = 10.88.0.0/24`nEndpoint = 192.168.77.21:51888`nPersistentKeepalive = 25`n"
[IO.File]::WriteAllText("$cache\second.conf", $second)
[IO.File]::WriteAllText("$cache\overlap.conf", ($second -replace '10\.88\.0\.0/24', '10.88.0.0/16'))
# its own address, so only the full-tunnel rule refuses it
[IO.File]::WriteAllText("$cache\full2.conf", ($second -replace 'AllowedIPs = 10\.88\.0\.0/24', 'AllowedIPs = 0.0.0.0/0' -replace '10\.88\.0\.2/32', '10.89.0.2/32'))
Vscp client-linux3 @("$cache\innoaccess-linux-amd64", "$cache\innoaccess-linux-arm64", "$cache\lab.conf", "$cache\docker.conf",
    "$cache\second.conf", "$cache\overlap.conf", "$cache\full2.conf", "$cache\image.tar.gz") /var/tmp/
Ok 'set up'

Log 'HOST: install, status, down and up across reboots'
$out = C 'chmod +x /var/tmp/innoaccess-linux-amd64; sudo /var/tmp/innoaccess-linux-amd64 install --config /var/tmp/lab.conf 2>&1; echo rc=$?'
if ($out -notmatch 'rc=0') { Fail "install: $out" }
if (((C 'sudo stat -c "%a %U" /etc/innoaccess /etc/innoaccess/lab.conf /usr/local/bin/innoaccess') -replace "`n", ' ') -ne '700 root 600 root 755 root') { Fail 'install: file modes' }
Wait-For 90 'status says it works (exit code 0)' { Healthy }
# the coordinator keeps the peer's exit choice from earlier runs (and a first start picks a random exit)
Wait-For 60 'exit-set default' { (Ia 'exit-set default') -match 'rc=0' }
Wait-For 180 'full tunnel through an exit' { (Egress) -in $exitIps }
if ((Status) -notmatch 'transport:\s+plain' -or (Status) -notmatch 'interface ia-lab') { Fail "status: $(Status)" }
if ((Ia 'up') -notmatch 'rc=0') { Fail 'up of a running tunnel' }
if ((Ia 'list') -notmatch 'lab\s+running\s+managed\s+ia-lab') { Fail "list: $(Ia 'list')" }
if ((Ia 'down') -notmatch 'rc=0' -or (C 'ip link show ia-lab >/dev/null 2>&1 && echo there') -eq 'there') { Fail 'down: the interface stays' }
if (Healthy) { Fail 'status says it works while down' }
Reboot
if ((C 'ip link show ia-lab >/dev/null 2>&1 && echo there') -eq 'there') { Fail 'down: up again after a reboot' }
Ok 'stays down after a reboot'
if ((Ia 'up') -notmatch 'rc=0') { Fail 'up' }
Wait-For 90 'up again' { Healthy }
Reboot
Wait-For 120 'comes up by itself after a reboot' { (Healthy) -and (Egress) -in $exitIps }

Log 'HOST: exits, transports and failover'
if ((Ia 'exits') -notmatch 'your exit:') { Fail "exits: $(Ia 'exits')" }
if ((Ia 'exit-set none') -notmatch 'rc=0') { Fail 'exit-set none' }
Wait-For 30 'exit-set none: split tunnel at once' { (Egress) -eq '192.168.77.103' }
if ((Ia 'exit-set default') -notmatch 'rc=0') { Fail 'exit-set default' }
Wait-For 180 'exit-set default: back on an exit' { (Egress) -in $exitIps }
$pid0 = C 'systemctl show -p MainPID --value innoaccess@lab'
foreach ($t in 'awg', 'tls') {
    if ((Ia "transport-set $t") -notmatch 'rc=0') { Fail "transport-set $t" }
    Wait-For 30 "transport-set $t without a restart" { (Status) -match "transport:\s+$t" }
}
foreach ($vm in 'node-a', 'node-b') { Block $vm '-p udp -m addrtype --dst-type LOCAL' }
Wait-For 60 'all UDP blocked: full tunnel over TLS' { (Egress) -in $exitIps }
Unblock
if ((Ia 'transport-set plain') -notmatch 'rc=0') { Fail 'transport-set plain' }
Wait-For 30 'back on plain' { (Status) -match 'transport:\s+plain' }
if ((C 'systemctl show -p MainPID --value innoaccess@lab') -ne $pid0) { Fail 'the service restarted for a transport change' }
$j = Node-Of ia-lab
Block $j '-p udp --dport 51820'
Wait-For 60 "failover from $j" { (Node-Of ia-lab) -eq (Other $j) -and (Egress) -in $exitIps }
Unblock

Log 'TWO TUNNELS: a split one next to the full one; overlapping and second full ones are refused'
$out = Ia 'install --config /var/tmp/second.conf'
if ($out -notmatch 'rc=0') { Fail "install second: $out" }
Wait-For 60 'second tunnel up, first one still full' { (C 'ping -c1 -W2 10.88.0.1 >/dev/null && echo up') -eq 'up' -and (Egress) -in $exitIps }
if ((Ia 'list') -notmatch 'second\s+running\s+plain') { Fail "list: $(Ia 'list')" }
if ((Ia 'status') -notmatch 'several tunnels|rc=1') { Fail 'status without a name with two running' }
$out = Ia 'install --config /var/tmp/overlap.conf'
if ($out -notmatch 'overlaps' -or $out -notmatch 'rc=1') { Fail "overlap accepted: $out" }
$out = Ia 'install --config /var/tmp/full2.conf'
if ($out -notmatch 'full tunnel' -or $out -notmatch 'rc=1') { Fail "second full tunnel accepted: $out" }
if ((C 'ls /etc/innoaccess') -match 'overlap|full2') { Fail 'a refused config was stored' }
Ok 'refused: overlapping and second full tunnel'
if ((Ia 'remove second') -notmatch 'rc=0' -or (C 'ls /etc/innoaccess') -match 'second') { Fail 'remove' }
Ok 'second tunnel removed'

Log 'USERSPACE: forced, then without the kernel module'
C ('sudo mkdir -p /etc/systemd/system/innoaccess@lab.service.d && printf "[Service]\nEnvironment=INNOACCESS_USERSPACE=1\n" | ' +
    'sudo tee /etc/systemd/system/innoaccess@lab.service.d/userspace.conf >/dev/null && sudo systemctl daemon-reload && sudo systemctl restart innoaccess@lab') | Out-Null
Wait-For 90 'forced userspace: works' { (Healthy) -and (Egress) -in $exitIps }
if ((C 'ip -d link show ia-lab') -notmatch 'tun ') { Fail 'forced userspace: not a tun device' }
if ((C 'ls /var/run/wireguard') -notmatch 'ia-lab.sock') { Fail 'no UAPI socket' }
foreach ($t in 'awg', 'tls') {
    Ia "transport-set $t" | Out-Null
    Wait-For 30 "userspace over $t" { (Status) -match "transport:\s+$t" -and (Egress) -in $exitIps }
}
Ia 'transport-set plain' | Out-Null
$since = C 'date "+%Y-%m-%d %H:%M:%S"'
foreach ($vm in 'node-a', 'node-b') { Block $vm '-p udp --dport 51820' }
Wait-For 240 'every node blocked: AUTO-HEAL recreates the tunnel' { (C "sudo journalctl -u innoaccess@lab --since '$since' -o cat") -match 'AUTO-HEAL' }
Unblock
Wait-For 180 'after AUTO-HEAL: a new userspace device works' { (Healthy) -and (Egress) -in $exitIps }
if ((C "sudo journalctl -u innoaccess@lab --since '$since' -o cat") -match 'socket in use|address already in use') { Fail 'the UAPI socket was not freed' }
Reboot
Wait-For 120 'userspace after a reboot' { (Healthy) -and (C 'ip -d link show ia-lab') -match 'tun ' }
C 'sudo rm /etc/systemd/system/innoaccess@lab.service.d/userspace.conf; sudo systemctl daemon-reload; sudo systemctl stop innoaccess@lab' | Out-Null
$out = C 'echo "install wireguard /bin/false" | sudo tee /etc/modprobe.d/innoaccess-test.conf >/dev/null; sudo rmmod wireguard 2>&1; lsmod | grep -c "^wireguard"'
if ($out -notmatch '(?m)^0$') { Fail "cannot unload the wireguard module: $out" }
$since = C 'date "+%Y-%m-%d %H:%M:%S"'
C 'sudo systemctl start innoaccess@lab' | Out-Null
Wait-For 90 'no kernel module: falls back to userspace by itself' { (Healthy) -and (Egress) -in $exitIps }
if ((C "sudo journalctl -u innoaccess@lab --since '$since' -o cat") -notmatch 'no WireGuard in the kernel') { Fail 'no fallback message' }
C 'sudo rm /etc/modprobe.d/innoaccess-test.conf; sudo systemctl restart innoaccess@lab' | Out-Null
Wait-For 90 'module allowed again: kernel WireGuard' { (Healthy) -and (C 'ip -d link show ia-lab') -match 'wireguard' }

Log 'CONTAINER: another container through it, transports, failover, health, userspace'
Ia 'down' | Out-Null # the container is tested on its own; the host tunnel would carry its traffic too
$out = C 'sudo docker load -qi /var/tmp/image.tar.gz && sudo mkdir -p /opt/ia/config /opt/ia/state && sudo install -m 600 /var/tmp/docker.conf /opt/ia/config/wgp.conf && echo loaded'
if ($out -notmatch 'loaded') { Fail "docker load: $out" }
$run = 'sudo docker run -d --name ia --cap-add NET_ADMIN --device /dev/net/tun -v /opt/ia/config:/config -v /opt/ia/state:/var/lib/innoaccess'
function App($cmd) { C "sudo docker run --rm --network container:ia --entrypoint sh innoaccess:lab -c '$cmd' 2>&1" }
function Ex($cmd) { C "sudo docker exec ia innoaccess $cmd 2>&1; echo rc=`$?" }
function Health { C "sudo docker inspect -f '{{.State.Health.Status}}' ia" }
C "$run innoaccess:lab" | Out-Null
Wait-For 120 'container healthy' { (Health) -eq 'healthy' }
Wait-For 180 'another container goes out through an exit' { (App 'wget -qO- -T 3 http://198.18.0.50:8080/').Trim() -in $exitIps }
if ((Ex 'status') -notmatch 'interface ia-wgp' -or (Ex 'install --config /config/wgp.conf') -notmatch 'not in the container') { Fail 'container mode' }
$dns = ([regex]::Match($dockerConf, '(?m)^DNS = (.+)$')).Groups[1].Value
if ($dns -and (App 'cat /etc/resolv.conf') -notmatch [regex]::Escape(($dns -split ',')[0].Trim())) { Fail "resolv.conf: $(App 'cat /etc/resolv.conf')" }
if ((App 'nslookup vpn 2>&1') -notmatch 'Address:\s*192\.168\.77\.1[12]') { Fail "container DNS: $(App 'nslookup vpn 2>&1')" }
Ok "DNS: $dns, vpn.lab.test resolves through the search domain"
foreach ($t in 'awg', 'tls') {
    if ((Ex "transport-set $t") -notmatch 'rc=0') { Fail "container transport-set $t" }
    Wait-For 30 "container over $t" { (Ex 'status') -match "transport:\s+$t" }
}
Ex 'transport-set plain' | Out-Null
function Node-C { if ((Ex 'status') -match 'node:\s+(node-[ab])') { $Matches[1] } }
$j = Node-C
Block $j '-p udp --dport 51820'
Wait-For 60 "container fails over from $j" { (Node-C) -eq (Other $j) -and (App 'wget -qO- -T 3 http://198.18.0.50:8080/').Trim() -in $exitIps }
Unblock
foreach ($vm in 'node-a', 'node-b') { Block $vm '-p udp -m addrtype --dst-type LOCAL'; Block $vm '-p tcp --dport 443' }
Wait-For 420 'every node blocked: unhealthy' { (Health) -eq 'unhealthy' }
Unblock
Wait-For 300 'unblocked: healthy again, without a restart' { (Health) -eq 'healthy' -and (C "sudo docker inspect -f '{{.RestartCount}}' ia") -eq '0' }
C "sudo docker rm -f ia >/dev/null; $run -e INNOACCESS_USERSPACE=1 innoaccess:lab" | Out-Null
Wait-For 120 'container in userspace: healthy' { (Health) -eq 'healthy' }
if ((C 'sudo docker logs ia 2>&1') -notmatch 'created ia-wgp .*userspace=true') { Fail 'container: not userspace' }
Wait-For 120 'container in userspace: another container through it' { (App 'wget -qO- -T 3 http://198.18.0.50:8080/').Trim() -in $exitIps }
C 'sudo docker rm -f ia >/dev/null' | Out-Null

Log 'EXIT CONTAINER: exit-b from the image with deploy/ha/clients/docker-compose.exit.yml; the host tunnel through it'
$exitBConf = Invoke-RestMethod "$api/provisioning/data/peer-config?PeerId=$([uri]::EscapeDataString($exitId['exit-b']))" -Headers $auth
[IO.File]::WriteAllText("$cache\exit-b.conf", $exitBConf)
Vscp exit-b @("$cache\exit-b.conf", "$cache\image.tar.gz", "$repo\deploy\ha\clients\docker-compose.exit.yml") /var/tmp/
$compose = 'cd /opt/ia-exit && sudo docker compose -f docker-compose.exit.yml'
$out = Vssh exit-b ('command -v docker >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y docker.io docker-compose-v2 >/dev/null 2>&1; ' +
    'sudo docker load -qi /var/tmp/image.tar.gz >/dev/null && sudo mkdir -p /opt/ia-exit && ' +
    'sudo install -m 600 /var/tmp/exit-b.conf /opt/ia-exit/wgp.conf && sudo install -m 644 /var/tmp/docker-compose.exit.yml /opt/ia-exit/ && ' +
    'printf "EXIT_IP=192.168.77.21\nINNOACCESS_IMAGE=innoaccess:lab\n" | sudo tee /opt/ia-exit/.env >/dev/null && ' +
    "sudo systemctl stop innoaccess@exit && $compose up -d 2>&1 && echo started")
if ($out -notmatch 'started') { Fail "exit container: $out" }
Wait-For 180 'exit container healthy (a link to a node handshakes)' { (Vssh exit-b "$compose ps --format '{{.Health}}'") -eq 'healthy' }
$st = Vssh exit-b "$compose exec -T innoaccess innoaccess status 2>&1; echo rc=`$?"
if ($st -notmatch 'mode:\s+exit' -or $st -notmatch 'link:\s+wgpj' -or $st -notmatch 'rc=0') { Fail "exit status: $st" }
Ok 'status: exit mode, links listed'
Wait-For 120 'the coordinator sees exit-b healthy, leaving from .21' {
    $c = (V0 GET '/routing/exits')[0].Candidates | Where-Object PeerIdentifier -eq $exitId['exit-b']
    $c.Healthy -and $c.EgressIp -eq '192.168.77.21' }
if ((Ia 'up') -notmatch 'rc=0') { Fail 'up' }
Wait-For 90 'host tunnel up' { Healthy }
if ((Ia "exit-set $($exitId['exit-b'])") -notmatch 'rc=0') { Fail 'exit-set exit-b' }
Wait-For 180 'the host tunnel leaves through the exit container' { (Egress) -eq '192.168.77.21' }
Ia 'exit-set default' | Out-Null
Ia 'down' | Out-Null
Vssh exit-b "$compose down >/dev/null 2>&1; sudo systemctl start innoaccess@exit" | Out-Null
Wait-For 180 'exit-b native again and healthy' {
    $c = (V0 GET '/routing/exits')[0].Candidates | Where-Object PeerIdentifier -eq $exitId['exit-b']; $c.Healthy }

Log 'ARM64: the binary runs (qemu; no Jetson)'
$out = C 'command -v qemu-aarch64-static >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y qemu-user-static >/dev/null 2>&1; chmod +x /var/tmp/innoaccess-linux-arm64; qemu-aarch64-static /var/tmp/innoaccess-linux-arm64 version 2>&1'
if ($out.Trim() -ne 'lab') { Fail "arm64: $out" }
Ok 'arm64 binary runs'

Log 'CLEANUP: the host tunnel removed (run.ps1 installs l3 again)'
Ia 'remove lab' | Out-Null
Vssh exit-b 'sudo ip link del wg88' | Out-Null
C 'rm -f /var/tmp/*.conf /var/tmp/innoaccess-linux-* /var/tmp/image.tar.gz' | Out-Null
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = '' } | Out-Null
V0 PUT '/routing/exits/wg0/candidates' @() | Out-Null
Log 'ALL INNOACCESS-LINUX SCENARIOS PASSED'
