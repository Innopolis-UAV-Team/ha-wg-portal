<#
Direct routing on the client (docs/design/client-routing.md) in the HA lab, on client-linux3 and client-win at once.
Runs after run.ps1 has brought the lab up with both checkouts' clients; removes the tunnel l3 (run.ps1 installs it
again) and puts client-win back on its plain tunnel at the end.

  .\direct.ps1                    needs run.ps1's .cache\innoaccess and the newest MSI of the InnoAccess checkout
  .\direct.ps1 -NoWindows         only client-linux3
  .\direct.ps1 -InnoAccess <dir>  another InnoAccess checkout

How it tells the paths apart: every target runs an echo server that returns the caller's address. The client's own
address = direct, .20/.21 = through an exit, curl exit code 7 = rejected by the node (blackhole).
#>
param([switch]$NoWindows, [string]$InnoAccess = "$PSScriptRoot\..\..\..\innoaccess")
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$api = 'http://192.168.77.10:8888/api/v1'
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(
            'admin@wgportal.local:lab-admin-api-token-123456')) }
$apiV0 = 'http://192.168.77.10:8888/api/v0'
function Log($msg) { Write-Host "`n== $msg" -ForegroundColor Cyan }
function Ok($msg) { Write-Host "ok: $msg" -ForegroundColor Green }
function Fail($msg) { Write-Host "FAIL: $msg" -ForegroundColor Red; exit 1 }
function Wait-For($timeoutSec, $what, [scriptblock]$check) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& { try { & $check } catch { $false } })) {
        if ($sw.Elapsed.TotalSeconds -gt $timeoutSec) { Fail "timeout after ${timeoutSec}s waiting for: $what" }
        Start-Sleep -Seconds 2
    }
    Ok "$what ($([int]$sw.Elapsed.TotalSeconds)s)"
}
$labIp = @{ 'infra' = '192.168.77.50'; 'orchestrator' = '192.168.77.10'; 'exit-a' = '192.168.77.20'; 'exit-b' = '192.168.77.21'
    'node-a' = '192.168.77.11'; 'node-b' = '192.168.77.12'; 'client-linux' = '192.168.77.100'; 'client-linux3' = '192.168.77.103' }
$sshOpts = '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL',
    '-o', 'LogLevel=ERROR'
function Vssh($vm, $cmd) {
    (& ssh -n @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" "vagrant@$($labIp[$vm])" $cmd 2>$null) -join "`n"
}
function Vscp($vm, [string[]]$src, $dst) {
    & scp -q @sshOpts -i "$here\.vagrant\machines\$vm\hyperv\private_key" @src "vagrant@$($labIp[$vm]):$dst"
    if ($LASTEXITCODE) { Fail "copy to $vm failed" }
}
$winVm = @{ VMName = 'wg-ha-lab-client-win'; Credential = [pscredential]::new('vagrant', (ConvertTo-SecureString 'vagrant' -AsPlainText -Force)) }
function Vwin($cmd) {
    (Invoke-Command @winVm -ErrorAction SilentlyContinue -ArgumentList $cmd { param($c) Invoke-Expression $c } 2>$null) -join "`n"
}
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

# --- the two clients behind one set of functions
$clients = @('linux') + $(if ($NoWindows) { @() } else { @('win') })
$own = @{ linux = '192.168.77.103'; win = '192.168.77.101' }
$exitIps = '192.168.77.20', '192.168.77.21'
$wcli = '& "$env:ProgramFiles\InnoAccess\innoaccess-cli.exe"'
$directCurl = 'C:\Windows\Temp\direct-curl.exe'
# the answer of one curl call: an address, or rc=<curl's exit code>
function Get-From($c, $target, [switch]$Direct) {
    $url = "http://${target}:8080/"
    $out = if ($c -eq 'linux') { Vssh client-linux3 "$(if ($Direct) { 'sudo innoaccess direct ' })curl -s --max-time 4 $url; echo rc=`$?" }
    else { Vwin "$(if ($Direct) { $directCurl } else { 'curl.exe' }) -s --max-time 4 $url; `"rc=`$LASTEXITCODE`"" }
    if ($out -match '(\d+\.\d+\.\d+\.\d+)\s*rc=0') { $Matches[1] } elseif ($out -match 'rc=\d+') { $Matches[0] } else { "? $out" }
}
function Client-Cmd($c, $cmd) {
    $out = if ($c -eq 'linux') { Vssh client-linux3 "sudo innoaccess $cmd 2>&1; echo rc=`$?" } else { Vwin "$wcli $cmd 2>&1; `"rc=`$LASTEXITCODE`"" }
    if ($out -notmatch 'rc=0\s*$') { Fail "${c}: ${cmd}: $out" }
    $out
}
function Path-Of($c, $answer) { if ($answer -eq $own[$c]) { 'direct' } elseif ($answer -in $exitIps) { 'exit' } else { $answer } }
# every client reaches every target the expected way: @{ '<target>' = 'direct' | 'exit' | 'rc=7' | 'rc=6' }
function Expect($timeoutSec, $what, $paths) {
    foreach ($c in $clients) {
        foreach ($t in $paths.Keys) {
            $script:last = ''
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (($script:last = Path-Of $c (Get-From $c $t)) -ne $paths[$t]) {
                if ($sw.Elapsed.TotalSeconds -gt $timeoutSec) { Fail "${what}: $c to ${t}: $last, expected $($paths[$t])" }
                Start-Sleep -Seconds 2
            }
            Ok "${what}: $c to ${t}: $($paths[$t]) ($([int]$sw.Elapsed.TotalSeconds)s)"
        }
    }
}
# an open download: the server writes the caller's address, then a line per second
function Stream-Start($c, $name, $target) {
    if ($c -eq 'linux') { Vssh client-linux3 "nohup curl -sN --max-time 1500 http://${target}:8090/ >/tmp/stream-$name 2>&1 </dev/null & echo" | Out-Null }
    # by WMI: it would end with the PowerShell session otherwise
    else { Vwin "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'curl.exe -sN --max-time 1500 -o C:\Windows\Temp\stream-$name http://${target}:8090/' }" | Out-Null }
}
function Stream-Read($c, $name) {
    $out = if ($c -eq 'linux') { Vssh client-linux3 "cat /tmp/stream-$name" } else { Vwin "Get-Content C:\Windows\Temp\stream-$name" }
    $lines = @($out -split "`n" | Where-Object { $_.Trim() })
    @{ Path = Path-Of $c "$($lines[0])".Trim(); Ticks = $lines.Count - 1 }
}
function Assert-Streams($why) {
    foreach ($c in $clients) { foreach ($s in $streams[$c].Keys) {
        $a = Stream-Read $c $s; Start-Sleep -Seconds 4; $b = Stream-Read $c $s
        if ($b.Ticks -le $a.Ticks) { Fail "${why}: ${c}'s open download '$s' ($($a.Path)) stopped after $($a.Ticks) s" }
        if ($b.Path -ne $streams[$c][$s]) { Fail "${why}: ${c}'s download '$s' runs over $($b.Path), expected $($streams[$c][$s])" }
        Ok "${why}: ${c}'s open download '$s' ($($b.Path)) still runs, $($b.Ticks) s" } }
}
function Unblock { foreach ($vm in 'node-a', 'node-b') { foreach ($ip in $own.Values) {
    Vssh $vm "while sudo iptables -t raw -D PREROUTING -p udp --dport 51820 -s $ip -j DROP 2>/dev/null; do :; done" | Out-Null } } }
function Node-Of($c) {
    $s = if ($c -eq 'linux') { Vssh client-linux3 'sudo innoaccess status dr 2>&1' } else { Vwin "$wcli status" }
    if ($s -match 'node:\s+(node-[ab])') { $Matches[1] }
}
$orch = 'cd /opt/wg-portal && sudo docker compose -f docker-compose.ha-orchestrator.yml -f orchestrator.override.yml'
function Clear-Lists { foreach ($l in (V0 GET '/routing/lists')) { if ($l.Name -like 'lab-*') { V0 DELETE "/routing/lists/$($l.Id)" | Out-Null } } }

Log 'SETUP: targets 198.18.0.50-57 behind infra, exit-a the default exit, both clients managed with the VPN''s DNS'
[IO.File]::WriteAllText("$here\.cache\stream.py", @'
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write((self.client_address[0] + "\n").encode())
        while True:
            self.wfile.write(b"tick\n"); self.wfile.flush(); time.sleep(1)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("", 8090), H).serve_forever()
'@.Replace("`r`n", "`n"))
Vscp infra @("$here\Corefile", "$here\policy.hosts", "$here\.cache\stream.py") /tmp/
Vssh infra ('for i in $(seq 50 57); do sudo ip addr replace 198.18.0.$i/32 dev lo; done; sudo cp /tmp/Corefile /tmp/policy.hosts /srv/dns/ && sudo docker restart coredns >/dev/null; ' +
    'pkill -f ''[s]tream.py''') | Out-Null
Vssh infra 'nohup python3 /tmp/stream.py >/dev/null 2>&1 </dev/null & echo' | Out-Null
Wait-For 20 'the download server answers' { (Vssh infra 'curl -sN --max-time 2 http://198.18.0.50:8090/') -match 'tick' }
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo ip route replace 198.18.0.0/24 via 192.168.77.50' | Out-Null }
Unblock
Clear-Lists
$exitId = @{}
foreach ($p in (Invoke-RestMethod "$api/peer/by-interface/wg0" -Headers $auth)) { if ($p.DisplayName -in 'exit-a', 'exit-b') { $exitId[$p.DisplayName] = $p.Identifier } }
if ($exitId.Count -ne 2) { Fail 'peers exit-a/exit-b missing: run run.ps1 first' }
V0 PUT '/routing/exits/wg0/candidates' @(@{ PeerIdentifier = $exitId['exit-a'] }, @{ PeerIdentifier = $exitId['exit-b'] }) | Out-Null
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = $exitId['exit-a'] } | Out-Null
V0 POST '/routing/lists' @{ Name = 'lab-blackhole'; Kind = 'blackhole'; Enabled = $true; Content = "198.18.0.55`nblocked-site.policy.test" } | Out-Null
Wait-For 180 'both exits healthy' {
    @((V0 GET '/routing/exits')[0].Candidates | Where-Object { $_.Healthy -and $_.EgressIp -in $exitIps }).Count -eq 2 }
$tunnelIp = @{}
foreach ($c in $clients) {
    # the lab interface sets no DNS; a real one does, and the client's forwarder needs it
    $conf = (Peer-Config "direct-$c") -replace '(?m)^DNS = .*\r?\n', '' -replace '(?m)^\[Interface\]\r?$', "[Interface]`nDNS = 10.11.12.1"
    $tunnelIp[$c] = [regex]::Match($conf, '(?m)^Address = ([\d.]+)').Groups[1].Value
    [IO.File]::WriteAllText("$here\.cache\direct-$c.conf", $conf)
}
Vscp client-linux3 @("$here\.cache\innoaccess", "$here\.cache\direct-linux.conf") /tmp/
$out = Vssh client-linux3 ('i=$(ip -o -4 addr show | awk ''index($4, "192.168.77.103/") == 1 {print $2}''); ' +
    'sudo ip route replace default via 192.168.77.50 dev $i; pkill curl; chmod +x /tmp/innoaccess; ' +
    'for t in $(sudo ls /etc/innoaccess 2>/dev/null | sed -n "s/\.conf$//p"); do sudo /tmp/innoaccess remove $t >/dev/null 2>&1; done; ' +
    'sudo /tmp/innoaccess install --name dr --config /tmp/direct-linux.conf 2>&1 && echo deployed')
if ($out -notmatch 'deployed') { Fail "install on client-linux3: $out" }
if ('win' -in $clients) {
    $msi = Get-Item "$InnoAccess\installer\dist\innoaccess-amd64-*.msi" | Sort-Object LastWriteTime | Select-Object -Last 1
    $session = New-PSSession @winVm
    Copy-Item $msi.FullName 'C:\Windows\Temp\innoaccess.msi' -ToSession $session -Force
    Copy-Item "$here\.cache\direct-win.conf" 'C:\Windows\Temp\wgp.conf' -ToSession $session -Force
    Copy-Item "$here\win-managed.ps1" 'C:\Windows\Temp\win-managed.ps1' -ToSession $session -Force
    Remove-PSSession $session
    Vwin "Get-Process curl, direct-curl -ErrorAction SilentlyContinue | Stop-Process -Force; Copy-Item C:\Windows\System32\curl.exe $directCurl -Force" | Out-Null
    $out = Vwin 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\win-managed.ps1 -Mode managed'
    if ($out -notmatch 'done managed') { Fail "InnoAccess install on client-win: $out" }
}
foreach ($c in $clients) {
    Wait-For 90 "$c is on a node" { Node-Of $c }
    Client-Cmd $c 'exit-set default' | Out-Null
}
$echo = '198.18.0.50'
Expect 180 'no direct rules' ([ordered]@{ $echo = 'exit'; 'direct-site.policy.test' = 'exit'; '198.18.0.52' = 'exit'
        '198.18.0.55' = 'rc=7'; 'blocked-site.policy.test' = 'rc=6' })
Expect 0 'a name that does not exist fails at once' ([ordered]@{ 'n1.missing.policy.test' = 'rc=6'; 'n2.missing.policy.test' = 'rc=6' })
if ('win' -in $clients) {
    if ((Vwin 'netsh interface ipv4 show global store=active') -notmatch 'Route Policies\s+: disabled') { Fail 'windows: Route Policies on without a rule' }
    Ok 'windows: Route Policies stay off without a rule'
}

Log 'ADMIN RULES: a site (with its subdomains) and a network leave from the client itself, all else from the exit'
$streams = @{ linux = @{}; win = @{} }
foreach ($c in $clients) { Stream-Start $c 'before' 'user-site.policy.test'; $streams[$c]['before'] = 'exit' }
V0 POST '/routing/lists' @{ Name = 'lab-direct'; Kind = 'direct'; Enabled = $true; Content = "direct-site.policy.test`n198.18.0.52" } | Out-Null
Expect 90 'admin rules' ([ordered]@{ '198.18.0.52' = 'direct'; 'direct-site.policy.test' = 'direct'; $echo = 'exit' })
foreach ($c in $clients) { # one try, a name nobody looked up before
    $p = Path-Of $c (Get-From $c 'new.direct-site.policy.test')
    if ($p -ne 'direct') { Fail "$c`: the first connection to a new subdomain: $p" }
    Ok "$c`: the very first connection to a new subdomain is direct"
    Stream-Start $c 'direct' 'direct-site.policy.test'; $streams[$c]['direct'] = 'direct'
}

Log 'USER RULES: own site and network, without the admins'' list, and back; open downloads keep their path'
foreach ($c in $clients) { Client-Cmd $c 'direct-add user-site.policy.test' | Out-Null }
Expect 45 'own site added' ([ordered]@{ 'user-site.policy.test' = 'direct'; $echo = 'exit' })
foreach ($c in $clients) { Client-Cmd $c 'direct-admin-set off' | Out-Null }
Expect 45 'admins'' list off' ([ordered]@{ 'direct-site.policy.test' = 'exit'; '198.18.0.52' = 'exit'; 'user-site.policy.test' = 'direct' })
Assert-Streams 'after the rule changes'

Log 'BLACKHOLE WINS over the user''s site, network (also a bigger one around it) and program, with the admins'' list off'
foreach ($c in $clients) { foreach ($e in 'blocked-site.policy.test', '198.18.0.55', '198.18.0.52/30') { Client-Cmd $c "direct-add $e" | Out-Null } }
Expect 45 'user against blackhole' ([ordered]@{ '198.18.0.52' = 'direct'; '198.18.0.55' = 'rc=7'; 'blocked-site.policy.test' = 'rc=6' })
if ('win' -in $clients) { Client-Cmd win "direct-add $directCurl" | Out-Null }
foreach ($c in $clients) {
    Wait-For 45 "$c`: a direct program leaves from the client itself" { (Path-Of $c (Get-From $c $echo -Direct)) -eq 'direct' }
    foreach ($t in @{ '198.18.0.55' = 'rc=7'; 'blocked-site.policy.test' = 'rc=6' }.GetEnumerator()) {
        $p = Path-Of $c (Get-From $c $t.Key -Direct)
        if ($p -ne $t.Value) { Fail "$c`: a direct program reaches the blackholed $($t.Key): $p" }
        Ok "$c`: not even a direct program reaches the blackholed $($t.Key)" }
}
Expect 0 'other programs beside the direct one' ([ordered]@{ $echo = 'exit' })
# known limit: a blackholed NAME has no addresses on the coordinator, so its address typed in by hand is not recognised
foreach ($c in $clients) { Write-Host "info: $c to the address of the blackholed name, inside the user's network: $(Path-Of $c (Get-From $c '198.18.0.54'))" }
foreach ($c in $clients) {
    foreach ($e in @('blocked-site.policy.test', '198.18.0.55', '198.18.0.52/30', 'user-site.policy.test') + $(if ($c -eq 'win') { $directCurl })) { Client-Cmd $c "direct-remove $e" | Out-Null }
    Client-Cmd $c 'direct-admin-set on' | Out-Null
}
Expect 45 'own rules removed, admins'' list on' ([ordered]@{ 'user-site.policy.test' = 'exit'; 'direct-site.policy.test' = 'direct'; '198.18.0.52' = 'direct' })

Log 'EXIT SWITCH AND NODE FAILOVER: direct sites do not notice'
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = $exitId['exit-b'] } | Out-Null
foreach ($c in $clients) { Wait-For 90 "$c leaves from exit-b" { (Get-From $c $echo) -eq '192.168.77.21' } }
$was = @{}
foreach ($c in $clients) { $was[$c] = Node-Of $c; Vssh $was[$c] "sudo iptables -t raw -I PREROUTING -p udp --dport 51820 -s $($own[$c]) -j DROP" | Out-Null }
foreach ($c in $clients) { Wait-For 90 "$c fails over from $($was[$c])" { (Node-Of $c) -and (Node-Of $c) -ne $was[$c] } }
Expect 60 'after the failover' ([ordered]@{ 'direct-site.policy.test' = 'direct'; '198.18.0.52' = 'direct'; $echo = 'exit'; '198.18.0.55' = 'rc=7'; 'blocked-site.policy.test' = 'rc=6' })
Unblock
foreach ($c in $clients) { $streams[$c].Remove('before') } # its exit changed, which ends connections as it always did
Assert-Streams 'after exit switch and failover'

Log 'DNS FORWARDER: answers this client only, not other VPN peers'
Vssh client-linux 'sudo systemctl restart wg-quick@wg0' | Out-Null
foreach ($c in $clients) {
    $ip = $tunnelIp[$c]
    $local = if ($c -eq 'linux') { Vssh client-linux3 "dig +short +tries=1 +time=3 @$ip direct-site.policy.test" }
    else { Vwin "(Resolve-DnsName direct-site.policy.test -Type A -Server $ip -DnsOnly).IPAddress" }
    if ($local.Trim() -ne '198.18.0.51') { Fail "$c`: its own forwarder at $ip does not answer: $local" }
    if ($c -eq 'linux') { Wait-For 60 "another peer reaches $ip" { (Vssh client-linux "ping -c1 -W2 $ip >/dev/null && echo up") -eq 'up' } }
    $remote = Vssh client-linux "dig +short +tries=1 +time=3 @$ip direct-site.policy.test"
    if ($remote -match '198\.18') { Fail "$c`: answers another peer: $remote" }
    Ok "$c`: $ip answers itself, not another peer"
}

Log 'COORDINATOR DOWN, CLIENT RESTARTED: the cached rules apply; without rules nothing is direct'
Vssh orchestrator "$orch stop wg-portal >/dev/null 2>&1" | Out-Null
Client-Cmd linux 'direct-add user-site.policy.test' | Out-Null
Vssh client-linux3 'sudo systemctl kill -s KILL innoaccess@dr; sleep 1; sudo systemctl restart innoaccess@dr' | Out-Null
if ('win' -in $clients) { Vwin "$wcli direct-add user-site.policy.test; $wcli disconnect; $wcli connect" | Out-Null }
Expect 90 'from the cache' ([ordered]@{ 'direct-site.policy.test' = 'direct'; 'user-site.policy.test' = 'direct'; $echo = 'exit'; '198.18.0.55' = 'rc=7'; 'blocked-site.policy.test' = 'rc=6' })
Vssh client-linux3 'sudo systemctl stop innoaccess@dr; sudo rm /var/lib/innoaccess/dr.direct; sudo systemctl start innoaccess@dr' | Out-Null
Wait-For 90 'linux without the coordinator''s rules: back on an exit' { (Path-Of linux (Get-From linux $echo)) -eq 'exit' }
Start-Sleep -Seconds 10
$p = Path-Of linux (Get-From linux 'user-site.policy.test')
if ($p -ne 'exit') { Fail "linux without the coordinator's rules: the user's site is $p" }
Ok 'linux: without the coordinator''s rules not even the user''s site is direct'
Vssh orchestrator "$orch start wg-portal >/dev/null 2>&1" | Out-Null
Wait-For 120 'coordinator answers again' { [bool](Invoke-RestMethod "$api/ha/status" -Headers $auth) }
$v0Session = $null
Expect 90 'coordinator back' ([ordered]@{ 'user-site.policy.test' = 'direct' })

Log 'LEFTOVERS: nothing stays after a disconnect'
Vssh client-linux3 'pkill curl; sudo innoaccess down dr' | Out-Null
$left = Vssh client-linux3 'ip rule | grep -E "^327[0-5][0-9]:"; ip -6 rule | grep -E "^327[0-5][0-9]:"; sudo iptables-save | grep ia-dr; ls -d /sys/fs/cgroup/ia-dr.direct /sys/fs/cgroup/unified/ia-dr.direct 2>/dev/null; ip route show table all | grep ia-dr'
if ($left.Trim()) { Fail "linux: left behind: $left" }
Ok 'linux: no rules, routes, iptables chains or cgroup'
if ('win' -in $clients) {
    Vwin "Get-Process curl -ErrorAction SilentlyContinue | Stop-Process -Force; $wcli disconnect" | Out-Null
    # the TCP/IP option behind the policies is off by default
    $on = Vwin 'netsh interface ipv4 show global store=active; netsh interface ipv6 show global store=active'
    if (([regex]::Matches($on, 'Route Policies\s+: disabled')).Count -ne 2) { Fail "windows: Route Policies stayed on: $on" }
    Ok 'windows: Route Policies off again'
    Wait-For 20 'windows: the echo is reached without the tunnel' { (Get-From win $echo) -eq $own.win }
}

Log 'CLEANUP'
Vssh client-linux3 'sudo innoaccess remove dr >/dev/null 2>&1; rm -f /tmp/stream-* /tmp/direct-linux.conf' | Out-Null
if ('win' -in $clients) {
    $out = Vwin 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\win-managed.ps1 -Mode plain'
    if ($out -notmatch 'done plain') { Fail "restoring client-win: $out" }
    Vwin "Remove-Item $directCurl, C:\Windows\Temp\stream-* -ErrorAction SilentlyContinue" | Out-Null
}
Clear-Lists
V0 PUT '/routing/exits/wg0/active' @{ PeerIdentifier = '' } | Out-Null
V0 PUT '/routing/exits/wg0/candidates' @() | Out-Null
foreach ($vm in 'exit-a', 'exit-b') { Vssh $vm 'sudo ip route del 198.18.0.0/24 via 192.168.77.50' | Out-Null }
Vssh infra 'pkill -f ''[s]tream.py''; for i in $(seq 51 57); do sudo ip addr del 198.18.0.$i/32 dev lo; done' | Out-Null
Log 'ALL DIRECT SCENARIOS PASSED'
