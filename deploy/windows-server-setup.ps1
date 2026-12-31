# windows-server-setup.ps1 - one-shot Windows server install (the server-side
# counterpart of windows-join.ps1; docs/design.md §7-M9, the live-test record:
# docs/manual/windows-server-test.md).
#
# Steps, in order:
#   1. check flock-server.exe + wintun.dll in -InstallDir (the release bundle);
#   2. server.toml (state dir, Direct bind, loopback admin, Web UI, optional
#      [sync] raft section);
#   3. init-cluster (idempotent: an already-initialized store is skipped);
#   4. flock-server install (SCM service flock-server, AUTO_START + recovery);
#   5. firewall rules (inbound TCP 9443, TCP 9500 when raft, inbound from the
#      VPN pool 100.64.0.0/16, and outbound ICMP redirects blocked - see
#      step 5 for why the relay needs that one);
#   6. start the service + sc query / stats evidence.
#
# Usage (administrator PowerShell; self-elevates through UAC otherwise):
#   powershell -ExecutionPolicy Bypass -File deploy\windows-server-setup.ps1 `
#       -AdvertiseEndpoint 192.168.31.50:9443 [-InstallDir C:\ProgramData\FlockVPN\server] `
#       [-Vip 100.64.0.1] [-BindPort 9443] [-AdminPort 9444] [-WebUiPort 9800] `
#       [-RaftBindPort 9500] [-RaftPeers "2=raft-2:9500"] [-NoInstall]
#
# -NoInstall = steps 1-2 (+ init-cluster) only, no service/firewall/start
# (the non-elevated test hook shape; also useful to pre-write the config
# before a manual run). Exit codes: 0 = installed and started (unless
# -NoInstall); 2 = a step failed; 3 = elevation refused.
#
# raft (-RaftPeers non-empty): the node bundle must be enrolled first
# (`flock-server enroll --bundle <node-N.bundle>`; multi-primary bootstrap
# order in docs/manual/windows-server-test.md) — this script only renders the
# [sync] section and opens the firewall port.

param(
    [Parameter(Mandatory = $true)] [string]$AdvertiseEndpoint,
    [string]$InstallDir = "$env:ProgramData\FlockVPN\server",
    [string]$Vip = "100.64.0.1",
    [int]$BindPort = 9443,
    [int]$AdminPort = 9444,
    [int]$WebUiPort = 9800,
    [int]$RaftBindPort = 9500,
    [string]$RaftPeers = "",
    # Steps 1-2 (+ init-cluster) only, no service/firewall/start — the shape
    # the usage line documents; without this declared parameter the switch
    # silently evaluated to $null and the hook never triggered.
    [switch]$NoInstall,
    # Re-entry marker of the UAC self-elevation (keeps the window open at the end).
    [switch]$Pause,
    # Test hook: skip the elevation (steps 1-2 run fine non-elevated; the
    # service install/firewall/start steps are skipped with a note).
    [switch]$NoElevate
)

$ErrorActionPreference = "Stop"

function Fail([string]$msg, [int]$code = 2) {
    Write-Host "[fail] $msg" -ForegroundColor Red
    if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
    exit $code
}
# Native-call wrapper (the windows-join.ps1 pattern): relaxes
# $ErrorActionPreference so a native stderr line does not become a
# terminating error; the exit code lands in $script:nativeRc.
function Invoke-Native([string[]]$arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $script:exe @arguments 2>&1
        $script:nativeRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    return @($out | ForEach-Object { "$_" })
}

# ---- 0) Elevation (SCM install + firewall + the wintun adapter need an administrator) ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    Write-Host "[elevate] not an administrator - re-entering through UAC ..."
    # Path-bearing values are quoted explicitly: Start-Process joins the
    # -ArgumentList array with plain spaces, so "C:\Program Files\..." would
    # otherwise split into two arguments at the elevated child.
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
                 '-AdvertiseEndpoint', ('"{0}"' -f $AdvertiseEndpoint),
                 '-InstallDir', ('"{0}"' -f $InstallDir),
                 '-Vip', $Vip, '-BindPort', "$BindPort", '-AdminPort', "$AdminPort",
                 '-WebUiPort', "$WebUiPort", '-RaftBindPort', "$RaftBindPort",
                 '-RaftPeers', ('"{0}"' -f $RaftPeers), '-Pause')
    if ($NoInstall)  { $argList += '-NoInstall' }
    # -PassThru carries the child's exit code back (without it
    # Start-Process leaves $LASTEXITCODE untouched and the launcher would
    # always report 0).
    try { $child = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru }
    catch { Fail "elevation refused: $($_.Exception.Message)" 3 }
    Write-Host "[elevate] the elevated run finished with exit code $($child.ExitCode)"
    exit $child.ExitCode
}
Write-Host "[admin] admin=$isAdmin : $env:USERNAME @ $env:COMPUTERNAME"
# flock-server writes UTF-8; decode captured native output as UTF-8 regardless
# of the console code page (936 on a zh-CN console) and restore on exit (the
# windows-join.ps1 convention).
$global:FlockSrvOrigEncoding = [Console]::OutputEncoding
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    [Console]::OutputEncoding = $global:FlockSrvOrigEncoding
} | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# ---- 1) Files ----
$exe = Join-Path $InstallDir "flock-server.exe"
$dll = Join-Path $InstallDir "wintun.dll"
foreach ($f in @($exe, $dll)) {
    if (-not (Test-Path $f)) { Fail "missing $f - unpack the release bundle first (flock-server.exe + wintun.dll in $InstallDir; the signed wintun 0.14.1 amd64 build)" }
}
$stateDir = Join-Path $InstallDir "state"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$cfg = Join-Path $InstallDir "server.toml"

# ---- 2) server.toml ----
$syncSection = ""
if ($RaftPeers) {
    $peerList = ($RaftPeers.Split(',') | ForEach-Object { "`"$_`"" }) -join ', '
    $syncSection = @"

[sync]
mode = "raft"
raft_bind = "0.0.0.0:$RaftBindPort"
raft_peers = [$peerList]
"@
}
@"
# Generated by deploy\windows-server-setup.ps1
state_dir = "$($stateDir.Replace('\', '/'))"
bind = "0.0.0.0:$BindPort"
admin_bind = "127.0.0.1:$AdminPort"
advertise_endpoint = "$AdvertiseEndpoint"
tun_name = "Flock VPN"
vip = "$Vip"
$syncSection
[webui]
enabled = true
port = $WebUiPort
"@ | Set-Content -Encoding ascii $cfg
Write-Host "[cfg] $cfg (advertise $AdvertiseEndpoint, vip $Vip, raft=$(if ($RaftPeers) { 'yes' } else { 'no' }))"

# ---- 3) init-cluster (idempotent) ----
$script:exe = $exe
$out = Invoke-Native @('--config', $cfg, 'init-cluster')
if ($nativeRc -ne 0) {
    if (($out -join "`n") -match 'already initialized') {
        Write-Host "[init] state store already initialized (idempotent skip)"
    } else {
        Fail "init-cluster failed: $out"
    }
} else {
    $out | ForEach-Object { Write-Host "    $_" }
}

if ($NoInstall -or $NoElevate) {
    Write-Host "[done] config + state store ready; service install/firewall/start skipped (-NoElevate/-NoInstall hook; those steps need an administrator)"
    if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
    exit 0
}

# ---- 4) SCM service install ----
$out = Invoke-Native @('--config', $cfg, 'install')
$out | ForEach-Object { Write-Host "    $_" }
if ($nativeRc -ne 0) { Fail "install failed (exit $nativeRc)" }

# ---- 5) Firewall rules ----
# Provenance marker: only rules CREATED by this run are recorded, so the
# teardown phase removes ours and never a pre-existing user rule that happens
# to share a display name.
$marker = Join-Path $InstallDir "firewall-rules-created.txt"
$rules = @(
    @{ Name = "Flock VPN Server (access)"; Port = $BindPort; Desc = "inbound TCP $BindPort (client access endpoint)" }
)
if ($RaftPeers) {
    $rules += @{ Name = "Flock VPN Server (raft)"; Port = $RaftBindPort; Desc = "inbound TCP $RaftBindPort (server interconnect)" }
}
$created = @()
foreach ($r in $rules) {
    if (-not (Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Protocol TCP -LocalPort $r.Port -Action Allow | Out-Null
        $created += $r.Name
        Write-Host "[firewall] rule added: $($r.Name) ($($r.Desc))"
    } else {
        Write-Host "[firewall] rule already present: $($r.Name)"
    }
}
$peers = "Flock VPN (VPN peers)"
if (-not (Get-NetFirewallRule -DisplayName $peers -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $peers -Direction Inbound -RemoteAddress 100.64.0.0/16 -Action Allow | Out-Null
    $created += $peers
    Write-Host "[firewall] rule added: $peers (inbound from 100.64.0.0/16)"
} else {
    Write-Host "[firewall] rule already present: $peers"
}
# Device<->device traffic is relayed by kernel forwarding (design §2.3), and
# a router that forwards a packet back out the interface it arrived on tells
# the sender so with an ICMP redirect (Linux does it too; there the server
# clears send_redirects itself): every client<->client `ping` through the
# server then reports "+N errors" although the data path itself is fine.
# Windows has no send-side switch (EnableICMPRedirect only governs the
# redirects Windows honours), so the outbound redirects are blocked here.
# Host-wide on purpose: a rule scoped to an adapter that does not exist yet
# (the service creates it at start, after this step) and a filter layer whose
# interface condition is not documented are two ways this rule could silently
# not apply, and the cost of the host-wide form is only that this machine
# stops optimizing other hosts' routes while the server is installed.
$noRedirect = "Flock VPN (no ICMP redirect)"
if (-not (Get-NetFirewallRule -DisplayName $noRedirect -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $noRedirect -Direction Outbound -Protocol ICMPv4 -IcmpType 5 `
        -Action Block -Description "flock-server relay: no ICMP redirects for traffic forwarded back out of the VPN adapter" | Out-Null
    $created += $noRedirect
    Write-Host "[firewall] rule added: $noRedirect (outbound ICMPv4 type 5 blocked)"
} else {
    Write-Host "[firewall] rule already present: $noRedirect"
}
# Appended, never rewritten: a re-run that creates only some of the rules
# keeps the provenance of the ones an earlier run recorded.
if ($created.Count -gt 0) {
    $created | Add-Content -Encoding ascii $marker
    Write-Host "[firewall] provenance marker: $marker (recorded $($created.Count) rule(s) created by this run)"
}

# ---- 6) Start + evidence ----
Start-Service -Name "flock-server" -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
# Verify the service actually reached RUNNING (a swallowed Start-Service
# failure would otherwise produce a green-looking install that the mesh
# phase trips over). sc.exe writes its error text to stderr, which prints
# without redirection and cannot terminate under EAP=Stop.
Write-Host "[sc query]"
sc.exe query flock-server | ForEach-Object { Write-Host "    $_" }
$svcNow = Get-Service -Name "flock-server" -ErrorAction SilentlyContinue
if (-not $svcNow -or "$($svcNow.Status)" -ne "Running") {
    Fail "service flock-server did not reach RUNNING (status: $(if ($svcNow) { $svcNow.Status } else { 'missing' }))"
}
Write-Host "[sc qc]"
sc.exe qc flock-server | ForEach-Object { Write-Host "    $_" }
Start-Sleep -Seconds 3
Write-Host "[stats]"
$out = Invoke-Native @('--config', $cfg, 'stats')
$out | ForEach-Object { Write-Host "    $_" }

if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
exit 0
