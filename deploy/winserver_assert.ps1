# winserver_assert.ps1 - self-elevating assertion harness for the Windows
# server live test (docs/design.md §7-M9; acceptance items G3-G6 evidence
# collection; the record skeleton is docs/manual/windows-server-test.md).
#
# Designed so **elevated runs are few**: -Phase install installs + starts the
# service and collects the host-side evidence, then LEAVES THE SERVICE
# RUNNING (the container-side mesh assertions in winserver_assert.sh run
# against it without elevation). -Phase teardown (run later, elevated) checks
# the stop/restart/stop/uninstall semantics end to end.
#
# Usage (administrator PowerShell; self-elevates through UAC otherwise):
#   powershell -ExecutionPolicy Bypass -File deploy\winserver_assert.ps1 `
#       -Phase install -Transcript .tmp\winserver-install-transcript.txt `
#       [-InstallDir C:\ProgramData\FlockVPN\server] [-Vip 100.64.0.1]
#   powershell -ExecutionPolicy Bypass -File deploy\winserver_assert.ps1 `
#       -Phase teardown -Transcript .tmp\winserver-teardown-transcript.txt
#
# Phases:
#   install  = run windows-server-setup.ps1 (config + init-cluster + install +
#              firewall + start) then assert: sc query RUNNING, sc qc
#              AUTO_START + recovery policy, wintun adapter + VIP + pool
#              route, service log populated, Event Log entries, state-dir ACL
#              restricted (G6, icacls/Get-Acl evidence). Service stays up.
#   teardown = sc stop (graceful: STOP_PENDING->STOPPED + log/event evidence)
#              -> start again (adapter/route re-applied) -> stop -> uninstall
#              (service + adapter + route all gone). Service left uninstalled.
#
# Exit codes: 0 = all checks pass; 1 = a check failed; 2 = the service/adapter
# never came up; 3 = elevation refused.
param(
    [Parameter(Mandatory = $true)] [ValidateSet('install', 'teardown')] [string]$Phase,
    [Parameter(Mandatory = $true)] [string]$Transcript,
    [string]$InstallDir = "$env:ProgramData\FlockVPN\server",
    [string]$Vip = "100.64.0.1",
    # The client-visible endpoint written into server.toml (shipped inside
    # every invite). The container-client live test dials host.docker.internal.
    [string]$AdvertiseEndpoint = "host.docker.internal:9443",
    # Re-entry marker of the UAC self-elevation (keeps the window open at the end).
    [switch]$Pause,
    # Test hook: skip the UAC self-elevation and run as far as the current
    # privileges allow (non-elevated: setup stops after the config +
    # init-cluster, the service checks then FAIL - never a green run).
    [switch]$NoElevate
)

$ErrorActionPreference = "Stop"

function Check([string]$name, [bool]$ok, [string]$detail) {
    if ($ok) { $state = "PASS"; } else { $script:failed++; $state = "FAIL"; }
    Write-Host ("[check] {0,-44} {1}  {2}" -f $name, $state, $detail)
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    Write-Host "[elevate] not an administrator - re-entering through UAC ..."
    # Path-bearing values are quoted explicitly (Start-Process joins the
    # -ArgumentList array with plain spaces; a transcript/install dir with
    # spaces would otherwise split).
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
                 '-Phase', $Phase, '-Transcript', ('"{0}"' -f $Transcript),
                 '-InstallDir', ('"{0}"' -f $InstallDir), '-Vip', $Vip,
                 '-AdvertiseEndpoint', ('"{0}"' -f $AdvertiseEndpoint), '-Pause')
    # -PassThru is what carries the child's exit code back: without it
    # Start-Process leaves $LASTEXITCODE untouched and the launcher would
    # always report 0.
    try { $child = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru }
    catch { Write-Host "[fail] elevation refused: $($_.Exception.Message)"; exit 3 }
    Write-Host "[elevate] the elevated run finished with exit code $($child.ExitCode) (0 = all checks passed)"
    exit $child.ExitCode
}
Write-Host "[admin] admin=$isAdmin : $env:USERNAME @ $env:COMPUTERNAME | phase $Phase"

# UTF-8 console for captured native output (sc.exe/flock-server UTF-8), restore on exit.
$global:FlockAssertOrigEncoding = [Console]::OutputEncoding
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    [Console]::OutputEncoding = $global:FlockAssertOrigEncoding
} | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$exe = Join-Path $InstallDir "flock-server.exe"
$cfg = Join-Path $InstallDir "server.toml"
$stateDir = Join-Path $InstallDir "state"
$svcLog = Join-Path $stateDir "flock-server.log"
if (-not (Test-Path $exe)) { Write-Host "[fail] flock-server.exe not found: $exe"; exit 2 }
# server.toml is CREATED by the windows-server-setup.ps1 step of the install
# phase (step 2), so demanding it up front would kill the one-shot's fresh
# install dir (exe + wintun staged, no config yet) before the setup ran.
# Required up front only for teardown, whose uninstall call needs the config.
if (-not (Test-Path $cfg)) {
    if ($Phase -eq 'teardown') { Write-Host "[fail] server.toml not found: $cfg"; exit 2 }
    $text = ""
} else {
    $text = Get-Content $cfg -Raw
}
$tun = if ($text -match '(?m)^\s*tun_name\s*=\s*"([^"]+)"') { $Matches[1] } else { "tun0" }

Start-Transcript -Path $Transcript -Force | Out-Null
$script:failed = 0
$script:hard = 0

function Wait-ServiceState([string]$want, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    do {
        Start-Sleep -Milliseconds 800
        $s = (Get-Service -Name "flock-server" -ErrorAction SilentlyContinue)
        if ($s -and "$($s.Status)" -eq $want) { return $true }
    } until ((Get-Date) -gt $deadline)
    return $false
}

# Native-call wrapper (the windows-join.ps1 Invoke-Native convention, scoped
# to sc.exe): relaxes $ErrorActionPreference so a native stderr line (sc query
# on a missing service) does not become a terminating error when captured with
# 2>&1; the exit code lands in $script:nativeRc.
function Invoke-Sc([string[]]$arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & sc.exe @arguments 2>&1
        $script:nativeRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    return @($out | ForEach-Object { "$_" })
}

function Log-Tail([string]$path, [int]$n) {
    if (Test-Path $path) {
        Get-Content $path -Tail $n -Encoding UTF8 -ErrorAction SilentlyContinue
    }
}

if ($Phase -eq 'install') {
    # ---- 0) setup (config + init-cluster + install + firewall + start) ----
    $setup = Join-Path (Split-Path -Parent $PSCommandPath) "windows-server-setup.ps1"
    Write-Host "[setup] $setup"
    $setupArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $setup,
                   '-AdvertiseEndpoint', $AdvertiseEndpoint, '-InstallDir', $InstallDir,
                   '-Vip', $Vip)
    if ($NoElevate) { $setupArgs += '-NoElevate' }
    & powershell @setupArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[fail] windows-server-setup.ps1 exited $LASTEXITCODE"
        Stop-Transcript | Out-Null
        exit 2
    }
    # A fresh install dir starts without a config; the setup just wrote it.
    # (Re)derive the tun name so the adapter checks below match the adapter
    # the service actually creates.
    $text = Get-Content $cfg -Raw
    if ($text -match '(?m)^\s*tun_name\s*=\s*"([^"]+)"') { $tun = $Matches[1] }

    # ---- 1) service up (G4 start) ----
    if (-not (Wait-ServiceState "Running" 30)) { $script:hard++; }
    $s = Get-Service -Name "flock-server" -ErrorAction SilentlyContinue
    # The sc query detail is captured through Invoke-Sc: a missing service
    # writes stderr, and `2>&1` under $ErrorActionPreference="Stop" would turn
    # that line into a terminating error and kill the harness mid-phase.
    $scqDetail = ""
    if (-not $s) { $scqDetail = ((Invoke-Sc @('query', 'flock-server')) | Select-Object -Last 2) -join ' ' }
    Check "service flock-server RUNNING (G4)" ([bool]$s -and "$($s.Status)" -eq "Running") $(if ($s) { "status $($s.Status)" } else { "sc query: $scqDetail" })
    Start-Sleep -Seconds 3
    Write-Host "[evidence sc query]"
    Invoke-Sc @('query', 'flock-server') | ForEach-Object { Write-Host "    $_" }
    Write-Host "[evidence sc qc]"
    $qc = (Invoke-Sc @('qc', 'flock-server') | Out-String)
    $qc -split "`r?`n" | ForEach-Object { Write-Host "    $_" }
    # sc.exe localizes parts of its output (on a zh-CN host the failure
    # action reads like a translated word instead of "RESTART"), so both
    # configuration checks read the service key instead: Start = 2 is
    # AUTO_START; FailureActions is the SERVICE_FAILURE_ACTIONS blob - reset
    # period, reboot-message offset, command offset, action count and the
    # actions offset (all u32), then (type, delay) u32 pairs with
    # SC_ACTION_RESTART = 1. The installer sets restart x2 at 5s, then none.
    $svcKey = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\flock-server" -ErrorAction SilentlyContinue
    $startType = $(if ($svcKey -and ($svcKey.PSObject.Properties.Name -contains 'Start')) { [int]$svcKey.Start } else { -1 })
    Check "start type AUTO_START (G4)" ($startType -eq 2) $(if ($startType -ge 0) { "Start=$startType (2 = AUTO_START)" } else { "service key not readable" })
    Write-Host "[evidence sc qfailure]"
    $qf = (Invoke-Sc @('qfailure', 'flock-server') | Out-String)
    $qf -split "`r?`n" | ForEach-Object { Write-Host "    $_" }
    $policyOk = $false
    $policyDetail = "FailureActions value missing"
    if ($svcKey -and ($svcKey.PSObject.Properties.Name -contains 'FailureActions') -and $svcKey.FailureActions) {
        $b = $svcKey.FailureActions
        $count = [int][BitConverter]::ToUInt32($b, 12)
        $base = [int][BitConverter]::ToUInt32($b, 16)
        $types = @(); $delays = @()
        for ($i = 0; ($i -lt $count) -and (($base + 8 * $i + 8) -le $b.Length); $i++) {
            $types += [int][BitConverter]::ToUInt32($b, $base + 8 * $i)
            $delays += [int][BitConverter]::ToUInt32($b, $base + 8 * $i + 4)
        }
        $policyOk = ($types.Count -ge 2) -and ($types[0] -eq 1) -and ($delays[0] -eq 5000) -and ($types[1] -eq 1) -and ($delays[1] -eq 5000)
        $policyDetail = "actions=$count"
        if ($types.Count -gt 0) {
            $policyDetail += " " + ((0..($types.Count - 1) | ForEach-Object { "(type $($types[$_]), delay $($delays[$_]) ms)" }) -join ', ')
        }
    }
    Check "recovery policy: restart x2 @ 5s (G4)" $policyOk $policyDetail

    # ---- 2) adapter + VIP + route (G3 host side) ----
    # Polled, not a fixed sleep: the service reports RUNNING before its
    # assembly runs (the SCM state machine sets Running first), and the very
    # first wintun adapter creation installs the driver, which can take
    # several seconds. 30s covers both.
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Seconds 1
        $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $tun }
        $ips = @(Get-NetIPAddress -InterfaceAlias $tun -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.IPAddress })
        $route = Get-NetRoute -InterfaceAlias $tun -DestinationPrefix "100.64.0.0/16" -ErrorAction SilentlyContinue
        $ready = ([bool]$adapter) -and ([bool]($ips -contains $Vip)) -and ([bool]$route)
    } until ($ready -or ((Get-Date) -gt $deadline))
    Check "wintun adapter '$tun' created (G3)" ([bool]$adapter) $(if ($adapter) { "MTU " + $adapter.MtuSize } else { "" })
    if (-not $adapter) { $script:hard++ }
    Check "VIP $Vip on the adapter (G3)" ([bool]($ips -contains $Vip)) (($ips -join ","))
    Check "route 100.64.0.0/16 -> $tun (G3)" ([bool]$route) $(if ($route) { "metric " + $route.RouteMetric } else { "" })
    # The device<->device relay is kernel forwarding through the tun: the
    # server enables IPv4 forwarding on its own interface (Windows disables it
    # per interface by default - the first elevated run lost 100% of
    # device<->device traffic before the server did this). NlMtu is the
    # IP-layer MTU of the tunnel (1280); the adapter's MtuSize above is the
    # NDIS link MTU.
    $ipif = Get-NetIPInterface -InterfaceAlias $tun -AddressFamily IPv4 -ErrorAction SilentlyContinue
    Check "IPv4 forwarding enabled on '$tun' (G3 relay)" ([bool]$ipif -and "$($ipif.Forwarding)" -eq "Enabled") $(if ($ipif) { "Forwarding=$($ipif.Forwarding) NlMtu=$($ipif.NlMtu)" } else { "IP interface row not found" })
    # A fatal assembly error (port in use, store failure ...) flips the
    # service back to Stopped and the recovery policy restarts it: a RUNNING
    # snapshot right after the start would hide that. Re-read after the
    # adapter came up.
    $s = Get-Service -Name "flock-server" -ErrorAction SilentlyContinue
    Check "service still RUNNING after assembly" ([bool]$s -and "$($s.Status)" -eq "Running") $(if ($s) { "status $($s.Status)" } else { "service missing" })

    # ---- 3) service log populated (G4) ----
    Start-Sleep -Seconds 2
    $logLines = @(Log-Tail $svcLog 8)
    Check "service log populated ($svcLog)" (($logLines | Measure-Object).Count -gt 0) ($logLines | Select-Object -First 1)
    $logLines | ForEach-Object { Write-Host "    $_" }

    # ---- 4) Event Log entries from source flock-server (G4) ----
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "flock-server" } -MaxEvents 5 -ErrorAction SilentlyContinue)
    $evDetail = ""
    if ($events) {
        # A source without a message DLL renders no .Message (it is $null on a
        # real host - measured in the first elevated run, where .Substring on
        # it killed this phase); the reported text is in the insertion strings.
        $evText = "$($events[0].Message)"
        if (-not $evText) { $evText = (($events[0].Properties | ForEach-Object { "$($_.Value)" }) -join ' ') }
        $evDetail = "latest: " + $evText.Substring(0, [Math]::Min(70, $evText.Length))
    }
    Check "Event Log entries (source flock-server) (G4)" (($events | Measure-Object).Count -gt 0) $evDetail

    # ---- 5) state-dir ACL restricted (G6) ----
    Write-Host "[evidence icacls]"
    icacls $stateDir | ForEach-Object { Write-Host "    $_" }
    $acl = Get-Acl $stateDir
    $grants = @($acl.Access | ForEach-Object { $_.IdentityReference.Value })
    $open = @($grants | Where-Object { $_ -like "*\Users" -or $_ -eq "Everyone" })
    Check "state-dir ACL: no Users/Everyone grant (G6)" (($open | Measure-Object).Count -eq 0) (($grants -join ", "))
    $hasSys = [bool]($grants | Where-Object { $_ -like "*SYSTEM" })
    $hasAdm = [bool]($grants | Where-Object { $_ -like "*Administrators" })
    Check "state-dir ACL: SYSTEM + Administrators present (G6)" ($hasSys -and $hasAdm) ""

    # ---- 6) firewall rules present (the mesh phase depends on them) ----
    # Display names created by windows-server-setup.ps1: "Flock VPN Server
    # (access)" (inbound TCP 9443), "Flock VPN (VPN peers)" (inbound from
    # 100.64.0.0/16 - the wintun adapter lands in the Public profile without
    # this), and "Flock VPN Server (raft)" (inbound TCP 9500, raft builds).
    foreach ($ruleName in @("Flock VPN Server (access)", "Flock VPN (VPN peers)")) {
        $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        Check "firewall rule '$ruleName' (G3/G6)" ([bool]$rule) $(if ($rule) { "enabled $($rule.Enabled)" } else { "" })
    }
    # The relay's redirect suppression (windows-server-setup.ps1 step 5): the
    # row is green only for the exact rule shape - outbound, block, ICMPv4
    # type 5 - because a look-alike that does not match all four never stops
    # the redirects (W2 then fails with "+N errors" on the client<->client
    # legs). The filter read is guarded: a row must be able to FAIL, never
    # crash the phase (the Event Log lesson of elevated run 1).
    $noRedirect = "Flock VPN (no ICMP redirect)"
    $nrRule = Get-NetFirewallRule -DisplayName $noRedirect -ErrorAction SilentlyContinue
    $nrOk = $false
    $nrDetail = ""
    if ($nrRule) {
        try {
            $nrPort = $nrRule | Get-NetFirewallPortFilter -ErrorAction Stop
            $nrDetail = "enabled $($nrRule.Enabled), $($nrRule.Direction), $($nrRule.Action), $($nrPort.Protocol) type $($nrPort.IcmpType)"
            $nrOk = ("$($nrRule.Enabled)" -eq 'True') -and ("$($nrRule.Direction)" -eq 'Outbound') -and `
                ("$($nrRule.Action)" -eq 'Block') -and ("$($nrPort.Protocol)" -eq 'ICMPv4') -and ("$($nrPort.IcmpType)" -match '^5\b')
        } catch {
            $nrDetail = "port filter unreadable: $($_.Exception.Message)"
        }
    }
    Check "ICMP redirect suppression rule (G3 relay)" $nrOk $nrDetail
} else {
    # ================= teardown phase =================
    # The stop/restart/stop/uninstall cycle needs an installed service. When a
    # run failed before the install completed there is nothing to cycle: skip
    # it (instead of waiting out four timeouts on a service that cannot
    # answer) and go straight to the residue cleanup.
    $svcInstalled = [bool](Get-Service -Name "flock-server" -ErrorAction SilentlyContinue)
    $logLenBefore = 0
    $logLenAfter = 0
    if (-not $svcInstalled) {
        Write-Host "[teardown] service 'flock-server' is not installed (the install phase did not complete) - stop/restart/uninstall cycle skipped; residue cleanup only"
    }
    if ($svcInstalled) {
        # ---- T1 graceful stop ----
        $logLenBefore = $(if (Test-Path $svcLog) { (Get-Item $svcLog).Length } else { 0 })
        $t0 = Get-Date
        sc.exe stop flock-server | Out-Null
        $stopped = Wait-ServiceState "Stopped" 40
        $dt = ((Get-Date) - $t0).TotalSeconds
        Check "sc stop -> STOPPED within 40s (graceful)" ([bool]$stopped) ("took {0:n1}s" -f $dt)
        Start-Sleep -Seconds 2
        $newTail = (Get-Content $svcLog -Encoding UTF8 -ErrorAction SilentlyContinue | Out-String)
        Check "graceful-stop evidence in the service log (G4)" ($newTail -match "SCM Stop -> graceful shutdown" -or $newTail -match "service stopped") ""
        (Log-Tail $svcLog 6) | ForEach-Object { Write-Host "    $_" }
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "flock-server" } -MaxEvents 8 -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -gt $t0 })
        Check "Event Log stop entries (G4)" (($events | Measure-Object).Count -gt 0) ""

        # ---- T2 start again (adapter/route re-applied, idempotent) ----
        sc.exe start flock-server | Out-Null
        $started = Wait-ServiceState "Running" 30
        Check "sc start -> RUNNING (G4 restart)" ([bool]$started) ""
        # Polled like the install phase (Running precedes the assembly; the
        # raft form additionally waits for its cluster before opening the
        # tun, so allow more time there).
        $deadline = (Get-Date).AddSeconds(45)
        do {
            Start-Sleep -Seconds 1
            $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $tun }
            $route = Get-NetRoute -InterfaceAlias $tun -DestinationPrefix "100.64.0.0/16" -ErrorAction SilentlyContinue
        } until ((([bool]$adapter) -and ([bool]$route)) -or ((Get-Date) -gt $deadline))
        Check "adapter + pool route re-applied after restart" ([bool]$adapter -and [bool]$route) ""

        # ---- T3 second stop (idempotent stop semantics) ----
        sc.exe stop flock-server | Out-Null
        Check "second sc stop -> STOPPED" (Wait-ServiceState "Stopped" 40) ""

        # ---- T4 uninstall (clean removal) ----
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $rc = -1
        try { $un = & $exe --config $cfg uninstall 2>&1; $rc = $LASTEXITCODE } finally { $ErrorActionPreference = $prev }
        @($un | ForEach-Object { "$_" }) | ForEach-Object { Write-Host "    $_" }
        Check "flock-server uninstall exit 0" ($rc -eq 0) ""
        Start-Sleep -Seconds 2
        $gone = (Invoke-Sc @('query', 'flock-server') | Out-String)
        Check "service definition deleted (sc query 1060)" ($gone -match "1060" -or -not (Get-Service -Name "flock-server" -ErrorAction SilentlyContinue)) ""
        Start-Sleep -Seconds 2
        $left = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $tun }
        Check "adapter removed after uninstall" (-not [bool]$left) ""
        $rleft = Get-NetRoute -DestinationPrefix "100.64.0.0/16" -ErrorAction SilentlyContinue |
                 Where-Object { $_.InterfaceAlias -eq $tun }
        Check "pool route removed with the adapter" (-not [bool]$rleft) ""
        $logLenAfter = $(if (Test-Path $svcLog) { (Get-Item $svcLog).Length } else { 0 })
        Check "service log survived uninstall (populated across the cycle)" ($logLenAfter -gt $logLenBefore) ""
    }

    # ---- T5 residue cleanup (only what OUR install created) ----
    # Firewall rules: the setup writes firewall-rules-created.txt listing the
    # rules it actually created; remove exactly those. Without the marker
    # (pre-marker installs), a rule is removed only when its exact display
    # name matches AND it is not enabled-by-a-user configuration we cannot
    # attribute - safer to report and skip than to remove a user rule.
    $marker = Join-Path $InstallDir "firewall-rules-created.txt"
    if (Test-Path $marker) {
        foreach ($name in @(Get-Content $marker -Encoding UTF8 | Where-Object { $_.Trim() })) {
            $rule = Get-NetFirewallRule -DisplayName $name.Trim() -ErrorAction SilentlyContinue
            if ($rule) {
                Remove-NetFirewallRule -DisplayName $name.Trim() -ErrorAction SilentlyContinue
                Check "firewall rule removed: $($name.Trim())" (-not (Get-NetFirewallRule -DisplayName $name.Trim() -ErrorAction SilentlyContinue)) ""
            } else {
                Write-Host "[cleanup] firewall rule already gone: $($name.Trim())"
            }
        }
        Remove-Item $marker -Force -ErrorAction SilentlyContinue
    } else {
        $ours = @(Get-NetFirewallRule -DisplayName "Flock VPN Server (access)", "Flock VPN Server (raft)", "Flock VPN (VPN peers)", "Flock VPN (no ICMP redirect)" -ErrorAction SilentlyContinue)
        Check "firewall rules left in place (no provenance marker)" ($ours.Count -eq 0) $(if ($ours.Count -gt 0) { "present but unattributed: $($ours.DisplayName -join ', ')" } else { "none present" })
    }
    # Event-log source: deregister the flock-server provider (re-registered on
    # the next service install; the Application LOG itself is never touched).
    # `flock-server uninstall` already removes it; this is the backstop for a
    # run that failed before the uninstall. The source is a registry key, so
    # the check reads that key: [EventLog]::SourceExists throws whenever a
    # log is not searchable (the Security log, non-elevated), and
    # EventLog::ExistsAsSource - used here before - does not exist in .NET
    # Framework at all (every teardown died on it).
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { Remove-EventLog -Source "flock-server" -ErrorAction SilentlyContinue } catch { } finally { $ErrorActionPreference = $prevEap }
    $srcGone = -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\flock-server")
    Check "event-log source 'flock-server' deregistered" $srcGone ""
}

Stop-Transcript | Out-Null
if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
if ($script:hard -gt 0) { exit 2 }
if ($script:failed -gt 0) { exit 1 }
exit 0
