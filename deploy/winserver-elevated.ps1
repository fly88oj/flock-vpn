# winserver-elevated.ps1 - THE ONE-SHOT Windows server live-test run: a single
# UAC prompt drives every phase of the G3-G6 acceptance (docs/design.md
# §7-M9; the record is docs/manual/windows-server-test.md).
#
#   powershell -ExecutionPolicy Bypass -File deploy\winserver-elevated.ps1
#
# Phases, each guarded and recorded in one PASS/FAIL table:
#   pre  non-privileged prerequisites (staged exe + wintun.dll, prebuilt
#        images, Git Bash, docker) - checked BEFORE anything is touched;
#   0    stop the user's reserved m2 test server (frees host 9443/9444 - the
#        Windows service binds 0.0.0.0:9443);
#   1    install: winserver_assert.ps1 -Phase install (service + adapter +
#        VIP + route + sc/EventLog/ACL evidence; service left RUNNING);
#   2    mesh: MODE=mesh bash deploy/winserver_assert.sh (Git Bash; clients
#        from deploy/winserver.yml), output copied to
#        .tmp\winserver-elevated-mesh.log;
#   3    dual (G5): compose dual profile up -> host node enroll + [sync] raft
#        section + service restart + peer enroll + cluster-bootstrap ->
#        COMPOSE_PROJ=flock-winserver-dual MODE=mesh winserver_assert.sh
#        (W1-W8), output copied to .tmp\winserver-elevated-dual.log;
#   4    teardown (always attempted, also after a failed phase):
#        winserver_assert.ps1 -Phase teardown (stop/restart/stop/uninstall +
#        firewall-rule + event-log-source residue cleanup) FIRST, then the
#        flock-winserver compose projects down (-v). Order matters: the
#        restart check restarts the service in the form it was running, and
#        the raft form needs its container peer up to rejoin the quorum;
#   5    the pending Windows client check: m2-direct.yml + m2-host-verify
#        override up (restarts the user's reserved server WITH a data plane),
#        wait for "dataplane up", then windows-verify.ps1 against
#        .tmp\host-join5\client.toml (foreground daemon, 40s, auto-stopped);
#   6    the consolidated table written to .tmp\winserver-elevated-report.txt
#        and appended to docs\manual\windows-server-test.md, then -Pause.
#
# Re-runs: the install dir (C:\ProgramData\FlockVPN\server) carries a
# provenance marker once this script created it; a re-run wipes it (and the
# harness firewall rules / event-log source a failed teardown may have left)
# so the second attempt starts from the same clean state as the first. An
# install dir WITHOUT the marker is refused: it may be a real deployment.
#
# -NoElevate: run only the non-privileged checks (pre phase) and list the
# skipped phases; no UAC, no service/compose changes.
# Exit codes (also propagated to the non-elevated launcher): 0 = every
# executed phase PASS; 1 = a phase FAILED; 3 = elevation refused.

param(
    # Re-entry marker of the UAC self-elevation (keeps the window open at the end).
    [switch]$Pause,
    # Test hook: non-privileged checks only, no UAC, no service/compose changes.
    [switch]$NoElevate
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$installDir = "C:\ProgramData\FlockVPN\server"
$exe = Join-Path $installDir "flock-server.exe"
$cfg = Join-Path $installDir "server.toml"
$stageDir = Join-Path $repo ".tmp\winserver-stage"
$bash = "C:\Program Files\Git\bin\bash.exe"
$m2File = Join-Path $repo "deploy\m2-direct.yml"
$m2Override = Join-Path $repo ".tmp\m2-host-verify.override.yml"
$m2Config = Join-Path $repo ".tmp\host-join5\client.toml"
$matDir = Join-Path $repo ".tmp\winserver-mat"
$winserverCompose = Join-Path $repo "deploy\winserver.yml"
$reportFile = Join-Path $repo ".tmp\winserver-elevated-report.txt"
$recordMd = Join-Path $repo "docs\manual\windows-server-test.md"
$transcriptInstall = Join-Path $repo ".tmp\winserver-elevated-install-transcript.txt"
$transcriptTeardown = Join-Path $repo ".tmp\winserver-elevated-teardown-transcript.txt"
$meshLog = Join-Path $repo ".tmp\winserver-elevated-mesh.log"
$dualLog = Join-Path $repo ".tmp\winserver-elevated-dual.log"
# Provenance of the install dir (see the header): present => created by this
# script => safe to wipe on a re-run.
$installMarker = Join-Path $installDir "created-by-winserver-elevated.txt"
# The firewall rule names this harness (and only the flock server install)
# creates; cleaned up with a harness-owned install dir.
$flockRuleNames = @("Flock VPN Server (access)", "Flock VPN Server (raft)", "Flock VPN (VPN peers)", "Flock VPN (no ICMP redirect)")

# -Pause keeps the elevated window open until Enter. Read-Host returns at once
# when stdin is not a console (a launcher without an interactive stdin hands
# the elevated child an invalid one - measured: the window closed the moment
# the run ended), so read the console input device directly.
function Pause-BeforeClose {
    if (-not $Pause) { return }
    Write-Host ""
    Write-Host "Press Enter to close this window ..."
    try {
        $conIn = [System.IO.FileStream]::new('CONIN$', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader = [System.IO.StreamReader]::new($conIn)
        $null = $reader.ReadLine()
        $reader.Close()
    } catch {
        # No console input device (a fully detached run): leave the output on
        # screen for a while instead.
        Start-Sleep -Seconds 30
    }
}

function Fail([string]$msg, [int]$code = 1) {
    Write-Host "[fail] $msg" -ForegroundColor Red
    Pause-BeforeClose
    exit $code
}

# Phase results: Phase | Result | Reason (the consolidated table).
$script:results = New-Object System.Collections.Generic.List[object]
function Format-Line([string]$phase, [string]$result, [string]$reason, [int]$max = 0) {
    $reason = ($reason -replace "[\r\n]+", " ").Trim()
    if ($max -gt 0 -and $reason.Length -gt $max) { $reason = $reason.Substring(0, $max) + " ..." }
    return ("{0,-36} {1,-4} {2}" -f $phase, $result, $reason)
}
function Record([string]$phase, [string]$result, [string]$reason) {
    $script:results.Add([pscustomobject]@{ Phase = $phase; Result = $result; Reason = $reason })
    Write-Host (Format-Line $phase $result $reason 220)
}

# Native-call wrapper (the windows-join.ps1 pattern): relaxes
# $ErrorActionPreference so a native stderr line does not become a
# terminating error; the exit code lands in $script:nativeRc.
function Invoke-Native([string[]]$arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $script:nativeExe @arguments 2>&1
        $script:nativeRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    return @($out | ForEach-Object { "$_" })
}
$script:nativeExe = $exe

function Invoke-Docker([string[]]$arguments) {
    $script:nativeExe = "docker"
    try { return Invoke-Native $arguments } finally { $script:nativeExe = $exe }
}

# Git Bash step: the output streams to the console AND the log file; the
# script's exit code is the return value. stderr of the native bash must not
# become a terminating error (EAP relaxed for the call, as above).
function Invoke-Bash([string]$script, [string]$logPath) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    Set-Content -Path $logPath -Value "" -Encoding UTF8
    try {
        & $bash $script 2>&1 | ForEach-Object {
            $line = "$_"
            Add-Content -Path $logPath -Value $line -Encoding UTF8
            Write-Host $line
        }
        return $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
}

function Wait-M2Dataplane([int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $logs = Invoke-Docker @('compose', '-f', $m2File, '-f', $m2Override, 'logs', '--tail', '5', 'server')
        if (($logs -join "`n") -match 'dataplane up') { return $true }
        Start-Sleep -Seconds 3
    }
    return $false
}

# flock-server writes UTF-8; decode captured native output as UTF-8 regardless
# of the console code page (936 on a zh-CN console) and restore on exit (the
# windows-join.ps1 convention).
$global:FlockOneShotOrigEncoding = [Console]::OutputEncoding
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    [Console]::OutputEncoding = $global:FlockOneShotOrigEncoding
} | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$script:aborted = $false

# ---------------- pre: non-privileged prerequisites ----------------
# Runs in BOTH modes and, for the elevated run, BEFORE the UAC prompt: a
# missing image or staged file costs no prompt and touches nothing. (The
# elevated child repeats it - docker under elevation is a different caller.)
$pre = $true
# Script parse checks (zero Parser errors, the repo PS convention) for every
# script this run invokes.
foreach ($f in @('winserver-elevated.ps1', 'winserver_assert.ps1', 'windows-server-setup.ps1', 'windows-verify.ps1')) {
    $tok = $null; $err = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $f), [ref]$tok, [ref]$err)
    $pass = ($err.Count -eq 0)
    $pre = $pre -and $pass
    Record "parse:$f" $(if ($pass) { 'PASS' } else { 'FAIL' }) "$($err.Count) parse error(s)"
}
foreach ($f in @((Join-Path $stageDir 'flock-server.exe'), (Join-Path $stageDir 'wintun.dll'))) {
    $pass = Test-Path $f
    $pre = $pre -and $pass
    Record "pre:staged $(Split-Path $f -Leaf)" $(if ($pass) { 'PASS' } else { 'FAIL' }) $(if ($pass) { $f } else { "missing - rebuild and re-stage the release bundle" })
}
# The images the phases run: the mesh clients, the dual-profile peer +
# operator, and the m2 server of phase 5 (built, not pulled: a missing one
# is a non-elevated `up -d --build` first).
foreach ($img in @('flock/client:winserver', 'flock/server:winserver-peer', 'flock/server:m2-direct')) {
    $pass = $false
    try { $pass = [bool]((Invoke-Docker @('images', '-q', $img)) -join '') } catch { $pass = $false }
    $pre = $pre -and $pass
    Record "pre:image $img" $(if ($pass) { 'PASS' } else { 'FAIL' }) $(if ($pass) { 'present' } else { 'missing (docker compose -f deploy\winserver.yml --profile dual up -d --build once, non-elevated)' })
}
$pass = Test-Path $bash
$pre = $pre -and $pass
Record "pre:git-bash" $(if ($pass) { 'PASS' } else { 'FAIL' }) $bash
$pass = Test-Path $m2Override
$pre = $pre -and $pass
Record "pre:m2-data-plane-override" $(if ($pass) { 'PASS' } else { 'FAIL' }) $(if ($pass) { $m2Override } else { "missing: $m2Override (phase 5 restarts m2 with it)" })
$pass = Test-Path $m2Config
$pre = $pre -and $pass
Record "pre:host-join-config" $(if ($pass) { 'PASS' } else { 'FAIL' }) $(if ($pass) { $m2Config } else { "missing: $m2Config (the onboarded Windows client state of phase 5)" })
try { $null = Invoke-Docker @('info'); $dockerOk = ($script:nativeRc -eq 0) } catch { $dockerOk = $false }
$pre = $pre -and $dockerOk
Record "pre:docker" $(if ($dockerOk) { 'PASS' } else { 'FAIL' }) $(if ($dockerOk) { 'docker info ok' } else { 'Docker Desktop unreachable (start it first)' })

# ---- 0) elevation (SCM install + firewall + the wintun adapter) ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    if (-not $pre) {
        Write-Host "[fail] non-privileged prerequisites are missing (see the pre:* rows above) - fix them and re-run; nothing was touched, no elevation requested" -ForegroundColor Red
        exit 1
    }
    Write-Host "[elevate] prerequisites green - not an administrator, re-entering through UAC ..."
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Pause')
    # -PassThru is what carries the elevated child's exit code back: without
    # it Start-Process leaves $LASTEXITCODE untouched and this launcher would
    # always exit 0.
    try { $child = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru }
    catch { Fail "elevation refused: $($_.Exception.Message)" 3 }
    Write-Host "[elevate] the elevated run finished with exit code $($child.ExitCode) (0 = all executed phases passed) - report: $reportFile"
    exit $child.ExitCode
}
Write-Host "[admin] admin=$isAdmin : $env:USERNAME @ $env:COMPUTERNAME"

try {
    if ($NoElevate) {
        $m2running = $false
        try { $m2running = [bool]((Invoke-Docker @('ps', '-q', '-f', 'name=flock-m2-direct-server-1')) -join '') } catch { $m2running = $false }
        Record "m2-container" $(if ($m2running) { 'PASS' } else { 'WARN' }) $(if ($m2running) { 'flock-m2-direct-server-1 running' } else { 'not running (phase 0 of the elevated run stops it, phase 5 starts it)' })
        $standin = $false
        try { $standin = [bool]((Invoke-Docker @('ps', '-q', '-f', 'name=flock-winserver-standin')) -join '') } catch { $standin = $false }
        Record "stand-in" 'INFO' $(if ($standin) { 'harness stand-in up (phase 0 of the elevated run refuses to run while it owns host 9443)' } else { 'not running (expected)' })
        foreach ($p in @('phase-0-stop-m2', 'phase-1-install', 'phase-2-mesh', 'phase-3-dual', 'phase-4-teardown', 'phase-5-client')) {
            Record $p 'SKIP' 'privileged run only'
        }
        if (-not $pre) { Record "noelevate" 'FAIL' 'one or more non-privileged checks FAILED' }
    } else {
        if (-not $pre) { throw "non-privileged prerequisites are missing (see the pre:* rows) - nothing was touched" }
        # Deterministic environment for the Git Bash steps: no leftover knob
        # from a manual smoke (endpoint, exe, compose project, ...) may
        # redirect the assertions.
        foreach ($n in @('MODE', 'COMPOSE_PROJ', 'FLOCK_WIN_ENDPOINT', 'FLOCK_WIN_VIP', 'FLOCK_WIN_PEER_VIP', 'FLOCK_WIN_EXE', 'FLOCK_WIN_CFG',
                         'WINSERVER_ADMIN', 'WINSERVER_MAT', 'WINSERVER_MAT_IN', 'FLOCK_WIN_WEBUI', 'FLOCK_WIN_WEBUI_LOGIN_IMG', 'FLOCK_WIN_WEBUI_RELAY')) {
            Remove-Item "Env:$n" -ErrorAction SilentlyContinue
        }

        # ---------------- phase 0: free host 9443/9444 ----------------
        try {
            $standin = Invoke-Docker @('ps', '-q', '-f', 'name=flock-winserver-standin')
            if (($standin -join '').Trim()) { throw "the harness stand-in container flock-winserver-standin is running and owns host 9443 - stop it first: docker compose -f deploy/winserver-standin.yml down" }
            # Clean slate for the harness's own compose projects: a leftover of
            # an earlier run (or of a non-elevated smoke, which shares the
            # default project) would otherwise be reused - stale client state
            # volumes, a peer still holding the cluster material directory.
            $out = Invoke-Docker @('compose', '-p', 'flock-winserver-dual', '-f', $winserverCompose, '--profile', 'dual', 'down', '-v')
            if ($script:nativeRc -ne 0) { throw "dual compose down rc=$($script:nativeRc): $($out -join ' ')" }
            $out = Invoke-Docker @('compose', '-f', $winserverCompose, 'down', '-v')
            if ($script:nativeRc -ne 0) { throw "winserver compose down rc=$($script:nativeRc): $($out -join ' ')" }
            $null = Invoke-Docker @('compose', '-f', $m2File, 'stop')
            if ($script:nativeRc -ne 0) { throw "docker compose stop rc=$($script:nativeRc)" }
            Record "phase-0-stop-m2" 'PASS' "harness compose projects reset; m2-direct stopped (host 9443/9444 freed for the Windows service)"
        } catch {
            Record "phase-0-stop-m2" 'FAIL' "$($_.Exception.Message)"
            throw
        }

        # ---------------- phase 1: install ----------------
        try {
            # The install dir: wipe a harness-owned leftover of an earlier run
            # (service, rules and event-log source a failed teardown may have
            # left included); refuse a directory this script did not create.
            if (Test-Path $installDir) {
                if (-not (Test-Path $installMarker)) {
                    throw "$installDir exists but was not created by this harness (no $(Split-Path $installMarker -Leaf)) - it may hold a real deployment; remove or rename it first"
                }
                if (Get-Service -Name "flock-server" -ErrorAction SilentlyContinue) {
                    $prevEap = $ErrorActionPreference
                    $ErrorActionPreference = "Continue"
                    try {
                        if ((Test-Path $exe) -and (Test-Path $cfg)) { $null = & $exe --config $cfg uninstall 2>&1 }
                    } finally { $ErrorActionPreference = $prevEap }
                    Start-Sleep -Seconds 2
                }
                if (Get-Service -Name "flock-server" -ErrorAction SilentlyContinue) {
                    throw "a flock-server service from an earlier run is still installed and could not be uninstalled - remove it first: sc.exe delete flock-server"
                }
                foreach ($name in $flockRuleNames) {
                    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) {
                        Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
                    }
                }
                $null = Remove-EventLog -Source "flock-server" -ErrorAction SilentlyContinue
                Remove-Item -Recurse -Force $installDir
            }
            # Stage the release bundle into the install dir (windows-server-setup.ps1
            # step 1 requires flock-server.exe + wintun.dll there; normally a manual
            # README step - done here so the one-shot is really one command).
            New-Item -ItemType Directory -Force -Path $installDir | Out-Null
            foreach ($f in @('flock-server.exe', 'wintun.dll')) {
                Copy-Item (Join-Path $stageDir $f) (Join-Path $installDir $f) -Force
            }
            Set-Content -Encoding ascii $installMarker "Install dir created by deploy/winserver-elevated.ps1 (a test install). A re-run of that script wipes this directory."
            & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'winserver_assert.ps1') `
                -Phase install -Transcript $transcriptInstall
            $rc = $LASTEXITCODE
            if ($rc -ne 0) { throw "winserver_assert.ps1 -Phase install exited $rc (transcript: $transcriptInstall)" }
            Record "phase-1-install" 'PASS' "service installed+started, host-side checks green (transcript: $transcriptInstall)"
        } catch {
            Record "phase-1-install" 'FAIL' "$($_.Exception.Message)"
            throw
        }

        # ---------------- phase 2: mesh (G3) ----------------
        try {
            $out = Invoke-Docker @('compose', '-f', $winserverCompose, 'up', '-d')
            if ($script:nativeRc -ne 0) { throw "winserver clients compose up rc=$($script:nativeRc): $($out -join ' ')" }
            Push-Location $repo
            try {
                $env:MODE = 'mesh'
                $rc = Invoke-Bash 'deploy/winserver_assert.sh' $meshLog
            } finally {
                Remove-Item Env:MODE -ErrorAction SilentlyContinue
                Pop-Location
            }
            if ($rc -ne 0) { throw "MODE=mesh winserver_assert.sh exited $rc (log: $meshLog)" }
            Record "phase-2-mesh" 'PASS' "W1-W8 mesh set green (exit 0; log: $meshLog)"
        } catch {
            Record "phase-2-mesh" 'FAIL' "$($_.Exception.Message)"
            throw
        }

        # ---------------- phase 3: dual (G5) ----------------
        try {
            # Fresh cluster material every run: the operator regenerates
            # root.seed + node bundles when root.seed is absent, and a leftover
            # of an earlier run would silently be reused.
            if (Test-Path $matDir) { Remove-Item -Recurse -Force $matDir }
            $out = Invoke-Docker @('compose', '-p', 'flock-winserver-dual', '-f', $winserverCompose, '--profile', 'dual', 'up', '-d')
            if ($script:nativeRc -ne 0) { throw "dual compose up rc=$($script:nativeRc): $($out -join ' ')" }
            # operator init-cluster is idempotent (skipped when root.seed exists)
            $deadline = (Get-Date).AddSeconds(120)
            while (-not (Test-Path (Join-Path $matDir 'root.seed'))) {
                if ((Get-Date) -gt $deadline) { throw "cluster material (.tmp\winserver-mat\root.seed) not ready within 120s" }
                Start-Sleep -Seconds 3
            }
            # host node enroll (bundle.bin write; valid with the service running)
            $out = Invoke-Native @('--config', $cfg, 'enroll', '--bundle', (Join-Path $matDir 'node-0.bundle'))
            if ($script:nativeRc -ne 0) { throw "host enroll failed: $($out -join ' ')" }
            # [sync] raft section (idempotent; host loopback 9501 = the peer's published fabric)
            if (-not (Select-String -Path $cfg -Pattern '^\[sync\]' -Quiet)) {
                Add-Content -Encoding ascii $cfg @"

[sync]
mode = "raft"
raft_bind = "0.0.0.0:9500"
raft_peers = ["2=127.0.0.1:9501"]
"@
            }
            # raft firewall rule (same provenance marker convention as the setup script)
            if (-not (Get-NetFirewallRule -DisplayName "Flock VPN Server (raft)" -ErrorAction SilentlyContinue)) {
                New-NetFirewallRule -DisplayName "Flock VPN Server (raft)" -Direction Inbound -Protocol TCP -LocalPort 9500 -Action Allow | Out-Null
                Add-Content -Encoding ascii (Join-Path $installDir "firewall-rules-created.txt") "Flock VPN Server (raft)"
            }
            # restart the service so the raft assembly (bundle + [sync]) takes over
            Stop-Service -Name 'flock-server'
            $deadline = (Get-Date).AddSeconds(40)
            while ((Get-Service -Name 'flock-server').Status -ne 'Stopped') {
                if ((Get-Date) -gt $deadline) { throw "service did not stop within 40s" }
                Start-Sleep -Seconds 2
            }
            Start-Service -Name 'flock-server'
            # (The SCM state machine reports Running before the raft assembly;
            # the cluster itself is what the next steps wait for.)
            # container peer enroll (retried: the container may still be
            # starting) + quorum bootstrap (retry across the raft join window)
            $out = @(); $enrolled = $false
            $deadline = (Get-Date).AddSeconds(90)
            while (-not $enrolled) {
                $out = Invoke-Docker @('compose', '-p', 'flock-winserver-dual', '-f', $winserverCompose, '--profile', 'dual', 'exec', '-T', 'serverpeer', 'flock-server', '--config', '/etc/flock/server.toml', 'enroll', '--bundle', '/mat/node-1.bundle')
                if ($script:nativeRc -eq 0) { $enrolled = $true; break }
                if ((Get-Date) -gt $deadline) { break }
                Start-Sleep -Seconds 5
            }
            if (-not $enrolled) { throw "peer enroll failed: $($out -join ' ')" }
            $boot = $false
            $deadline = (Get-Date).AddSeconds(240)
            while ((Get-Date) -lt $deadline) {
                $out = Invoke-Native @('--config', $cfg, 'cluster-bootstrap', '--root-seed', (Join-Path $matDir 'root.seed'))
                if (($out -join "`n") -match 'cluster-bootstrap ok|idempotent: already bootstrapped') { $boot = $true; break }
                Start-Sleep -Seconds 5
            }
            if (-not $boot) { throw "cluster-bootstrap not successful within 240s" }
            # W1-W8 in the dual project (fresh dual client volumes; W8 = the G5 set)
            Push-Location $repo
            try {
                $env:MODE = 'mesh'
                $env:COMPOSE_PROJ = 'flock-winserver-dual'
                $rc = Invoke-Bash 'deploy/winserver_assert.sh' $dualLog
            } finally {
                Remove-Item Env:MODE -ErrorAction SilentlyContinue
                Remove-Item Env:COMPOSE_PROJ -ErrorAction SilentlyContinue
                Pop-Location
            }
            if ($rc -ne 0) { throw "dual winserver_assert.sh exited $rc (log: $dualLog)" }
            Record "phase-3-dual" 'PASS' "2-voter raft: enroll + [sync] + cluster-bootstrap ok; dual W1-W8 green (leader/epoch agree, cross-server forwarding; log: $dualLog)"
        } catch {
            Record "phase-3-dual" 'FAIL' "$($_.Exception.Message)"
            throw
        }
        Record "phase-run" 'PASS' "install/mesh/dual complete"
    }
} catch {
    # A phase rethrew: the finally block below runs the teardown and the m2
    # restart, then phase 6 still writes the report (no exit here: an exit in
    # a catch block skips everything after the finally).
    Write-Host "[fail] run aborted: $($_.Exception.Message)" -ForegroundColor Red
    $script:aborted = $true
} finally {
    if (-not $NoElevate) {
        # ---------------- phase 4: teardown (always attempted) ----------------
        # The service cycle first (with the container peer still up, see the
        # header), then the compose projects.
        try {
            if (-not (Test-Path $exe)) {
                # Nothing of this run is installed: it stopped before phase 1
                # staged the release (precheck / phase-0 failure, or the refused
                # foreign install dir). No service to cycle, no rule or
                # event-log source of ours to remove - an explicit SKIP row
                # instead of the teardown's "flock-server.exe not found" FAIL.
                Record "phase-4-teardown" 'SKIP' "nothing to tear down - this run never staged an install (no $exe)"
            } else {
                & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'winserver_assert.ps1') `
                    -Phase teardown -Transcript $transcriptTeardown
                $rc = $LASTEXITCODE
                if ($rc -ne 0) { throw "winserver_assert.ps1 -Phase teardown exited $rc (transcript: $transcriptTeardown)" }
                Record "phase-4-teardown" 'PASS' "service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (transcript: $transcriptTeardown)"
            }
        } catch {
            Record "phase-4-teardown" 'FAIL' "$($_.Exception.Message)"
        }
        try {
            $out = Invoke-Docker @('compose', '-p', 'flock-winserver-dual', '-f', $winserverCompose, '--profile', 'dual', 'down', '-v')
            if ($script:nativeRc -ne 0) { throw "dual compose down rc=$($script:nativeRc): $($out -join ' ')" }
            $out = Invoke-Docker @('compose', '-f', $winserverCompose, 'down', '-v')
            if ($script:nativeRc -ne 0) { throw "winserver compose down rc=$($script:nativeRc): $($out -join ' ')" }
            Record "phase-4-compose-down" 'PASS' "flock-winserver compose projects down (-v)"
        } catch {
            Record "phase-4-compose-down" 'FAIL' "$($_.Exception.Message)"
        }

        # ---------------- phase 5: the pending Windows client check ----------------
        try {
            $out = Invoke-Docker @('compose', '-f', $m2File, '-f', $m2Override, 'up', '-d')
            if ($script:nativeRc -ne 0) { throw "m2 up rc=$($script:nativeRc): $($out -join ' ')" }
            if (-not (Wait-M2Dataplane 120)) { throw "m2 server log never showed 'dataplane up' within 120s" }
            & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'windows-verify.ps1') `
                -Config $m2Config -ServerVip 100.64.0.1
            $rc = $LASTEXITCODE
            if ($rc -ne 0) { throw "windows-verify.ps1 exited $rc" }
            Record "phase-5-client" 'PASS' "m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (daemon auto-stopped)"
        } catch {
            Record "phase-5-client" 'FAIL' "$($_.Exception.Message)"
            # Phase 0 stopped the user's m2 server; whatever went wrong above,
            # the machine must not be left without it. Only when the restart
            # with the data-plane override did not take: bring it back in its
            # plain form. (A failure of the client check alone leaves the
            # data-plane form up - do not recreate a healthy container.)
            try {
                $m2up = (Invoke-Docker @('ps', '-q', '-f', 'name=flock-m2-direct-server-1')) -join ''
                if ($m2up.Trim()) {
                    Record "phase-5-m2-restore" 'PASS' "m2-direct is running (the data-plane form)"
                } else {
                    $out = Invoke-Docker @('compose', '-f', $m2File, 'up', '-d')
                    if ($script:nativeRc -ne 0) { throw "m2 up (plain form) rc=$($script:nativeRc): $($out -join ' ')" }
                    Record "phase-5-m2-restore" 'PASS' "m2-direct restarted in its plain form (no data plane)"
                }
            } catch {
                Record "phase-5-m2-restore" 'FAIL' "the user's m2 server could not be restarted: $($_.Exception.Message) - run: docker compose -f deploy\m2-direct.yml up -d"
            }
        }
    }
}

# ---------------- phase 6: consolidated record ----------------
$stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$table = (($script:results | ForEach-Object { Format-Line $_.Phase $_.Result $_.Reason }) -join "`n")
$failed = @($script:results | Where-Object { $_.Result -eq 'FAIL' })
# Every abort is the rethrow of a phase whose catch ALREADY recorded a FAIL
# row, so `+1` here counted the same failure twice (rehearsal evidence, §7.6:
# a run with 2 failed phases printed "3 FAIL"). Count the rows; a defensive
# +1 only covers the throw paths that record no row at all.
if ($script:aborted -and $failed.Count -eq 0) { $failedCount = 1 } else { $failedCount = $failed.Count }
$verdict = $(if ($failedCount -eq 0) { 'ALL GREEN' } else { "$failedCount FAIL" })
$fence = [string]::new('`', 3)
$report = @"
Flock VPN Windows server one-shot run - $stamp - verdict: $verdict

$table

Transcripts: $transcriptInstall / $transcriptTeardown
Mesh log:    $meshLog
Dual log:    $dualLog
"@
Set-Content -Encoding UTF8 $reportFile $report
Write-Host ""
Write-Host $report
Write-Host "[report] $reportFile"

$modeLabel = $(if ($NoElevate) { '-NoElevate prechecks (non-privileged)' } else { 'elevated run' })
$mdBlock = "### Evidence: one-shot $modeLabel (deploy/winserver-elevated.ps1, $stamp)" + "`n`n" +
    $fence + "text`n" + $report + "`n" + $fence + "`n`n"
try {
    Add-Content -Encoding UTF8 $recordMd $mdBlock
    Write-Host "[record] appended to $recordMd"
} catch {
    Write-Host "[record] could not append to $recordMd ($($_.Exception.Message)) - the report file above is the record" -ForegroundColor Yellow
}

Pause-BeforeClose
if ($failedCount -gt 0) { exit 1 }
exit 0
