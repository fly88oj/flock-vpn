# winserver-rehearsal-mocks.ps1 - mock layer for the non-elevated harness
# rehearsal (deploy/winserver-rehearsal.ps1 is the only intended caller).
#
# Purpose: let the privileged code paths of deploy/winserver-elevated.ps1,
# deploy/winserver_assert.ps1 and deploy/windows-server-setup.ps1 execute for
# real ON A NON-ELEVATED WORKSTATION by replacing every privileged OS surface
# with an in-process mock backed by marker files under
# .tmp\winserver-rehearsal\mock\. Nothing here touches a real Windows
# service, firewall rule, event-log source, network adapter, the real
# C:\ProgramData\FlockVPN, or real docker.
#
# Usage: the driver dot-sources this file, then calls
#   Initialize-RehearsalMocks -RepoRoot <repo> -Sandbox <sandbox>
#   New-RehearsalStubExe            (once; compiles the flock-server stub)
#   Reset-RehearsalMockState        (between scenarios)
# The scripts under test are then invoked IN-PROCESS (`& file`), so they see
# the global mock functions below (function > cmdlet/external precedence).
#
# Mock surfaces (all global functions):
#   powershell         - shadows powershell.exe: parses -File/-Command and
#                        routes child scripts (winserver_assert.ps1 runs in
#                        process with -NoElevate added and -InstallDir forced
#                        into the sandbox; windows-server-setup.ps1 runs as
#                        the sandbox generated copy with -NoElevate stripped
#                        and -InstallDir forced; windows-verify.ps1 is
#                        reported as skipped). Propagates the child's exit
#                        code through $LASTEXITCODE (a script's `exit N` run
#                        with `&` sets it; a sentinel guards the case where
#                        it does not fire).
#   Get-Service / Start-Service / Stop-Service / Restart-Service
#                      - SCM state machine from <mock>\svc-status.txt
#                        (Running/Stopped/StartPending/StopPending; file
#                        absent = not installed). Start-Service schedules
#                        adapter visibility ~4s out so the readiness polling
#                        in the scripts under test is exercised for real.
#   sc.exe             - query/qc print realistic English blocks (query/qc of
#                        a missing service -> 1060); qfailure deliberately
#                        prints the made-up token NEUSTART instead of RESTART
#                        to prove the harness no longer matches localized
#                        words (it reads the registry blob instead); stop/
#                        start delegate to the service state and append the
#                        real service's log/event wording.
#   Get-NetAdapter / Get-NetIPAddress / Get-NetRoute
#                      - the "Flock VPN" wintun adapter (MTU 1280), VIP
#                        100.64.0.1 and the 100.64.0.0/16 pool route, visible
#                        only while the service is Running AND its adapter
#                        delay has elapsed; gone when stopped/uninstalled.
#   Get/New/Remove-NetFirewallRule - one display name per line in
#                        <mock>\fw-rules.txt; the direction/action/protocol
#                        each New call asked for in <mock>\fw-rule-shape.txt
#                        (Get-NetFirewallPortFilter reads it back).
#   Get-WinEvent / Remove-EventLog - events appended by the lifecycle mocks
#                        (and the stub exe) to <mock>\events.log; the event
#                        source registration is <mock>\event-source.txt.
#   Get-ItemProperty   - ONLY for HKLM:\SYSTEM\CurrentControlSet\Services\
#                        flock-server: Start=2 + the real FailureActions blob
#                        layout (reset period, offsets, action count, actions
#                        offset=20, then (type,delay) u32 pairs (1,5000),
#                        (1,5000),(0,0)); everything else -> real cmdlet.
#   Test-Path          - ONLY for the EventLog\\Application\\flock-server
#                        key (event-source marker); everything else -> real
#                        cmdlet.
#   Get-Acl            - ONLY for the sandbox state dir; everything else ->
#                        real cmdlet.
#   Copy-Item          - swaps the real staged flock-server.exe for the
#                        compiled stub when it lands in the sandbox install
#                        dir; everything else -> real cmdlet.
#   Read-Host          - returns at once (non-interactive).
#   docker             - records argv to <mock>\docker-calls.log and returns
#                        canned success; dual-profile `up` materializes the
#                        operator's cluster files (root.seed + node bundles);
#                        compose `logs` contains "dataplane up".
#
# Deliberate design points:
#   - The mocks NEVER Write-Error: the scripts under test run under
#     $ErrorActionPreference=Stop, and a plain function cannot honour a
#     caller's -ErrorAction SilentlyContinue. "Missing" is expressed by
#     returning nothing, which every call site already treats as absent.
#   - Start-Transcript/Stop-Transcript stay REAL (non-privileged; exercising
#     them is part of the rehearsal).
#   - The guard against UAC lives in the driver (function global:Start-
#     Process throws); this file never re-defines it.

# ---------------------------------------------------------------------------- state

$global:RehMock = @{}

function Initialize-RehearsalMocks {
    param(
        [Parameter(Mandatory = $true)] [string]$RepoRoot,
        [Parameter(Mandatory = $true)] [string]$Sandbox
    )
    $global:RehMock.RepoRoot    = $RepoRoot
    $global:RehMock.Sandbox     = $Sandbox
    $global:RehMock.DeployDir   = Join-Path $RepoRoot 'deploy'
    $global:RehMock.MockDir     = Join-Path $Sandbox 'mock'
    $global:RehMock.InstallDir  = Join-Path $Sandbox 'install'
    $global:RehMock.MatDir      = Join-Path $Sandbox 'mat'
    $global:RehMock.GeneratedDir = Join-Path $Sandbox 'generated'
    $global:RehMock.LogsDir     = Join-Path $Sandbox 'logs'
    $global:RehMock.RecordMdCopy = Join-Path $Sandbox 'record\windows-server-test.md'
    $global:RehMock.StubExe     = Join-Path $global:RehMock.MockDir 'flock-server-stub.exe'
    $global:RehMock.StageDir    = Join-Path $RepoRoot '.tmp\winserver-stage'
    $global:RehMock.EmptyStageDir = Join-Path $Sandbox 'empty-stage'
    New-RehearsalMockDirs
    # The stub processes (flock-server stub + bash stub) learn the mock dir
    # through the environment; child processes inherit it.
    $env:REHEARSAL_MOCK_DIR = $global:RehMock.MockDir
}

function New-RehearsalMockDirs {
    foreach ($d in @($global:RehMock.MockDir, $global:RehMock.LogsDir,
                     (Split-Path -Parent $global:RehMock.RecordMdCopy),
                     $global:RehMock.GeneratedDir, $global:RehMock.EmptyStageDir)) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }
}

# Per-scenario reset: explicit state/log files only (the stub binaries and
# bash.cmd live in the mock dir too and must survive).
function Reset-RehearsalMockState {
    New-RehearsalMockDirs
    foreach ($f in @('svc-status.txt', 'adapter-at.txt', 'events.log', 'fw-rules.txt', 'fw-rule-shape.txt',
                     'event-source.txt', 'standin-running.txt', 'force-install-exit1.txt',
                     'bash-force-exit.txt', 'verify-fail.txt', 'phase5-up-fail.txt',
                     'm2-running.txt', 'docker-calls.log', 'exe-calls.log',
                     'bash-env.log', 'copy-swap.log')) {
        $p = Join-Path $global:RehMock.MockDir $f
        if (Test-Path $p) { Remove-Item $p -Force }
    }
    foreach ($d in @($global:RehMock.InstallDir, $global:RehMock.MatDir)) {
        if (Test-Path $d) { Remove-Item -Recurse -Force $d }
    }
}

# ---------------------------------------------------------------------------- small helpers

function Write-RehearsalMockLog([string]$file, [string]$line) {
    Add-Content -Path (Join-Path $global:RehMock.MockDir $file) -Value $line -Encoding ascii
}

function Get-RehearsalArg([object[]]$all, [string]$kw) {
    for ($i = 0; $i -lt ($all.Count - 1); $i++) {
        if ("$($all[$i])" -eq $kw) { return $all[$i + 1] }
    }
    return $null
}

function Read-RehearsalServiceStatus {
    $p = Join-Path $global:RehMock.MockDir 'svc-status.txt'
    if (-not (Test-Path $p)) { return $null }
    return ((Get-Content $p -Raw).Trim())
}

function Set-RehearsalServiceStatus([string]$status) {
    Set-Content -Path (Join-Path $global:RehMock.MockDir 'svc-status.txt') -Value $status -Encoding ascii
}

function Read-RehearsalAdapterReady {
    # Visible only while the service is Running AND its scheduled
    # visibility time has elapsed (mirrors: RUNNING precedes the assembly;
    # the adapter lands seconds later).
    if ((Read-RehearsalServiceStatus) -ne 'Running') { return $false }
    $p = Join-Path $global:RehMock.MockDir 'adapter-at.txt'
    if (-not (Test-Path $p)) { return $true }
    $at = 0
    if (-not [int64]::TryParse((Get-Content $p -Raw).Trim(), [ref]$at)) { return $true }
    return ((Get-Date).Ticks -ge $at)
}

function Add-RehearsalEvent([string]$message) {
    Add-Content -Path (Join-Path $global:RehMock.MockDir 'events.log') `
        -Value ("{0}|{1}" -f (Get-Date).Ticks, $message) -Encoding ascii
}

function Add-RehearsalServiceLog([string[]]$lines) {
    $svcLog = Join-Path $global:RehMock.InstallDir 'state\flock-server.log'
    Add-Content -Path $svcLog -Value $lines -Encoding utf8
}

# (Child-script argument routing uses Resolve-RehearsalChildScript below; a
#  List-based keyword editor was tried first and replaced: a bare `return
#  $list` lets the pipeline UNROLL the List into a fixed-size object[], and
#  splatting the tokens positionally binds flag names as VALUES - the router
#  therefore parses -kw value pairs into a hashtable and splats that.)

# The FailureActions blob exactly as the real installer writes it (verified
# against real services): u32 reset period, reboot-msg offset, command offset,
# action count, actions offset (=20), then (type,delay) u32 pairs.
function New-RehearsalFailureActions {
    $b = New-Object byte[] 44
    [BitConverter]::GetBytes([uint32]86400).CopyTo($b, 0)
    [BitConverter]::GetBytes([uint32]0).CopyTo($b, 4)
    [BitConverter]::GetBytes([uint32]0).CopyTo($b, 8)
    [BitConverter]::GetBytes([uint32]3).CopyTo($b, 12)
    [BitConverter]::GetBytes([uint32]20).CopyTo($b, 16)
    [BitConverter]::GetBytes([uint32]1).CopyTo($b, 20); [BitConverter]::GetBytes([uint32]5000).CopyTo($b, 24)
    [BitConverter]::GetBytes([uint32]1).CopyTo($b, 28); [BitConverter]::GetBytes([uint32]5000).CopyTo($b, 32)
    [BitConverter]::GetBytes([uint32]0).CopyTo($b, 36); [BitConverter]::GetBytes([uint32]0).CopyTo($b, 40)
    return $b
}

# The dual-profile operator side effect: root.seed + voter bundles appear in
# the (sandbox) material directory, exactly what the harness polls for.
function New-RehearsalClusterMaterial {
    New-Item -ItemType Directory -Force -Path $global:RehMock.MatDir | Out-Null
    $rnd = New-Object byte[] 32
    (New-Object System.Random 20261222).NextBytes($rnd)
    Set-Content -Path (Join-Path $global:RehMock.MatDir 'root.seed') `
        -Value (([BitConverter]::ToString($rnd)) -replace '-', '') -Encoding ascii
    foreach ($i in 0..1) {
        Set-Content -Path (Join-Path $global:RehMock.MatDir "node-$i.bundle") `
            -Value ("rehearsal node bundle $i (not a real bundle)") -Encoding ascii
    }
}

# ---------------------------------------------------------------------------- stub flock-server.exe

# C# 5 source (PS 5.1 Add-Type compiler) emulating the real CLI contract of
# app/flock-server (messages + exit codes read from main.rs/install.rs, read
# only): init-cluster (first-time only), enroll, cluster-bootstrap
# (idempotent), install/uninstall (service + event-source markers), stats,
# anything else accepted with exit 0. Every call lands in
# <mock>\exe-calls.log (argv + exit code) for the interface-contract report.
$script:RehearsalStubCs = @'
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

public static class FlockServerStub
{
    private static string MockDir()
    {
        string m = Environment.GetEnvironmentVariable("REHEARSAL_MOCK_DIR");
        if (string.IsNullOrEmpty(m)) m = ".";
        return m;
    }

    private static string StateDirFromConfig(string cfg)
    {
        try
        {
            if (!string.IsNullOrEmpty(cfg) && File.Exists(cfg))
            {
                string text = File.ReadAllText(cfg);
                Match m2 = Regex.Match(text, "state_dir\\s*=\\s*\"([^\"]+)\"");
                if (m2.Success) return m2.Groups[1].Value.Replace('/', System.IO.Path.DirectorySeparatorChar);
            }
        }
        catch { }
        try
        {
            if (!string.IsNullOrEmpty(cfg))
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(cfg));
                if (!string.IsNullOrEmpty(dir)) return Path.Combine(dir, "state");
            }
        }
        catch { }
        return Path.Combine(MockDir(), "state-fallback");
    }

    private static void LogCall(string[] args, int rc)
    {
        try
        {
            File.AppendAllText(Path.Combine(MockDir(), "exe-calls.log"),
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "|rc=" + rc + "|" +
                string.Join(" ", args) + Environment.NewLine, Encoding.ASCII);
        }
        catch { }
    }

    private static string Hex(int bytes)
    {
        StringBuilder sb = new StringBuilder();
        Random r = new Random(9443);
        char[] digits = "0123456789abcdef".ToCharArray();
        for (int i = 0; i < bytes * 2; i++) sb.Append(digits[r.Next(16)]);
        return sb.ToString();
    }

    private static int Run(string[] args)
    {
        string cfg = "";
        int i = 0;
        while (i < args.Length)
        {
            if (args[i] == "--config" && i + 1 < args.Length) { cfg = args[i + 1]; i += 2; continue; }
            break;
        }
        string cmd = (i < args.Length) ? args[i] : "";
        string stateDir = StateDirFromConfig(cfg);
        string mockDir = MockDir();

        if (cmd == "init-cluster")
        {
            string initMarker = Path.Combine(stateDir, "cluster-initialized.marker");
            if (File.Exists(initMarker))
            {
                Console.Error.WriteLine("flock-server: state store already initialized (init-cluster is first-time only)");
                return 2;
            }
            Directory.CreateDirectory(stateDir);
            File.WriteAllText(initMarker, "initialized by the rehearsal stub");
            int voters = 0; string outDir = null; string endpoints = "";
            for (int j = 0; j < args.Length; j++)
            {
                if (args[j] == "--voters" && j + 1 < args.Length) int.TryParse(args[j + 1], out voters);
                if (args[j] == "--out" && j + 1 < args.Length) outDir = args[j + 1];
                if (args[j] == "--endpoints" && j + 1 < args.Length) endpoints = args[j + 1];
            }
            Console.WriteLine("cluster_id=" + Hex(16));
            if (voters > 0)
            {
                if (string.IsNullOrEmpty(outDir)) outDir = stateDir;
                Directory.CreateDirectory(outDir);
                File.WriteAllText(Path.Combine(outDir, "root.seed"), Hex(32));
                for (int v = 0; v < voters; v++)
                    File.WriteAllText(Path.Combine(outDir, "node-" + v + ".bundle"),
                        "rehearsal node bundle " + v);
                Console.WriteLine("voters=" + voters);
                Console.WriteLine("endpoints=" + (endpoints.Length == 0 ? "(none)" : endpoints));
                Console.WriteLine("out=" + outDir + " (keep root.seed secret; distribute node-*.bundle to each node + enroll)");
            }
            else
            {
                Console.WriteLine("server_id=" + Hex(16));
            }
            return 0;
        }
        if (cmd == "enroll")
        {
            string bundle = "";
            for (int j = 0; j < args.Length; j++)
                if (args[j] == "--bundle" && j + 1 < args.Length) bundle = args[j + 1];
            if (bundle.Length == 0 || !File.Exists(bundle))
            {
                Console.Error.WriteLine("flock-server: read " + bundle + ": The system cannot find the file specified. (os error 2)");
                return 2;
            }
            Directory.CreateDirectory(stateDir);
            File.Copy(bundle, Path.Combine(stateDir, "bundle.bin"), true);
            Console.WriteLine("cluster_id=" + Hex(16));
            Console.WriteLine("server_id=" + Hex(16));
            Console.WriteLine("bundle=" + Path.Combine(stateDir, "bundle.bin"));
            return 0;
        }
        if (cmd == "cluster-bootstrap")
        {
            string seed = "";
            for (int j = 0; j < args.Length; j++)
                if (args[j] == "--root-seed" && j + 1 < args.Length) seed = args[j + 1];
            if (seed.Length == 0 || !File.Exists(seed))
            {
                Console.Error.WriteLine("flock-server: read " + seed + ": The system cannot find the file specified. (os error 2)");
                return 2;
            }
            string bootMarker = Path.Combine(stateDir, "bootstrapped.marker");
            if (File.Exists(bootMarker))
            {
                Console.WriteLine("Bootstrap (idempotent: already bootstrapped)");
                return 0;
            }
            Directory.CreateDirectory(stateDir);
            File.WriteAllText(bootMarker, "bootstrapped by the rehearsal stub");
            Console.WriteLine("cluster-bootstrap ok (ticket_root + ServerKeys + per-server OPRF sealing for 2 servers submitted; the state machine stores only wraps; idempotent and re-runnable)");
            return 0;
        }
        if (cmd == "install")
        {
            if (File.Exists(Path.Combine(mockDir, "force-install-exit1.txt")))
            {
                Console.Error.WriteLine("flock-server: install failed (forced by the rehearsal scenario)");
                return 1;
            }
            if (File.Exists(Path.Combine(mockDir, "svc-status.txt")))
                Console.WriteLine("removed old service definition (reinstall)");
            File.WriteAllText(Path.Combine(mockDir, "svc-status.txt"), "Stopped");
            File.WriteAllText(Path.Combine(mockDir, "event-source.txt"), "flock-server");
            Console.WriteLine("service installed: flock-server (\"Flock VPN Server\", AUTO_START + failure-recovery restart; command line: service --config " + cfg + "; service log: " + stateDir + "/flock-server.log)");
            return 0;
        }
        if (cmd == "uninstall")
        {
            string status = Path.Combine(mockDir, "svc-status.txt");
            if (!File.Exists(status))
            {
                Console.WriteLine("service not installed (idempotent skip)");
                return 0;
            }
            File.Delete(status);
            string es = Path.Combine(mockDir, "event-source.txt");
            if (File.Exists(es)) File.Delete(es);
            Console.WriteLine("service uninstalled");
            return 0;
        }
        if (cmd == "stats")
        {
            Console.WriteLine("server_id=" + Hex(16));
            Console.WriteLine("epoch=1");
            Console.WriteLine("leader=1");
            Console.WriteLine("sessions_online=0");
            Console.WriteLine("forwarded_packets=0");
            return 0;
        }
        // Any other subcommand (run, service, invite, cluster-invite, ...):
        // log + exit 0.
        Console.WriteLine("flock-server rehearsal stub: subcommand '" + cmd + "' accepted");
        return 0;
    }

    public static int Main(string[] args)
    {
        int rc = Run(args);
        LogCall(args, rc);
        return rc;
    }
}
'@

function New-RehearsalStubExe {
    $out = $global:RehMock.StubExe
    if (Test-Path $out) { Remove-Item $out -Force }
    Add-Type -TypeDefinition $script:RehearsalStubCs -OutputAssembly $out -OutputType ConsoleApplication
    if (-not (Test-Path $out)) { throw "stub exe was not produced: $out" }
    return $out
}

# ---------------------------------------------------------------------------- stub bash

# Stands in for deploy/winserver_assert.sh (the real script runs real docker;
# never started in the rehearsal). bash.cmd is what $bash points at inside
# the generated copy; bash-stub.ps1 records the environment + argv the real
# script would see, prints a realistic PASS/FAIL/SKIP summary, and exits 1
# only when a scenario forces it (bash-force-exit.txt + MODE=mesh without
# COMPOSE_PROJ - the S2 shape).
function New-RehearsalStubBash {
    $cmd = @'
@echo off
rem Rehearsal stub for Git Bash (deploy/winserver_assert.sh stand-in).
rem Records env + argv via the PowerShell child; prints canned W1..W8 lines.
if not defined REHEARSAL_MOCK_DIR set REHEARSAL_MOCK_DIR=%TEMP%
powershell -NoProfile -ExecutionPolicy Bypass -File "%REHEARSAL_MOCK_DIR%\bash-stub.ps1" %*
exit /b %ERRORLEVEL%
'@
    Set-Content -Path (Join-Path $global:RehMock.MockDir 'bash.cmd') -Value $cmd -Encoding ascii
    $ps1 = @'
# bash-stub.ps1 - see deploy/winserver-rehearsal-mocks.ps1 (New-RehearsalStubBash).
$ErrorActionPreference = 'Continue'
$mockDir = $env:REHEARSAL_MOCK_DIR
if (-not $mockDir) { $mockDir = '.' }
$envLog = Join-Path $mockDir 'bash-env.log'
$argvLine = ($args | ForEach-Object { "$_" }) -join ' '
$rec = @()
$rec += ('--- call ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ---')
$rec += ('cwd=' + (Get-Location).Path)
$rec += ('argv=' + $argvLine)
foreach ($name in @('MODE', 'COMPOSE_PROJ')) {
    $v = [Environment]::GetEnvironmentVariable($name)
    if ($v) { $rec += ($name + '=' + $v) } else { $rec += ($name + '=<unset>') }
}
Get-ChildItem env: |
    Where-Object { $_.Name -like 'FLOCK_*' -or $_.Name -like 'WINSERVER_*' } |
    ForEach-Object { $rec += ($_.Name + '=' + $_.Value) }
$rec | Add-Content -Path $envLog -Encoding ascii

$forcedFail = Test-Path (Join-Path $mockDir 'bash-force-exit.txt')
$w1 = 'PASS W1 client-1/2: gen-keys -> device-add -> invite ingest -> login ok -> daemon attached'
$w2 = 'PASS W2 server VIP + client<->client pings all 3/3 0% loss'
$w3 = 'PASS W3 tun0 mtu=1280; -s 1252 -M do passes'
$w4 = 'PASS W4 iperf3 sender = 49.9 Mbits/sec (sanity floor 20)'
$w5 = 'PASS W5 Web UI reachable on the VPN segment (container) and on host loopback'
$w6 = 'PASS W6 roster has client-2 and the server entry'
$w7 = 'PASS W7 client-2 session killed within 5s, no re-admission in the 10s window; client-1 unaffected'
$w8 = 'PASS W8 leader/epoch agree; c2 attached serverpeer:9443; c1<->c2 forwarding crosses servers'
$skip8 = 'SKIP W8 serverpeer not running (start the dual profile to run the G5 set)'

if ($env:MODE -eq 'mesh' -and -not $env:COMPOSE_PROJ) {
    # single-project mesh: W1..W7 + SKIP W8 (no serverpeer in the default project)
    if ($forcedFail) {
        $w2 = 'FAIL W2 server VIP ping 2/3 (30% loss); c1<->c2 0/3 (forced rehearsal failure)'
        $w1, $w2, $w3, $w4, $w5, $w6, $w7, $skip8 | ForEach-Object { Write-Output $_ }
        Write-Output ''
        Write-Output '== Summary (mode: mesh, endpoint: host.docker.internal:9443, rehearsal stub) =='
        Write-Output 'PASS=1 FAIL=1 SKIP=1'
        exit 1
    }
    $w1, $w2, $w3, $w4, $w5, $w6, $w7, $skip8 | ForEach-Object { Write-Output $_ }
    Write-Output ''
    Write-Output '== Summary (mode: mesh, endpoint: host.docker.internal:9443, rehearsal stub) =='
    Write-Output 'PASS=7 FAIL=0 SKIP=1'
    exit 0
}
# dual form (COMPOSE_PROJ=flock-winserver-dual) or anything else: full set
$w1, $w2, $w3, $w4, $w5, $w6, $w7, $w8 | ForEach-Object { Write-Output $_ }
Write-Output ''
Write-Output '== Summary (mode: mesh, endpoint: host.docker.internal:9443, rehearsal stub) =='
Write-Output 'PASS=8 FAIL=0 SKIP=0'
exit 0
'@
    Set-Content -Path (Join-Path $global:RehMock.MockDir 'bash-stub.ps1') -Value $ps1 -Encoding ascii
}

# ---------------------------------------------------------------------------- the powershell router

function Resolve-RehearsalChildScript {
    # Splits the raw argument tokens of a `powershell -File <path> <rest>`
    # call into a named-parameter hashtable (array splatting is POSITIONAL
    # ONLY in PowerShell: splatting @('-Phase','install') would bind
    # '-Phase' as the value of the first positional parameter) plus any
    # positional leftovers, then applies the per-script routing.
    param([string]$File, [object[]]$Rest)
    $leaf = [System.IO.Path]::GetFileName($File)
    $named = @{}
    $positional = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt @($Rest).Count) {
        $a = "$($Rest[$i])"
        if ($a -like '-*') {
            $key = $a.TrimStart('-')
            if (($i + 1) -lt @($Rest).Count -and "$($Rest[$i + 1])" -notlike '-*') {
                $named[$key] = "$($Rest[$i + 1])"
                $i += 2
            } else {
                $named[$key] = $true   # switch
                $i++
            }
            continue
        }
        $null = $positional.Add($a)
        $i++
    }
    switch -Regex ($leaf) {
        '^winserver_assert\.ps1$' {
            # The real file, in process: -NoElevate added (skips only the UAC
            # prompt; both phases run fully), -InstallDir forced into the
            # sandbox (its default would be the REAL ProgramData dir).
            $named.Remove('NoElevate')
            $named['InstallDir'] = $global:RehMock.InstallDir
            $named['NoElevate'] = $true
            return @{ File = $File; Named = $named; Positional = @($positional) }
        }
        '^windows-server-setup\.ps1$' {
            # Generated sandbox copy; the forced-admin substitution means the
            # full install path runs, so -NoElevate/-NoInstall must go.
            $named.Remove('NoElevate')
            $named.Remove('NoInstall')
            $named['InstallDir'] = $global:RehMock.InstallDir
            return @{ File = (Join-Path $global:RehMock.GeneratedDir 'windows-server-setup.ps1'); Named = $named; Positional = @($positional) }
        }
        '^windows-verify\.ps1$' {
            return @{ File = $null; Named = $named; Positional = @($positional) }   # router prints the skip note
        }
        default {
            return @{ File = $File; Named = $named; Positional = @($positional) }
        }
    }
}

function Set-RehearsalDockerM2State([bool]$running) {
    $p = Join-Path $global:RehMock.MockDir 'm2-running.txt'
    if ($running) {
        Set-Content -Path $p -Value 'cafe42' -Encoding ascii
    } elseif (Test-Path $p) {
        Remove-Item $p -Force
    }
}

function global:powershell {
    # Shadow of powershell.exe for the in-process rehearsal: parse -File /
    # -Command and run the target IN THIS PROCESS (the child scripts see the
    # global mocks). -NoProfile/-ExecutionPolicy & co are parsed and dropped.
    $sentinel = -2147483000
    $global:LASTEXITCODE = $sentinel
    $skip = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NonInteractive', '-NoLogo', '-MTA', '-STA')
    $mode = 'args'
    $file = $null
    $rest = New-Object System.Collections.Generic.List[string]
    $cmdText = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $args.Count; $i++) {
        $a = "$($args[$i])"
        if ($mode -eq 'args') {
            if ($skip -contains $a) { continue }
            if ($a -in @('-File', '-file', '-F', '-f')) { $mode = 'file'; continue }
            if ($a -in @('-Command', '-command', '-C', '-c')) { $mode = 'cmd'; continue }
            $mode = 'cmd'; $null = $cmdText.Add($a); continue
        }
        elseif ($mode -eq 'file') { $file = $a; $mode = 'rest'; continue }
        elseif ($mode -eq 'cmd') { $null = $cmdText.Add($a); continue }
        else { $null = $rest.Add($a); continue }
    }
    try {
        if ($file) {
            $routed = Resolve-RehearsalChildScript -File $file -Rest @($rest)
            if ($null -eq $routed.File) {
                if (Test-Path (Join-Path $global:RehMock.MockDir 'verify-fail.txt')) {
                    Write-Host '[rehearsal] windows-verify.ps1 forced to FAIL (verify-fail.txt scenario marker; needs a real elevated tun adapter to actually run)'
                    $global:LASTEXITCODE = 1
                    return
                }
                Write-Host '[rehearsal] windows-verify.ps1 skipped (needs a real elevated tun adapter)'
                $global:LASTEXITCODE = 0
                return
            }
            # Named parameters go through a HASHTABLE splat (array splatting
            # is positional-only); splatting requires a plain VARIABLE, not
            # `@(...)`.
            $rn = $routed.Named
            if ($routed.Positional.Count -gt 0) {
                $rp = @($routed.Positional)
                & $routed.File @rn @rp
            } else {
                & $routed.File @rn
            }
        }
        elseif ($cmdText.Count -gt 0) {
            Invoke-Expression ($cmdText -join ' ')
        }
        else {
            throw "rehearsal powershell router: no -File/-Command in args: $($args -join ' ')"
        }
    }
    catch {
        if ($global:LASTEXITCODE -eq $sentinel) { $global:LASTEXITCODE = 1 }
        throw
    }
    if ($global:LASTEXITCODE -eq $sentinel) { $global:LASTEXITCODE = 0 }
}

# ---------------------------------------------------------------------------- SCM / service mocks

function global:Get-Service {
    $name = Get-RehearsalArg $args '-Name'
    if (-not $name) { $name = Get-RehearsalArg $args '-DisplayName' }
    if ("$name" -ne 'flock-server') {
        return Microsoft.PowerShell.Management\Get-Service @args
    }
    $status = Read-RehearsalServiceStatus
    if (-not $status) { return }
    [pscustomobject]@{
        Name        = 'flock-server'
        DisplayName = 'Flock VPN Server'
        Status      = $status
        ServiceType = 'Win32OwnProcess'
        StartType   = 'Automatic'
    }
}

function global:Start-Service {
    $name = Get-RehearsalArg $args '-Name'
    if ("$name" -ne 'flock-server') { return }
    if (-not (Read-RehearsalServiceStatus)) { return }   # not installed: no-op
    Set-RehearsalServiceStatus 'Running'
    # Adapter visibility ~4s out: the scripts poll for it (RUNNING precedes
    # the assembly; the first wintun adapter creation can take seconds).
    [System.IO.File]::WriteAllText((Join-Path $global:RehMock.MockDir 'adapter-at.txt'),
        ((Get-Date).AddSeconds(4)).Ticks.ToString())
    $cfg = Join-Path $global:RehMock.InstallDir 'server.toml'
    $svcLog = Join-Path $global:RehMock.InstallDir 'state\flock-server.log'
    Add-RehearsalEvent "flock-server service starting (config $cfg; log $svcLog)"
    Add-RehearsalServiceLog @(
        "[INFO] flock-server rehearsal stub service body starting (config $cfg)",
        '[INFO] direct listener bound on 0.0.0.0:9443',
        '[INFO] admin endpoint bound on 127.0.0.1:9444',
        '[INFO] wintun adapter "Flock VPN" created (MTU 1280), VIP 100.64.0.1',
        '[INFO] pool route 100.64.0.0/16 installed (metric 5)',
        '[INFO] server up'
    )
    $global:LASTEXITCODE = 0
}

function global:Stop-Service {
    $name = Get-RehearsalArg $args '-Name'
    if ("$name" -ne 'flock-server') { return }
    if ((Read-RehearsalServiceStatus) -ne 'Running') { return }
    Set-RehearsalServiceStatus 'Stopped'
    Add-RehearsalEvent 'SCM Stop -> graceful shutdown'
    Add-RehearsalEvent 'flock-server service stopped'
    Add-RehearsalServiceLog @(
        '[INFO] SCM Stop -> graceful shutdown',
        '[INFO] service stopped'
    )
    $global:LASTEXITCODE = 0
}

function global:Restart-Service {
    # Not referenced by the scripts under test today; kept for robustness.
    Stop-Service @args
    Start-Service @args
}

# ---------------------------------------------------------------------------- sc.exe mock

function global:sc.exe {
    $argv = @($args | ForEach-Object { "$_" })
    $sub = if ($argv.Count -gt 0) { $argv[0].ToLowerInvariant() } else { '' }
    $target = if ($argv.Count -gt 1) { $argv[1] } else { '' }
    $status = Read-RehearsalServiceStatus
    $stateNum = switch ($status) { 'Running' { 4 }; 'StartPending' { 2 }; 'StopPending' { 3 }; 'Stopped' { 1 }; default { 0 } }
    $stateName = switch ($status) { 'Running' { 'RUNNING' }; 'StartPending' { 'START_PENDING' }; 'StopPending' { 'STOP_PENDING' }; 'Stopped' { 'STOPPED' }; default { $null } }

    if ($sub -in @('query', 'qc', 'qfailure') -and $stateName -eq $null) {
        Write-Output "[SC] OpenService FAILED 1060:"
        Write-Output "The specified service does not exist as an installed service."
        $global:LASTEXITCODE = 1060
        return
    }
    switch ($sub) {
        'query' {
            Write-Output "SERVICE_NAME: $target"
            Write-Output "        TYPE               : 10  WIN32_OWN_PROCESS"
            Write-Output "        STATE              : $stateNum  $stateName"
            Write-Output "        WIN32_EXIT_CODE    : 0"
            Write-Output "        SERVICE_EXIT_CODE  : 0"
            Write-Output "        CHECKPOINT         : 0x0"
            Write-Output "        WAIT_HINT          : 0x0"
            Write-Output "        PID                : 4242"
            Write-Output "        FLAGS              :"
        }
        'qc' {
            Write-Output "[SC] QueryServiceConfig SUCCESS"
            Write-Output ""
            Write-Output "SERVICE_NAME: $target"
            Write-Output "        TYPE               : 10  WIN32_OWN_PROCESS"
            Write-Output "        START_TYPE         : 2   AUTO_START"
            Write-Output "        ERROR_CONTROL      : 1   NORMAL"
            Write-Output ("        BINARY_PATH_NAME   : `"{0}`"" -f (Join-Path $global:RehMock.InstallDir 'flock-server.exe'))
            Write-Output "        LOAD_ORDER_GROUP   :"
            Write-Output "        TAG                : 0"
            Write-Output "        DISPLAY_NAME       : Flock VPN Server"
            Write-Output "        DEPENDENCIES       :"
            Write-Output "        SERVICE_START_NAME : LocalSystem"
        }
        'qfailure' {
            # Deliberately non-English action token (NEUSTART): the harness
            # must not depend on the word RESTART - it reads the
            # FailureActions registry blob instead.
            Write-Output "[SC] QueryServiceConfig2 SUCCESS"
            Write-Output ""
            Write-Output "SERVICE_NAME: $target"
            Write-Output "        RESET_PERIOD  : 86400"
            Write-Output "        REBOOT MESSAGE :"
            Write-Output "        COMMAND LINE   :"
            Write-Output "        FAILURE_ACTIONS : NEUSTART -- delay = 5000 milliseconds."
            Write-Output "                        NEUSTART -- delay = 5000 milliseconds."
        }
        'stop' {
            if ($stateName -eq $null) { $global:LASTEXITCODE = 1060; return }
            Stop-Service -Name $target
            Write-Output "SERVICE_NAME: $target"
            Write-Output "        STATE              : 3  STOP_PENDING"
        }
        'start' {
            if ($stateName -eq $null) { $global:LASTEXITCODE = 1060; return }
            Set-RehearsalServiceStatus 'Running'
            [System.IO.File]::WriteAllText((Join-Path $global:RehMock.MockDir 'adapter-at.txt'),
                ((Get-Date).AddSeconds(4)).Ticks.ToString())
            Add-RehearsalEvent "flock-server service starting (config $(Join-Path $global:RehMock.InstallDir 'server.toml'); log $(Join-Path $global:RehMock.InstallDir 'state\flock-server.log'))"
            Add-RehearsalServiceLog @(
                '[INFO] flock-server rehearsal stub service body starting (restart)',
                '[INFO] wintun adapter "Flock VPN" re-created (MTU 1280), VIP 100.64.0.1',
                '[INFO] pool route 100.64.0.0/16 installed (metric 5)',
                '[INFO] server up'
            )
            Write-Output "SERVICE_NAME: $target"
            Write-Output "        STATE              : 2  START_PENDING"
        }
        'delete' {
            $p = Join-Path $global:RehMock.MockDir 'svc-status.txt'
            if (Test-Path $p) { Remove-Item $p -Force }
        }
        default {
            Write-Output "sc.exe (rehearsal mock): '$($argv -join ' ')' accepted"
        }
    }
    $global:LASTEXITCODE = 0
}

# ---------------------------------------------------------------------------- network mocks

function global:Get-NetAdapter {
    if (-not (Read-RehearsalAdapterReady)) { return }
    [pscustomobject]@{
        Name                 = 'Flock VPN'
        InterfaceDescription = 'Wintun Userspace Tunnel (rehearsal mock)'
        Status               = 'Up'
        MtuSize              = 1280
        ifIndex              = 666
    }
}

function global:Get-NetIPAddress {
    $alias = Get-RehearsalArg $args '-InterfaceAlias'
    if ("$alias" -ne 'Flock VPN') { return }
    if (-not (Read-RehearsalAdapterReady)) { return }
    [pscustomobject]@{
        InterfaceAlias = 'Flock VPN'
        IPAddress      = '100.64.0.1'
        AddressFamily  = 'IPv4'
        PrefixLength   = 128
    }
}

function global:Get-NetRoute {
    $prefix = Get-RehearsalArg $args '-DestinationPrefix'
    $alias = Get-RehearsalArg $args '-InterfaceAlias'
    if ($prefix -and "$prefix" -ne '100.64.0.0/16') { return }
    if ($alias -and "$alias" -ne 'Flock VPN') { return }
    if (-not (Read-RehearsalAdapterReady)) { return }
    [pscustomobject]@{
        InterfaceAlias    = 'Flock VPN'
        DestinationPrefix = '100.64.0.0/16'
        RouteMetric       = 5
        NextHop           = '0.0.0.0'
        AddressFamily     = 'IPv4'
    }
}

# The IP interface row: the server enables IPv4 forwarding on its own adapter
# (the device<->device relay is kernel forwarding; Windows disables it per
# interface by default) and the tunnel's IP-layer MTU is 1280.
function global:Get-NetIPInterface {
    $alias = Get-RehearsalArg $args '-InterfaceAlias'
    if ($alias -and "$alias" -ne 'Flock VPN') { return }
    if (-not (Read-RehearsalAdapterReady)) { return }
    [pscustomobject]@{
        InterfaceAlias = 'Flock VPN'
        AddressFamily  = 'IPv4'
        Forwarding     = 'Enabled'
        NlMtu          = 1280
    }
}

# ---------------------------------------------------------------------------- firewall mocks

# The shape New-NetFirewallRule was asked for, per display name
# (<mock>\fw-rule-shape.txt: name|direction|action|protocol|icmp type), so the
# scripts' filter reads (Get-NetFirewallPortFilter) have something to read.
function Get-RehearsalRuleShape([string]$name) {
    $p = Join-Path $global:RehMock.MockDir 'fw-rule-shape.txt'
    if (Test-Path $p) {
        foreach ($line in @(Get-Content $p -Encoding ascii)) {
            $f = "$line".Split('|')
            if ($f.Count -ge 5 -and $f[0] -eq $name) {
                return [pscustomobject]@{ Direction = $f[1]; Action = $f[2]; Protocol = $f[3]; IcmpType = $f[4] }
            }
        }
    }
    # A rule seeded by a scenario (no recorded shape) or pre-dating the
    # detail: the inbound allow every harness rule used to be.
    return [pscustomobject]@{ Direction = 'Inbound'; Action = 'Allow'; Protocol = ''; IcmpType = '' }
}

function global:Get-NetFirewallRule {
    $names = Get-RehearsalArg $args '-DisplayName'
    $p = Join-Path $global:RehMock.MockDir 'fw-rules.txt'
    $present = @()
    if (Test-Path $p) { $present = @(Get-Content $p -Encoding ascii | Where-Object { "$_".Trim() }) }
    foreach ($n in @($names)) {
        $hit = $present | Where-Object { $_ -eq "$n" }
        if ($hit) {
            $shape = Get-RehearsalRuleShape "$n"
            [pscustomobject]@{ DisplayName = "$n"; Enabled = 'True'; Profile = 'Any'; Direction = $shape.Direction; Action = $shape.Action }
        }
    }
}

function global:New-NetFirewallRule {
    $name = Get-RehearsalArg $args '-DisplayName'
    if (-not "$name") { return }
    Add-Content -Path (Join-Path $global:RehMock.MockDir 'fw-rules.txt') -Value "$name" -Encoding ascii
    $shape = (@("$name", (Get-RehearsalArg $args '-Direction'), (Get-RehearsalArg $args '-Action'),
                (Get-RehearsalArg $args '-Protocol'), (Get-RehearsalArg $args '-IcmpType')) | ForEach-Object { "$_" }) -join '|'
    Add-Content -Path (Join-Path $global:RehMock.MockDir 'fw-rule-shape.txt') -Value $shape -Encoding ascii
    [pscustomobject]@{ DisplayName = "$name"; Enabled = 'True' }
}

function global:Remove-NetFirewallRule {
    $names = @(Get-RehearsalArg $args '-DisplayName')
    foreach ($file in @('fw-rules.txt', 'fw-rule-shape.txt')) {
        $p = Join-Path $global:RehMock.MockDir $file
        if (-not (Test-Path $p)) { continue }
        $kept = @(Get-Content $p -Encoding ascii | Where-Object {
            "$_".Trim() -and (@($names) -notcontains "$_".Split('|')[0]) })
        Set-Content -Path $p -Value $kept -Encoding ascii
    }
}

function global:Get-NetFirewallPortFilter {
    # Pipeline form only (how the scripts under test call it).
    $rule = $null
    foreach ($i in $input) { $rule = $i }
    if (-not $rule) { return }
    $shape = Get-RehearsalRuleShape "$($rule.DisplayName)"
    [pscustomobject]@{ Protocol = $shape.Protocol; LocalPort = ''; IcmpType = $shape.IcmpType }
}

# ---------------------------------------------------------------------------- event-log mocks

function global:Get-WinEvent {
    $ht = Get-RehearsalArg $args '-FilterHashtable'
    $max = Get-RehearsalArg $args '-MaxEvents'
    $p = Join-Path $global:RehMock.MockDir 'events.log'
    if ($ht -and $ht['ProviderName'] -and "$($ht['ProviderName'])" -ne 'flock-server') { return }
    if (-not (Test-Path $p)) { return }
    $events = @(Get-Content $p -Encoding ascii | ForEach-Object {
        $idx = $_.IndexOf('|')
        if ($idx -gt 0) {
            $ticks = [int64]$_.Substring(0, $idx)
            $when = [DateTime]$ticks
            [pscustomobject]@{
                TimeCreated      = $when.ToLocalTime()
                Message          = $_.Substring($idx + 1)
                ProviderName     = 'flock-server'
                LevelDisplayName = 'Information'
            }
        }
    })
    $out = @($events | Sort-Object { $_.TimeCreated } -Descending)
    if ($max -and $out.Count -gt [int]$max) { $out = $out[0..([int]$max - 1)] }
    return $out
}

function global:Remove-EventLog {
    $src = Get-RehearsalArg $args '-Source'
    if ("$src" -eq 'flock-server') {
        $p = Join-Path $global:RehMock.MockDir 'event-source.txt'
        if (Test-Path $p) { Remove-Item $p -Force }
    }
}

# ---------------------------------------------------------------------------- guarded pass-through mocks

function global:Get-ItemProperty {
    $path = Get-RehearsalArg $args '-Path'
    if (-not $path) { $path = $args[0] }
    if ("$path" -ieq 'HKLM:\SYSTEM\CurrentControlSet\Services\flock-server') {
        if (-not (Read-RehearsalServiceStatus)) { return }
        [pscustomobject]@{
            PSPath         = 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\flock-server'
            PSChildName    = 'flock-server'
            Start          = 2            # AUTO_START
            FailureActions = New-RehearsalFailureActions
        }
        return
    }
    Microsoft.PowerShell.Management\Get-ItemProperty @args
}

function global:Test-Path {
    $path = Get-RehearsalArg $args '-Path'
    if (-not $path) { $path = $args[0] }
    if ("$path" -ieq 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\flock-server') {
        return (Test-Path (Join-Path $global:RehMock.MockDir 'event-source.txt'))
    }
    return Microsoft.PowerShell.Management\Test-Path @args
}

function global:Get-Acl {
    $path = Get-RehearsalArg $args '-Path'
    if (-not $path) { $path = $args[0] }
    if ("$path" -ieq (Join-Path $global:RehMock.InstallDir 'state')) {
        $access = @(
            'NT AUTHORITY\SYSTEM',
            'BUILTIN\Administrators',
            'OWNER RIGHTS'
        ) | ForEach-Object {
            [pscustomobject]@{
                IdentityReference = [pscustomobject]@{ Value = $_ }
                AccessControlType = 'Allow'
            }
        }
        return [pscustomobject]@{ Path = $path; Access = $access; Owner = 'BUILTIN\Administrators' }
    }
    Microsoft.PowerShell.Security\Get-Acl @args
}

function global:Copy-Item {
    $src = Get-RehearsalArg $args '-Path'
    $dst = Get-RehearsalArg $args '-Destination'
    if (-not $src) { $src = $args[0] }
    if (-not $dst) { $dst = $args[1] }
    if ("$src" -match 'flock-server\.exe$' -and
        "$dst" -ieq (Join-Path $global:RehMock.InstallDir 'flock-server.exe')) {
        # The staged exe is the REAL 13MB server; the install dir gets the
        # compiled stub so no product code ever runs in the rehearsal.
        Microsoft.PowerShell.Management\Copy-Item -Path $global:RehMock.StubExe -Destination $dst -Force
        Write-RehearsalMockLog 'copy-swap.log' ("staged exe swapped for the stub: $src -> $dst")
        return
    }
    Microsoft.PowerShell.Management\Copy-Item @args
}

# ---------------------------------------------------------------------------- misc mocks

function global:Read-Host {
    # Non-interactive: the -Pause re-entry prompts never actually wait.
    return ''
}

function global:docker {
    $argv = @($args | ForEach-Object { "$_" })
    Write-RehearsalMockLog 'docker-calls.log' ($argv -join ' ')
    $joined = $argv -join ' '
    $global:LASTEXITCODE = 0
    if ($argv.Count -ge 2 -and $argv[0] -eq 'images' -and $argv[1] -eq '-q') {
        Write-Output ('r' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        return
    }
    if ($argv.Count -ge 1 -and $argv[0] -eq 'info') {
        Write-Output 'docker info ok (rehearsal mock: Server Version 27.x-stub, record only)'
        return
    }
    if ($argv.Count -ge 1 -and $argv[0] -eq 'ps') {
        if ($joined -match 'name=flock-winserver-standin' -and
            (Test-Path (Join-Path $global:RehMock.MockDir 'standin-running.txt'))) {
            Write-Output 'deadbeef01'
        }
        elseif ($joined -match 'name=flock-m2-direct-server-1' -and
            (Test-Path (Join-Path $global:RehMock.MockDir 'm2-running.txt'))) {
            Write-Output 'cafe42'
        }
        return   # no other containers exist in the rehearsal
    }
    if ($argv.Count -ge 1 -and $argv[0] -eq 'compose') {
        if ($joined -match '\blogs\b') {
            Write-Output 'flock-m2-direct-server-1  | dataplane up (rehearsal mock log line)'
            return
        }
        if ($joined -match 'm2-direct\.yml' -and $joined -match 'm2-host-verify\.override\.yml' -and $joined -match ' up\b' -and
            (Test-Path (Join-Path $global:RehMock.MockDir 'phase5-up-fail.txt'))) {
            # S2b failure injection: the data-plane restart of m2 fails.
            Write-Output 'rehearsal mock: forced failure of the m2 data-plane up (phase5-up-fail.txt)'
            $global:LASTEXITCODE = 1
            return
        }
        if ($joined -match 'm2-direct\.yml' -and $joined -match '\bstop\b') {
            Set-RehearsalDockerM2State $false
            Write-Output 'compose stop ok (rehearsal mock)'
            return
        }
        if ($joined -match 'm2-direct\.yml' -and $joined -match ' up\b') {
            Set-RehearsalDockerM2State $true
            Write-Output 'Container flock-m2-direct-server-1  Started (rehearsal mock)'
            return
        }
        if ($joined -match '--profile dual' -and $joined -match ' up\b') {
            New-RehearsalClusterMaterial
            Write-Output 'Network flock-winserver-dual_winnet Created (rehearsal mock)'
            Write-Output 'Container flock-winserver-dual-serverpeer-1  Started (rehearsal mock)'
            Write-Output 'Container flock-winserver-dual-operator-1  Exited(0) (rehearsal mock: material written)'
            return
        }
        if ($joined -match '\bexec\b') {
            Write-Output 'cluster_id=00000000000000000000000000000000 (rehearsal mock exec)'
            Write-Output 'server_id=00000000000000000000000000000002 (rehearsal mock exec)'
            Write-Output 'bundle=/etc/flock/state/bundle.bin (rehearsal mock exec)'
            return
        }
        Write-Output "compose ok (rehearsal mock: $joined)"
        return
    }
    Write-Output "docker ok (rehearsal mock: $joined)"
}
