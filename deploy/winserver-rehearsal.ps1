# winserver-rehearsal.ps1 - non-elevated rehearsal of the privileged Windows
# server harness (docs/manual/windows-server-test.md §7.6).
#
# Purpose: deploy/winserver-elevated.ps1 is THE one command that will be run
# elevated (one UAC prompt), and its privileged phases have never been
# executed (elevation is unavailable on the dev workstation). This driver
# executes every one of those code paths WITHOUT elevation by replacing the
# privileged OS surfaces with the mock layer in
# deploy/winserver-rehearsal-mocks.ps1, and reports/fixes whatever breaks.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File deploy\winserver-rehearsal.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File deploy\winserver-rehearsal.ps1 -Only S1,S9
#
# How it works (one powershell process, everything in process):
#   1. Defines function global:Start-Process { throw ... } FIRST - the
#      belt-and-braces guard: the scripts under test only use Start-Process
#      in their UAC self-elevation branch, which the rehearsal must never
#      reach; if the guard throws, the run stops.
#   2. Dot-sources the mock layer (global functions shadowing
#      powershell/sc.exe/docker/Get-Service/... backed by marker files under
#      .tmp\winserver-rehearsal\mock\).
#   3. Generates SANDBOX copies of winserver-elevated.ps1 and
#      windows-server-setup.ps1 with asserted textual substitutions
#      (forced-admin, sandbox install dir, sandboxed reports/logs/record,
#      stub bash, sandbox material dir). Copies land in
#      .tmp\winserver-rehearsal\generated\, never in deploy\. The REAL
#      winserver_assert.ps1 runs in process with -NoElevate injected.
#   4. Runs the scenario matrix (S1 happy path + immediate re-run, S2 mesh
#      failure, S3 install failure, S4 wipe-path re-run, S5 foreign install
#      dir, S6 stand-in container, S7 precheck failure, S8 -NoElevate both
#      forms, S9 direct teardown) and writes
#      .tmp\winserver-rehearsal\rehearsal-report.txt with the expected vs
#      actual table plus the recorded docker/bash/exe interface contract of
#      the happy path.
#
# Safety (the machine is the user's live workstation):
#   - never elevates, never touches a real service/firewall rule/event-log
#     source/adapter/C:\ProgramData\FlockVPN;
#   - never runs real docker (shadowed by the mock inside this session);
#   - no cargo, nothing under app/ or crates/ is touched;
#   - never runs the scripts under test from deploy\ directly - only the
#     generated copies (winserver_assert.ps1 runs with -NoElevate, which
#     appends only to sandbox paths);
#   - everything persists under .tmp\winserver-rehearsal\ (git-ignored);
#     no background processes are started (the stub exe and bash stub are
#     short-lived children).
#
# It proves the SCRIPTS' control flow, NOT the Windows server's real
# behaviour - that evidence only exists via the real elevated run.

param(
    # Run only the named scenarios (default: the full matrix).
    [string[]]$Only = @()
)

$ErrorActionPreference = "Stop"

# ---- 0) the machine guard FIRST: no UAC prompt may ever appear ----
function global:Start-Process { throw "rehearsal guard: Start-Process was called (elevation path reached?) - args: $args" }
if ((Get-Command Start-Process).CommandType -ne 'Function') {
    throw "rehearsal guard: Start-Process shadow not active - refusing to run"
}

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:Sandbox = Join-Path $script:RepoRoot '.tmp\winserver-rehearsal'
$script:DeployDir = Join-Path $script:RepoRoot 'deploy'
$script:Sentinel = -2147483000
$script:ScenarioTag = 'S0'
$script:LogsDir = Join-Path $script:Sandbox 'logs'

# ---- 1) the mock layer ----
. (Join-Path $PSScriptRoot 'winserver-rehearsal-mocks.ps1')
Initialize-RehearsalMocks -RepoRoot $script:RepoRoot -Sandbox $script:Sandbox
$null = New-RehearsalStubExe
New-RehearsalStubBash

# ---- 2) pre-flight safety assertions ----
foreach ($f in @('winserver-elevated.ps1', 'winserver_assert.ps1', 'windows-server-setup.ps1', 'windows-verify.ps1')) {
    if (-not (Test-Path (Join-Path $script:DeployDir $f))) { throw "missing script under test: deploy\$f" }
}
$realProgramData = 'C:\ProgramData\FlockVPN'
# A dir there is refused unless it carries the one-shot's own provenance
# marker (deploy\winserver-elevated.ps1 writes created-by-winserver-elevated.txt
# into an install dir IT created, and wipes it on the next elevated run): an
# unmarked dir may be a real deployment, a marked one is only the last
# elevated run's leftovers. The rehearsal itself never goes near either (all
# install/state/report paths are sandboxed by the asserted substitutions
# below); the refusal is about not rehearsing next to a machine a real
# install depends on.
$realInstallMarker = Join-Path $realProgramData 'server\created-by-winserver-elevated.txt'
if ((Microsoft.PowerShell.Management\Test-Path $realProgramData) -and
    -not (Microsoft.PowerShell.Management\Test-Path $realInstallMarker)) {
    throw "SAFETY: $realProgramData exists on this machine without the harness provenance marker - the rehearsal refuses to run near a real install dir"
}
# Hash snapshot of everything the rehearsal must NOT write to.
$script:GuardHashes = @{}
foreach ($p in @((Join-Path $script:RepoRoot 'docs\manual\windows-server-test.md'),
                 (Join-Path $script:RepoRoot '.tmp\winserver-elevated-report.txt'),
                 (Join-Path $script:RepoRoot '.tmp\winserver-elevated-install-transcript.txt'),
                 (Join-Path $script:RepoRoot '.tmp\winserver-elevated-teardown-transcript.txt'),
                 (Join-Path $script:RepoRoot '.tmp\winserver-elevated-mesh.log'),
                 (Join-Path $script:RepoRoot '.tmp\winserver-elevated-dual.log'))) {
    if (Test-Path $p) { $script:GuardHashes[$p] = (Get-FileHash -Algorithm SHA256 $p).Hash }
}
$script:RealRecordMd = Join-Path $script:RepoRoot 'docs\manual\windows-server-test.md'

# ---- 3) generated copies with ASSERTED substitutions ----
function Replace-RehearsalExact([string]$text, [string]$find, [string]$repl, [int]$expected, [string]$label) {
    $c = ([regex]::Matches($text, [regex]::Escape($find))).Count
    if ($c -ne $expected) {
        throw "generated-copy substitution '$label' matched $c time(s) (expected $expected) - deploy script drifted; fix the substitution list: '$find'"
    }
    return $text.Replace($find, $repl)
}

function Replace-RehearsalLine([string]$text, [string]$var, [string]$valueLiteral, [string]$label) {
    $rx = '(?m)^\$' + $var + '\s*=.*$'
    $m = [regex]::Matches($text, $rx)
    if ($m.Count -ne 1) {
        throw "generated-copy substitution '$label' matched $($m.Count) time(s) (expected 1) - deploy script drifted"
    }
    $mm = $m[0]
    return $text.Remove($mm.Index, $mm.Length).Insert($mm.Index, ('$' + $var + ' = ' + $valueLiteral))
}

function New-RehearsalGeneratedCopies {
    param([switch]$EmptyStage)
    $deploy = $script:DeployDir
    $elevSrc = Microsoft.PowerShell.Management\Get-Content -Raw -Encoding UTF8 (Join-Path $deploy 'winserver-elevated.ps1')
    $setupSrc = Microsoft.PowerShell.Management\Get-Content -Raw -Encoding UTF8 (Join-Path $deploy 'windows-server-setup.ps1')

    # winserver-elevated.ps1 -> sandbox copy
    $elev = Replace-RehearsalExact $elevSrc '$PSScriptRoot' ("'" + $deploy + "'") 5 'elevated PSScriptRoot'
    $forcedAdmin = 'IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $true'
    $elev = Replace-RehearsalExact $elev 'IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)' $forcedAdmin 1 'elevated forced admin'
    $elev = Replace-RehearsalExact $elev '$installDir = "C:\ProgramData\FlockVPN\server"' ('$installDir = ' + "'" + $global:RehMock.InstallDir + "'") 1 'elevated install dir'
    $elev = Replace-RehearsalExact $elev '$bash = "C:\Program Files\Git\bin\bash.exe"' ('$bash = ' + "'" + (Join-Path $global:RehMock.MockDir 'bash.cmd') + "'") 1 'elevated bash'
    $elev = Replace-RehearsalLine $elev 'recordMd' ("'" + $global:RehMock.RecordMdCopy + "'") 'elevated recordMd'
    $elev = Replace-RehearsalLine $elev 'reportFile' ("'" + (Join-Path $script:LogsDir 'winserver-elevated-report.txt') + "'") 'elevated reportFile'
    $elev = Replace-RehearsalLine $elev 'transcriptInstall' ("'" + (Join-Path $script:LogsDir 'install-transcript.txt') + "'") 'elevated transcriptInstall'
    $elev = Replace-RehearsalLine $elev 'transcriptTeardown' ("'" + (Join-Path $script:LogsDir 'teardown-transcript.txt') + "'") 'elevated transcriptTeardown'
    $elev = Replace-RehearsalLine $elev 'meshLog' ("'" + (Join-Path $script:LogsDir 'mesh.log') + "'") 'elevated meshLog'
    $elev = Replace-RehearsalLine $elev 'dualLog' ("'" + (Join-Path $script:LogsDir 'dual.log') + "'") 'elevated dualLog'
    $elev = Replace-RehearsalLine $elev 'matDir' ("'" + $global:RehMock.MatDir + "'") 'elevated matDir'
    if ($EmptyStage) {
        # S7/S8b variant: point the staged-release precheck at an empty dir.
        Microsoft.PowerShell.Management\Get-ChildItem $global:RehMock.EmptyStageDir -Force |
            Microsoft.PowerShell.Management\Remove-Item -Recurse -Force
        $elev = Replace-RehearsalExact $elev '$stageDir = Join-Path $repo ".tmp\winserver-stage"' `
            ('$stageDir = ' + "'" + $global:RehMock.EmptyStageDir + "'") 1 'elevated stage dir (empty)'
    }
    # Final safety: the sandbox copy must not write to the real record or the
    # real ProgramData path in CODE.
    if ($elev -match [regex]::Escape('Add-Content -Encoding UTF8 "E:\Works\ChmlVPN\docs\manual')) {
        throw 'generated elevated copy still writes to the real record md'
    }
    $elevPath = Join-Path $global:RehMock.GeneratedDir 'winserver-elevated.ps1'
    Microsoft.PowerShell.Management\Set-Content -Path $elevPath -Value $elev -Encoding UTF8

    # windows-server-setup.ps1 -> sandbox copy (forced admin only; InstallDir
    # arrives from the router).
    $setup = Replace-RehearsalExact $setupSrc 'IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)' $forcedAdmin 1 'setup forced admin'
    $setupPath = Join-Path $global:RehMock.GeneratedDir 'windows-server-setup.ps1'
    Microsoft.PowerShell.Management\Set-Content -Path $setupPath -Value $setup -Encoding UTF8

    foreach ($p in @($elevPath, $setupPath)) {
        $tok = $null; $err = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tok, [ref]$err)
        if ($err.Count -gt 0) { throw "generated copy has parse errors: $p - $($err[0].Message)" }
    }
    return $elevPath
}

# ---- 4) run + check helpers ----
function Add-RehearsalCheck([System.Collections.Generic.List[object]]$list, [string]$what, [bool]$ok, [string]$detail) {
    $null = $list.Add([pscustomobject]@{ What = $what; Ok = $ok; Detail = $detail })
    Write-Host ("    [{0}] {1}{2}" -f $(if ($ok) { 'ok  ' } else { 'FAIL' }), $what, $(if ($detail) { " - $detail" } else { '' }))
}

function Test-RehearsalLog([string]$logPath, [string]$pattern) {
    # Flatten whitespace before matching: host-rendered capture wraps long
    # rows at the console width, so a phrase can be split across lines.
    if (-not (Microsoft.PowerShell.Management\Test-Path $logPath)) { return $false }
    $flat = (Microsoft.PowerShell.Management\Get-Content $logPath -Raw) -replace '\s+', ' '
    return ($flat -match $pattern)
}

function Read-RehearsalVerdict([string]$logPath) {
    if (-not (Microsoft.PowerShell.Management\Test-Path $logPath)) { return '(no output)' }
    $m = Select-String -Path $logPath -Pattern 'verdict: (.+)$' | Select-Object -Last 1
    if ($m) { return $m.Matches[0].Groups[1].Value }
    return '(no verdict line)'
}

function Read-RehearsalMockLog([string]$file) {
    $p = Join-Path $global:RehMock.MockDir $file
    if (-not (Microsoft.PowerShell.Management\Test-Path $p)) { return @() }
    return @(Microsoft.PowerShell.Management\Get-Content $p -Encoding ascii)
}

# Ordered substring scan over a recorded log (the interface-contract check).
function Test-RehearsalOrder([string[]]$lines, [string[]]$needles, [string]$missing) {
    $idx = 0
    foreach ($n in $needles) {
        $found = $false
        while ($idx -lt $lines.Count) {
            if ($lines[$idx] -like "*$n*") { $found = $true; $idx++; break }
            $idx++
        }
        if (-not $found) { return "MISSING (after earlier needles): $n" }
    }
    return ''
}

function Invoke-RehearsalRun {
    # -NoElevate must be splatted as a HASHTABLE: array splatting is
    # positional-only and would not bind the child copy's switch.
    param([switch]$NoElevate, [switch]$EmptyStage, [string]$OutName = '')
    $gen = New-RehearsalGeneratedCopies -EmptyStage:$EmptyStage
    $name = if ($OutName) { $OutName } else { "$($script:ScenarioTag).out.txt" }
    $log = Join-Path $script:LogsDir $name
    if (Microsoft.PowerShell.Management\Test-Path $log) { Microsoft.PowerShell.Management\Remove-Item $log -Force }
    $global:LASTEXITCODE = $script:Sentinel
    if ($NoElevate) {
        # Splat a VARIABLE: `& $gen @{...}` passes the hashtable as ONE
        # positional argument (and never binds the child's switch).
        $extra = @{ NoElevate = $true }
        & { & $gen @extra } *> $log
    } else {
        & { & $gen } *> $log
    }
    $rc = if ($global:LASTEXITCODE -eq $script:Sentinel) { 0 } else { $global:LASTEXITCODE }
    return @{ Exit = $rc; Log = $log; Gen = $gen }
}

function Finish-RehearsalScenario {
    param(
        [string]$Name, [string]$Expectation,
        [System.Collections.Generic.List[object]]$Checks,
        [object]$ExitExpected, [int]$ExitActual, [string]$VerdictLine, [string]$LogPath
    )
    $allOk = ($ExitActual -eq [int]$ExitExpected)
    foreach ($c in $Checks) { if (-not $c.Ok) { $allOk = $false } }
    $script:Rows.Add([pscustomobject]@{
        Scenario   = $Name
        Expectation = $Expectation
        ExitExp    = "$ExitExpected"
        ExitAct    = "$ExitActual"
        VerdictLine = $VerdictLine
        Ok         = $allOk
        Log        = $LogPath
        Checks     = $Checks
    })
    Write-Host ("  => scenario {0}: {1} (exit {2}, verdict '{3}')" -f $Name, $(if ($allOk) { 'MATCHED EXPECTATION' } else { 'MISMATCH' }), $ExitActual, $VerdictLine)
}

# Seed helpers for the scenario pre-states.
function Seed-RehearsalForceFile([string]$file) {
    Microsoft.PowerShell.Management\Set-Content -Path (Join-Path $global:RehMock.MockDir $file) -Value '1' -Encoding ascii
}

function Seed-RehearsalInstallDir {
    # Declared SWITCHES (not a hashtable $opt): on a simple function an
    # unknown -Named token silently lands in $args, so -Marker etc would
    # never reach the seed logic.
    param([switch]$Marker, [switch]$Foreign, [switch]$ExeAndCfg)
    $d = $global:RehMock.InstallDir
    Microsoft.PowerShell.Management\New-Item -ItemType Directory -Force -Path $d | Out-Null
    if ($Marker) {
        Microsoft.PowerShell.Management\Set-Content -Path (Join-Path $d 'created-by-winserver-elevated.txt') `
            -Value 'Install dir created by deploy/winserver-elevated.ps1 (a test install).' -Encoding ascii
    }
    if ($Foreign) {
        Microsoft.PowerShell.Management\Set-Content -Path (Join-Path $d 'some-real-deployment.txt') `
            -Value 'not created by the harness' -Encoding ascii
    }
    if ($ExeAndCfg) {
        Microsoft.PowerShell.Management\Copy-Item -Path $global:RehMock.StubExe -Destination (Join-Path $d 'flock-server.exe') -Force
        Microsoft.PowerShell.Management\Set-Content -Path (Join-Path $d 'server.toml') -Value (@"
state_dir = "$($d.Replace('\', '/'))/state"
bind = "0.0.0.0:9443"
admin_bind = "127.0.0.1:9444"
advertise_endpoint = "host.docker.internal:9443"
tun_name = "Flock VPN"
vip = "100.64.0.1"
"@) -Encoding ascii
    }
}

# ---- 5) the scenario matrix ----
$script:Rows = New-Object System.Collections.Generic.List[object]

function Invoke-ScenarioS1 {
    param([string]$Tag = 'S1', [string]$Title = 'S1 happy path', [switch]$NoReset)
    $script:ScenarioTag = $Tag
    if (-not $NoReset) { Reset-RehearsalMockState }
    Write-Host "[scenario] $Title"
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    Add-RehearsalCheck $checks 'exit code 0' ($r.Exit -eq 0) "actual $($r.Exit)"
    $verdict = Read-RehearsalVerdict $r.Log
    Add-RehearsalCheck $checks "verdict ALL GREEN" ($verdict -eq 'ALL GREEN') $verdict
    $report = Join-Path $script:LogsDir 'winserver-elevated-report.txt'
    Add-RehearsalCheck $checks 'report file in the sandbox only' `
        ((Microsoft.PowerShell.Management\Test-Path $report) -and (Test-RehearsalLog $report 'ALL GREEN') `
            -and -not (Microsoft.PowerShell.Management\Test-Path (Join-Path $script:RepoRoot '.tmp\winserver-elevated-report.txt.new-check'))) $report
    Add-RehearsalCheck $checks 'md block appended to the SANDBOX record' `
        (Test-RehearsalLog $global:RehMock.RecordMdCopy '### Evidence: one-shot elevated run') $global:RehMock.RecordMdCopy
    # interface contract: recorded docker argv, in order (pre-phase images +
    # info first, then phase 0..5)
    $docker = Read-RehearsalMockLog 'docker-calls.log'
    $dMiss = Test-RehearsalOrder $docker @(
        'images -q flock/client:winserver',
        'images -q flock/server:winserver-peer',
        'images -q flock/server:m2-direct',
        'info',
        'ps -q -f name=flock-winserver-standin',
        'compose -p flock-winserver-dual -f *winserver.yml --profile dual down -v',
        'compose -f *winserver.yml down -v',
        'compose -f *m2-direct.yml stop',
        'compose -f *winserver.yml up -d',
        'compose -p flock-winserver-dual -f *winserver.yml --profile dual up -d',
        'exec -T serverpeer',
        'compose -p flock-winserver-dual -f *winserver.yml --profile dual down -v',
        'compose -f *winserver.yml down -v',
        'compose -f *m2-direct.yml -f *m2-host-verify.override.yml up -d',
        'logs --tail 5 server'
    ) 'docker'
    Add-RehearsalCheck $checks 'docker argv contract (pre + phases 0..5, in order)' ([string]::IsNullOrEmpty($dMiss)) $dMiss
    # stub exe calls, in order
    $exe = Read-RehearsalMockLog 'exe-calls.log'
    $eMiss = Test-RehearsalOrder $exe @(
        'rc=0|* init-cluster', 'rc=0|* install', 'rc=0|* stats',
        'rc=0|* enroll --bundle *node-0.bundle', 'rc=0|* cluster-bootstrap', 'rc=0|* uninstall'
    ) 'exe'
    Add-RehearsalCheck $checks 'stub exe contract (init-cluster -> install -> stats -> enroll -> cluster-bootstrap -> uninstall)' ([string]::IsNullOrEmpty($eMiss)) $eMiss
    # bash stub env records
    $bash = Read-RehearsalMockLog 'bash-env.log'
    $bMiss = Test-RehearsalOrder $bash @(
        'MODE=mesh', 'COMPOSE_PROJ=<unset>', ('cwd=' + $script:RepoRoot), 'argv=deploy/winserver_assert.sh',
        'MODE=mesh', 'COMPOSE_PROJ=flock-winserver-dual'
    ) 'bash'
    Add-RehearsalCheck $checks 'bash env contract (mesh then dual, MODE/COMPOSE_PROJ/cwd/argv)' ([string]::IsNullOrEmpty($bMiss)) $bMiss
    # teardown end state
    Add-RehearsalCheck $checks 'service uninstalled at the end' (-not (Read-RehearsalServiceStatus)) (Read-RehearsalServiceStatus)
    Add-RehearsalCheck $checks 'firewall rules cleaned' (-not (Test-RehearsalLog (Join-Path $global:RehMock.MockDir 'fw-rules.txt') '.')) 'fw-rules.txt'
    Add-RehearsalCheck $checks 'event source deregistered' `
        (-not (Microsoft.PowerShell.Management\Test-Path (Join-Path $global:RehMock.MockDir 'event-source.txt'))) ''
    Add-RehearsalCheck $checks 'install dir left in uninstall-able shape (exe+cfg present)' `
        ((Microsoft.PowerShell.Management\Test-Path (Join-Path $global:RehMock.InstallDir 'flock-server.exe')) -and
         (Microsoft.PowerShell.Management\Test-Path (Join-Path $global:RehMock.InstallDir 'server.toml'))) ''
    if ($NoReset) {
        # The exe-call log accumulates across the non-reset re-run: the wipe
        # path shows up as an uninstall call immediately before the LAST
        # init-cluster.
        $lastInit = 0
        for ($i = 0; $i -lt $exe.Count; $i++) { if ($exe[$i] -like '*init-cluster*') { $lastInit = $i } }
        Add-RehearsalCheck $checks 're-run went through the wipe path (uninstall before install)' `
            ($lastInit -gt 0 -and ($exe[$lastInit - 1] -like '*uninstall')) (($exe | Select-Object -Last 4) -join ' ;; ')
    }
    Finish-RehearsalScenario -Name $Title -Expectation 'verdict ALL GREEN, exit 0, sandbox-only artifacts, full interface contract' `
        -Checks $checks -ExitExpected 0 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
    # Snapshot the interface-contract records: every later scenario resets the
    # mock logs, and the final report reads these copies.
    foreach ($f in @('docker-calls.log', 'bash-env.log', 'exe-calls.log')) {
        $src = Join-Path $global:RehMock.MockDir $f
        if (Microsoft.PowerShell.Management\Test-Path $src) {
            Microsoft.PowerShell.Management\Copy-Item $src (Join-Path $script:LogsDir ("{0}.{1}" -f $Tag, $f)) -Force
        }
    }
}

function Invoke-ScenarioS2 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S2'
    Write-Host '[scenario] S2 mesh assertion failure + phase-5 client-check failure (m2 data-plane form up)'
    Seed-RehearsalForceFile 'bash-force-exit.txt'
    Seed-RehearsalForceFile 'verify-fail.txt'
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    $docker = Read-RehearsalMockLog 'docker-calls.log'
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'phase-2-mesh FAIL row' (Test-RehearsalLog $r.Log 'phase-2-mesh\s+FAIL') ''
    Add-RehearsalCheck $checks 'run aborted message' (Test-RehearsalLog $r.Log 'run aborted') ''
    Add-RehearsalCheck $checks 'phase-4 teardown still PASS' (Test-RehearsalLog $r.Log 'phase-4-teardown\s+PASS') ''
    Add-RehearsalCheck $checks 'compose-down PASS' (Test-RehearsalLog $r.Log 'phase-4-compose-down\s+PASS') ''
    Add-RehearsalCheck $checks 'phase-5-client FAIL row' (Test-RehearsalLog $r.Log 'phase-5-client\s+FAIL') ''
    Add-RehearsalCheck $checks 'm2-restore PASS: data-plane form (container still up)' `
        (Test-RehearsalLog $r.Log 'phase-5-m2-restore\s+PASS.*data-plane form') ''
    Add-RehearsalCheck $checks 'fallback did NOT recreate m2 (no plain m2 up -d argv)' `
        (-not ($docker | Where-Object { $_ -match 'compose -f .*m2-direct\.yml up -d$' })) ''
    Add-RehearsalCheck $checks 'report written with a FAIL verdict' ($verdict -match 'FAIL') $verdict
    Add-RehearsalCheck $checks 'service uninstalled by the teardown' (-not (Read-RehearsalServiceStatus)) ''
    Finish-RehearsalScenario -Name 'S2 mesh bash failure + phase-5 client failure (m2 stays in the data-plane form)' `
        -Expectation 'phase-2 FAIL + phase-5 FAIL, abort, teardown/compose-down PASS, m2-restore PASS (data-plane form, no plain up -d), exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS2b {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S2b'
    Write-Host '[scenario] S2b phase-5 restart failure with NO container up (plain-form restore path)'
    Seed-RehearsalForceFile 'verify-fail.txt'
    Seed-RehearsalForceFile 'phase5-up-fail.txt'
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    $docker = Read-RehearsalMockLog 'docker-calls.log'
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'phase-5-client FAIL row' (Test-RehearsalLog $r.Log 'phase-5-client\s+FAIL') ''
    Add-RehearsalCheck $checks 'm2-restore PASS: plain form' `
        (Test-RehearsalLog $r.Log 'phase-5-m2-restore\s+PASS.*plain form') ''
    Add-RehearsalCheck $checks 'fallback recreated m2 (plain m2 up -d argv present)' `
        ([bool]($docker | Where-Object { $_ -match 'compose -f .*m2-direct\.yml up -d$' })) ''
    Add-RehearsalCheck $checks 'report written with a FAIL verdict' ($verdict -match 'FAIL') $verdict
    Finish-RehearsalScenario -Name 'S2b phase-5 restart failure, plain-form restore' `
        -Expectation 'phase-5 FAIL at the data-plane up, fallback runs the plain m2 up -d, m2-restore PASS (plain form), exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS3 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S3'
    Write-Host '[scenario] S3 install failure (stub install exits 1)'
    Seed-RehearsalForceFile 'force-install-exit1.txt'
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'phase-1-install FAIL row' (Test-RehearsalLog $r.Log 'phase-1-install\s+FAIL') ''
    Add-RehearsalCheck $checks 'teardown skips the cycle (not installed)' (Test-RehearsalLog $r.Log 'cycle skipped; residue cleanup only') ''
    $exeCalls = @(Read-RehearsalMockLog 'exe-calls.log')
    Add-RehearsalCheck $checks 'stub install exited 1' `
        ([bool]($exeCalls | Where-Object { $_ -match 'rc=1\|.* install$' })) (($exeCalls | Select-Object -Last 2) -join ' ;; ')
    Add-RehearsalCheck $checks 'no service left behind' (-not (Read-RehearsalServiceStatus)) ''
    Finish-RehearsalScenario -Name 'S3 install failure' -Expectation 'phase-1 FAIL, teardown skips the cycle + still cleans residue, exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS4 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S4'
    Write-Host '[scenario] S4 re-run after a failed teardown (provenance marker + leftovers present)'
    Seed-RehearsalInstallDir -Marker -ExeAndCfg
    Set-RehearsalServiceStatus 'Running'
    foreach ($n in @('Flock VPN Server (access)', 'Flock VPN Server (raft)', 'Flock VPN (VPN peers)', 'Flock VPN (no ICMP redirect)')) {
        Add-Content -Path (Join-Path $global:RehMock.MockDir 'fw-rules.txt') -Value $n -Encoding ascii
    }
    Set-Content -Path (Join-Path $global:RehMock.MockDir 'event-source.txt') -Value 'flock-server' -Encoding ascii
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    $exe = Read-RehearsalMockLog 'exe-calls.log'
    Add-RehearsalCheck $checks 'exit code 0' ($r.Exit -eq 0) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'verdict ALL GREEN' ($verdict -eq 'ALL GREEN') $verdict
    Add-RehearsalCheck $checks 'wipe path ran first (uninstall before init-cluster)' `
        (($exe | Select-Object -First 1) -like '*uninstall' -and ($exe | Select-Object -First 2 | Select-Object -Last 1) -like '*init-cluster') (($exe | Select-Object -First 2) -join ' ;; ')
    Add-RehearsalCheck $checks 'leftover rules removed' (-not (Test-RehearsalLog (Join-Path $global:RehMock.MockDir 'fw-rules.txt') 'Flock VPN')) ''
    Add-RehearsalCheck $checks 'leftover event source removed' `
        (-not (Microsoft.PowerShell.Management\Test-Path (Join-Path $global:RehMock.MockDir 'event-source.txt'))) ''
    Add-RehearsalCheck $checks 'no refusal recorded' (-not (Test-RehearsalLog $r.Log 'was not created by this harness')) ''
    Finish-RehearsalScenario -Name 'S4 re-run after a failed teardown' -Expectation 'wipe path (uninstall via existing exe, rules + source removed, dir wiped) then ALL GREEN, exit 0' `
        -Checks $checks -ExitExpected 0 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS5 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S5'
    Write-Host '[scenario] S5 foreign install dir (no provenance marker)'
    Seed-RehearsalInstallDir -Foreign
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    $docker = Read-RehearsalMockLog 'docker-calls.log'
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'clear refusal in phase 1' (Test-RehearsalLog $r.Log 'was not created by this harness') ''
    $exeCalls5 = @(Read-RehearsalMockLog 'exe-calls.log')
    Add-RehearsalCheck $checks 'nothing installed (no stub install call)' `
        (-not ($exeCalls5 | Where-Object { $_ -match ' install$' })) (($exeCalls5 -join ' ;; '))
    Add-RehearsalCheck $checks 'no service created' (-not (Read-RehearsalServiceStatus)) ''
    Add-RehearsalCheck $checks "m2 restarted (docker argv has m2-direct up -d)" `
        ([bool]($docker | Where-Object { $_ -like 'compose -f *m2-direct.yml*' -and $_ -like '* up -d' })) (($docker | Where-Object { $_ -like '*m2-direct*' }) -join ' ;; ')
    Finish-RehearsalScenario -Name 'S5 foreign install dir' -Expectation 'refusal in phase 1, nothing installed, m2 restarted, exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS6 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S6'
    Write-Host '[scenario] S6 harness stand-in container running'
    Seed-RehearsalForceFile 'standin-running.txt'
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun
    $verdict = Read-RehearsalVerdict $r.Log
    $docker = Read-RehearsalMockLog 'docker-calls.log'
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'phase-0 refusal (stand-in owns 9443)' (Test-RehearsalLog $r.Log 'phase-0-stop-m2\s+FAIL') ''
    Add-RehearsalCheck $checks 'refusal names the stand-in' (Test-RehearsalLog $r.Log 'flock-winserver-standin') ''
    Add-RehearsalCheck $checks 'm2 never stopped (no compose stop of m2)' `
        (-not (Test-RehearsalLog (Join-Path $global:RehMock.MockDir 'docker-calls.log') 'compose -f .*m2-direct\.yml stop')) ''
    Add-RehearsalCheck $checks 'never reached the install phase' `
        (-not (@(Read-RehearsalMockLog 'exe-calls.log') | Where-Object { $_ -match ' install$' })) ''
    Finish-RehearsalScenario -Name 'S6 stand-in container running' -Expectation 'phase-0 refusal, m2 never stopped, exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS7 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S7'
    Write-Host '[scenario] S7 precheck failure (staged-release dir empty)'
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun -EmptyStage
    $verdict = Read-RehearsalVerdict $r.Log
    Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
    Add-RehearsalCheck $checks 'pre:staged rows FAIL' (Test-RehearsalLog $r.Log 'pre:staged\s+flock-server\.exe\s+FAIL') ''
    Add-RehearsalCheck $checks 'aborted before touching anything (prerequisites throw)' `
        (Test-RehearsalLog $r.Log 'non-privileged prerequisites are missing') ''
    Add-RehearsalCheck $checks 'install dir never created' `
        (-not (Microsoft.PowerShell.Management\Test-Path $global:RehMock.InstallDir)) ''
    Add-RehearsalCheck $checks 'no stub exe call at all' `
        ((Read-RehearsalMockLog 'exe-calls.log').Count -eq 0) ''
    Finish-RehearsalScenario -Name 'S7 precheck failure' -Expectation 'pre:* FAIL rows, nothing touched, exit 1' `
        -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
}

function Invoke-ScenarioS8 {
    param([switch]$EmptyStage)
    Reset-RehearsalMockState
    $tag = if ($EmptyStage) { 'S8b' } else { 'S8a' }
    $script:ScenarioTag = $tag
    Write-Host "[scenario] $tag -NoElevate through the mock session$(if ($EmptyStage) { ' (precheck failure form)' })"
    $checks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RehearsalRun -NoElevate -EmptyStage:$EmptyStage
    $verdict = Read-RehearsalVerdict $r.Log
    if (-not $EmptyStage) {
        Add-RehearsalCheck $checks 'exit code 0' ($r.Exit -eq 0) "actual $($r.Exit)"
        Add-RehearsalCheck $checks 'verdict ALL GREEN' ($verdict -eq 'ALL GREEN') $verdict
        $flat8 = (Microsoft.PowerShell.Management\Get-Content $r.Log -Raw) -replace '\s+', ' '
        $skipCount = [regex]::Matches($flat8, ' SKIP ').Count
        Add-RehearsalCheck $checks 'six SKIP rows' ($skipCount -ge 6) "count $skipCount"
        Add-RehearsalCheck $checks 'no privileged phase ran (no stub exe call)' `
            ((Read-RehearsalMockLog 'exe-calls.log').Count -eq 0) ''
        Finish-RehearsalScenario -Name 'S8 -NoElevate (green form)' -Expectation 'SKIP rows, no privileged phase, exit 0' `
            -Checks $checks -ExitExpected 0 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
    } else {
        Add-RehearsalCheck $checks 'exit code 1' ($r.Exit -eq 1) "actual $($r.Exit)"
        Add-RehearsalCheck $checks 'noelevate FAIL row' (Test-RehearsalLog $r.Log 'noelevate\s+FAIL') ''
        Add-RehearsalCheck $checks 'precheck rows FAIL' (Test-RehearsalLog $r.Log 'pre:staged\s+flock-server\.exe\s+FAIL') ''
        Finish-RehearsalScenario -Name 'S8b -NoElevate (precheck failure form)' -Expectation 'noelevate FAIL row, exit 1' `
            -Checks $checks -ExitExpected 1 -ExitActual $r.Exit -VerdictLine $verdict -LogPath $r.Log
    }
}

function Invoke-ScenarioS9 {
    Reset-RehearsalMockState
    $script:ScenarioTag = 'S9'
    Write-Host '[scenario] S9 direct winserver_assert.ps1 -Phase teardown against nothing installed'
    Seed-RehearsalInstallDir -ExeAndCfg
    $checks = New-Object System.Collections.Generic.List[object]
    $log = Join-Path $script:LogsDir 's9.out.txt'
    $global:LASTEXITCODE = $script:Sentinel
    & {
        & (Join-Path $script:DeployDir 'winserver_assert.ps1') -Phase teardown `
            -Transcript (Join-Path $script:LogsDir 's9-teardown-transcript.txt') `
            -InstallDir $global:RehMock.InstallDir -NoElevate
    } *> $log
    $rc = if ($global:LASTEXITCODE -eq $script:Sentinel) { 0 } else { $global:LASTEXITCODE }
    Add-RehearsalCheck $checks 'exit code 0' ($rc -eq 0) "actual $rc"
    Add-RehearsalCheck $checks 'cycle skipped (nothing installed)' (Test-RehearsalLog $log 'cycle skipped; residue cleanup only') ''
    Add-RehearsalCheck $checks 'residue checks green (no FAIL lines)' (-not (Test-RehearsalLog $log '\[check\].*FAIL')) ''
    Add-RehearsalCheck $checks 'transcript written (real Start/Stop-Transcript)' `
        (Microsoft.PowerShell.Management\Test-Path (Join-Path $script:LogsDir 's9-teardown-transcript.txt')) ''
    Finish-RehearsalScenario -Name 'S9 direct teardown, nothing installed' -Expectation 'skipped cycle, residue checks green, exit 0' `
        -Checks $checks -ExitExpected 0 -ExitActual $rc -VerdictLine '(assert script: exit 0)' -LogPath $log
}

# ---- 6) run the matrix ----
$allTags = @('S1', 'S1b', 'S2', 'S2b', 'S3', 'S4', 'S5', 'S6', 'S7', 'S8a', 'S8b', 'S9')
$runTags = if ($Only.Count -gt 0) { $Only } else { $allTags }
Write-Host ("[rehearsal] sandbox: {0}" -f $script:Sandbox)
Write-Host ("[rehearsal] scenarios: {0}" -f ($runTags -join ', '))

foreach ($tag in $runTags) {
    switch -Regex ($tag) {
        '^S1b$' { Invoke-ScenarioS1 -Tag 'S1b' -Title 'S1b happy path re-run (no manual cleanup between runs)' -NoReset }
        '^S1$' { Invoke-ScenarioS1 }
        '^S2b$' { Invoke-ScenarioS2b }
        '^S2$' { Invoke-ScenarioS2 }
        '^S3$' { Invoke-ScenarioS3 }
        '^S4$' { Invoke-ScenarioS4 }
        '^S5$' { Invoke-ScenarioS5 }
        '^S6$' { Invoke-ScenarioS6 }
        '^S7$' { Invoke-ScenarioS7 }
        '^S8a$' { Invoke-ScenarioS8 }
        '^S8b$' { Invoke-ScenarioS8 -EmptyStage }
        '^S9$' { Invoke-ScenarioS9 }
        default { throw "unknown scenario tag: $tag (known: $($allTags -join ', '))" }
    }
}

# ---- 7) machine-state verification + report ----
$guardDrift = @()
foreach ($p in $script:GuardHashes.Keys) {
    if (Microsoft.PowerShell.Management\Test-Path $p) {
        $now = (Get-FileHash -Algorithm SHA256 $p).Hash
        if ($now -ne $script:GuardHashes[$p]) { $guardDrift += "MODIFIED: $p" }
    } else {
        $guardDrift += "DELETED: $p"
    }
}
if (-not (Microsoft.PowerShell.Management\Test-Path $script:RealRecordMd)) {
    $guardDrift += "DELETED: $script:RealRecordMd"
}

$realSvc = Microsoft.PowerShell.Management\Get-Service -Name 'flock-server' -ErrorAction SilentlyContinue
$realRules = @(NetSecurity\Get-NetFirewallRule -DisplayName 'Flock VPN*' -ErrorAction SilentlyContinue)
$realAdapter = @(NetAdapter\Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'Flock VPN' })
$stubProcs = @(Microsoft.PowerShell.Management\Get-Process -Name 'flock-server-stub' -ErrorAction SilentlyContinue)

$rep = New-Object System.Collections.Generic.List[string]
$rep.Add("Flock VPN Windows-server harness rehearsal - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$rep.Add("sandbox: $script:Sandbox (git-ignored; nothing outside it was written)")
$rep.Add("guard: function global:Start-Process throws (verified active); docker/sc.exe/powershell shadowed by mocks")
$rep.Add("")
$rep.Add("== Scenario table (expected vs actual) ==")
foreach ($r in $script:Rows) {
    $rep.Add("")
    $rOk = if ($r.Ok) { 'MATCH' } else { 'MISMATCH' }
    $rep.Add("--- $($r.Scenario)  [$rOk]  exit $($r.ExitAct) (expected $($r.ExitExp))  verdict: $($r.VerdictLine)")
    $rep.Add("    expectation: $($r.Expectation)")
    foreach ($c in $r.Checks) {
        $rep.Add(("    [{0}] {1}{2}" -f $(if ($c.Ok) { 'ok' } else { 'FAIL' }), $c.What, $(if ($c.Detail) { " - $($c.Detail)" } else { '' })))
    }
}
$rep.Add("")
$rep.Add("== S1 recorded docker argv (mock layer; the real docker was never invoked) ==")
$s1DockerLog = Join-Path $script:LogsDir 'S1.docker-calls.log'
if (Test-RehearsalLog $s1DockerLog '.') { Microsoft.PowerShell.Management\Get-Content $s1DockerLog -Encoding ascii | ForEach-Object { $rep.Add("  docker $_") } }
$rep.Add("")
$rep.Add("== S1 bash env records (what winserver_assert.sh would have seen) ==")
$s1BashLog = Join-Path $script:LogsDir 'S1.bash-env.log'
if (Test-RehearsalLog $s1BashLog '.') { Microsoft.PowerShell.Management\Get-Content $s1BashLog -Encoding ascii | ForEach-Object { $rep.Add("  $_") } }
$rep.Add("")
$rep.Add("== S1 stub flock-server.exe calls (argv + exit code; real product exe never ran) ==")
$s1ExeLog = Join-Path $script:LogsDir 'S1.exe-calls.log'
if (Test-RehearsalLog $s1ExeLog '.') { Microsoft.PowerShell.Management\Get-Content $s1ExeLog -Encoding ascii | ForEach-Object { $rep.Add("  $_") } }
$rep.Add("")
$rep.Add("== Machine-state check (real cmdlets, module-qualified past the mocks) ==")
$rep.Add("  service flock-server: $(if ($realSvc) { "PRESENT ($($realSvc.Status)) - UNEXPECTED" } else { 'absent (expected)' })")
$realPdState = 'absent (expected)'
if (Microsoft.PowerShell.Management\Test-Path 'C:\ProgramData\FlockVPN') {
    $realPdState = 'PRESENT WITHOUT THE MARKER - UNEXPECTED'
    if (Microsoft.PowerShell.Management\Test-Path 'C:\ProgramData\FlockVPN\server\created-by-winserver-elevated.txt') {
        $realPdStamp = (Get-Item 'C:\ProgramData\FlockVPN\server').LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        $realPdState = "present with the harness provenance marker (the last elevated run's install dir, $realPdStamp - the next one-shot wipes it; not touched here)"
    }
}
$rep.Add("  C:\ProgramData\FlockVPN: $realPdState")
$rep.Add("  real 'Flock VPN*' firewall rules: $($realRules.Count) (expected 0)")
$rep.Add("  real 'Flock VPN' adapter: $(if ($realAdapter.Count -gt 0) { 'PRESENT - UNEXPECTED' } else { 'absent (expected)' })")
$rep.Add("  leftover stub processes: $($stubProcs.Count) (expected 0)")
$rep.Add("  guard-hash drift (real docs/record/.tmp logs): $(if ($guardDrift.Count -eq 0) { 'none (expected)' } else { $guardDrift -join '; ' })")
$rep.Add("")
$rep.Add("== Harness defects found by the rehearsal (both fixed; see docs/manual/windows-server-test.md section 7.6) ==")
$rep.Add("  D1 winserver_assert.ps1: the server.toml existence check ran BEFORE the install phase's own")
$rep.Add("     windows-server-setup.ps1 step (which writes the config) - the one-shot's fresh install dir")
$rep.Add("     always died with exit 2 ('server.toml not found'). Fix: required up front only for teardown;")
$rep.Add("     the install phase re-derives tun_name after the setup writes the config.")
$rep.Add("  D2 winserver-elevated.ps1: the phase-6 verdict added +1 for every aborted run although every")
$rep.Add("     abort is the rethrow of a phase that already recorded a FAIL row - a run with 2 failed")
$rep.Add("     phases printed '3 FAIL'. Fix: count the rows; +1 only for an abort that recorded no row.")
$rep.Add("  Not counted as a defect: an abort before anything was staged records an explicit")
$rep.Add("  phase-4-teardown SKIP row ('nothing to tear down') instead of running the assert - nothing")
$rep.Add("  of the harness exists to remove, and the row says so.")
$rep.Add("")
$rep.Add("This rehearsal validates the harness scripts' control flow, not the Windows")
$rep.Add("server's real behaviour; the privileged paths still need the real elevated run.")
$repPath = Join-Path $script:Sandbox 'rehearsal-report.txt'
Microsoft.PowerShell.Management\Set-Content -Path $repPath -Value $rep -Encoding UTF8

# ---- 8) console summary ----
Write-Host ""
Write-Host ("{0,-55} {1,-12} {2,-18} {3}" -f 'Scenario', 'Exit (exp/act)', 'Verdict', 'Match')
foreach ($r in $script:Rows) {
    Write-Host ("{0,-55} {1,-12} {2,-18} {3}" -f $r.Scenario, "$($r.ExitExp)/$($r.ExitAct)", $r.VerdictLine, $(if ($r.Ok) { 'MATCH' } else { 'MISMATCH' }))
}
$bad = @($script:Rows | Where-Object { -not $_.Ok })
Write-Host ""
Write-Host "[rehearsal] report: $repPath"
Write-Host ("[rehearsal] {0}/{1} scenarios matched expectations; guard-hashes: {2}" -f ($script:Rows.Count - $bad.Count), $script:Rows.Count, $(if ($guardDrift.Count -eq 0) { 'unchanged' } else { 'DRIFTED' }))
if ($bad.Count -gt 0 -or $guardDrift.Count -gt 0) { exit 1 }
exit 0
