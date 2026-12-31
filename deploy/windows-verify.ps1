# windows-verify.ps1 - real-machine data-plane check of an onboarded Windows client.
#
# Runs the foreground daemon (flock-client run) for a bounded window and collects the
# evidence in one place: the wintun adapter + its VIP, the 100.64.0.0/16 pool route, pings
# to the server VIP and optional peers, the daemon log tail. Nothing is installed and the
# daemon is stopped at the end.
#
# Usage (administrator PowerShell; self-elevates through UAC otherwise):
#   powershell -ExecutionPolicy Bypass -File deploy\windows-verify.ps1 `
#       -Config C:\ProgramData\FlockVPN\client.toml [-ServerVip 100.64.0.1] `
#       [-Peers 100.64.0.3,100.64.0.4] [-Seconds 40]
# -Config is the client.toml written by windows-join.ps1 (flock-client.exe is looked up
# next to it, or given through -Exe). The account must already be onboarded
# (invite + vip + login).
# Exit codes: 0 = all checks pass; 1 = a check failed; 2 = the daemon/tun did not come
# up; 3 = elevation refused.

param(
    [Parameter(Mandatory = $true)] [string]$Config,
    [string]$Exe = "",
    [string]$ServerVip = "100.64.0.1",
    [string[]]$Peers = @(),
    [int]$Seconds = 40,
    # Re-entry marker of the UAC self-elevation (keeps the window open at the end).
    [switch]$Pause,
    # Test hook: skip the elevation (the run then reports the os error 5 tun failure).
    [switch]$NoElevate
)

$ErrorActionPreference = "Stop"
$script:failed = 0

function Check([string]$name, [bool]$ok, [string]$detail) {
    if ($ok) {
        $state = "PASS"
    } else {
        $script:failed++
        $state = "FAIL"
    }
    Write-Host ("[check] {0,-34} {1}  {2}" -f $name, $state, $detail)
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    Write-Host "[elevate] not an administrator - re-entering through UAC ..."
    # Path-bearing values are quoted explicitly (Start-Process joins the
    # -ArgumentList array with plain spaces); -PassThru carries the elevated
    # child's exit code back (without it Start-Process leaves $LASTEXITCODE
    # untouched and the launcher would always exit 0).
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
                 '-Config', ('"{0}"' -f $Config), '-ServerVip', $ServerVip, '-Pause')
    if ($Exe)    { $argList += @('-Exe', ('"{0}"' -f $Exe)) }
    if ($Peers.Count -gt 0) { $argList += @('-Peers', ($Peers -join ',')) }
    try { $child = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru }
    catch { Write-Host "[fail] elevation refused: $($_.Exception.Message)"; exit 3 }
    Write-Host "[elevate] the elevated run finished with exit code $($child.ExitCode)"
    exit $child.ExitCode
}

# Native output is UTF-8 (the zh language pack); keep the console decodable, restore on exit.
$global:FlockVerifyOrigEncoding = [Console]::OutputEncoding
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    [Console]::OutputEncoding = $global:FlockVerifyOrigEncoding
} | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Config = (Resolve-Path $Config).Path
if (-not $Exe) { $Exe = Join-Path (Split-Path -Parent $Config) "flock-client.exe" }
if (-not (Test-Path $Exe)) { Write-Host "[fail] flock-client.exe not found: $Exe"; exit 2 }
if (-not (Test-Path (Join-Path (Split-Path -Parent $Exe) "wintun.dll"))) {
    Write-Host "[fail] wintun.dll not found next to $Exe"
    exit 2
}
$text = Get-Content $Config -Raw
$tun = if ($text -match '(?m)^\s*tun_name\s*=\s*"([^"]+)"') { $Matches[1] } else { "tun0" }
$log = Join-Path $env:TEMP ("flock-verify-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
Write-Host "[admin] $env:USERNAME @ $env:COMPUTERNAME | config $Config | tun $tun | log $log"

$proc = Start-Process -FilePath $Exe -ArgumentList @('--config', ('"{0}"' -f $Config), 'run') `
        -WindowStyle Hidden -RedirectStandardError $log -PassThru
# Keep the process handle so ExitCode is readable without -Wait.
$null = $proc.Handle
try {
    # 1) Adapter comes up within the window
    $deadline = (Get-Date).AddSeconds($Seconds)
    $adapter = $null
    do {
        Start-Sleep -Seconds 2
        $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $tun }
    } until ($adapter -or (Get-Date) -gt $deadline -or $proc.HasExited)
    $up = [bool]$adapter
    Check "wintun adapter '$tun' created" $up ($(if ($proc.HasExited) { "daemon exited (exit $($proc.ExitCode))" } else { "" }))
    if (-not $up) { $script:failed = 99 }

    if ($up) {
        # 2) VIP on the adapter
        $ips = @(Get-NetIPAddress -InterfaceAlias $tun -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.IPAddress })
        $vip = $ips | Where-Object { $_ -like "100.64.*" } | Select-Object -First 1
        Check "VIP 100.64.x.y on the adapter" ([bool]$vip) (($ips -join ",") + " (MTU " + $adapter.MtuSize + ")")

        # 3) Pool route
        $route = Get-NetRoute -InterfaceAlias $tun -DestinationPrefix "100.64.0.0/16" -ErrorAction SilentlyContinue
        Check "route 100.64.0.0/16 -> $tun" ([bool]$route) ($(if ($route) { "metric " + $route.RouteMetric + ", next hop " + $route.NextHop } else { "" }))

        # 4) Daemon connected (log) + pings
        $connected = $false
        $deadline = (Get-Date).AddSeconds($Seconds)
        do {
            Start-Sleep -Seconds 2
            # (?<!dis): the daemon's "disconnected from ..." line must not count.
            $connected = [bool](Select-String -Path $log -Pattern '(?<!dis)connected ' -Quiet -ErrorAction SilentlyContinue)
        } until ($connected -or (Get-Date) -gt $deadline)
        Check "daemon connected to a server" $connected ""

        $targets = @($ServerVip) + $Peers
        foreach ($t in $targets) {
            $r = ping.exe -n 3 -w 2000 $t
            $m = [regex]::Match(($r -join "`n"), '\((\d+)%')
            $loss = if ($m.Success) { $m.Groups[1].Value } else { "100" }
            Check "ping $t" ($loss -eq "0") ("loss $loss%")
        }
    }
} finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
}
Write-Host "[log tail]"
Get-Content $log -Tail 12 -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }

$left = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $tun }
Check "adapter removed after stop" (-not [bool]$left) ""
if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
if ($script:failed -eq 99) { exit 2 }
if ($script:failed -gt 0) { exit 1 }
exit 0
