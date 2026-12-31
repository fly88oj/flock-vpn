# windows-join.ps1 - one-shot onboarding of a Windows host as a Flock VPN client
# (the provisioning path of README "Real-machine onboarding").
#
# Steps, in order:
#   1. client.toml (state dir, TUN name, account) - the access endpoint comes from
#      the root-signed directory inside the invite, so none is configured here;
#   2. gen-keys -> the two device public keys;
#   3. server side - `device-add` (prints the VIP) + `invite`: either automatic over
#      ssh (-Ssh user@host) or printed for a manual copy-paste;
#   4. invite ingest + the VIP recorded in state\vip;
#   5. login (the first login of an account sets its password; typed without echo);
#   6. install (system service + tray autostart) + the inbound firewall rule for VPN peers.
#
# Usage (administrator PowerShell; self-elevates through UAC otherwise):
#   powershell -ExecutionPolicy Bypass -File deploy\windows-join.ps1 `
#       -Account win-01 [-InstallDir C:\ProgramData\FlockVPN] [-Hostname office-pc] `
#       [-Ssh user@192.168.31.50 [-ServerConfig /etc/flock/server.toml] [-NoSudo]] [-NoInstall]
#
# Non-interactive form of step 3 for fleet tooling: run once to generate the keys (the
# script prints the server command, then stops), run `device-add`/`invite` on the server,
# re-run with -Vip <printed VIP> -InviteFile <path> -PasswordStdin (one password line on
# stdin, like `flock-client login`).
#
# -InstallDir must already hold flock-client.exe and wintun.dll (the release bundle).
# Re-running on an onboarded install (state\ready present) skips the onboarding and
# only re-runs step 6.
# Exit codes: 0 = onboarded (and installed unless -NoInstall); 2 = onboarding failed;
# 3 = elevation refused.

param(
    [Parameter(Mandatory = $true)] [string]$Account,
    [string]$InstallDir = "$env:ProgramData\FlockVPN",
    [string]$Hostname = "",
    [string]$Ssh = "",
    [string]$ServerConfig = "/etc/flock/server.toml",
    [switch]$NoSudo,
    [string]$Vip = "",
    [string]$InviteFile = "",
    [switch]$PasswordStdin,
    [switch]$NoInstall,
    # Re-entry marker of the UAC self-elevation (keeps the window open at the end).
    [switch]$Pause,
    # Test hook: skip the elevation (gen-keys/invite/login need no administrator;
    # the daemon and step 6 do).
    [switch]$NoElevate
)

$ErrorActionPreference = "Stop"

function Fail([string]$msg, [int]$code = 2) {
    Write-Host "[fail] $msg" -ForegroundColor Red
    if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
    exit $code
}
# Native-call wrapper: runs flock-client with $ErrorActionPreference relaxed to Continue
# (under Stop every stderr line of a native command - e.g. the login prompts - would
# surface as a terminating NativeCommandError). Output lines come back as strings; the
# exit code lands in $script:nativeRc.
function Invoke-Native([string[]]$arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $script:exe @arguments 2>&1
        $script:nativeRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    return @($out | ForEach-Object { "$_" })
}
# Prompt that never returns $null (a redirected stdin makes Read-Host return nothing).
function Ask([string]$prompt) {
    $r = Read-Host $prompt
    if ($null -eq $r) { "" } else { ([string]$r).Trim() }
}
# First line starting with $prefix, without the prefix ($null when absent).
function Get-Field($lines, [string]$prefix) {
    $m = $lines | Where-Object { $_ -is [string] -and $_.StartsWith($prefix) } | Select-Object -First 1
    if ($m) { $m.Substring($prefix.Length).Trim() } else { $null }
}

# ---- 0) Elevation (wintun adapter creation + route need an administrator) ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    Write-Host "[elevate] not an administrator - re-entering through UAC ..."
    # Path-bearing values are quoted explicitly: Start-Process joins the
    # -ArgumentList array with plain spaces, so a path with spaces would
    # otherwise split at the elevated child. -PassThru carries the elevated
    # child's exit code back (without it Start-Process leaves $LASTEXITCODE
    # untouched and the launcher would always exit 0).
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
                 '-Account', ('"{0}"' -f $Account), '-InstallDir', ('"{0}"' -f $InstallDir), '-Pause')
    if ($Hostname)   { $argList += @('-Hostname', ('"{0}"' -f $Hostname)) }
    if ($Ssh)        { $argList += @('-Ssh', ('"{0}"' -f $Ssh), '-ServerConfig', ('"{0}"' -f $ServerConfig)) }
    if ($NoSudo)     { $argList += '-NoSudo' }
    if ($NoInstall)  { $argList += '-NoInstall' }
    try { $child = Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait -PassThru }
    catch { Fail "elevation refused: $($_.Exception.Message)" 3 }
    Write-Host "[elevate] the elevated run finished with exit code $($child.ExitCode)"
    exit $child.ExitCode
}
Write-Host "[admin] elevated: $env:USERNAME @ $env:COMPUTERNAME"
# flock-client writes UTF-8; PowerShell decodes captured native output with the console's
# output code page (936 on a zh-CN console) - switch this console to UTF-8 so the
# client's messages (e.g. the `zh` language pack) survive the capture below, and put
# the original code page back when the script ends (also on `exit`).
$global:FlockJoinOrigEncoding = [Console]::OutputEncoding
Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    [Console]::OutputEncoding = $global:FlockJoinOrigEncoding
} | Out-Null
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# ---- 1) Files + client.toml ----
$exe = Join-Path $InstallDir "flock-client.exe"
$dll = Join-Path $InstallDir "wintun.dll"
foreach ($f in @($exe, $dll)) {
    if (-not (Test-Path $f)) { Fail "missing $f - unpack the release bundle first (flock-client.exe + wintun.dll in $InstallDir)" }
}
$stateDir = Join-Path $InstallDir "state"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$cfg = Join-Path $InstallDir "client.toml"
$ready = Join-Path $stateDir "ready"

if (Test-Path $ready) {
    Write-Host "[boot] already onboarded (idempotent skip; remove $ready to onboard again)"
} else {
    $hostnameLine = if ($Hostname) { "hostname = `"$Hostname`"`r`n" } else { "" }
    @"
# Generated by deploy\windows-join.ps1
state_dir = "$($stateDir.Replace('\', '/'))"
tun_name = "Flock VPN"
mtu = 1280
$hostnameLine
[auth]
username = "$Account"

[general]
language = "auto"
"@ | Set-Content -Encoding ascii $cfg
    Write-Host "[cfg] $cfg (account $Account)"

    # ---- 2) Device keys ----
    $keys = Invoke-Native @('--config', $cfg, 'gen-keys')
    if ($nativeRc -ne 0) { Fail "gen-keys failed: $keys" }
    $dx = Get-Field $keys 'device-x='
    $de = Get-Field $keys 'device-ed='
    if (-not $dx -or -not $de) { Fail "gen-keys output abnormal: $keys" }

    # ---- 3) Server side: device-add (VIP) + invite ----
    #      ssh (automatic) / -Vip + -InviteFile (non-interactive) / prompts (manual).
    $devVip = $null
    $inviteB64 = $null
    if ($Ssh) {
        $sudo = if ($NoSudo) { "" } else { "sudo -n " }
        $add = ssh -o BatchMode=yes $Ssh "$($sudo)flock-server --config $ServerConfig device-add --user $Account --device-x $dx --device-ed $de" 2>&1
        if ($LASTEXITCODE -ne 0) { Fail "device-add over ssh failed (needs a passwordless sudo, or use the manual path): $add" }
        $devVip = Get-Field $add 'vip='
        $inv = ssh -o BatchMode=yes $Ssh "$($sudo)flock-server --config $ServerConfig invite --ttl-secs 86400" 2>&1
        if ($LASTEXITCODE -ne 0) { Fail "invite over ssh failed: $inv" }
        $inviteB64 = ($inv | Select-Object -Last 1)
    } elseif ($Vip -and $InviteFile) {
        Write-Host "[server] using the supplied VIP and invite (device-add done beforehand)"
        $devVip = $Vip
        $inviteB64 = (Get-Content $InviteFile -Raw).Trim()
    } else {
        Write-Host ""
        Write-Host "Run these two commands on the server host (the admin endpoint is loopback-only)," -ForegroundColor Yellow
        Write-Host "then come back and answer the two prompts:" -ForegroundColor Yellow
        Write-Host "  flock-server --config $ServerConfig device-add --user $Account --device-x $dx --device-ed $de"
        Write-Host "  flock-server --config $ServerConfig invite --ttl-secs 86400 > invite.b64"
        Write-Host ""
        $devVip = Ask "VIP printed by device-add (100.64.0.N)"
        $invitePath = (Ask "Local path of invite.b64").Trim('"')
        if (-not $invitePath) { Fail "no invite file given" }
        if (-not (Test-Path $invitePath)) { Fail "invite file not found: $invitePath" }
        $inviteB64 = (Get-Content $invitePath -Raw).Trim()
    }
    if ($devVip -notmatch '^100\.64\.\d{1,3}\.\d{1,3}$') { Fail "VIP abnormal: '$devVip'" }
    if (-not $inviteB64) { Fail "invite is empty" }

    # ---- 4) Invite ingest + VIP ----
    $inviteFile = Join-Path $stateDir "invite.b64"
    [IO.File]::WriteAllText($inviteFile, $inviteB64)
    $out = Invoke-Native @('--config', $cfg, 'invite', $inviteFile)
    if ($nativeRc -ne 0) { Fail "invite ingest failed: $out" }
    Write-Host "[invite] $out"
    [IO.File]::WriteAllText((Join-Path $stateDir "vip"), "$devVip`n")
    Write-Host "[vip] $devVip"

    # ---- 5) Login (sets the account password on its first use) ----
    if ($PasswordStdin) {
        # One password line on stdin (piped): the same contract as `flock-client login`.
        $out = Invoke-Native @('--config', $cfg, 'login')
    } else {
        $sec = Read-Host "Password for account '$Account' (set on first use; typed without echo)" -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
        $prev = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = $plain | & $exe --config $cfg login 2>&1
            $nativeRc = $LASTEXITCODE
        } finally { $ErrorActionPreference = $prev }
        $out = @($out | ForEach-Object { "$_" })
    }
    if ($nativeRc -ne 0 -or -not ($out -match 'login ok:')) { Fail "login failed: $out" }
    Write-Host "[login] $(($out | Select-Object -Last 1))"
    New-Item -ItemType File -Path $ready -Force | Out-Null
}

# ---- 6) Install (service + tray autostart) + firewall rule for VPN peers ----
if (-not $NoInstall) {
    $out = Invoke-Native @('--config', $cfg, 'install')
    $out | ForEach-Object { Write-Host "    $_" }
    if ($nativeRc -ne 0) { Fail "install failed (exit $nativeRc)" }
    $rule = "Flock VPN (VPN peers)"
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $rule -Direction Inbound -RemoteAddress 100.64.0.0/16 -Action Allow | Out-Null
        Write-Host "[firewall] rule added: $rule (inbound from 100.64.0.0/16)"
    } else {
        Write-Host "[firewall] rule already present: $rule"
    }
    Start-Sleep -Seconds 5
    Write-Host "[status]"
    Invoke-Native @('--config', $cfg, 'status') | ForEach-Object { Write-Host "    $_" }
    Write-Host "[peers]"
    Invoke-Native @('--config', $cfg, 'peers') | ForEach-Object { Write-Host "    $_" }
}
if ($Pause) { Read-Host "Press Enter to close" | Out-Null }
exit 0
