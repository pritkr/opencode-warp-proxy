#requires -Version 5.1
# Prepare a Windows PC for Rex remote access (SSH transport primary, HTTP fallback optional).
# Default mode is report-only. Mutations require -Apply.
#   - Machine PATH gets the Rex Server directory (idempotent) so `rex` resolves in fresh SSH sessions.
#   - Reports OpenSSH capability + sshd service state (InstallPending means: reboot, sign in, re-run).
#   -With -ExtraHttpListen (and -Apply): adds a loopback-only Rex HTTP listener to the
#    'Rex Server' task (--extra-listen http://127.0.0.1:7297 --allow-anonymous) and restarts it.
#    Only do this behind a Cloudflare Access service-token policy; never bind 0.0.0.0.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Apply,
    [switch]$ExtraHttpListen,
    [string]$RexDir = 'C:\Program Files\Rex Server',
    [string]$TaskName = 'Rex Server'
)

$ErrorActionPreference = 'Stop'

function Write-Prep {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Cyan' } }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

$rexExe = Join-Path $RexDir 'rex.exe'
Write-Prep "Rex executable: $rexExe exists=$(Test-Path -LiteralPath $rexExe)"

# --- Machine PATH (idempotent) -------------------------------------------
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$pathEntries = @($machinePath -split ';' | Where-Object { $_ })
if ($pathEntries -contains $RexDir) {
    Write-Prep "Machine PATH already contains $RexDir" 'OK'
} elseif ($Apply) {
    $newPath = ($pathEntries + $RexDir) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'Machine')
    Write-Prep "Added $RexDir to machine PATH (new SSH sessions inherit it)" 'OK'
} else {
    Write-Prep "Machine PATH missing $RexDir (report-only; re-run with -Apply)" 'WARN'
}

# Fresh-session resolution check using the machine PATH only.
$machineEntries = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')
$found = $machineEntries | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'rex.exe')) } | Select-Object -First 1
if ($found) { Write-Prep "rex.exe resolves via machine PATH: $found" 'OK' }
else { Write-Prep 'rex.exe does NOT resolve via machine PATH yet' 'WARN' }

# --- OpenSSH capability / service -----------------------------------------
try {
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop
    Write-Prep "OpenSSH.Server capability state: $($cap.State)"
    if ($cap.State -eq 'InstallPending') {
        Write-Prep 'Capability is staged but pending: reboot, sign in, then re-run bootstrap without -NoSsh to register sshd.' 'WARN'
    }
} catch {
    Write-Prep "Could not query OpenSSH capability: $($_.Exception.Message)" 'WARN'
}
$sshd = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
if ($sshd) { Write-Prep "sshd service: $($sshd.Status) start=$($sshd.StartType)" 'OK' }
else { Write-Prep 'sshd service not present yet (expected until capability completes + bootstrap SSH step runs)' 'WARN' }

# --- Optional loopback HTTP listener (fallback transport) ------------------
if ($ExtraHttpListen) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-Prep "Scheduled task '$TaskName' not found; cannot add HTTP listener." 'ERROR'
    } else {
        $action = $task.Actions | Select-Object -First 1
        $argsNow = [string]$action.Arguments
        $extra = '--extra-listen http://127.0.0.1:7297 --allow-anonymous'
        if ($argsNow -match '--extra-listen') {
            Write-Prep "Task already carries an extra listener: $argsNow" 'OK'
        } elseif ($Apply) {
            $action.Arguments = ($argsNow.Trim() + ' ' + $extra).Trim()
            Set-ScheduledTask -TaskName $TaskName -Action $action | Out-Null
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            Start-ScheduledTask -TaskName $TaskName
            Write-Prep "Added loopback listener and restarted '$TaskName'. Reachable only via the Access tunnel + cf-access-proxy." 'OK'
        } else {
            Write-Prep "Would add to task '$TaskName': $extra (report-only; re-run with -Apply -ExtraHttpListen)" 'WARN'
        }
    }
}

Write-Prep 'Done.'