#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json'),
    [switch]$RunAtStartup,
    [SecureString]$UserPassword,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

# Bump this when the task action, trigger, principal or settings change; it is
# folded into the task description so an unchanged re-run can leave a healthy
# task (and its running supervisor) alone instead of bouncing it. The script
# content hash is part of the same signature, so a code update re-registers the
# task and the new supervisor/watchdog code actually starts.
$TaskDefinitionVersion = 5

$state = Get-FleetState -Path $ConfigPath
if (-not $state) {
    throw "State file is missing or unreadable: $ConfigPath. Run bootstrap.ps1 first."
}
if ([long]$state.LogMaxBytes -gt 0) { $FleetLogMaxBytes = [long]$state.LogMaxBytes }

$user = [string]$state.OpenCodeUser
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $powerShell)) {
    throw "Windows PowerShell not found: $powerShell"
}

$plainPassword = $null
if ($RunAtStartup) {
    if (-not $UserPassword) {
        throw 'RunAtStartup requires -UserPassword so the tasks can start before logon.'
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($UserPassword)
    try {
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Days 3650) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -Hidden

$startupTrigger = New-ScheduledTaskTrigger -AtStartup
$logonTrigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$trigger = if ($RunAtStartup) { $startupTrigger } else { $logonTrigger }

function New-FleetTaskAction {
    param([string]$Script)
    $arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -ConfigPath "{1}"' -f $Script, $ConfigPath
    return New-ScheduledTaskAction -Execute $powerShell -Argument $arguments
}

function Register-FleetTask {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Action,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [switch]$AsSystem
    )

    # The description carries a hash of everything that defines the task,
    # including the script content. If it matches, the task is already exactly
    # what this script would register, so leave it running: no stop, no
    # unregister, no service bounce.
    $principalKind = if ($AsSystem) { 'SYSTEM' } else { $user }
    $triggerKind = if ($AsSystem -or $RunAtStartup) { 'startup' } else { 'logon' }
    $scriptHash = ''
    if (Test-Path -LiteralPath $ScriptPath) {
        $scriptHash = (Get-FleetSha256 -Path $ScriptPath).Substring(0, 16)
    }
    $signature = '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $TaskDefinitionVersion, $Name, $Action.Execute, $Action.Arguments, $principalKind, $triggerKind, $scriptHash
    $stamp = (Get-FleetSha256Text -Text $signature).Substring(0, 12)
    $expectedDescription = '{0} [ocf:{1}]' -f $Description, $stamp

    $existing = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if ($existing -and $existing.Description -eq $expectedDescription -and $existing.State -ne 'Disabled') {
        Write-FleetLog "Scheduled task is current: $Name (state=$($existing.State))" 'OK'
        return
    }

    if ($existing) {
        Write-FleetLog "Updating scheduled task: $Name" 'OK'
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $Name -TimeoutSeconds 10 | Out-Null
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false
    }

    if ($AsSystem) {
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        # The watchdog must come up before anyone logs in and keep running when
        # the interactive session ends.
        Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $startupTrigger -Settings $settings -Principal $principal -Description $expectedDescription -Force | Out-Null
    } elseif ($RunAtStartup) {
        Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $trigger -Settings $settings -User $user -Password $plainPassword -RunLevel Limited -Description $expectedDescription -Force | Out-Null
    } else {
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $trigger -Settings $settings -Principal $principal -Description $expectedDescription -Force | Out-Null
    }

    Write-FleetLog "Registered scheduled task: $Name" 'OK'
}

function Start-FleetTaskIfNeeded {
    param([string]$Name)
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') { return }
    Start-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
}
try {
    $privoxyScript = Join-Path $FleetBin 'start-privoxy.ps1'
    $privoxyAction = New-FleetTaskAction -Script $privoxyScript
    Register-FleetTask -Name $FleetPrivoxyTask -Action $privoxyAction -ScriptPath $privoxyScript -Description 'OpenCode Fleet Privoxy SOCKS5 bridge'

    $opencodeScript = Join-Path $FleetBin 'start-opencode.ps1'
    $opencodeAction = New-FleetTaskAction -Script $opencodeScript
    Register-FleetTask -Name $FleetOpenCodeTask -Action $opencodeAction -ScriptPath $opencodeScript -Description 'OpenCode Fleet background server supervisor'

    $watchdogScript = Join-Path $FleetBin 'watchdog.ps1'
    $watchdogAction = New-FleetTaskAction -Script $watchdogScript
    Register-FleetTask -Name $FleetWatchdogTask -Action $watchdogAction -ScriptPath $watchdogScript -Description 'OpenCode Fleet self-healing watchdog' -AsSystem

    if ($Start) {
        Write-FleetLog 'Starting OpenCode Fleet tasks...'
        # Start-ScheduledTask on an already-running task can return an error;
        # check first so an unchanged re-run never trips $ErrorActionPreference.
        Start-FleetTaskIfNeeded -Name $FleetPrivoxyTask
        if (-not (Wait-FleetTcpPort -Port $FleetProxyPort -TimeoutSeconds 10)) {
            Write-FleetLog "Privoxy port $FleetProxyPort did not open; the watchdog will retry." 'WARN'
        }
        Start-FleetTaskIfNeeded -Name $FleetOpenCodeTask
        $port = 0
        if ($state.OpenCodePort) { $port = [int]$state.OpenCodePort }
        if ($port -gt 0 -and -not (Wait-FleetTcpPort -Port $port -TimeoutSeconds 20)) {
            Write-FleetLog "OpenCode port $port did not open; the watchdog will retry." 'WARN'
        }
        Start-FleetTaskIfNeeded -Name $FleetWatchdogTask
        Write-FleetLog 'OpenCode Fleet tasks started.' 'OK'
    }
} finally {
    $plainPassword = $null
}

exit 0
