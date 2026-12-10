#requires -Version 5.1
# One-shot first-boot personalization for a cloned Windows image.
# Runs elevated as the lab user at logon, generates the per-machine config,
# runs the offline bootstrap, verifies it, publishes status, then removes its
# own scheduled task. Failed attempts stay registered and retry at next logon.
[CmdletBinding()]
param(
    [string]$SettingsPath = (Join-Path $env:ProgramData 'OpenCodeFleet\first-boot\settings.json'),
    [string]$TemplatePath = '',
    [string]$ConfigShare = '',
    [string]$StatusShare = '',
    [int]$MaxAttempts = 0,
    [int]$BootstrapTimeoutMinutes = 0,
    [string]$TaskName = '',
    [switch]$ForceRetry,
    [switch]$KeepTask,
    [switch]$SkipVerify
)

$ErrorActionPreference = 'Stop'
$script:FirstBootBound = $PSBoundParameters
. (Join-Path $PSScriptRoot 'lib\common.ps1')
. (Join-Path $PSScriptRoot 'lib\first-boot.ps1')

function Quote-ProcessArgument {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    return '"' + ($Value -replace '"', '\"') + '"'
}

# Manual repair runs get the same one UAC prompt as bootstrap. The scheduled
# task is registered with RunLevel Highest, so the unattended path never prompts.
if (-not (Test-FleetAdmin)) {
    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', (Quote-ProcessArgument $PSCommandPath)
    )
    if ($PSBoundParameters.ContainsKey('SettingsPath')) { $arguments += @('-SettingsPath', (Quote-ProcessArgument $SettingsPath)) }
    if ($PSBoundParameters.ContainsKey('TemplatePath')) { $arguments += @('-TemplatePath', (Quote-ProcessArgument $TemplatePath)) }
    if ($PSBoundParameters.ContainsKey('ConfigShare')) { $arguments += @('-ConfigShare', (Quote-ProcessArgument $ConfigShare)) }
    if ($PSBoundParameters.ContainsKey('StatusShare')) { $arguments += @('-StatusShare', (Quote-ProcessArgument $StatusShare)) }
    if ($PSBoundParameters.ContainsKey('MaxAttempts')) { $arguments += @('-MaxAttempts', [string]$MaxAttempts) }
    if ($PSBoundParameters.ContainsKey('BootstrapTimeoutMinutes')) { $arguments += @('-BootstrapTimeoutMinutes', [string]$BootstrapTimeoutMinutes) }
    if ($PSBoundParameters.ContainsKey('TaskName')) { $arguments += @('-TaskName', (Quote-ProcessArgument $TaskName)) }
    if ($ForceRetry) { $arguments += '-ForceRetry' }
    if ($KeepTask) { $arguments += '-KeepTask' }
    if ($SkipVerify) { $arguments += '-SkipVerify' }

    Write-Host 'Requesting elevation (one UAC prompt)...'
    $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ($arguments -join ' ') -Wait -PassThru
    exit $process.ExitCode
}

$firstBootDir = Join-Path $FleetRoot 'first-boot'
$firstBootStatePath = Join-Path $firstBootDir 'state.json'
$firstBootReadyPath = Join-Path $firstBootDir 'ready.json'
$firstBootVerifyPath = Join-Path $firstBootDir 'verify.json'
$firstBootLockPath = Join-Path $firstBootDir 'first-boot.lock'
$script:FirstBootLogPath = Join-Path $FleetLogDir 'first-boot.log'
$computerName = [Environment]::MachineName

function Write-FirstBootLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    Write-FleetLog -Message $Message -Level $Level -LogFile $script:FirstBootLogPath
}

function Get-FirstBootSettings {
    param([Parameter(Mandatory = $true)][string]$Path)

    $settings = [ordered]@{
        SchemaVersion            = 1
        TemplatePath             = (Join-Path $firstBootDir 'template.json')
        ConfigShare              = ''
        StatusShare              = ''
        MaxAttempts              = 3
        BootstrapTimeoutMinutes  = 30
        KeepTask                 = $false
        TaskName                 = 'OpenCodeFleet First Boot'
    }

    if (Test-Path -LiteralPath $Path) {
        try {
            $loaded = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        } catch {
            throw "Could not parse first-boot settings '$Path': $($_.Exception.Message)"
        }
        foreach ($property in $loaded.PSObject.Properties) {
            if ($settings.Keys -notcontains $property.Name) {
                throw "Unknown first-boot setting '$($property.Name)' in '$Path'."
            }
            $settings[$property.Name] = $property.Value
        }
    }

    if ($TemplatePath) { $settings.TemplatePath = $TemplatePath }
    if ($script:FirstBootBound.ContainsKey('ConfigShare')) { $settings.ConfigShare = $ConfigShare }
    if ($script:FirstBootBound.ContainsKey('StatusShare')) { $settings.StatusShare = $StatusShare }
    if ($MaxAttempts -gt 0) { $settings.MaxAttempts = $MaxAttempts }
    if ($BootstrapTimeoutMinutes -gt 0) { $settings.BootstrapTimeoutMinutes = $BootstrapTimeoutMinutes }
    if ($script:FirstBootBound.ContainsKey('TaskName')) { $settings.TaskName = $TaskName }
    if ($script:FirstBootBound.ContainsKey('KeepTask')) { $settings.KeepTask = [bool]$KeepTask }

    try {
        $settings.MaxAttempts = [int]$settings.MaxAttempts
        $settings.BootstrapTimeoutMinutes = [int]$settings.BootstrapTimeoutMinutes
        if ($settings.KeepTask -isnot [bool]) {
            $settings.KeepTask = [System.Convert]::ToBoolean([string]$settings.KeepTask)
        }
    } catch {
        throw "Invalid first-boot setting: $($_.Exception.Message)"
    }

    if ($settings.MaxAttempts -lt 1 -or $settings.MaxAttempts -gt 10) {
        throw 'MaxAttempts must be between 1 and 10.'
    }
    if ($settings.BootstrapTimeoutMinutes -lt 1 -or $settings.BootstrapTimeoutMinutes -gt 720) {
        throw 'BootstrapTimeoutMinutes must be between 1 and 720.'
    }
    if ([string]::IsNullOrWhiteSpace([string]$settings.TaskName)) {
        throw 'TaskName must not be empty.'
    }

    $settings.TemplatePath = Resolve-FleetPath -Path ([string]$settings.TemplatePath) -Base (Split-Path -Parent $Path)
    $settings.ConfigShare = Resolve-FleetFirstBootShare -Path ([string]$settings.ConfigShare)
    $settings.StatusShare = Resolve-FleetFirstBootShare -Path ([string]$settings.StatusShare)
    return [pscustomobject]$settings
}

function Enter-FirstBootLock {
    param([Parameter(Mandatory = $true)][string]$Path)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    } catch [System.IO.IOException] {
        return $null
    }
    try {
        $stream.SetLength(0)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$PID)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
    } catch {
    }
    return $stream
}

function Remove-FirstBootTask {
    param([Parameter(Mandatory = $true)][string]$Name)
    try {
        $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if (-not $task) { return '' }
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop
        Write-FirstBootLog "Removed scheduled task '$Name'." 'OK'
        return ''
    } catch {
        $firstError = $_.Exception.Message
        $schtasks = Join-Path $env:SystemRoot 'System32\schtasks.exe'
        if (Test-Path -LiteralPath $schtasks) {
            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                & $schtasks '/Delete' '/TN' $Name '/F' 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-FirstBootLog "Removed scheduled task '$Name' via schtasks." 'OK'
                    return ''
                }
            } catch {
            } finally {
                $ErrorActionPreference = $previous
            }
        }
        Write-FirstBootLog "Could not remove task '$Name': $firstError" 'WARN'
        return $firstError
    }
}

function Get-FirstBootLogTail {
    param([string]$Path, [int]$Lines = 10)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    try {
        return ((Get-Content -LiteralPath $Path -Tail $Lines -ErrorAction Stop) -join "`n")
    } catch {
        return ''
    }
}

function Invoke-FirstBootBootstrap {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [int]$TimeoutMinutes = 30
    )

    $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $powerShell)) {
        throw "Windows PowerShell not found: $powerShell"
    }
    $stdout = Join-Path $firstBootDir 'bootstrap.stdout.log'
    $stderr = Join-Path $firstBootDir 'bootstrap.stderr.log'
    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-WindowStyle', 'Hidden',
        '-File', (Quote-ProcessArgument $ScriptPath),
        '-ConfigPath', (Quote-ProcessArgument $ConfigPath),
        '-SkipWinget',
        '-SkipOpenCodeInstall'
    )

    $process = Start-Process -FilePath $powerShell -ArgumentList ($arguments -join ' ') `
        -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $watch = [System.Diagnostics.Stopwatch]::StartNew()

    while (-not $process.HasExited) {
        if ($watch.Elapsed.TotalMinutes -ge $TimeoutMinutes) {
            $taskkill = Join-Path $env:SystemRoot 'System32\taskkill.exe'
            if (Test-Path -LiteralPath $taskkill) {
                & $taskkill '/PID' ([string]$process.Id) '/T' '/F' 2>&1 | Out-Null
            } else {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            }
            [void]$process.WaitForExit(5000)
            return [pscustomobject]@{
                ExitCode  = $null
                TimedOut  = $true
                Stdout    = $stdout
                Stderr    = $stderr
            }
        }
        Start-Sleep -Seconds 2
        $process.Refresh()
    }

    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        TimedOut = $false
        Stdout   = $stdout
        Stderr   = $stderr
    }
}

function Invoke-FirstBootVerify {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [Parameter(Mandatory = $true)][string]$OutputPath
    )

    $verifyScript = Join-Path $FleetBin 'verify.ps1'
    if (-not (Test-Path -LiteralPath $verifyScript)) {
        $verifyScript = Join-Path $PSScriptRoot 'verify.ps1'
    }
    if (-not (Test-Path -LiteralPath $verifyScript)) {
        return [pscustomobject]@{ ExitCode = $null; Failures = 0; Warnings = 0; Error = 'verify.ps1 not found' }
    }

    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = (& $verifyScript -ConfigPath $StatePath -Json 2>&1 | Out-String)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }

    try {
        Write-FleetText -Path $OutputPath -Text $output
    } catch {
    }

    $parsed = $null
    $parseError = ''
    try {
        $parsed = $output | ConvertFrom-Json
    } catch {
        $parseError = "Could not parse verify output: $($_.Exception.Message)"
    }

    $failures = 0
    $warnings = 0
    if ($null -ne $parsed) {
        $items = @($parsed)
        $failures = @($items | Where-Object { $_.Status -eq 'FAIL' }).Count
        $warnings = @($items | Where-Object { $_.Status -eq 'WARN' }).Count
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        Failures = $failures
        Warnings = $warnings
        Error    = $parseError
    }
}

function Invoke-FirstBootAttempt {
    param(
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][int]$Attempts,
        [Parameter(Mandatory = $true)][int]$MaxAttempts,
        [Parameter(Mandatory = $true)][datetime]$Started
    )

    $result = [pscustomobject][ordered]@{
        SchemaVersion       = 1
        ComputerName        = $computerName
        Status              = 'failed'
        LastResult          = ''
        Attempts            = $Attempts
        MaxAttempts         = $MaxAttempts
        StartedUtc          = $Started.ToUniversalTime().ToString('o')
        CompletedUtc        = ''
        DurationSeconds     = 0
        BootstrapExitCode   = $null
        VerifyExitCode      = $null
        VerifyFailures      = 0
        VerifyWarnings      = 0
        ConfigPath          = $FleetConfigPath
        ConfigSha256        = ''
        ConfigOverlay       = 'not-configured'
        StatusShare         = [string]$Settings.StatusShare
        StatusShareError    = ''
        TaskRemovalError    = ''
        Error               = ''
        BootstrapLogTail    = ''
        Message             = ''
    }

    try {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $userHome = Get-FleetUserProfile -User $currentUser

        if (Test-Path -LiteralPath $Settings.TemplatePath) {
            $base = Get-FleetConfig -Path $Settings.TemplatePath
        } else {
            Write-FirstBootLog "Template not found at $($Settings.TemplatePath); using built-in defaults." 'WARN'
            $base = Get-FleetConfig -Path ''
            $result.ConfigOverlay = 'template-missing'
        }

        $overlay = $null
        if ($Settings.ConfigShare) {
            $overlayPath = Join-Path $Settings.ConfigShare ($computerName + '.json')
            if (Test-Path -LiteralPath $overlayPath) {
                try {
                    $overlay = Get-Content -LiteralPath $overlayPath -Raw | ConvertFrom-Json
                } catch {
                    throw "Could not parse per-machine config '$overlayPath': $($_.Exception.Message)"
                }
                Write-FirstBootLog "Applying per-machine config override $overlayPath." 'INFO'
                $result.ConfigOverlay = 'applied'
            } else {
                Write-FirstBootLog "No per-machine override at $overlayPath; using the template." 'INFO'
                $result.ConfigOverlay = 'absent'
            }
        }

        $config = New-FleetFirstBootConfig -Base $base -Overlay $overlay `
            -MachineName $computerName -UserName $currentUser -UserHome $userHome
        [void](Write-FleetJson -Path $FleetConfigPath -Object $config)

        # Round-trip through Get-FleetConfig so a quoted number or boolean in a
        # template is normalized exactly as bootstrap would see it.
        $validated = Get-FleetConfig -Path $FleetConfigPath

        # Bootstrap resolves these relative to the config directory. Resolve a
        # relative template value from the template directory instead, so a
        # token or authorized_keys file staged beside the template keeps
        # working after the config is written under ProgramData.
        $templateBase = Split-Path -Parent $Settings.TemplatePath
        foreach ($pathKey in @('SshAuthorizedKeysFile', 'TunnelTokenFile')) {
            $pathValue = [string]$validated.$pathKey
            if (-not $pathValue) { continue }
            $expandedPath = [Environment]::ExpandEnvironmentVariables($pathValue)
            if (-not [System.IO.Path]::IsPathRooted($expandedPath)) {
                $validated.$pathKey = Resolve-FleetPath -Path $pathValue -Base $templateBase
            }
        }

        [void](Write-FleetJson -Path $FleetConfigPath -Object $validated)
        $result.ConfigSha256 = Get-FleetSha256 -Path $FleetConfigPath
        Write-FirstBootLog "Wrote per-machine config for $computerName / $currentUser." 'OK'

        $bootstrapError = ''
        $bootstrapScript = Join-Path $PSScriptRoot 'bootstrap.ps1'
        if (-not (Test-Path -LiteralPath $bootstrapScript)) {
            throw "bootstrap.ps1 not found beside first-boot.ps1: $bootstrapScript"
        }

        try {
            $bootstrap = Invoke-FirstBootBootstrap -ScriptPath $bootstrapScript `
                -ConfigPath $FleetConfigPath -TimeoutMinutes ([int]$Settings.BootstrapTimeoutMinutes)
            $result.BootstrapExitCode = $bootstrap.ExitCode
            if ($bootstrap.TimedOut) {
                $bootstrapError = "bootstrap.ps1 exceeded the $($Settings.BootstrapTimeoutMinutes)-minute timeout and was stopped."
            } elseif ($null -eq $bootstrap.ExitCode -or $bootstrap.ExitCode -ne 0) {
                $bootstrapError = "bootstrap.ps1 exited with code $($bootstrap.ExitCode)."
            }
        } catch {
            $bootstrapError = "bootstrap.ps1 could not run: $($_.Exception.Message)"
        }

        $verify = $null
        if ($SkipVerify) {
            Write-FirstBootLog 'Verification skipped by request.' 'WARN'
        } else {
            try {
                $verify = Invoke-FirstBootVerify -StatePath $FleetStatePath -OutputPath $firstBootVerifyPath
                $result.VerifyExitCode = $verify.ExitCode
                $result.VerifyFailures = $verify.Failures
                $result.VerifyWarnings = $verify.Warnings
                if ($verify.Error) { Write-FirstBootLog $verify.Error 'WARN' }
            } catch {
                $result.VerifyExitCode = $null
                Write-FirstBootLog "Verification could not run: $($_.Exception.Message)" 'WARN'
                $verify = [pscustomobject]@{ ExitCode = $null; Failures = 0; Warnings = 0; Error = $_.Exception.Message }
            }
        }

        if ($bootstrapError) {
            $result.Status = 'failed'
            $result.Error = $bootstrapError
            Write-FirstBootLog $bootstrapError 'ERROR'
        } elseif (-not $SkipVerify -and ($null -eq $verify -or $null -eq $verify.ExitCode -or $verify.ExitCode -ne 0)) {
            $result.Status = 'degraded'
            if ($null -eq $verify -or $null -eq $verify.ExitCode) {
                $result.Error = 'Bootstrap completed, but verification did not produce a result.'
            } else {
                $result.Error = "Bootstrap completed, but verification reported $($verify.Failures) failure(s) and $($verify.Warnings) warning(s)."
            }
            Write-FirstBootLog $result.Error 'WARN'
        } else {
            $result.Status = 'success'
        }

        $result.BootstrapLogTail = Get-FirstBootLogTail -Path (Join-Path $FleetLogDir 'bootstrap.log') -Lines 10
        return $result
    } catch {
        $result.Status = 'failed'
        $result.Error = $_.Exception.Message
        $result.BootstrapLogTail = Get-FirstBootLogTail -Path (Join-Path $FleetLogDir 'bootstrap.log') -Lines 10
        Write-FirstBootLog "First boot failed: $($_.Exception.Message)" 'ERROR'
        Write-FirstBootLog $_.ScriptStackTrace 'ERROR'
        return $result
    }
}

function Publish-FirstBootStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Share,
        [Parameter(Mandatory = $true)]$Status,
        [Parameter(Mandatory = $true)][string]$VerifyPath
    )

    if (-not $Share) { return '' }
    if ($null -eq $Status.PSObject.Properties['StatusShareError']) {
        $Status | Add-Member -NotePropertyName StatusShareError -NotePropertyValue ''
    }
    $errors = New-Object System.Collections.Generic.List[string]

    $logsDir = Join-Path $Share 'logs'
    $verifyDir = Join-Path $Share 'verify'
    try {
        if (-not (Test-Path -LiteralPath $logsDir)) { New-Item -ItemType Directory -Path $logsDir -Force | Out-Null }
        if (-not (Test-Path -LiteralPath $verifyDir)) { New-Item -ItemType Directory -Path $verifyDir -Force | Out-Null }
    } catch {
        $errors.Add("share directories: $($_.Exception.Message)")
    }

    foreach ($artifact in @(
            @{ Source = (Join-Path $FleetLogDir 'bootstrap.log'); Name = ($computerName + '.bootstrap.log'); Dir = $logsDir },
            @{ Source = $script:FirstBootLogPath; Name = ($computerName + '.first-boot.log'); Dir = $logsDir },
            @{ Source = $VerifyPath; Name = ($computerName + '.json'); Dir = $verifyDir }
        )) {
        if (-not (Test-Path -LiteralPath $artifact.Source)) { continue }
        try {
            Copy-Item -LiteralPath $artifact.Source -Destination (Join-Path $artifact.Dir $artifact.Name) -Force -ErrorAction Stop
        } catch {
            $errors.Add("$($artifact.Name): $($_.Exception.Message)")
        }
    }

    $Status.StatusShareError = ($errors -join '; ')
    try {
        $statusPath = Join-Path $Share ($computerName + '.json')
        Write-FleetFirstBootStatus -Path $statusPath -Status $Status
    } catch {
        return "status file: $($_.Exception.Message)"
    }
    return $Status.StatusShareError
}

function Complete-FirstBootTask {
    param(
        [Parameter(Mandatory = $true)]$Settings,
        [AllowNull()]$Status,
        [switch]$Terminal
    )

    if ($Terminal -and $null -eq $Status) {
        Write-FirstBootLog 'No local status is available; keeping the task so an operator can inspect it.' 'WARN'
        return [pscustomobject]@{ ShareError = ''; TaskError = 'local status missing'; Removed = $false }
    }

    $shareError = ''
    if ($Settings.StatusShare -and $null -ne $Status) {
        $shareError = Publish-FirstBootStatus -Share $Settings.StatusShare -Status $Status -VerifyPath $firstBootVerifyPath
        if ($shareError) {
            Write-FirstBootLog "Status share publish incomplete: $shareError" 'WARN'
        } else {
            Write-FirstBootLog "Published status to $($Settings.StatusShare)." 'OK'
        }
    }

    $taskError = ''
    $removed = $false
    if ($Terminal -and -not $Settings.KeepTask) {
        if ($Settings.StatusShare -and $shareError) {
            Write-FirstBootLog 'Keeping the task so the next logon can retry the status upload.' 'WARN'
        } else {
            $taskError = Remove-FirstBootTask -Name ([string]$Settings.TaskName)
            $removed = ($taskError -eq '')
        }
    }

    return [pscustomobject]@{ ShareError = $shareError; TaskError = $taskError; Removed = $removed }
}

function Complete-SkippedFirstBoot {
    param(
        [Parameter(Mandatory = $true)]$Settings,
        [Parameter(Mandatory = $true)][string]$Reason
    )
    Write-FirstBootLog $Reason 'INFO'
    $ready = Read-FleetFirstBootJson -Path $firstBootReadyPath
    $completion = Complete-FirstBootTask -Settings $Settings -Status $ready -Terminal
    if ($null -ne $ready) {
        # A ready.json written by an earlier schema may lack these fields.
        foreach ($field in @(
                @{ Name = 'TaskRemovalError'; Value = $completion.TaskError },
                @{ Name = 'StatusShareError'; Value = $completion.ShareError }
            )) {
            if ($null -eq $ready.PSObject.Properties[$field.Name]) {
                $ready | Add-Member -NotePropertyName $field.Name -NotePropertyValue $field.Value
            } else {
                $ready.($field.Name) = $field.Value
            }
        }
        try { Write-FleetFirstBootStatus -Path $firstBootReadyPath -Status $ready } catch {}
    }
}

$scriptExit = 0
$lock = $null
$runStarted = Get-Date
$attempts = 0
$settings = $null
$result = $null

try {
    $settings = Get-FirstBootSettings -Path $SettingsPath
    $taskName = [string]$settings.TaskName
    New-Item -ItemType Directory -Path $firstBootDir -Force | Out-Null

    $state = Read-FleetFirstBootJson -Path $firstBootStatePath
    $decision = Get-FleetFirstBootDecision -State $state -MaxAttempts ([int]$settings.MaxAttempts) -ForceRetry:$ForceRetry
    if ($decision -eq 'skip-success' -or $decision -eq 'skip-exhausted') {
        Complete-SkippedFirstBoot -Settings $settings -Reason "First boot already $($state.Status); nothing to do."
        exit 0
    }

    $lock = Enter-FirstBootLock -Path $firstBootLockPath
    if ($null -eq $lock) {
        Write-FirstBootLog 'Another first-boot instance is already running; exiting.' 'WARN'
        exit 0
    }

    # Another instance may have completed while this one waited for the lock.
    $state = Read-FleetFirstBootJson -Path $firstBootStatePath
    $decision = Get-FleetFirstBootDecision -State $state -MaxAttempts ([int]$settings.MaxAttempts) -ForceRetry:$ForceRetry
    if ($decision -eq 'skip-success' -or $decision -eq 'skip-exhausted') {
        Complete-SkippedFirstBoot -Settings $settings -Reason "First boot became $($state.Status) while waiting for the lock; nothing to do."
        exit 0
    }

    if ($state -and $state.Attempts -and -not $ForceRetry) { $attempts = [int]$state.Attempts }
    if ($ForceRetry) { $attempts = 0 }
    $attempts++

    $firstAttemptUtc = $runStarted.ToUniversalTime().ToString('o')
    if ($state -and $state.FirstAttemptUtc -and -not $ForceRetry) {
        if ($state.FirstAttemptUtc -is [datetime]) {
            $firstAttemptUtc = $state.FirstAttemptUtc.ToUniversalTime().ToString('o')
        } else {
            $firstAttemptUtc = [string]$state.FirstAttemptUtc
        }
    }

    $runState = [pscustomobject][ordered]@{
        SchemaVersion   = 1
        ComputerName    = $computerName
        Status          = 'running'
        Attempts        = $attempts
        MaxAttempts     = [int]$settings.MaxAttempts
        FirstAttemptUtc = $firstAttemptUtc
        LastAttemptUtc  = $runStarted.ToUniversalTime().ToString('o')
        CompletedUtc    = ''
        LastResult      = ''
        BootstrapExitCode = $null
        Error           = ''
    }
    [void](Write-FleetJson -Path $firstBootStatePath -Object $runState)
    Write-FirstBootLog "First-boot attempt $attempts of $($settings.MaxAttempts) started for $computerName." 'INFO'

    $result = Invoke-FirstBootAttempt -Settings $settings -Attempts $attempts `
        -MaxAttempts ([int]$settings.MaxAttempts) -Started $runStarted

    $lastResult = [string]$result.Status
    $terminal = $false
    if ($lastResult -eq 'success') {
        $result.Status = 'success'
        $terminal = $true
    } elseif ($attempts -ge [int]$settings.MaxAttempts) {
        $result.Status = 'exhausted'
        $terminal = $true
    }
    $result.LastResult = $lastResult

    $completed = Get-Date
    $result.CompletedUtc = $completed.ToUniversalTime().ToString('o')
    $result.DurationSeconds = [math]::Round(($completed - $runStarted).TotalSeconds, 1)

    $localStatusError = ''
    try {
        Write-FleetFirstBootStatus -Path $firstBootReadyPath -Status $result
    } catch {
        $localStatusError = $_.Exception.Message
        Write-FirstBootLog "Could not write local status: $localStatusError" 'WARN'
    }

    if (-not $localStatusError) {
        $completion = Complete-FirstBootTask -Settings $settings -Status $result -Terminal:$terminal
        $result.StatusShareError = $completion.ShareError
        $result.TaskRemovalError = $completion.TaskError
        if ($terminal -and -not $settings.KeepTask -and -not $completion.Removed -and $completion.ShareError) {
            $result.TaskRemovalError = 'not removed: status upload pending'
        }
    } else {
        # Keep the task because the local status is the fallback when the share
        # is also unavailable.
        if ($terminal) { $result.TaskRemovalError = 'not removed: local status could not be written' }
        if ($settings.StatusShare) {
            $result.StatusShareError = Publish-FirstBootStatus -Share $settings.StatusShare -Status $result -VerifyPath $firstBootVerifyPath
        }
    }

    try { Write-FleetFirstBootStatus -Path $firstBootReadyPath -Status $result } catch {}

    $stateCompletedUtc = ''
    if ($terminal) { $stateCompletedUtc = [string]$result.CompletedUtc }
    $finalState = [pscustomobject][ordered]@{
        SchemaVersion   = 1
        ComputerName    = $computerName
        Status          = [string]$result.Status
        Attempts        = $attempts
        MaxAttempts     = [int]$settings.MaxAttempts
        FirstAttemptUtc = $firstAttemptUtc
        LastAttemptUtc  = $runStarted.ToUniversalTime().ToString('o')
        CompletedUtc    = $stateCompletedUtc
        LastResult      = $lastResult
        BootstrapExitCode = $result.BootstrapExitCode
        Error           = [string]$result.Error
        TaskRemovalError = [string]$result.TaskRemovalError
    }
    [void](Write-FleetJson -Path $firstBootStatePath -Object $finalState)

    $finishLevel = 'WARN'
    if ($result.Status -eq 'success') { $finishLevel = 'OK' }
    Write-FirstBootLog "First-boot attempt $attempts finished as $($result.Status) in $($result.DurationSeconds)s." $finishLevel

    if (-not $terminal) {
        Write-FirstBootLog 'The task remains registered; the next logon retries. Run with -ForceRetry to retry now.' 'INFO'
    }
} catch {
    Write-FirstBootLog "First-boot wrapper failed: $($_.Exception.Message)" 'ERROR'
    Write-FirstBootLog $_.ScriptStackTrace 'ERROR'
    if ($null -ne $settings) {
        try {
            $failed = [pscustomobject][ordered]@{
                SchemaVersion       = 1
                ComputerName        = $computerName
                Status              = 'failed'
                LastResult          = 'failed'
                Attempts            = $attempts
                MaxAttempts         = [int]$settings.MaxAttempts
                StartedUtc          = $runStarted.ToUniversalTime().ToString('o')
                CompletedUtc        = (Get-Date).ToUniversalTime().ToString('o')
                DurationSeconds     = [math]::Round(((Get-Date) - $runStarted).TotalSeconds, 1)
                BootstrapExitCode   = $null
                VerifyExitCode      = $null
                VerifyFailures      = 0
                VerifyWarnings      = 0
                ConfigPath          = $FleetConfigPath
                ConfigSha256        = ''
                ConfigOverlay       = ''
                StatusShare         = [string]$settings.StatusShare
                StatusShareError    = ''
                TaskRemovalError    = ''
                Error               = $_.Exception.Message
                BootstrapLogTail    = ''
                Message             = ''
            }
            Write-FleetFirstBootStatus -Path $firstBootReadyPath -Status $failed
        } catch {
        }
    }
    $scriptExit = 1
} finally {
    if ($null -ne $lock) {
        try { $lock.Dispose() } catch {}
    }
}

exit $scriptExit