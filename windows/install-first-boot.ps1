#requires -Version 5.1
# Prepare a reference machine or a live PC for the first-boot personalization
# task. Run elevated once, before sysprep or through unattend.xml.
[CmdletBinding()]
param(
    [string]$SourcePath = (Split-Path -Parent $PSScriptRoot),
    [string]$TargetPath = (Join-Path $env:ProgramData 'OpenCodeFleet\seed\repo'),
    [string]$User = '',
    [string]$TemplatePath = '',
    [string]$ConfigShare = '',
    [string]$StatusShare = '',
    [int]$MaxAttempts = 3,
    [int]$BootstrapTimeoutMinutes = 30,
    [string]$TaskName = 'OpenCodeFleet First Boot',
    [switch]$KeepTask,
    [switch]$SkipCopy,
    [switch]$RunNow,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\common.ps1')
. (Join-Path $PSScriptRoot 'lib\first-boot.ps1')
Assert-FleetAdmin

if ([string]::IsNullOrWhiteSpace($User)) {
    $User = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}
if ($User -notmatch '\\' -and $User -notmatch '@') {
    $User = $env:COMPUTERNAME + '\' + $User
}

$SourcePath = [System.IO.Path]::GetFullPath($SourcePath)
$TargetPath = [System.IO.Path]::GetFullPath($TargetPath)
$sourceRoot = $SourcePath.TrimEnd('\')
if ($TargetPath.StartsWith($sourceRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "TargetPath must not be inside SourcePath: $TargetPath"
}

$firstBootDir = Join-Path $FleetRoot 'first-boot'
$settingsPath = Join-Path $firstBootDir 'settings.json'
$templateTarget = Join-Path $firstBootDir 'template.json'
$taskScript = Join-Path $TargetPath 'windows\first-boot.ps1'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

New-Item -ItemType Directory -Path $firstBootDir -Force | Out-Null

# --- Stage the repository -------------------------------------------------
$sameTree = $SourcePath.TrimEnd('\') -ieq $TargetPath.TrimEnd('\')
if (-not $SkipCopy -and -not $sameTree) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourcePath 'windows\bootstrap.ps1'))) {
        throw "SourcePath does not look like the fleet repository: $SourcePath"
    }
    New-Item -ItemType Directory -Path $TargetPath -Force | Out-Null
    $robocopy = Join-Path $env:SystemRoot 'System32\robocopy.exe'
    if (Test-Path -LiteralPath $robocopy) {
        $robocopyArgs = @(
            $SourcePath, $TargetPath,
            '/E', '/COPY:DAT', '/R:2', '/W:2',
            '/XD', '.git', 'node_modules',
            '/XF', '*.log',
            '/NFL', '/NDL', '/NJH', '/NJS', '/NP'
        )
        & $robocopy @robocopyArgs | Out-Null
        $copyCode = $LASTEXITCODE
        # Robocopy uses 0-7 for success (including "files copied") and 8+ for
        # real failures.
        if ($copyCode -ge 8) {
            throw "robocopy failed with exit code $copyCode while staging $SourcePath to $TargetPath."
        }
        Write-Host "Staged repository to $TargetPath (robocopy code $copyCode)."
    } else {
        Copy-Item -Path (Join-Path $SourcePath '*') -Destination $TargetPath -Recurse -Force
        Write-Host "Staged repository to $TargetPath."
    }
} elseif ($sameTree) {
    Write-Host "Repository already in place at $TargetPath."
}

if (-not (Test-Path -LiteralPath $taskScript)) {
    throw "first-boot.ps1 is missing from the staged tree: $taskScript"
}

$toolsDir = Join-Path $FleetRoot 'tools'
$missingTools = @()
foreach ($tool in @('opencode.exe', 'bun.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $toolsDir $tool))) { $missingTools += $tool }
}
if ($missingTools.Count -gt 0) {
    Write-Host "Warning: not staged under $toolsDir : $($missingTools -join ', ')." -ForegroundColor Yellow
    Write-Host 'First boot uses -SkipOpenCodeInstall. Stage machine-wide copies or make sure the resolved per-user tools survive sysprep.' -ForegroundColor Yellow
}

# --- Template -------------------------------------------------------------
if ($TemplatePath) {
    $TemplatePath = Resolve-FleetPath -Path $TemplatePath -Base (Get-Location).Path
    if (-not (Test-Path -LiteralPath $TemplatePath)) {
        throw "TemplatePath not found: $TemplatePath"
    }
    Copy-Item -LiteralPath $TemplatePath -Destination $templateTarget -Force
    Write-Host "Installed template from $TemplatePath."
} elseif (-not (Test-Path -LiteralPath $templateTarget)) {
    $example = Join-Path $TargetPath 'windows\fleet.example.json'
    if (-not (Test-Path -LiteralPath $example)) {
        $example = Join-Path $PSScriptRoot 'fleet.example.json'
    }
    if (Test-Path -LiteralPath $example) {
        Copy-Item -LiteralPath $example -Destination $templateTarget -Force
        Write-Host "Created template from $example."
    } else {
        $defaults = Get-FleetConfig -Path ''
        [void](Write-FleetJson -Path $templateTarget -Object $defaults)
        Write-Host 'Created template from built-in defaults.'
    }
}

# Validate before the image is captured, not at first boot.
[void](Get-FleetConfig -Path $templateTarget)

# --- Settings -------------------------------------------------------------
$defaultSettings = [ordered]@{
    SchemaVersion           = 1
    TemplatePath            = $templateTarget
    ConfigShare             = ''
    StatusShare             = ''
    MaxAttempts             = 3
    BootstrapTimeoutMinutes = 30
    KeepTask                = $false
    TaskName                = 'OpenCodeFleet First Boot'
}
$settings = $defaultSettings

if (-not $Force -and (Test-Path -LiteralPath $settingsPath)) {
    try {
        $loaded = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
    } catch {
        throw "Could not parse existing first-boot settings '$settingsPath': $($_.Exception.Message). Use -Force to replace them."
    }
    foreach ($property in $loaded.PSObject.Properties) {
        if ($settings.Keys -notcontains $property.Name) {
            throw "Unknown first-boot setting '$($property.Name)' in '$settingsPath'. Use -Force to replace it."
        }
        $settings[$property.Name] = $property.Value
    }
}

if ($PSBoundParameters.ContainsKey('ConfigShare')) { $settings.ConfigShare = $ConfigShare }
if ($PSBoundParameters.ContainsKey('StatusShare')) { $settings.StatusShare = $StatusShare }
if ($PSBoundParameters.ContainsKey('MaxAttempts')) { $settings.MaxAttempts = $MaxAttempts }
if ($PSBoundParameters.ContainsKey('BootstrapTimeoutMinutes')) { $settings.BootstrapTimeoutMinutes = $BootstrapTimeoutMinutes }
if ($PSBoundParameters.ContainsKey('TaskName')) { $settings.TaskName = $TaskName }
if ($PSBoundParameters.ContainsKey('KeepTask')) { $settings.KeepTask = [bool]$KeepTask }

$settings.TemplatePath = $templateTarget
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
$settings.ConfigShare = Resolve-FleetFirstBootShare -Path ([string]$settings.ConfigShare)
$settings.StatusShare = Resolve-FleetFirstBootShare -Path ([string]$settings.StatusShare)
$settings = [pscustomobject]$settings
[void](Write-FleetJson -Path $settingsPath -Object $settings)
Write-Host "Wrote first-boot settings to $settingsPath."

# --- Scheduled task -------------------------------------------------------
$actionArguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -SettingsPath "{1}"' -f $taskScript, $settingsPath
$action = New-ScheduledTaskAction -Execute $powerShell -Argument $actionArguments
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Highest
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
$taskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Hours 2) `
    -Hidden
$description = 'OpenCode Fleet first-boot personalization (v1). Generated by install-first-boot.ps1.'

Register-ScheduledTask -TaskName ([string]$settings.TaskName) -Action $action -Trigger $trigger `
    -Principal $principal -Settings $taskSettings -Description $description -Force | Out-Null
Write-Host "Registered task '$($settings.TaskName)' for $User at logon (highest privileges)."

if ($RunNow) {
    try {
        Start-ScheduledTask -TaskName ([string]$settings.TaskName) -ErrorAction Stop
        Write-Host "Started '$($settings.TaskName)'. The user must be logged on for an interactive task to run."
    } catch {
        Write-Host "Task registered but could not start now: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host 'It will run at the next logon of the configured user.' -ForegroundColor Yellow
    }
}

Write-Host ''
Write-Host 'First boot will:'
Write-Host '  1. generate C:\ProgramData\OpenCodeFleet\config\fleet.json for this PC;'
Write-Host '  2. run bootstrap.ps1 -SkipWinget -SkipOpenCodeInstall;'
Write-Host '  3. verify the stack and write ready.json locally and to the status share;'
Write-Host '  4. remove this task on success, or retry at the next logon.'
Write-Host ''
Write-Host "Edit $templateTarget to change lab defaults (lowercase placeholders: {machine}, {sam}, {user}, {userhome})."
Write-Host "Check the share with: powershell -ExecutionPolicy Bypass -File `"$(Join-Path $PSScriptRoot 'collect-fleet-status.ps1')`" -StatusShare <status-share>"