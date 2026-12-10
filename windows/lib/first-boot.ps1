#requires -Version 5.1
# Pure helpers for the first-boot personalization wrapper.
# Keep this file free of Windows-only APIs so the tests can run on any pwsh.

function Expand-FleetFirstBootPlaceholders {
    param(
        [AllowNull()][AllowEmptyString()][string]$Value,
        [string]$MachineName = '',
        [string]$UserName = '',
        [string]$Sam = '',
        [string]$UserHome = ''
    )
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    $text = $text.Replace('{machine}', $MachineName)
    $text = $text.Replace('{user}', $UserName)
    $text = $text.Replace('{sam}', $Sam)
    $text = $text.Replace('{userhome}', $UserHome)
    return $text
}

function New-FleetFirstBootConfig {
    param(
        [Parameter(Mandatory = $true)]$Base,
        $Overlay = $null,
        [Parameter(Mandatory = $true)][string]$MachineName,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$UserHome
    )

    # Base is the object returned by Get-FleetConfig, so its property set is the
    # authoritative key list. The overlay must not be able to introduce a key
    # that bootstrap would reject later on the machine.
    $known = @($Base.PSObject.Properties.Name)
    $values = [ordered]@{}
    foreach ($name in $known) { $values[$name] = $Base.$name }

    if ($null -ne $Overlay) {
        foreach ($property in $Overlay.PSObject.Properties) {
            if ($known -notcontains $property.Name) {
                throw "Unknown fleet config key '$($property.Name)' in the per-machine overlay."
            }
            $values[$property.Name] = $property.Value
        }
    }

    # Identity always comes from the machine that is running now. A cloned image
    # cannot carry a user, profile path or hostname from the reference machine.
    $values['MachineName'] = $MachineName
    $values['OpenCodeUser'] = $UserName
    $values['OpenCodeHome'] = $UserHome

    $sam = (($UserName -split '\\')[-1] -split '@')[0]
    foreach ($name in $known) {
        if ($values[$name] -is [string]) {
            $values[$name] = Expand-FleetFirstBootPlaceholders -Value $values[$name] `
                -MachineName $MachineName -UserName $UserName -Sam $sam -UserHome $UserHome
        }
    }

    return [pscustomobject]$values
}

function Get-FleetFirstBootDecision {
    param(
        $State,
        [int]$MaxAttempts = 3,
        [switch]$ForceRetry
    )

    if ($ForceRetry) { return 'run' }
    if ($null -eq $State) { return 'run' }

    $status = [string]$State.Status
    if ($status -eq 'success') { return 'skip-success' }
    if ($status -eq 'exhausted') { return 'skip-exhausted' }
    # A running state means the previous process died before it could record a
    # result. Retry that interrupted attempt even if it used the last slot; the
    # bootstrap is idempotent and Task Scheduler bounds the execution time.
    if ($status -eq 'running') { return 'run' }

    $attempts = 0
    if ($null -ne $State.Attempts) { $attempts = [int]$State.Attempts }
    if ($attempts -ge $MaxAttempts) { return 'skip-exhausted' }
    return 'run'
}

function Resolve-FleetFirstBootShare {
    param([AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if (-not ($expanded.StartsWith('\\') -or [System.IO.Path]::IsPathRooted($expanded))) {
        throw "Share path must be absolute or UNC: $Path"
    }
    if ($expanded -match '^[A-Za-z]:\\$') { return $expanded }
    return $expanded.TrimEnd('\')
}

function Read-FleetFirstBootJson {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Write-FleetFirstBootStatus {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Status
    )

    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $json = ($Status | ConvertTo-Json -Depth 8) + "`n"
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $temp = $Path + '.' + $PID + '.tmp'
    try {
        [System.IO.File]::WriteAllText($temp, $json, $utf8)
        if (Test-Path -LiteralPath $Path) {
            try {
                # Atomic on NTFS and supported by SMB3; the fallback below is
                # only for shares or filesystems that reject File.Replace.
                [System.IO.File]::Replace($temp, $Path, $null)
            } catch {
                Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
                Move-Item -LiteralPath $temp -Destination $Path -Force
            }
        } else {
            Move-Item -LiteralPath $temp -Destination $Path -Force
        }
    } finally {
        if (Test-Path -LiteralPath $temp) {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        }
    }
}