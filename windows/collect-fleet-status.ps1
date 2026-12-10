#requires -Version 5.1
# Summarize first-boot ready.json files from the lab status share.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StatusShare,
    [string]$OutFile = '',
    [string[]]$ExpectedMachines = @(),
    [string]$ExpectedMachinesFile = '',
    [int]$StaleMinutes = 240,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'
$share = [Environment]::ExpandEnvironmentVariables($StatusShare).TrimEnd('\')
if (-not (Test-Path -LiteralPath $share)) {
    throw "Status share not reachable: $share"
}

$expected = New-Object System.Collections.Generic.List[string]
foreach ($machine in $ExpectedMachines) {
    if (-not [string]::IsNullOrWhiteSpace($machine)) { $expected.Add($machine.Trim().ToUpperInvariant()) }
}
if ($ExpectedMachinesFile) {
    if (-not (Test-Path -LiteralPath $ExpectedMachinesFile)) {
        throw "ExpectedMachinesFile not found: $ExpectedMachinesFile"
    }
    foreach ($line in Get-Content -LiteralPath $ExpectedMachinesFile) {
        $name = $line.Trim()
        if ($name -and -not $name.StartsWith('#')) { $expected.Add($name.ToUpperInvariant()) }
    }
}

$records = New-Object System.Collections.Generic.List[object]
$seen = @{}
foreach ($file in Get-ChildItem -LiteralPath $share -Filter '*.json' -File -ErrorAction Stop) {
    $status = $null
    $machine = $file.BaseName
    try {
        $status = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
        # Ignore unrelated JSON (an admin export, a manifest) instead of
        # reporting it as a broken machine. Status writers are atomic, so a
        # status file that parses but has no Status is not a partial write.
        if ($null -eq $status.PSObject.Properties['Status'] -or [string]::IsNullOrWhiteSpace([string]$status.Status)) {
            continue
        }
        if ($status.ComputerName) { $machine = [string]$status.ComputerName }

        $completed = $null
        $completedRaw = $status.CompletedUtc
        if ($completedRaw -is [datetime]) {
            # PowerShell 7's ConvertFrom-Json converts ISO strings to DateTime;
            # Windows PowerShell 5.1 leaves them as strings.
            $completed = $completedRaw.ToUniversalTime()
        } elseif ($completedRaw -is [datetimeoffset]) {
            $completed = $completedRaw.UtcDateTime
        } elseif ($completedRaw) {
            try {
                $completed = [datetime]::Parse([string]$completedRaw,
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::RoundtripKind)
            } catch {
            }
        }
        $ageMinutes = $null
        if ($null -ne $completed) {
            $ageMinutes = [math]::Round(((Get-Date).ToUniversalTime() - $completed.ToUniversalTime()).TotalMinutes, 0)
        }
        $statusText = [string]$status.Status
        if ([string]::IsNullOrWhiteSpace($statusText)) { $statusText = 'unknown' }
        $stale = ($StaleMinutes -gt 0 -and $null -ne $ageMinutes -and $ageMinutes -gt $StaleMinutes)
        if ($stale -and $statusText -eq 'success') { $statusText = 'stale' }
        $healthy = ($statusText -eq 'success')
        $completedText = ''
        if ($null -ne $completed) { $completedText = $completed.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }
        $verifyFailures = 0
        if ($null -ne $status.VerifyFailures) { $verifyFailures = [int]$status.VerifyFailures }
        $verifyWarnings = 0
        if ($null -ne $status.VerifyWarnings) { $verifyWarnings = [int]$status.VerifyWarnings }
        $verifyText = ('{0} fail / {1} warn' -f $verifyFailures, $verifyWarnings)
        $errorText = [string]$status.Error
        if ($healthy) { $errorText = '' }
        $records.Add([pscustomobject]@{
                Machine    = $machine
                Status     = $statusText
                Healthy    = $healthy
                Stale      = $stale
                Attempts   = $status.Attempts
                Completed  = $completedText
                AgeMinutes = $ageMinutes
                Verify     = $verifyText
                Error      = $errorText
                File       = $file.FullName
            })
        $seen[$machine.ToUpperInvariant()] = $true
    } catch {
        $records.Add([pscustomobject]@{
                Machine    = $machine
                Status     = 'invalid'
                Healthy    = $false
                Stale      = $false
                Attempts   = $null
                Completed  = ''
                AgeMinutes = $null
                Verify     = ''
                Error      = $_.Exception.Message
                File       = $file.FullName
            })
        $seen[$machine.ToUpperInvariant()] = $true
    }
}

$expectedUnique = @($expected | Select-Object -Unique)
$missing = New-Object System.Collections.Generic.List[object]
foreach ($machine in $expectedUnique) {
    if (-not $seen.ContainsKey($machine)) {
        $missing.Add([pscustomobject]@{
                Machine    = $machine
                Status     = 'missing'
                Healthy    = $false
                Stale      = $false
                Attempts   = $null
                Completed  = ''
                AgeMinutes = $null
                Verify     = ''
                Error      = 'no status file'
                File       = ''
            })
    }
}

$allList = New-Object System.Collections.Generic.List[object]
foreach ($record in $records) { $allList.Add($record) }
foreach ($record in $missing) { $allList.Add($record) }
$all = $allList.ToArray()
$bad = @($all | Where-Object { -not $_.Healthy })
$healthy = @($all | Where-Object { $_.Healthy })

if ($OutFile) {
    $outDir = Split-Path -Parent $OutFile
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $csvRows = $all | Select-Object Machine, Status, Healthy, Stale, Attempts, Completed, AgeMinutes, Verify, Error
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $csvRows | Export-Csv -LiteralPath $OutFile -Encoding UTF8
    } else {
        $csvRows | Export-Csv -LiteralPath $OutFile -NoTypeInformation -Encoding UTF8
    }
}

$summary = [pscustomobject][ordered]@{
    GeneratedUtc       = (Get-Date).ToUniversalTime().ToString('o')
    StatusShare        = $share
    Total              = $all.Count
    Healthy            = $healthy.Count
    Bad                = $bad.Count
    Missing            = $missing.Count
    Expected           = $expectedUnique.Count
    StaleMinutes       = $StaleMinutes
    Records            = $all
}

if ($Json) {
    $summary | ConvertTo-Json -Depth 6
} else {
    if ($all.Count -gt 0) {
        $all |
            Select-Object Machine, Status, Attempts, Completed, AgeMinutes, Verify, Error |
            Format-Table -AutoSize |
            Out-Host
    }
    Write-Host ''
    Write-Host ("{0} reported, {1} healthy, {2} needing attention, {3} missing (expected {4})." -f $all.Count, $healthy.Count, $bad.Count, $missing.Count, $expected.Count)
    if ($bad.Count -gt 0) {
        Write-Host 'Machines needing attention:' -ForegroundColor Yellow
        foreach ($record in $bad) {
            Write-Host ("  {0}: {1} {2}" -f $record.Machine, $record.Status, $record.Error) -ForegroundColor Yellow
        }
    }
    if ($OutFile) { Write-Host "CSV written to $OutFile" }
}

if ($all.Count -eq 0 -or $bad.Count -gt 0) { exit 1 }
exit 0