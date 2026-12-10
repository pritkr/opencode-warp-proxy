#requires -Version 5.1
# Fixture test for collect-fleet-status.ps1.
# Usage (from the repository root): pwsh tests/collector.test.ps1
param([string]$Path = (Join-Path $PSScriptRoot '..\windows'))

$ErrorActionPreference = 'Stop'
. (Join-Path $Path 'lib\first-boot.ps1')

$bad = 0
function Assert-Equal {
    param([string]$Name, $Expected, $Actual)
    if ($Expected -ceq $Actual) {
        Write-Output "PASS $Name"
    } else {
        $script:bad++
        Write-Output "FAIL $Name (expected '$Expected', got '$Actual')"
    }
}

$root = Join-Path ([System.IO.Path]::GetTempPath()) ('fleet-collector-test-' + [guid]::NewGuid().ToString('N'))
$share = Join-Path $root 'status'
$outDir = Join-Path $root 'out'
New-Item -ItemType Directory -Path $share, $outDir -Force | Out-Null
try {
    $now = (Get-Date).ToUniversalTime().ToString('o')
    Write-FleetFirstBootStatus -Path (Join-Path $share 'LAB-01.json') -Status ([pscustomobject][ordered]@{
            ComputerName = 'LAB-01'; Status = 'success'; Attempts = 1; CompletedUtc = $now
            VerifyFailures = 0; VerifyWarnings = 0; Error = ''
        })
    Write-FleetFirstBootStatus -Path (Join-Path $share 'LAB-02.json') -Status ([pscustomobject][ordered]@{
            ComputerName = 'LAB-02'; Status = 'failed'; Attempts = 2; CompletedUtc = $now
            VerifyFailures = 1; VerifyWarnings = 0; Error = 'bootstrap failed'
        })
    Set-Content -LiteralPath (Join-Path $share 'LAB-03.json') -Value 'not json' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $share 'manifest.json') -Value '{"foo":"bar"}' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $outDir 'expected.txt') -Value @('LAB-01', 'LAB-02', 'LAB-03', 'LAB-04') -Encoding UTF8

    $exe = (Get-Process -Id $PID).Path
    $collector = Join-Path $Path 'collect-fleet-status.ps1'
    $output = & $exe -NoProfile -File $collector -StatusShare $share `
        -ExpectedMachinesFile (Join-Path $outDir 'expected.txt') `
        -OutFile (Join-Path $outDir 'fleet-status.csv') -Json 2>&1 | Out-String
    $exitCode = $LASTEXITCODE

    Assert-Equal 'collector exits 1 when a machine needs attention' 1 $exitCode
    $summary = $output | ConvertFrom-Json
    Assert-Equal 'all reported and missing machines are counted' 4 $summary.Total
    Assert-Equal 'one healthy machine is counted' 1 $summary.Healthy
    Assert-Equal 'three machines need attention' 3 $summary.Bad
    Assert-Equal 'the missing expected machine is counted' 1 $summary.Missing
    Assert-Equal 'unrelated JSON is ignored' 0 @($summary.Records | Where-Object { $_.Machine -eq 'manifest' }).Count
    Assert-Equal 'a successful recent status is not stale' 'success' @($summary.Records | Where-Object { $_.Machine -eq 'LAB-01' })[0].Status
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

exit $bad