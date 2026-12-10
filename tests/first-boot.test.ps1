#requires -Version 5.1
# Pure-logic tests for the first-boot personalization layer.
# Usage (from the repository root): pwsh tests/first-boot.test.ps1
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

function Assert-True {
    param([string]$Name, $Condition)
    if ($Condition) {
        Write-Output "PASS $Name"
    } else {
        $script:bad++
        Write-Output "FAIL $Name"
    }
}

function Assert-Throws {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action
        $script:bad++
        Write-Output "FAIL $Name (no exception)"
    } catch {
        Write-Output "PASS $Name"
    }
}

$base = [pscustomobject][ordered]@{
    MachineName             = 'REFERENCE'
    OpenCodePort            = 4096
    OpenCodeHostname        = '127.0.0.1'
    OpenCodeUser            = 'REFERENCE\olduser'
    OpenCodeHome            = 'C:\Users\olduser'
    EnableSsh               = $true
    SshListenAddress        = '127.0.0.1'
    SshAuthorizedKeysFile   = ''
    EnableTunnel            = $false
    TunnelHostname          = 'oc-{sam}.lab.example'
    SshHostname             = '{machine}.lab.example'
    TunnelTokenFile         = ''
    WatchdogIntervalSeconds = 60
    LogMaxBytes             = 5242880
}

$overlay = [pscustomobject]@{
    OpenCodePort   = 5000
    EnableTunnel   = $true
    TunnelHostname = '{sam}-{machine}.lab.example'
}

$config = New-FleetFirstBootConfig -Base $base -Overlay $overlay `
    -MachineName 'LAB-07' -UserName 'LAB-07\labuser' -UserHome 'C:\Users\labuser'

Assert-Equal 'overlay overrides a template value' 5000 $config.OpenCodePort
Assert-Equal 'machine identity always comes from the machine' 'LAB-07' $config.MachineName
Assert-Equal 'user identity always comes from the running user' 'LAB-07\labuser' $config.OpenCodeUser
Assert-Equal 'profile path always comes from the running user' 'C:\Users\labuser' $config.OpenCodeHome
Assert-Equal 'placeholders expand sam and machine' 'labuser-LAB-07.lab.example' $config.TunnelHostname
Assert-Equal 'placeholders expand machine only' 'LAB-07.lab.example' $config.SshHostname
Assert-Equal 'overlay booleans survive' $true $config.EnableTunnel
Assert-True 'port stays an integer' ($config.OpenCodePort -is [int])
Assert-True 'boolean stays a boolean' ($config.EnableSsh -is [bool])
Assert-Equal 'base object is not mutated' 'REFERENCE' $base.MachineName

Assert-Throws 'unknown overlay key is rejected' {
    New-FleetFirstBootConfig -Base $base -Overlay ([pscustomobject]@{ NotAFleetKey = 1 }) `
        -MachineName 'LAB-07' -UserName 'LAB-07\labuser' -UserHome 'C:\Users\labuser'
}

Assert-Equal 'placeholder helper replaces all tokens' 'LAB-07|labuser|LAB-07\labuser|C:\Users\labuser' `
    (Expand-FleetFirstBootPlaceholders -Value '{machine}|{sam}|{user}|{userhome}' `
        -MachineName 'LAB-07' -UserName 'LAB-07\labuser' -Sam 'labuser' -UserHome 'C:\Users\labuser')

Assert-Equal 'no state means run' 'run' (Get-FleetFirstBootDecision -State $null -MaxAttempts 3)
Assert-Equal 'success is not retried' 'skip-success' `
    (Get-FleetFirstBootDecision -State ([pscustomobject]@{ Status = 'success'; Attempts = 1 }) -MaxAttempts 3)
Assert-Equal 'a retryable failure runs again' 'run' `
    (Get-FleetFirstBootDecision -State ([pscustomobject]@{ Status = 'failed'; Attempts = 2 }) -MaxAttempts 3)
Assert-Equal 'the last attempt is exhausted' 'skip-exhausted' `
    (Get-FleetFirstBootDecision -State ([pscustomobject]@{ Status = 'failed'; Attempts = 3 }) -MaxAttempts 3)
Assert-Equal 'an interrupted final attempt is retried' 'run' `
    (Get-FleetFirstBootDecision -State ([pscustomobject]@{ Status = 'running'; Attempts = 3 }) -MaxAttempts 3)
Assert-Equal 'force retry overrides success' 'run' `
    (Get-FleetFirstBootDecision -State ([pscustomobject]@{ Status = 'success'; Attempts = 1 }) -MaxAttempts 3 -ForceRetry)

Assert-Equal 'empty share stays empty' '' (Resolve-FleetFirstBootShare -Path '')
Assert-Equal 'UNC trailing slash is trimmed' '\\server\share' (Resolve-FleetFirstBootShare -Path '\\server\share\')
Assert-Throws 'a relative share is rejected' { Resolve-FleetFirstBootShare -Path 'relative\share' }

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('fleet-first-boot-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
try {
    $statusPath = Join-Path $tempRoot 'ready.json'
    $status = [pscustomobject][ordered]@{ ComputerName = 'LAB-07'; Status = 'success'; Attempts = 1; Detail = 'first' }
    Write-FleetFirstBootStatus -Path $statusPath -Status $status
    $read = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
    Assert-Equal 'status file round-trips the machine' 'LAB-07' $read.ComputerName
    Assert-Equal 'status file round-trips the status' 'success' $read.Status

    $status.Status = 'degraded'
    $status.Detail = 'second'
    Write-FleetFirstBootStatus -Path $statusPath -Status $status
    $read = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
    Assert-Equal 'status file is replaced atomically' 'degraded' $read.Status
    Assert-Equal 'replacement carries the new content' 'second' $read.Detail
    Assert-Equal 'no temporary status files are left behind' 0 @(Get-ChildItem -LiteralPath $tempRoot -Filter '*.tmp').Count
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

exit $bad