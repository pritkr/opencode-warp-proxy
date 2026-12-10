#requires -Version 5.1
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json')
)

$ErrorActionPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

$logFile = Join-Path $FleetLogDir 'opencode-supervisor.log'

function Write-SupervisorLog {
    param([string]$Message, [string]$Level = 'INFO')
    Write-FleetLog -Message $Message -Level $Level -LogFile $logFile
}

$lastStateError = $false
$restartDelay = 5
while ($true) {
    $state = Get-FleetState -Path $ConfigPath
    if (-not $state) {
        if (-not $lastStateError) {
            Write-SupervisorLog "State file is missing or unreadable: $ConfigPath" 'ERROR'
            $lastStateError = $true
        }
        Start-Sleep -Seconds 60
        continue
    }
    $lastStateError = $false
    if ([long]$state.LogMaxBytes -gt 0) { $FleetLogMaxBytes = [long]$state.LogMaxBytes }

    $opencode = [string]$state.OpenCodeExe
    if (-not $opencode -or -not (Test-Path -LiteralPath $opencode)) {
        Write-SupervisorLog "OpenCode executable not found: $opencode" 'ERROR'
        Start-Sleep -Seconds 60
        continue
    }

    if (Test-FleetOpenCodeHealth -State $state) {
        Start-Sleep -Seconds 30
        continue
    }

    Write-SupervisorLog 'Starting OpenCode service (opencode serve --service).'
    $startedAt = Get-Date
    try {
        Push-Location -LiteralPath $state.OpenCodeHome
        & $opencode serve --service
        $exitCode = $LASTEXITCODE
        Pop-Location
        Write-SupervisorLog "OpenCode exited with code $exitCode." 'WARN'
    } catch {
        try { Pop-Location } catch {}
        Write-SupervisorLog "OpenCode failed to start: $($_.Exception.Message)" 'ERROR'
    }
    # A server that ran for a while is a normal restart; one that dies in
    # seconds is a crash loop. Back off so it cannot spin forever.
    $ranFor = ((Get-Date) - $startedAt).TotalSeconds
    if ($ranFor -ge 120) { $restartDelay = 5 } else { $restartDelay = [Math]::Min(60, $restartDelay * 2) }
    Write-SupervisorLog "Restarting in $restartDelay seconds."
    Start-Sleep -Seconds $restartDelay
}
