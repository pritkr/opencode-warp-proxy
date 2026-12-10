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
while ($true) {
    $state = Get-FleetState -Path $ConfigPath
    if (-not $state) {
        if (-not $lastStateError) {
            Write-SupervisorLog "State file not found: $ConfigPath" 'ERROR'
            $lastStateError = $true
        }
        Start-Sleep -Seconds 60
        continue
    }
    $lastStateError = $false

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
    try {
        Push-Location -LiteralPath $state.OpenCodeHome
        & $opencode serve --service
        $exitCode = $LASTEXITCODE
        Pop-Location
        Write-SupervisorLog "OpenCode exited with code $exitCode; restarting in 10 seconds." 'WARN'
    } catch {
        try { Pop-Location } catch {}
        Write-SupervisorLog "OpenCode failed to start: $($_.Exception.Message)" 'ERROR'
    }
    Start-Sleep -Seconds 10
}
