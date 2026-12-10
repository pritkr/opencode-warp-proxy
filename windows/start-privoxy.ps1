#requires -Version 5.1
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json')
)

$ErrorActionPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

$logFile = Join-Path $FleetLogDir 'privoxy-supervisor.log'

function Write-PrivoxyLog {
    param([string]$Message, [string]$Level = 'INFO')
    Write-FleetLog -Message $Message -Level $Level -LogFile $logFile
}

$lastStateError = $false
while ($true) {
    $state = Get-FleetState -Path $ConfigPath
    if (-not $state) {
        if (-not $lastStateError) {
            Write-PrivoxyLog "State file not found: $ConfigPath" 'ERROR'
            $lastStateError = $true
        }
        Start-Sleep -Seconds 60
        continue
    }
    $lastStateError = $false

    $privoxy = [string]$state.PrivoxyExe
    $config = [string]$state.PrivoxyConf
    if (-not $privoxy -or -not (Test-Path -LiteralPath $privoxy)) {
        Write-PrivoxyLog "Privoxy executable not found: $privoxy" 'ERROR'
        Start-Sleep -Seconds 60
        continue
    }
    if (-not $config -or -not (Test-Path -LiteralPath $config)) {
        Write-PrivoxyLog "Privoxy config not found: $config" 'ERROR'
        Start-Sleep -Seconds 60
        continue
    }

    if (Test-FleetTcpPort -Port $FleetProxyPort) {
        Start-Sleep -Seconds 30
        continue
    }

    Write-PrivoxyLog "Starting Privoxy with $config"
    try {
        & $privoxy $config
        Write-PrivoxyLog "Privoxy exited; restarting in 5 seconds." 'WARN'
    } catch {
        Write-PrivoxyLog "Privoxy failed to start: $($_.Exception.Message)" 'ERROR'
    }
    Start-Sleep -Seconds 5
}
