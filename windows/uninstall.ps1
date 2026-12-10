#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json'),
    [switch]$RemoveUserFiles,
    [switch]$RemoveTunnel,
    [switch]$RemoveSsh,
    [switch]$KeepLogs,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

if (-not (Test-FleetAdmin)) {
    throw 'Run uninstall.ps1 from an elevated PowerShell window.'
}

$state = Get-FleetState -Path $ConfigPath
if (-not $state) {
    Write-Host "State file not found: $ConfigPath" -ForegroundColor Yellow
    Write-Host 'Removing known scheduled tasks and the fleet directory anyway.' -ForegroundColor Yellow
}

if (-not $Force) {
    Write-Host 'This removes the OpenCode Fleet scheduled tasks, supervisors, tunnel service (only with -RemoveTunnel),'
    Write-Host 'and the protected payload under C:\ProgramData\OpenCodeFleet.'
    $answer = Read-Host 'Continue? [y/N]'
    if ($answer -notmatch '^(y|yes)$') {
        Write-Host 'Cancelled.'
        exit 1
    }
}

function Remove-FleetTask {
    param([string]$Name)
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $task) { return }
    try {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $Name -TimeoutSeconds 10 | Out-Null
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false
        Write-Host "Removed scheduled task: $Name" -ForegroundColor Green
    } catch {
        Write-Host "Could not remove scheduled task $Name : $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Stop the watchdog first so it cannot restart anything during removal.
Remove-FleetTask -Name $FleetWatchdogTask
Remove-FleetTask -Name $FleetOpenCodeTask
Remove-FleetTask -Name $FleetPrivoxyTask

if ($state) {
    if ($state.OpenCodeExe -and (Test-Path -LiteralPath $state.OpenCodeExe)) {
        & $state.OpenCodeExe service stop 2>&1 | Out-Null
    }
    Stop-FleetProcessByCommandLine -Pattern 'serve\s+--service'

    if ($state.PrivoxyConf) {
        $winConf = [System.IO.Path]::GetFullPath([string]$state.PrivoxyConf)
        Get-CimInstance Win32_Process -Filter "Name='privoxy.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and ($_.CommandLine.IndexOf($winConf, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) } |
            ForEach-Object {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
            }
    }

    if ($RemoveTunnel) {
        $cloudflared = [string]$state.CloudflaredExe
        if (-not $cloudflared -or -not (Test-Path -LiteralPath $cloudflared)) {
            $cloudflared = Resolve-FleetCloudflared
        }
        if ($cloudflared -and (Test-Path -LiteralPath $cloudflared)) {
            & $cloudflared service uninstall 2>&1 | Out-Null
            Write-Host 'Removed the cloudflared service.' -ForegroundColor Green
        }
    } elseif (Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue) {
        Write-Host 'Left the Cloudflared service installed (use -RemoveTunnel to remove it).' -ForegroundColor Yellow
    }

    if ($RemoveSsh) {
        $ruleName = 'OpenCodeFleet SSH'
        if (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue) {
            Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        }
        $backup = Join-Path $env:ProgramData 'SSH\sshd_config.opencode-fleet.bak'
        if (Test-Path -LiteralPath $backup) {
            Copy-Item -LiteralPath $backup -Destination (Join-Path $env:ProgramData 'SSH\sshd_config') -Force
            Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
        }
        Stop-Service -Name 'sshd' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'sshd' -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Host 'Stopped and disabled sshd; restored the pre-fleet sshd_config if a backup existed.' -ForegroundColor Green
    }

    # Remove the persisted proxy env from OpenCode even if the service stays.
    $serviceConfigPath = Join-Path $state.OpenCodeHome '.config\opencode\service.json'
    if (Test-Path -LiteralPath $serviceConfigPath) {
        try {
            $svc = Get-Content -LiteralPath $serviceConfigPath -Raw | ConvertFrom-Json
            if ($svc.env) {
                foreach ($key in @('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'NO_PROXY')) {
                    $property = $svc.env.PSObject.Properties[$key]
                    if ($property) { $svc.env.PSObject.Properties.Remove($key) }
                }
                [void](Write-FleetJson -Path $serviceConfigPath -Object $svc)
                Set-FleetPrivateAcl -Path $serviceConfigPath
                Write-Host 'Cleared proxy environment from the OpenCode service config.' -ForegroundColor Green
            }
        } catch {
            Write-Host "Could not update $serviceConfigPath : $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    if ($RemoveUserFiles) {
        $plugin = Join-Path $state.OpenCodeHome '.config\opencode\plugins\privacy-shield.js'
        $proxy = Join-Path $state.OpenCodeHome '.local\bin\opencode-proxy'
        $proxyCmd = Join-Path $state.OpenCodeHome '.local\bin\opencode-proxy.cmd'
        $privoxyConf = Join-Path $state.OpenCodeHome '.config\opencode\privoxy.conf'
        foreach ($file in @($plugin, $proxy, $proxyCmd, $privoxyConf)) {
            if (Test-Path -LiteralPath $file) {
                Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                Write-Host "Removed $file" -ForegroundColor Green
            }
        }
    }
}

if ($KeepLogs -and (Test-Path -LiteralPath $FleetLogDir)) {
    $backup = Join-Path $env:ProgramData ('OpenCodeFleet-logs-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Copy-Item -LiteralPath $FleetLogDir -Destination $backup -Recurse -Force
    Write-Host "Logs saved to $backup" -ForegroundColor Green
}

if (Test-Path -LiteralPath $FleetRoot) {
    Remove-Item -LiteralPath $FleetRoot -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $FleetRoot) {
        Write-Host "Could not fully remove $FleetRoot ; remove it manually after a reboot." -ForegroundColor Yellow
    } else {
        Write-Host "Removed $FleetRoot" -ForegroundColor Green
    }
}

Write-Host ''
Write-Host 'OpenCode Fleet uninstalled.' -ForegroundColor Green
Write-Host 'Packages installed by bootstrap (Git, WARP, Privoxy, Bun, OpenCode, cloudflared) were left in place.'
Write-Host 'Remove them with winget if this machine no longer needs them:'
Write-Host '  winget uninstall --id SST.opencode -e'
Write-Host '  winget uninstall --id Privoxy.Privoxy -e'
Write-Host '  winget uninstall --id Cloudflare.Warp -e'
Write-Host '  winget uninstall --id Oven-sh.Bun -e'
Write-Host '  winget uninstall --id Git.Git -e'
exit 0
