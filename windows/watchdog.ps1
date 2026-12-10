#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json'),
    [switch]$Once
)

$ErrorActionPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

$logFile = Join-Path $FleetLogDir 'watchdog.log'
$script:Changes = New-Object System.Collections.Generic.List[string]

function Write-WatchdogLog {
    param([string]$Message, [string]$Level = 'INFO')
    Write-FleetLog -Message $Message -Level $Level -LogFile $logFile
}

function Add-Change {
    param([string]$Message)
    $script:Changes.Add($Message) | Out-Null
    Write-WatchdogLog $Message 'WARN'
}

function Get-FleetWarpService {
    return Get-Service -Name 'CloudflareWARP', 'warp-svc' -ErrorAction SilentlyContinue | Select-Object -First 1
}

function Invoke-Warp {
    param([string[]]$Arguments)
    if (-not $script:State.WarpCli -or -not (Test-Path -LiteralPath $script:State.WarpCli)) {
        return @{ ExitCode = 127; Output = 'warp-cli not found' }
    }
    $output = & $script:State.WarpCli --accept-tos @Arguments 2>&1 | Out-String
    return @{ ExitCode = $LASTEXITCODE; Output = $output }
}

function Ensure-Warp {
    if (Test-ProxyResetActive) {
        Write-WatchdogLog 'Proxy reset is active; leaving WARP alone this cycle.'
        return
    }

    $warp = Get-FleetWarpService
    if (-not $warp) {
        Write-WatchdogLog 'Cloudflare WARP service not found.' 'ERROR'
        return
    }

    if ($warp.Status -ne 'Running') {
        Add-Change "Starting Cloudflare WARP service ($($warp.Name))."
        Start-Service -Name $warp.Name -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
        $warp = Get-FleetWarpService
    }
    if (-not $warp -or $warp.Status -ne 'Running') {
        Write-WatchdogLog 'Cloudflare WARP service is not running.' 'ERROR'
        return
    }

    $status = Invoke-Warp -Arguments @('status')
    if ($status.Output -match '(?i)registration (missing|not found)|not registered|unregistered') {
        Add-Change 'WARP registration is missing; registering again.'
        Invoke-Warp -Arguments @('registration', 'new') | Out-Null
        Start-Sleep -Seconds 2
        $status = Invoke-Warp -Arguments @('status')
    }
    if ($status.ExitCode -ne 0 -or $status.Output -notmatch '(?im)^\s*(?:Status update:\s*)?Connected\s*$') {
        Add-Change 'WARP is not connected; connecting.'
        Invoke-Warp -Arguments @('connect') | Out-Null
        Start-Sleep -Seconds 3
    }

    if (-not (Test-FleetTcpPort -Port $FleetWarpPort)) {
        Add-Change "WARP proxy port $FleetWarpPort is closed; applying proxy mode."
        Invoke-Warp -Arguments @('disconnect') | Out-Null
        Start-Sleep -Milliseconds 500
        Invoke-Warp -Arguments @('mode', 'proxy') | Out-Null
        Invoke-Warp -Arguments @('proxy', 'port', "$FleetWarpPort") | Out-Null
        Invoke-Warp -Arguments @('tunnel', 'protocol', 'set', 'MASQUE') | Out-Null
        Invoke-Warp -Arguments @('tunnel', 'masque-options', 'set', 'h3-with-h2-fallback') | Out-Null
        Invoke-Warp -Arguments @('debug', 'high-timeouts', 'enable') | Out-Null
        Invoke-Warp -Arguments @('connect') | Out-Null
        if (-not (Wait-FleetTcpPort -Port $FleetWarpPort -TimeoutSeconds 20)) {
            Add-Change "WARP proxy port $FleetWarpPort is still closed; restarting the WARP service."
            Restart-Service -Name $warp.Name -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 5
            Invoke-Warp -Arguments @('mode', 'proxy') | Out-Null
            Invoke-Warp -Arguments @('proxy', 'port', "$FleetWarpPort") | Out-Null
            Invoke-Warp -Arguments @('connect') | Out-Null
            if (-not (Wait-FleetTcpPort -Port $FleetWarpPort -TimeoutSeconds 20)) {
                Write-WatchdogLog "WARP proxy port $FleetWarpPort did not open." 'ERROR'
            }
        }
    }
}

function Ensure-Privoxy {
    if (Test-ProxyResetActive) {
        Write-WatchdogLog 'Proxy reset is active; leaving Privoxy alone this cycle.'
        return
    }

    $task = Get-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-WatchdogLog "Scheduled task '$FleetPrivoxyTask' is missing. Re-run bootstrap.ps1 or install-tasks.ps1." 'ERROR'
        return
    }

    if ($task.State -ne 'Running') {
        Add-Change 'Starting the Privoxy supervisor task.'
        Start-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
    }

    if (-not (Wait-FleetTcpPort -Port $FleetProxyPort -TimeoutSeconds 15)) {
        Add-Change "Privoxy port $FleetProxyPort is closed; restarting the Privoxy task."
        Stop-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $FleetPrivoxyTask -TimeoutSeconds 10 | Out-Null
        Get-Process -Name 'privoxy' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        if (-not (Wait-FleetTcpPort -Port $FleetProxyPort -TimeoutSeconds 15)) {
            Write-WatchdogLog "Privoxy port $FleetProxyPort did not open." 'ERROR'
            return
        }
    }

    $trace = Get-FleetHttpText -Url 'https://cloudflare.com/cdn-cgi/trace' -Proxy ('http://127.0.0.1:{0}' -f $FleetProxyPort) -TimeoutSec 6
    if (-not $trace -or $trace -notmatch 'warp=on') {
        Add-Change 'Privoxy is listening but not routing through WARP; restarting it.'
        Stop-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $FleetPrivoxyTask -TimeoutSeconds 10 | Out-Null
        Get-Process -Name 'privoxy' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        Wait-FleetTcpPort -Port $FleetProxyPort -TimeoutSeconds 15 | Out-Null
        $trace = Get-FleetHttpText -Url 'https://cloudflare.com/cdn-cgi/trace' -Proxy ('http://127.0.0.1:{0}' -f $FleetProxyPort) -TimeoutSec 6
        if (-not $trace -or $trace -notmatch 'warp=on') {
            Write-WatchdogLog 'Privoxy still does not report warp=on.' 'ERROR'
        }
    }
}

function Test-ProxyResetActive {
    $tmp = Join-Path $script:State.OpenCodeHome 'AppData\Local\Temp'
    $lock = Join-Path $tmp 'opencode-proxy.lock.d'
    $flag = Join-Path $tmp 'opencode-proxy-probing.flag'
    if (-not (Test-Path -LiteralPath $lock) -and -not (Test-Path -LiteralPath $flag)) {
        return $false
    }
    $newest = $null
    foreach ($path in @($lock, $flag)) {
        if (Test-Path -LiteralPath $path) {
            $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
            if ($item -and (-not $newest -or $item.LastWriteTime -gt $newest)) { $newest = $item.LastWriteTime }
        }
    }
    if (-not $newest) { return $false }
    return ((Get-Date) - $newest).TotalMinutes -lt 10
}

function Ensure-OpenCode {
    if (Test-ProxyResetActive) {
        Write-WatchdogLog 'Proxy reset is active; skipping OpenCode checks this cycle.'
        return
    }

    $task = Get-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-WatchdogLog "Scheduled task '$FleetOpenCodeTask' is missing. Re-run bootstrap.ps1 or install-tasks.ps1." 'ERROR'
        return
    }

    if (Test-FleetOpenCodeHealth -State $script:State) {
        return
    }

    if ($task.State -ne 'Running') {
        Add-Change 'Starting the OpenCode supervisor task.'
        Start-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
        if (Test-FleetOpenCodeHealth -State $script:State) { return }
    }

    Add-Change 'OpenCode health check failed; recycling the server process.'
    Stop-FleetProcessByCommandLine -Pattern 'serve\s+--service'
    Start-Sleep -Seconds 2
    $task = Get-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') {
        # The supervisor loop may be sleeping between attempts; restart it so a
        # fresh server comes up now instead of at the next 30-60s tick.
        Stop-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $FleetOpenCodeTask -TimeoutSeconds 10 | Out-Null
    }
    Start-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 1
        if (Test-FleetOpenCodeHealth -State $script:State) { return }
    }
    Write-WatchdogLog 'OpenCode is still unhealthy after a restart.' 'ERROR'
}

function Restore-FleetFiles {
    $pluginPayload = Join-Path $FleetPayload 'privacy-shield.js'
    $pluginTarget = Join-Path $script:State.OpenCodeHome '.config\opencode\plugins\privacy-shield.js'
    if ((Test-Path -LiteralPath $pluginPayload) -and ((Get-FleetSha256 -Path $pluginPayload) -ne (Get-FleetSha256 -Path $pluginTarget))) {
        Copy-FleetFile -Source $pluginPayload -Destination $pluginTarget | Out-Null
        Grant-FleetUsers -Path $pluginTarget -Access Read
        Add-Change 'Restored privacy-shield.js from the protected payload.'
        if (-not (Test-ProxyResetActive)) {
            Stop-FleetProcessByCommandLine -Pattern 'serve\s+--service'
        }
    }

    $proxyPayload = Join-Path $FleetPayload 'opencode-proxy'
    $proxyTarget = Join-Path $script:State.OpenCodeHome '.local\bin\opencode-proxy'
    if ((Test-Path -LiteralPath $proxyPayload) -and ((Get-FleetSha256 -Path $proxyPayload) -ne (Get-FleetSha256 -Path $proxyTarget))) {
        Copy-FleetFile -Source $proxyPayload -Destination $proxyTarget -UnixLineEndings | Out-Null
        Add-Change 'Restored opencode-proxy from the protected payload.'
    }
}

function Ensure-Cloudflared {
    if (-not $script:State.EnableTunnel) { return }

    $service = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Running') {
            Add-Change 'Starting the Cloudflared service.'
            Start-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
        }
        return
    }

    $tokenFile = Join-Path $FleetConfigDir 'tunnel.token'
    if (-not (Test-Path -LiteralPath $tokenFile)) {
        Write-WatchdogLog 'Cloudflared service is missing and no tunnel token is stored.' 'ERROR'
        return
    }
    $cloudflared = [string]$script:State.CloudflaredExe
    if (-not $cloudflared -or -not (Test-Path -LiteralPath $cloudflared)) {
        Write-WatchdogLog 'Cloudflared executable not found.' 'ERROR'
        return
    }
    $token = (Get-Content -LiteralPath $tokenFile -Raw).Trim()
    if (-not $token) {
        Write-WatchdogLog 'Tunnel token file is empty.' 'ERROR'
        return
    }
    Add-Change 'Cloudflared service is missing; reinstalling it from the stored token.'
    & $cloudflared service install $token 2>&1 | Out-Null
    Start-Sleep -Seconds 3
    Start-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
}

function Ensure-Ssh {
    if (-not $script:State.EnableSsh) { return }
    $service = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-WatchdogLog 'OpenSSH Server service (sshd) is not installed.' 'WARN'
        return
    }
    if ($service.Status -ne 'Running') {
        Add-Change 'Starting the OpenSSH Server service.'
        Start-Service -Name 'sshd' -ErrorAction SilentlyContinue
    }
}

function Invoke-Heal {
    $script:Changes.Clear()
    Ensure-Warp
    Ensure-Privoxy
    # Restore payload files before the health check so a replaced plugin or
    # proxy is picked up and the server is restarted in the same cycle.
    Restore-FleetFiles
    Ensure-OpenCode
    Ensure-Cloudflared
    Ensure-Ssh

    if ($script:Changes.Count -gt 0) {
        Write-WatchdogLog ("Watchdog cycle complete; {0} change(s)." -f $script:Changes.Count) 'OK'
    }
}

$mutex = New-Object System.Threading.Mutex($false, 'Global\OpenCodeFleetWatchdog')
$hasMutex = $false
try {
    try {
        $hasMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        # The previous watchdog died without releasing the mutex. The OS has
        # already handed ownership to us; keep healing.
        $hasMutex = $true
    }
    if (-not $hasMutex) {
        Write-WatchdogLog 'Another watchdog instance is already running; exiting.' 'WARN'
        exit 0
    }

    $script:State = Get-FleetState -Path $ConfigPath
    if (-not $script:State) {
        Write-WatchdogLog "State file not found: $ConfigPath" 'ERROR'
        exit 1
    }

    $interval = [int]$script:State.WatchdogIntervalSeconds
    if ($interval -lt 30) { $interval = 30 }

    while ($true) {
        try {
            Invoke-Heal
        } catch {
            Write-WatchdogLog "Watchdog cycle failed: $($_.Exception.Message)" 'ERROR'
        }
        if ($Once) { break }
        Start-Sleep -Seconds $interval
    }
} finally {
    if ($hasMutex) {
        try { $mutex.ReleaseMutex() } catch {}
    }
    $mutex.Dispose()
}
