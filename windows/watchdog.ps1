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
$script:PendingPluginReload = $false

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

function Test-FleetCustomUpstream {
    # opencode-proxy upstream <url> points Privoxy somewhere other than WARP.
    # The watchdog must not fight that choice by repairing WARP or demanding
    # warp=on: both would restart a healthy Privoxy every cycle.
    $conf = Join-Path $script:State.OpenCodeHome '.config\opencode\upstream.conf'
    if (-not (Test-Path -LiteralPath $conf)) { return $false }
    try { return ((Get-Item -LiteralPath $conf).Length -gt 0) } catch { return $false }
}

function Ensure-Warp {
    if (Test-ProxyResetActive) {
        Write-WatchdogLog 'Proxy reset is active; leaving WARP alone this cycle.'
        return
    }
    if (Test-FleetCustomUpstream) {
        # WARP is not on the egress path while a custom upstream is selected.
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
            if (Test-ProxyResetActive) {
                Write-WatchdogLog 'A proxy reset started during the WARP repair; leaving it alone this cycle.'
                return
            }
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
        if (Test-ProxyResetActive) {
            Write-WatchdogLog 'A proxy reset started during the Privoxy check; leaving it alone this cycle.'
            return
        }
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

    $customUpstream = Test-FleetCustomUpstream
    $trace = Get-FleetHttpText -Url 'https://cloudflare.com/cdn-cgi/trace' -Proxy ('http://127.0.0.1:{0}' -f $FleetProxyPort) -TimeoutSec 6
    $routingOk = if ($customUpstream) { $trace -match 'ip=' } else { $trace -match 'warp=on' }
    if (-not $trace -or -not $routingOk) {
        if (Test-ProxyResetActive) {
            Write-WatchdogLog 'A proxy reset started during the Privoxy trace; leaving it alone this cycle.'
            return
        }
        if ($customUpstream) {
            Add-Change 'Privoxy is listening but not reaching the custom upstream; restarting it.'
        } else {
            Add-Change 'Privoxy is listening but not routing through WARP; restarting it.'
        }
        Stop-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        Wait-FleetTaskIdle -Name $FleetPrivoxyTask -TimeoutSeconds 10 | Out-Null
        Get-Process -Name 'privoxy' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
        Wait-FleetTcpPort -Port $FleetProxyPort -TimeoutSeconds 15 | Out-Null
        $trace = Get-FleetHttpText -Url 'https://cloudflare.com/cdn-cgi/trace' -Proxy ('http://127.0.0.1:{0}' -f $FleetProxyPort) -TimeoutSec 6
        $routingOk = if ($customUpstream) { $trace -match 'ip=' } else { $trace -match 'warp=on' }
        if (-not $trace -or -not $routingOk) {
            if ($customUpstream) {
                Write-WatchdogLog 'Privoxy still cannot reach the custom upstream.' 'ERROR'
            } else {
                Write-WatchdogLog 'Privoxy still does not report warp=on.' 'ERROR'
            }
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
    # The proxy lock is authoritative while a reset runs (10 min ceiling, shared
    # with the plugin). The pid file is the heartbeat; the directory mtime stops
    # moving after creation, so a long but healthy reset must be judged by the
    # pid file. The probe flag is only a hint and ages out much sooner.
    if (Test-Path -LiteralPath $lock) {
        $lease = Join-Path $lock 'pid'
        if (-not (Test-Path -LiteralPath $lease)) { $lease = $lock }
        $item = Get-Item -LiteralPath $lease -ErrorAction SilentlyContinue
        if ($item -and ((Get-Date) - $item.LastWriteTime).TotalMinutes -lt 10) { return $true }
    }
    if (Test-Path -LiteralPath $flag) {
        $item = Get-Item -LiteralPath $flag -ErrorAction SilentlyContinue
        if ($item -and ((Get-Date) - $item.LastWriteTime).TotalMinutes -lt 2) { return $true }
    }
    return $false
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

    if (Test-ProxyResetActive) {
        Write-WatchdogLog 'A proxy reset started during the OpenCode check; leaving it alone this cycle.'
        return
    }
    # A server that was just started can fail the first /api/info probe while it
    # binds. Re-check once before recycling a process that is still coming up.
    Start-Sleep -Seconds 3
    if (Test-FleetOpenCodeHealth -State $script:State) { return }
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
        if (Test-ProxyResetActive) {
            # Do not fight a reset that is restarting OpenCode; remember to load
            # the restored plugin once the reset lock has cleared.
            $script:PendingPluginReload = $true
        } else {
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
    $outLog = Join-Path $FleetLogDir 'cloudflared-install.out.log'
    $errLog = Join-Path $FleetLogDir 'cloudflared-install.err.log'
    $installProcess = $null
    try {
        $installProcess = Start-Process -FilePath $cloudflared -ArgumentList @('service', 'install', $token) `
            -PassThru -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    } catch {
        Write-WatchdogLog "Could not start cloudflared service install: $($_.Exception.Message)" 'ERROR'
    }
    if ($installProcess) {
        # A wedged installer must not stop the watchdog from healing everything
        # else; give it two minutes, then fall through to the service check.
        if (-not (Wait-FleetProcessExit -Process $installProcess -TimeoutSeconds 120)) {
            Write-WatchdogLog 'cloudflared service install timed out; the next cycle will retry.' 'WARN'
        }
    }
    Start-Sleep -Milliseconds 500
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
    if ($script:PendingPluginReload -and -not (Test-ProxyResetActive)) {
        Add-Change 'Applying the restored privacy plugin now that the reset has finished.'
        Stop-FleetProcessByCommandLine -Pattern 'serve\s+--service'
        $script:PendingPluginReload = $false
    }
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
        Write-WatchdogLog "State file is missing or unreadable: $ConfigPath" 'ERROR'
        exit 1
    }
    if ([long]$script:State.LogMaxBytes -gt 0) { $FleetLogMaxBytes = [long]$script:State.LogMaxBytes }

    $interval = [int]$script:State.WatchdogIntervalSeconds
    if ($interval -lt 30) { $interval = 30 }
    $stateMissing = $false

    while ($true) {
        # Re-read the state every cycle so a bootstrap that changed a path or the
        # interval is picked up without bouncing this task.
        $fresh = Get-FleetState -Path $ConfigPath
        if ($fresh) {
            $script:State = $fresh
            $stateMissing = $false
            if ([long]$script:State.LogMaxBytes -gt 0) { $FleetLogMaxBytes = [long]$script:State.LogMaxBytes }
            $reloadedInterval = [int]$script:State.WatchdogIntervalSeconds
            if ($reloadedInterval -lt 30) { $reloadedInterval = 30 }
            $interval = $reloadedInterval
        } elseif (-not $stateMissing) {
            Write-WatchdogLog 'State file disappeared or is unreadable; using the last known state until it returns.' 'ERROR'
            $stateMissing = $true
        }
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
