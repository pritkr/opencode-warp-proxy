#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $env:ProgramData 'OpenCodeFleet\state.json'),
    [switch]$Json
)

$ErrorActionPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')][string]$Status,
        [string]$Detail = ''
    )
    $results.Add([pscustomobject]@{ Name = $Name; Status = $Status; Detail = $Detail }) | Out-Null
}

function Test-FleetServiceCheck {
    param([string]$Name, [string]$Label = $Name)
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) {
        Add-Result -Name $Label -Status 'FAIL' -Detail 'service not installed'
        return
    }
    if ($service.Status -ne 'Running') {
        Add-Result -Name $Label -Status 'FAIL' -Detail "service is $($service.Status)"
        return
    }
    Add-Result -Name $Label -Status 'PASS' -Detail 'running'
}

$state = Get-FleetState -Path $ConfigPath
if (-not $state) {
    Add-Result -Name 'State file' -Status 'FAIL' -Detail "missing: $ConfigPath"
    if ($Json) {
        $results | ConvertTo-Json -Depth 5
    } else {
        Write-Host "FAIL   State file                       missing: $ConfigPath" -ForegroundColor Red
    }
    exit 1
}

if (Test-FleetAdmin) {
    Add-Result -Name 'Elevation' -Status 'PASS' -Detail 'running elevated'
} else {
    Add-Result -Name 'Elevation' -Status 'INFO' -Detail 'not elevated; some checks may be limited'
}

Add-Result -Name 'State file' -Status 'PASS' -Detail $ConfigPath

if ($state.GitBash -and (Test-Path -LiteralPath $state.GitBash)) {
    Add-Result -Name 'Git Bash' -Status 'PASS' -Detail $state.GitBash
} else {
    Add-Result -Name 'Git Bash' -Status 'FAIL' -Detail 'bash.exe not found'
}

if ($state.OpenCodeExe -and (Test-Path -LiteralPath $state.OpenCodeExe)) {
    $version = (& $state.OpenCodeExe --version 2>&1 | Select-Object -First 1 | Out-String).Trim()
    Add-Result -Name 'OpenCode CLI' -Status 'PASS' -Detail ("{0} ({1})" -f $version, $state.OpenCodeExe)
} else {
    Add-Result -Name 'OpenCode CLI' -Status 'FAIL' -Detail 'opencode.exe not found'
}

if ($state.BunExe -and (Test-Path -LiteralPath $state.BunExe)) {
    $bunVersion = (& $state.BunExe --version 2>&1 | Select-Object -First 1 | Out-String).Trim()
    Add-Result -Name 'Bun' -Status 'PASS' -Detail ("{0} ({1})" -f $bunVersion, $state.BunExe)
} else {
    Add-Result -Name 'Bun' -Status 'FAIL' -Detail 'bun.exe not found'
}

# opencode-proxy upstream <url> intentionally puts Privoxy on a fixed egress.
# WARP and warp=on are not requirements in that mode, so report them as INFO
# instead of failing a machine whose proxy is working exactly as configured.
$upstreamConf = Join-Path $state.OpenCodeHome '.config\opencode\upstream.conf'
$customUpstream = (Test-Path -LiteralPath $upstreamConf) -and ((Get-Item -LiteralPath $upstreamConf).Length -gt 0)
$upstreamDetail = if ($customUpstream) { 'custom upstream active' } else { 'not running' }

$warpService = Get-Service -Name 'CloudflareWARP', 'warp-svc' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($warpService -and $warpService.Status -eq 'Running') {
    Add-Result -Name 'WARP service' -Status 'PASS' -Detail $warpService.Name
} elseif ($customUpstream) {
    Add-Result -Name 'WARP service' -Status 'INFO' -Detail $upstreamDetail
} else {
    Add-Result -Name 'WARP service' -Status 'FAIL' -Detail 'not running'
}

if ($state.WarpCli -and (Test-Path -LiteralPath $state.WarpCli)) {
    $warpStatus = (& $state.WarpCli --accept-tos status 2>&1 | Out-String)
    # "Disconnected" also contains "connected"; require a standalone status line.
    if ($warpStatus -match '(?im)^\s*(?:Status update:\s*)?Connected\s*$') {
        Add-Result -Name 'WARP status' -Status 'PASS' -Detail 'connected'
    } elseif ($customUpstream) {
        Add-Result -Name 'WARP status' -Status 'INFO' -Detail $upstreamDetail
    } else {
        Add-Result -Name 'WARP status' -Status 'FAIL' -Detail ($warpStatus.Trim() -replace "`r?`n", ' ')
    }
} elseif ($customUpstream) {
    Add-Result -Name 'WARP CLI' -Status 'INFO' -Detail $upstreamDetail
} else {
    Add-Result -Name 'WARP CLI' -Status 'FAIL' -Detail 'warp-cli.exe not found'
}

if (Test-FleetTcpPort -Port $FleetWarpPort) {
    Add-Result -Name 'WARP SOCKS5' -Status 'PASS' -Detail "127.0.0.1:$FleetWarpPort"
} elseif ($customUpstream) {
    Add-Result -Name 'WARP SOCKS5' -Status 'INFO' -Detail $upstreamDetail
} else {
    Add-Result -Name 'WARP SOCKS5' -Status 'FAIL' -Detail "port $FleetWarpPort is closed"
}

$privoxyTask = Get-ScheduledTask -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue
if ($privoxyTask) {
    $privoxyState = (Get-ScheduledTaskInfo -TaskName $FleetPrivoxyTask -ErrorAction SilentlyContinue).LastTaskResult
    Add-Result -Name 'Privoxy task' -Status 'PASS' -Detail ("state={0}, lastResult={1}" -f $privoxyTask.State, $privoxyState)
} else {
    Add-Result -Name 'Privoxy task' -Status 'FAIL' -Detail 'scheduled task missing'
}

if (Test-FleetTcpPort -Port $FleetProxyPort) {
    Add-Result -Name 'Privoxy listener' -Status 'PASS' -Detail "127.0.0.1:$FleetProxyPort"
} else {
    Add-Result -Name 'Privoxy listener' -Status 'FAIL' -Detail "port $FleetProxyPort is closed"
}

$trace = Get-FleetHttpText -Url 'https://cloudflare.com/cdn-cgi/trace' -Proxy ('http://127.0.0.1:{0}' -f $FleetProxyPort) -TimeoutSec 8
$traceIp = ($trace -split "`n" | Where-Object { $_ -like 'ip=*' } | Select-Object -First 1)
if ($customUpstream) {
    if ($trace -and $trace -match 'ip=') {
        Add-Result -Name 'Proxy egress' -Status 'PASS' -Detail ("custom upstream {0}" -f $traceIp)
    } else {
        Add-Result -Name 'Proxy egress' -Status 'FAIL' -Detail 'custom upstream is not reachable through Privoxy'
    }
} elseif ($trace -and $trace -match 'warp=on') {
    Add-Result -Name 'Proxy egress' -Status 'PASS' -Detail ("warp=on {0}" -f $traceIp)
} else {
    Add-Result -Name 'Proxy egress' -Status 'FAIL' -Detail 'no warp=on trace through Privoxy'
}

$runtime = Get-FleetOpenCodeRuntime -UserHome $state.OpenCodeHome
if ($runtime -and $runtime.Url) {
    Add-Result -Name 'OpenCode runtime' -Status 'PASS' -Detail $runtime.Url
} else {
    Add-Result -Name 'OpenCode runtime' -Status 'FAIL' -Detail 'service state file missing'
}

if (Test-FleetOpenCodeHealth -State $state) {
    Add-Result -Name 'OpenCode API' -Status 'PASS' -Detail '/api/info'
} else {
    Add-Result -Name 'OpenCode API' -Status 'FAIL' -Detail 'health check failed'
}

$serviceConfigPath = Join-Path $state.OpenCodeHome '.config\opencode\service.json'
if (Test-Path -LiteralPath $serviceConfigPath) {
    try {
        $serviceConfig = Get-Content -LiteralPath $serviceConfigPath -Raw | ConvertFrom-Json
        $proxy = [string]$serviceConfig.env.HTTP_PROXY
        if ($proxy -eq 'http://127.0.0.1:8118') {
            Add-Result -Name 'OpenCode proxy env' -Status 'PASS' -Detail $proxy
        } else {
            Add-Result -Name 'OpenCode proxy env' -Status 'FAIL' -Detail ("HTTP_PROXY='{0}'" -f $proxy)
        }
        if ([int]$serviceConfig.port -eq [int]$state.OpenCodePort) {
            Add-Result -Name 'OpenCode port' -Status 'PASS' -Detail ([string]$serviceConfig.port)
        } else {
            Add-Result -Name 'OpenCode port' -Status 'FAIL' -Detail ("configured={0}, state={1}" -f $serviceConfig.port, $state.OpenCodePort)
        }
    } catch {
        Add-Result -Name 'OpenCode service config' -Status 'FAIL' -Detail $_.Exception.Message
    }
} else {
    Add-Result -Name 'OpenCode service config' -Status 'FAIL' -Detail "missing: $serviceConfigPath"
}

$pluginPayload = Join-Path $FleetPayload 'privacy-shield.js'
$pluginTarget = Join-Path $state.OpenCodeHome '.config\opencode\plugins\privacy-shield.js'
$pluginPayloadHash = Get-FleetSha256 -Path $pluginPayload
$pluginTargetHash = Get-FleetSha256 -Path $pluginTarget
if ($pluginPayloadHash -and $pluginTargetHash -and ($pluginPayloadHash -eq $pluginTargetHash)) {
    Add-Result -Name 'Privacy plugin' -Status 'PASS' -Detail $pluginTargetHash
} else {
    Add-Result -Name 'Privacy plugin' -Status 'FAIL' -Detail 'missing or hash mismatch'
}

$proxyPayload = Join-Path $FleetPayload 'opencode-proxy'
$proxyTarget = Join-Path $state.OpenCodeHome '.local\bin\opencode-proxy'
$proxyPayloadHash = Get-FleetSha256 -Path $proxyPayload
$proxyTargetHash = Get-FleetSha256 -Path $proxyTarget
if ($proxyPayloadHash -and $proxyTargetHash -and ($proxyPayloadHash -eq $proxyTargetHash)) {
    Add-Result -Name 'opencode-proxy' -Status 'PASS' -Detail $proxyTargetHash
} else {
    Add-Result -Name 'opencode-proxy' -Status 'FAIL' -Detail 'missing or hash mismatch'
}

$opencodeTask = Get-ScheduledTask -TaskName $FleetOpenCodeTask -ErrorAction SilentlyContinue
if ($opencodeTask) {
    Add-Result -Name 'OpenCode task' -Status 'PASS' -Detail ("state={0}" -f $opencodeTask.State)
} else {
    Add-Result -Name 'OpenCode task' -Status 'FAIL' -Detail 'scheduled task missing'
}

$watchdogTask = Get-ScheduledTask -TaskName $FleetWatchdogTask -ErrorAction SilentlyContinue
if ($watchdogTask) {
    Add-Result -Name 'Watchdog task' -Status 'PASS' -Detail ("state={0}" -f $watchdogTask.State)
} else {
    Add-Result -Name 'Watchdog task' -Status 'FAIL' -Detail 'scheduled task missing'
}

if ($state.EnableTunnel) {
    $cloudflaredService = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
    if ($cloudflaredService -and $cloudflaredService.Status -eq 'Running') {
        Add-Result -Name 'Cloudflared' -Status 'PASS' -Detail 'running'
    } else {
        Add-Result -Name 'Cloudflared' -Status 'FAIL' -Detail 'service missing or stopped'
    }
    if ($state.TunnelHostname) {
        Add-Result -Name 'Tunnel hostname' -Status 'INFO' -Detail $state.TunnelHostname
    }
} else {
    Add-Result -Name 'Cloudflared' -Status 'INFO' -Detail 'tunnel disabled'
}

if ($state.EnableSsh) {
    $sshd = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
    if ($sshd -and $sshd.Status -eq 'Running') {
        Add-Result -Name 'OpenSSH Server' -Status 'PASS' -Detail 'running'
    } else {
        Add-Result -Name 'OpenSSH Server' -Status 'FAIL' -Detail 'service missing or stopped'
    }
    $sshdConfig = Join-Path $env:ProgramData 'SSH\sshd_config'
    if (Test-Path -LiteralPath $sshdConfig) {
        $configText = Get-Content -LiteralPath $sshdConfig -Raw
        if ($configText -match '(?m)^\s*ListenAddress\s+127\.0\.0\.1\s*$') {
            Add-Result -Name 'SSH listener' -Status 'PASS' -Detail 'localhost only'
        } else {
            Add-Result -Name 'SSH listener' -Status 'WARN' -Detail 'not restricted to 127.0.0.1'
        }
    } else {
        Add-Result -Name 'SSH config' -Status 'FAIL' -Detail 'sshd_config missing'
    }
} else {
    Add-Result -Name 'OpenSSH Server' -Status 'INFO' -Detail 'disabled'
}

if (Test-Path -LiteralPath $FleetLogDir) {
    Add-Result -Name 'Logs' -Status 'PASS' -Detail $FleetLogDir
} else {
    Add-Result -Name 'Logs' -Status 'FAIL' -Detail 'log directory missing'
}

if ($Json) {
    $results | ConvertTo-Json -Depth 5
} else {
    foreach ($result in $results) {
        $color = switch ($result.Status) {
            'PASS' { 'Green' }
            'FAIL' { 'Red' }
            'WARN' { 'Yellow' }
            default { 'Gray' }
        }
        Write-Host ('{0,-5} {1,-24} {2}' -f $result.Status, $result.Name, $result.Detail) -ForegroundColor $color
    }
    $failures = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
    $warnings = @($results | Where-Object { $_.Status -eq 'WARN' }).Count
    Write-Host ''
    Write-Host ("{0} checks, {1} failed, {2} warnings" -f $results.Count, $failures, $warnings)
}

if (@($results | Where-Object { $_.Status -eq 'FAIL' }).Count -gt 0) {
    exit 1
}
exit 0
