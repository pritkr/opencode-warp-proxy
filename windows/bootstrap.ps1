#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'fleet.json'),
    [string]$TunnelToken = '',
    [string]$TunnelTokenFile = '',
    [string]$MachineName = '',
    [int]$OpenCodePort = 0,
    [string]$OpenCodeUser = '',
    [string]$OpenCodeHome = '',
    [switch]$NoSsh,
    [switch]$SkipWinget,
    [switch]$SkipOpenCodeInstall,
    [switch]$SkipRemoteAccess,
    [switch]$RunAtStartup,
    [SecureString]$UserPassword,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

# A 32-bit shell is redirected away from the 64-bit WARP/Privoxy install paths.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Run bootstrap.ps1 from a 64-bit PowerShell window.'
}

# Resolve the config path before any elevation so the elevated child gets an
# absolute path.
if (-not [System.IO.Path]::IsPathRooted($ConfigPath)) {
    $candidate = Join-Path $PSScriptRoot $ConfigPath
    if (Test-Path -LiteralPath $candidate) {
        $ConfigPath = $candidate
    } else {
        $ConfigPath = Join-Path (Get-Location).Path $ConfigPath
    }
}
$ConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
if ($TunnelTokenFile -and -not [System.IO.Path]::IsPathRooted($TunnelTokenFile)) {
    $TunnelTokenFile = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $TunnelTokenFile))
}

function Quote-ProcessArgument {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    return '"' + ($Value -replace '"', '\"') + '"'
}

if (-not (Test-FleetAdmin)) {
    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', (Quote-ProcessArgument $PSCommandPath),
        '-ConfigPath', (Quote-ProcessArgument $ConfigPath)
    )
    if ($TunnelToken) { $arguments += @('-TunnelToken', (Quote-ProcessArgument $TunnelToken)) }
    if ($TunnelTokenFile) { $arguments += @('-TunnelTokenFile', (Quote-ProcessArgument $TunnelTokenFile)) }
    if ($MachineName) { $arguments += @('-MachineName', (Quote-ProcessArgument $MachineName)) }
    if ($OpenCodePort -gt 0) { $arguments += @('-OpenCodePort', [string]$OpenCodePort) }
    if ($OpenCodeUser) { $arguments += @('-OpenCodeUser', (Quote-ProcessArgument $OpenCodeUser)) }
    if ($OpenCodeHome) { $arguments += @('-OpenCodeHome', (Quote-ProcessArgument $OpenCodeHome)) }
    if ($NoSsh) { $arguments += '-NoSsh' }
    if ($SkipWinget) { $arguments += '-SkipWinget' }
    if ($SkipOpenCodeInstall) { $arguments += '-SkipOpenCodeInstall' }
    if ($SkipRemoteAccess) { $arguments += '-SkipRemoteAccess' }
    if ($RunAtStartup) { $arguments += '-RunAtStartup' }
    if ($Force) { $arguments += '-Force' }

    Write-Host 'Requesting elevation (one UAC prompt)...'
    $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ($arguments -join ' ') -Wait -PassThru
    exit $process.ExitCode
}

$bootstrapLog = Join-Path $FleetLogDir 'bootstrap.log'
$bootstrapWatch = [System.Diagnostics.Stopwatch]::StartNew()
Write-FleetLog '=== OpenCode Fleet bootstrap started ===' 'INFO' -LogFile $bootstrapLog
Write-FleetLog "Host: $env:COMPUTERNAME, user: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name), PS: $($PSVersionTable.PSVersion)" 'INFO' -LogFile $bootstrapLog

function Invoke-FleetWarpCli {
    param([string]$WarpCli, [string[]]$Arguments)
    # Windows PowerShell 5.1 turns redirected native stderr into an error
    # record, which $ErrorActionPreference = 'Stop' would make fatal. WARP
    # writes warnings to stderr on a fresh or reconnecting client.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $WarpCli --accept-tos @Arguments 2>&1 | Out-String
        return @{ ExitCode = $LASTEXITCODE; Output = $output }
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Wait-FleetWarpReady {
    param([string]$WarpCli, [int]$TimeoutSeconds = 15)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $status = Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('status')
        if ($status.ExitCode -eq 0 -and $status.Output -notmatch '(?i)unable to connect') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Invoke-FleetWarpSetup {
    param([string]$WarpCli)
    $warpService = Get-Service -Name 'CloudflareWARP', 'warp-svc' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($warpService -and $warpService.Status -ne 'Running') {
        Write-FleetLog "Starting Cloudflare WARP service ($($warpService.Name))..."
        Start-Service -Name $warpService.Name -ErrorAction SilentlyContinue
        Wait-FleetWarpReady -WarpCli $WarpCli -TimeoutSeconds 15 | Out-Null
    }

    # A healthy client does not need registration, disconnect or reconnect.
    # Those calls cost 5-15 seconds and briefly drop the tunnel.
    $status = Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('status')
    $settings = Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('settings')
    if ($status.ExitCode -eq 0 -and
        $status.Output -match '(?im)^\s*(?:Status update:\s*)?Connected\s*$' -and
        $settings.Output -match [regex]::Escape("Mode: WarpProxy on port $FleetWarpPort") -and
        $settings.Output -match '(?i)WARP tunnel protocol:\s*MASQUE' -and
        (Test-FleetTcpPort -Port $FleetWarpPort -TimeoutMs 1200)) {
        Write-FleetLog "WARP is already connected in proxy mode on 127.0.0.1:$FleetWarpPort." 'OK' -LogFile $bootstrapLog
        return
    }

    Write-FleetLog 'Configuring Cloudflare WARP in proxy mode...'
    # Re-register only when the client has no registration. `registration new`
    # on an already-registered client can replace the device identity; a plain
    # disconnect/reconnect is enough for a stale connection.
    $unregistered = $status.Output -match '(?i)registration (missing|not found)|not registered|unregistered' -or $settings.ExitCode -ne 0
    if ($unregistered) {
        Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('registration', 'new') | Out-Null
    }
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('disconnect') | Out-Null
    Start-Sleep -Milliseconds 300
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('mode', 'proxy') | Out-Null
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('proxy', 'port', "$FleetWarpPort") | Out-Null
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('tunnel', 'protocol', 'set', 'MASQUE') | Out-Null
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('tunnel', 'masque-options', 'set', 'h3-with-h2-fallback') | Out-Null
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('debug', 'high-timeouts', 'enable') | Out-Null
    Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('connect') | Out-Null

    if (-not (Wait-FleetTcpPort -Port $FleetWarpPort -TimeoutSeconds 30)) {
        Write-FleetLog "WARP proxy port $FleetWarpPort did not open; restarting the WARP service." 'WARN' -LogFile $bootstrapLog
        $service = Get-Service -Name 'CloudflareWARP', 'warp-svc' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($service) {
            Restart-Service -Name $service.Name -Force -ErrorAction SilentlyContinue
            Wait-FleetWarpReady -WarpCli $WarpCli -TimeoutSeconds 10 | Out-Null
            Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('mode', 'proxy') | Out-Null
            Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('proxy', 'port', "$FleetWarpPort") | Out-Null
            Invoke-FleetWarpCli -WarpCli $WarpCli -Arguments @('connect') | Out-Null
        }
    }

    if (Wait-FleetTcpPort -Port $FleetWarpPort -TimeoutSeconds 15) {
        Write-FleetLog "WARP SOCKS5 proxy is listening on 127.0.0.1:$FleetWarpPort." 'OK' -LogFile $bootstrapLog
    } else {
        Write-FleetLog "WARP SOCKS5 proxy is not listening on $FleetWarpPort yet; the watchdog will retry." 'WARN' -LogFile $bootstrapLog
    }
}

function Start-FleetBackgroundPowerShell {
    param(
        [Parameter(Mandatory = $true)][string]$Script,
        [Parameter(Mandatory = $true)][string]$Label,
        [string]$OutLog,
        [string]$ErrLog
    )
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script))
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
    $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Write-FleetLog ("Starting background {0}..." -f $Label) -LogFile $bootstrapLog
    if ($OutLog -and $ErrLog) {
        return Start-Process -FilePath $powerShell -ArgumentList $arguments -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog
    }
    return Start-Process -FilePath $powerShell -ArgumentList $arguments -PassThru -WindowStyle Hidden
}

function Start-FleetSshCapabilityInstall {
    # Add-WindowsCapability can spend a minute or more in Windows Update. Run it
    # in a hidden child so it overlaps the winget downloads; the SSH phase below
    # configures sshd once the service exists, and retries inline on failure.
    $script = @'
$ErrorActionPreference = 'Stop'
try {
    $capability = $null
    try {
        $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop | Select-Object -First 1
    } catch {
    }
    if ($capability) {
        if ($capability.State -ne 'Installed') {
            Add-WindowsCapability -Online -Name $capability.Name | Out-Null
        }
    } else {
        Install-WindowsFeature -Name OpenSSH-Server -ErrorAction SilentlyContinue | Out-Null
    }
    if (Get-Service -Name 'sshd' -ErrorAction SilentlyContinue) { exit 0 }
    exit 1
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
'@
    return Start-FleetBackgroundPowerShell -Script $script -Label 'OpenSSH Server installation' `
        -OutLog (Join-Path $FleetLogDir 'ssh-install.out.log') `
        -ErrLog (Join-Path $FleetLogDir 'ssh-install.err.log')
}

function Write-FleetPrivoxyConfig {
    param([string]$Path)
    $config = @'
listen-address 127.0.0.1:8118
forward-socks5 / 127.0.0.1:40000 .
forwarded-connect-retries 3
toggle 1
enable-remote-toggle 0
enable-remote-http-toggle 0
enable-edit-actions 0
buffer-limit 4096
keep-alive-timeout 300
connection-sharing 0
socket-timeout 300
'@
    $text = $config -replace "`r`n", "`n"
    if ((Test-Path -LiteralPath $Path) -and ([System.IO.File]::ReadAllText($Path) -eq $text)) {
        Write-FleetLog "Privoxy config is unchanged: $Path" 'INFO' -LogFile $bootstrapLog
    } else {
        Write-FleetText -Path $Path -Text $text
        Write-FleetLog "Wrote Privoxy config: $Path" 'OK' -LogFile $bootstrapLog
    }
}

function Set-FleetOpenCodeServiceConfig {
    param(
        [string]$UserHome,
        [int]$Port,
        [string]$HostName
    )
    $servicePath = Join-Path $UserHome '.config\opencode\service.json'
    $svc = [ordered]@{}
    if (Test-Path -LiteralPath $servicePath) {
        $existing = Get-Content -LiteralPath $servicePath -Raw | ConvertFrom-Json
        foreach ($property in $existing.PSObject.Properties) {
            $svc[$property.Name] = $property.Value
        }
    }

    $svc['hostname'] = $HostName
    $svc['port'] = $Port
    if (-not $svc['password']) {
        $svc['password'] = New-FleetRandomToken
    }

    $envMap = [ordered]@{}
    if ($svc['env']) {
        foreach ($property in $svc['env'].PSObject.Properties) {
            $envMap[$property.Name] = [string]$property.Value
        }
    }
    $envMap['HTTPS_PROXY'] = 'http://127.0.0.1:8118'
    $envMap['HTTP_PROXY'] = 'http://127.0.0.1:8118'
    $envMap['ALL_PROXY'] = 'http://127.0.0.1:8118'
    $envMap['NO_PROXY'] = 'localhost,127.0.0.1,100.64.0.0/10,.ts.net'
    $envMap.Remove('DO_NOT_TRACK')
    $envMap.Remove('OTEL_SDK_DISABLED')
    $svc['env'] = $envMap

    $json = $svc | ConvertTo-Json -Depth 20
    $existingText = ''
    if (Test-Path -LiteralPath $servicePath) {
        $existingText = [System.IO.File]::ReadAllText($servicePath)
    }
    $changed = ($existingText.Trim() -ne $json.Trim())
    if ($changed) {
        # Avoid touching the file (and re-running icacls) on an unchanged
        # re-run; some service supervisors watch this file.
        [void](Write-FleetJson -Path $servicePath -Object $svc)
        Set-FleetPrivateAcl -Path $servicePath
        Write-FleetLog "Wrote OpenCode service config: $servicePath" 'OK' -LogFile $bootstrapLog
    } else {
        Write-FleetLog "OpenCode service config is unchanged: $servicePath" 'INFO' -LogFile $bootstrapLog
    }
    return $changed
}

function Install-FleetOpenCodeFallback {
    param([string]$UserHome)
    Write-FleetLog 'Falling back to the official OpenCode installer...' 'WARN' -LogFile $bootstrapLog
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $installer = Invoke-RestMethod -Uri 'https://opencode.ai/install.ps1' -UseBasicParsing
    Invoke-Expression $installer
    return Resolve-FleetOpenCode -UserHome $UserHome
}

function Enable-FleetSsh {
    param([string]$UserHome, [string]$ListenAddress)

    Write-FleetLog 'Configuring OpenSSH Server...'
    # Get-WindowsCapability can take 10-30 seconds against a slow component
    # store, so only query it when the service is not already installed.
    $sshdService = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
    if (-not $sshdService) {
        $capability = $null
        try {
            $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop | Select-Object -First 1
        } catch {
            Write-FleetLog "Get-WindowsCapability failed ($($_.Exception.Message)); trying Install-WindowsFeature." 'WARN' -LogFile $bootstrapLog
        }
        if ($capability) {
            if ($capability.State -ne 'Installed') {
                Add-WindowsCapability -Online -Name $capability.Name | Out-Null
            }
        } else {
            Install-WindowsFeature -Name OpenSSH-Server -ErrorAction SilentlyContinue | Out-Null
        }
        $sshdService = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
    }
    if (-not $sshdService) {
        throw 'OpenSSH Server could not be installed (sshd service not found).'
    }

    $sshDir = Join-Path $env:ProgramData 'SSH'
    if (-not (Test-Path -LiteralPath $sshDir)) {
        New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
    }
    $sshdConfig = Join-Path $sshDir 'sshd_config'
    if (-not (Test-Path -LiteralPath $sshdConfig)) {
        New-Item -ItemType File -Path $sshdConfig -Force | Out-Null
    }
    $backup = $sshdConfig + '.opencode-fleet.bak'
    if (-not (Test-Path -LiteralPath $backup)) {
        Copy-Item -LiteralPath $sshdConfig -Destination $backup -Force
    }

    $lines = @(Get-Content -LiteralPath $sshdConfig -ErrorAction SilentlyContinue)
    $lines = $lines | Where-Object {
        $_ -notmatch '^\s*#\s*BEGIN\s+OpenCodeFleet' -and
        $_ -notmatch '^\s*#\s*END\s+OpenCodeFleet' -and
        $_ -notmatch '^\s*ListenAddress\b' -and
        $_ -notmatch '^\s*PasswordAuthentication\b' -and
        $_ -notmatch '^\s*PubkeyAuthentication\b'
    }
    $block = @(
        '# BEGIN OpenCodeFleet',
        ('ListenAddress ' + $ListenAddress),
        'PasswordAuthentication no',
        'PubkeyAuthentication yes',
        '# END OpenCodeFleet'
    )
    # Put the fleet directives first so they cannot fall inside a Match block
    # (the stock Windows sshd_config ends with one).
    $content = (($block + $lines) -join "`n") + "`n"

    $sshdExe = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
    $currentConfig = ''
    if (Test-Path -LiteralPath $sshdConfig) {
        $currentConfig = [System.IO.File]::ReadAllText($sshdConfig)
    }
    if ($currentConfig -ne $content) {
        Write-FleetText -Path $sshdConfig -Text $content
        if (Test-Path -LiteralPath $sshdExe) {
            & $sshdExe -t -f $sshdConfig 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Copy-Item -LiteralPath $backup -Destination $sshdConfig -Force
                throw 'sshd_config validation failed; restored the previous configuration.'
            }
        }
    } else {
        Write-FleetLog 'sshd_config is already current.' 'OK' -LogFile $bootstrapLog
    }

    $openSshKey = 'HKLM:\SOFTWARE\OpenSSH'
    if (-not (Test-Path -LiteralPath $openSshKey)) {
        New-Item -Path $openSshKey -Force | Out-Null
    }
    Set-ItemProperty -Path $openSshKey -Name DefaultShell -Value (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')

    $authorizedSource = ''
    if ($script:Config.SshAuthorizedKeysFile) {
        $authorizedSource = [string]$script:Config.SshAuthorizedKeysFile
        if (-not (Test-Path -LiteralPath $authorizedSource)) {
            $authorizedSource = ''
            Write-FleetLog "SshAuthorizedKeysFile not found: $($script:Config.SshAuthorizedKeysFile)" 'WARN' -LogFile $bootstrapLog
        }
    }

    if ($authorizedSource) {
        $userSshDir = Join-Path $UserHome '.ssh'
        if (-not (Test-Path -LiteralPath $userSshDir)) {
            New-Item -ItemType Directory -Path $userSshDir -Force | Out-Null
        }
        $userKeys = Join-Path $userSshDir 'authorized_keys'
        if (Copy-FleetFile -Source $authorizedSource -Destination $userKeys) {
            Set-FleetPrivateAcl -Path $userKeys
        }

        $adminKeys = Join-Path $sshDir 'administrators_authorized_keys'
        if (Copy-FleetFile -Source $authorizedSource -Destination $adminKeys) {
            & icacls.exe $adminKeys /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
        }
        Write-FleetLog "Installed SSH authorized keys from $authorizedSource" 'OK' -LogFile $bootstrapLog
    } else {
        Write-FleetLog 'No SSH authorized_keys file supplied; key-only SSH is configured but no key is installed yet.' 'WARN' -LogFile $bootstrapLog
    }

    Set-Service -Name 'sshd' -StartupType Automatic
    Start-Service -Name 'sshd' -ErrorAction SilentlyContinue

    if ($ListenAddress -ne '127.0.0.1') {
        $ruleName = 'OpenCodeFleet SSH'
        if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress LocalSubnet -Action Allow | Out-Null
        }
        Write-FleetLog 'SSH is listening beyond localhost; firewall rule allows LocalSubnet only.' 'WARN' -LogFile $bootstrapLog
    }
    Write-FleetLog 'OpenSSH Server configured (key-only, localhost by default).' 'OK' -LogFile $bootstrapLog
}


function Update-FleetUserPath {
    param([string[]]$Paths)
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if ($current) { $parts = @($current -split ';' | Where-Object { $_ }) }
    foreach ($path in $Paths) {
        if ($path -and ($parts -notcontains $path)) { $parts += $path }
    }
    $newPath = $parts -join ';'
    if ($current -cne $newPath) {
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    }
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + $newPath
}


try {
    $script:Config = Get-FleetConfig -Path $ConfigPath
    if ([long]$script:Config.LogMaxBytes -gt 0) { $FleetLogMaxBytes = [long]$script:Config.LogMaxBytes }
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Write-FleetLog "Config not found at $ConfigPath; using defaults. Copy fleet.example.json to fleet.json for per-machine settings." 'WARN' -LogFile $bootstrapLog
    }
    if ($script:Config.SshAuthorizedKeysFile) {
        $script:Config.SshAuthorizedKeysFile = Resolve-FleetPath -Path ([string]$script:Config.SshAuthorizedKeysFile) -Base (Split-Path -Parent $ConfigPath)
    }

    if ($MachineName) { $script:Config.MachineName = $MachineName }
    if ($OpenCodePort -gt 0) { $script:Config.OpenCodePort = $OpenCodePort }
    if ($OpenCodeUser) { $script:Config.OpenCodeUser = $OpenCodeUser }
    if ($OpenCodeHome) { $script:Config.OpenCodeHome = $OpenCodeHome }
    if ($NoSsh) { $script:Config.EnableSsh = $false }
    if ($SkipRemoteAccess) { $script:Config.EnableTunnel = $false }

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $script:Config.OpenCodeUser) { $script:Config.OpenCodeUser = $currentUser }
    $configSam = (($script:Config.OpenCodeUser -split '\\')[-1] -split '@')[0]
    $currentSam = (($currentUser -split '\\')[-1] -split '@')[0]
    if ($configSam -ine $currentSam) {
        throw "Run bootstrap while logged in as '$($script:Config.OpenCodeUser)'. Current user is '$currentUser'."
    }
    $script:Config.OpenCodeUser = $currentUser

    if (-not $script:Config.OpenCodeHome) {
        $script:Config.OpenCodeHome = Get-FleetUserProfile -User $script:Config.OpenCodeUser
    }
    $script:Config.OpenCodeHome = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables([string]$script:Config.OpenCodeHome))
    if (-not (Test-Path -LiteralPath $script:Config.OpenCodeHome)) {
        throw "OpenCodeHome does not exist: $($script:Config.OpenCodeHome)"
    }
    if ([int]$script:Config.OpenCodePort -lt 1 -or [int]$script:Config.OpenCodePort -gt 65535) {
        throw "Invalid OpenCodePort: $($script:Config.OpenCodePort)"
    }

    $machineName = [string]$script:Config.MachineName
    if (-not $machineName) { $machineName = $env:COMPUTERNAME; $script:Config.MachineName = $machineName }

    foreach ($dir in @($FleetRoot, $FleetBin, $FleetPayload, $FleetConfigDir, $FleetLogDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    Set-FleetPrivateAcl -Path $FleetRoot -Directory
    Grant-FleetUsers -Path $FleetRoot -Access Read -Directory
    Grant-FleetUsers -Path $FleetLogDir -Access Modify -Directory

    # OpenSSH's optional component is independent of every winget package and
    # can spend a minute or two in Windows Update. Start it in a hidden child so
    # that time disappears under the download phase.
    $sshInstallProcess = $null
    if ($script:Config.EnableSsh -and -not (Get-Service -Name 'sshd' -ErrorAction SilentlyContinue)) {
        try {
            $sshInstallProcess = Start-FleetSshCapabilityInstall
        } catch {
            Write-FleetLog "Could not start the background OpenSSH install ($($_.Exception.Message)); the SSH step will install it inline." 'WARN' -LogFile $bootstrapLog
        }
    }

    Write-FleetLog 'Installing/validating prerequisites with winget...'
    if (-not $SkipWinget) {
        # Resolve once so winget is only asked to install what is actually
        # missing, then download/install the missing set concurrently.
        $missingPackages = New-Object System.Collections.Generic.List[object]
        if (-not (Resolve-FleetGitBash)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'Git.Git'; Name = 'Git for Windows' })
        }
        if (-not (Resolve-FleetBun -UserHome $script:Config.OpenCodeHome)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'Oven-sh.Bun'; Name = 'Bun' })
        }
        if (-not (Resolve-FleetWarpCli)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'Cloudflare.Warp'; Name = 'Cloudflare WARP' })
        }
        if (-not (Resolve-FleetPrivoxy)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'Privoxy.Privoxy'; Name = 'Privoxy' })
        }
        if ($script:Config.EnableTunnel -and -not (Resolve-FleetCloudflared)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'Cloudflare.cloudflared'; Name = 'cloudflared' })
        }
        if (-not $SkipOpenCodeInstall -and -not (Resolve-FleetOpenCode -UserHome $script:Config.OpenCodeHome)) {
            $missingPackages.Add([pscustomobject]@{ Id = 'SST.opencode'; Name = 'OpenCode CLI' })
        }
        if ($missingPackages.Count -gt 0) {
            # More parallelism helps downloads, but a 1-2 vCPU server should not
            # run four installers at once.
            $wingetConcurrency = [Math]::Min(4, [Math]::Max(2, [Environment]::ProcessorCount))
            Install-FleetWingetPackageSet -Packages $missingPackages.ToArray() -MaxConcurrent $wingetConcurrency
        } else {
            Write-FleetLog 'All winget packages are already installed.' 'OK' -LogFile $bootstrapLog
        }
    }

    # The hidden OpenSSH installer has had the whole winget phase to run; this
    # wait is normally already complete.
    if ($sshInstallProcess) {
        Write-FleetLog 'Waiting for the background OpenSSH Server installation...'
        $sshExited = Wait-FleetProcessExit -Process $sshInstallProcess -TimeoutSeconds 600
        $sshCode = $null
        if ($sshExited) { $sshCode = $sshInstallProcess.ExitCode }
        if (-not $sshExited -or $sshCode -ne 0) {
            $sshErr = Join-Path $FleetLogDir 'ssh-install.err.log'
            $detail = ''
            if (Test-Path -LiteralPath $sshErr) {
                $detail = ((Get-Content -LiteralPath $sshErr -Tail 4 -ErrorAction SilentlyContinue) -join ' ').Trim()
            }
            $sshOutcome = if ($null -ne $sshCode) { 'exit {0}' -f $sshCode } else { 'timeout' }
            Write-FleetLog ("Background OpenSSH install failed ({0}). {1}The SSH step will retry inline." -f $sshOutcome, $(if ($detail) { $detail + ' ' } else { '' })) 'WARN'
        } elseif (-not (Get-Service -Name 'sshd' -ErrorAction SilentlyContinue)) {
            Write-FleetLog 'OpenSSH install finished but the sshd service is still missing; the SSH step will retry inline.' 'WARN'
        } else {
            Write-FleetLog 'OpenSSH Server component installed in the background.' 'OK'
        }
    }
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    foreach ($path in @(
        (Join-Path $env:ProgramFiles 'Git\bin'),
        (Join-Path $env:ProgramFiles 'Cloudflare\Cloudflare WARP'),
        (Join-Path ${env:ProgramFiles(x86)} 'Privoxy'),
        (Join-Path $env:ProgramFiles 'cloudflared'),
        (Join-Path $script:Config.OpenCodeHome '.bun\bin')
    )) {
        if ($path -and (Test-Path -LiteralPath $path) -and ($env:Path -notlike "*$path*")) {
            $env:Path = $path + ';' + $env:Path
        }
    }

    $gitBash = Resolve-FleetGitBash
    if (-not $gitBash) { throw 'Git Bash not found after install. Install Git for Windows and re-run.' }
    Write-FleetLog "Git Bash: $gitBash" 'OK' -LogFile $bootstrapLog

    $privoxy = Resolve-FleetPrivoxy
    if (-not $privoxy) { throw 'Privoxy not found after install.' }
    Write-FleetLog "Privoxy: $privoxy" 'OK' -LogFile $bootstrapLog

    $warpCli = Resolve-FleetWarpCli
    if (-not $warpCli) { throw 'warp-cli.exe not found after Cloudflare WARP install.' }
    Write-FleetLog "WARP CLI: $warpCli" 'OK' -LogFile $bootstrapLog

    $opencode = Resolve-FleetOpenCode -UserHome $script:Config.OpenCodeHome
    if (-not $opencode -and -not $SkipOpenCodeInstall) {
        $opencode = Install-FleetOpenCodeFallback -UserHome $script:Config.OpenCodeHome
    }
    if (-not $opencode) { throw 'OpenCode CLI not found. Install it with: winget install --id SST.opencode -e' }
    Write-FleetLog "OpenCode: $opencode" 'OK' -LogFile $bootstrapLog

    $cloudflared = $null
    if ($script:Config.EnableTunnel) {
        $cloudflared = Resolve-FleetCloudflared
        if (-not $cloudflared -and -not $SkipWinget) {
            Install-FleetWingetPackage -Id 'Cloudflare.cloudflared' -Name 'cloudflared'
            $cloudflared = Resolve-FleetCloudflared
        }
        if (-not $cloudflared) {
            Write-FleetLog 'cloudflared not found; tunnel will be disabled.' 'WARN' -LogFile $bootstrapLog
            $script:Config.EnableTunnel = $false
        }
    }

    $bun = Resolve-FleetBun -UserHome $script:Config.OpenCodeHome
    if (-not $bun) {
        throw 'Bun was not found after install. opencode-proxy needs it for Windows service JSON and the privacy plugin needs bun:sqlite.'
    }
    Write-FleetLog "Bun: $bun" 'OK' -LogFile $bootstrapLog
    $localBin = Join-Path $script:Config.OpenCodeHome '.local\bin'
    if (-not (Test-Path -LiteralPath $localBin)) {
        New-Item -ItemType Directory -Path $localBin -Force | Out-Null
    }

    $repoRoot = Split-Path -Parent $PSScriptRoot
    $proxySource = Join-Path $repoRoot 'bin\opencode-proxy'
    if (-not (Test-Path -LiteralPath $proxySource)) {
        $proxySource = Join-Path $PSScriptRoot 'payload\opencode-proxy'
    }
    $pluginSource = Join-Path $repoRoot 'plugins\privacy-shield.js'
    if (-not (Test-Path -LiteralPath $pluginSource)) {
        $pluginSource = Join-Path $PSScriptRoot 'payload\privacy-shield.js'
    }
    if (-not (Test-Path -LiteralPath $proxySource)) {
        throw "opencode-proxy not found. Run bootstrap from the repository (windows\ plus bin\ and plugins\)."
    }
    if (-not (Test-Path -LiteralPath $pluginSource)) {
        throw "privacy-shield.js not found. Run bootstrap from the repository (windows\ plus bin\ and plugins\)."
    }

    Copy-FleetFile -Source $proxySource -Destination (Join-Path $FleetPayload 'opencode-proxy') -UnixLineEndings | Out-Null
    Copy-FleetFile -Source $pluginSource -Destination (Join-Path $FleetPayload 'privacy-shield.js') | Out-Null

    $windowsFiles = @('watchdog.ps1', 'start-opencode.ps1', 'start-privoxy.ps1', 'install-tasks.ps1', 'verify.ps1', 'uninstall.ps1')
    foreach ($file in $windowsFiles) {
        Copy-FleetFile -Source (Join-Path $PSScriptRoot $file) -Destination (Join-Path $FleetBin $file) | Out-Null
    }
    $libDir = Join-Path $FleetBin 'lib'
    if (-not (Test-Path -LiteralPath $libDir)) { New-Item -ItemType Directory -Path $libDir -Force | Out-Null }
    Copy-FleetFile -Source (Join-Path $PSScriptRoot 'lib\common.ps1') -Destination (Join-Path $libDir 'common.ps1') | Out-Null

    $privoxyConf = Join-Path $script:Config.OpenCodeHome '.config\opencode\privoxy.conf'
    Write-FleetPrivoxyConfig -Path $privoxyConf

    $serviceDir = Join-Path $script:Config.OpenCodeHome '.config\opencode'
    if (-not (Test-Path -LiteralPath $serviceDir)) { New-Item -ItemType Directory -Path $serviceDir -Force | Out-Null }
    $serviceConfigChanged = Set-FleetOpenCodeServiceConfig -UserHome $script:Config.OpenCodeHome -Port ([int]$script:Config.OpenCodePort) -HostName ([string]$script:Config.OpenCodeHostname)

    $pluginDir = Join-Path $script:Config.OpenCodeHome '.config\opencode\plugins'
    if (-not (Test-Path -LiteralPath $pluginDir)) { New-Item -ItemType Directory -Path $pluginDir -Force | Out-Null }
    $pluginTarget = Join-Path $pluginDir 'privacy-shield.js'
    $pluginChanged = Copy-FleetFile -Source (Join-Path $FleetPayload 'privacy-shield.js') -Destination $pluginTarget
    Grant-FleetUsers -Path $pluginTarget -Access Read
    $stalePlugin = Join-Path $script:Config.OpenCodeHome '.opencode\plugins\privacy-shield.js'
    if (Test-Path -LiteralPath $stalePlugin) { Remove-Item -LiteralPath $stalePlugin -Force -ErrorAction SilentlyContinue }

    $proxyTarget = Join-Path $localBin 'opencode-proxy'
    Copy-FleetFile -Source (Join-Path $FleetPayload 'opencode-proxy') -Destination $proxyTarget -UnixLineEndings | Out-Null
    $cmdWrapper = @(
        '@echo off',
        'setlocal',
        ('"{0}" "{1}" %*' -f $gitBash, $proxyTarget)
    ) -join "`r`n"
    Write-FleetText -Path (Join-Path $localBin 'opencode-proxy.cmd') -Text ($cmdWrapper + "`r`n")

    Update-FleetUserPath -Paths @($localBin, (Join-Path $script:Config.OpenCodeHome '.opencode\bin'), (Join-Path $script:Config.OpenCodeHome '.bun\bin'))

    $token = $TunnelToken
    if (-not $token -and $TunnelTokenFile) {
        if (Test-Path -LiteralPath $TunnelTokenFile) { $token = (Get-Content -LiteralPath $TunnelTokenFile -Raw).Trim() }
    }
    if (-not $token -and $script:Config.TunnelTokenFile -and (Test-Path -LiteralPath $script:Config.TunnelTokenFile)) {
        $token = (Get-Content -LiteralPath $script:Config.TunnelTokenFile -Raw).Trim()
    }
    $storedToken = Join-Path $FleetConfigDir 'tunnel.token'
    if (-not $token -and (Test-Path -LiteralPath $storedToken)) {
        $token = (Get-Content -LiteralPath $storedToken -Raw).Trim()
    }
    if ($token) {
        Write-FleetText -Path $storedToken -Text $token
        Set-FleetPrivateAcl -Path $storedToken
    } elseif ($script:Config.EnableTunnel) {
        Write-FleetLog 'EnableTunnel is true but no tunnel token was supplied. Remote access will be skipped.' 'WARN' -LogFile $bootstrapLog
        $script:Config.EnableTunnel = $false
    }

    $previousState = $null
    try {
        $previousState = Get-FleetState -Path $FleetStatePath
    } catch {
        Write-FleetLog "Could not read the previous state ($($_.Exception.Message)); continuing with a fresh state." 'WARN' -LogFile $bootstrapLog
    }
    $previousTokenHash = if ($previousState) { [string]$previousState.TunnelTokenHash } else { '' }
    $tokenHash = ''
    if ($token) { $tokenHash = Get-FleetSha256Text -Text $token }

    $state = [ordered]@{
        MachineName             = $machineName
        OpenCodeUser            = [string]$script:Config.OpenCodeUser
        OpenCodeHome            = [string]$script:Config.OpenCodeHome
        OpenCodePort            = [int]$script:Config.OpenCodePort
        OpenCodeHostname        = [string]$script:Config.OpenCodeHostname
        OpenCodeExe             = $opencode
        GitBash                 = $gitBash
        PrivoxyExe              = $privoxy
        PrivoxyConf             = $privoxyConf
        WarpCli                 = $warpCli
        CloudflaredExe          = $cloudflared
        BunExe                  = $bun
        EnableSsh               = [bool]$script:Config.EnableSsh
        SshListenAddress        = [string]$script:Config.SshListenAddress
        EnableTunnel            = [bool]$script:Config.EnableTunnel
        TunnelHostname          = [string]$script:Config.TunnelHostname
        SshHostname             = [string]$script:Config.SshHostname
        TunnelTokenFile         = $storedToken
        TunnelTokenHash         = $tokenHash
        WatchdogIntervalSeconds = [int]$script:Config.WatchdogIntervalSeconds
        LogMaxBytes             = [long]$script:Config.LogMaxBytes
        FleetRoot               = $FleetRoot
        BinDir                  = $FleetBin
        PayloadDir              = $FleetPayload
        ConfigDir               = $FleetConfigDir
        LogDir                  = $FleetLogDir
        StatePath               = $FleetStatePath
    }
    [void](Write-FleetJson -Path $FleetStatePath -Object $state)
    # Repair ACLs even when the content is unchanged, so a re-run heals a state
    # file whose permissions were lost. It is a single icacls pass, not a write.
    Set-FleetPrivateAcl -Path $FleetStatePath
    Grant-FleetUsers -Path $FleetStatePath -Access Read
    [void](Write-FleetJson -Path $FleetConfigPath -Object $script:Config)

    # The cloudflared service install talks to the Cloudflare edge; overlap it
    # with WARP's reconnect instead of paying for both in series. Only spawn a
    # child when the tunnel actually needs work, so a healthy re-run stays fast.
    $tunnelProcess = $null
    if ($script:Config.EnableTunnel) {
        $tunnelService = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
        $tunnelHealthy = $tunnelService -and $tunnelService.Status -eq 'Running' -and
            $previousTokenHash -and ($previousTokenHash -eq $tokenHash)
        if (-not $tunnelHealthy) {
            $tunnelChild = @'
$ErrorActionPreference = 'Stop'
. $env:OCF_COMMON
try {
    $ok = Enable-FleetTunnel -Cloudflared $env:OCF_CLOUDFLARED -Token $env:OCF_TUNNEL_TOKEN -PreviousTokenHash $env:OCF_PREVIOUS_TOKEN_HASH -LogFile $env:OCF_LOG
    if ($ok) { exit 0 }
    exit 1
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
'@
            $env:OCF_COMMON = Join-Path $FleetBin 'lib\common.ps1'
            $env:OCF_CLOUDFLARED = $cloudflared
            $env:OCF_TUNNEL_TOKEN = $token
            $env:OCF_PREVIOUS_TOKEN_HASH = [string]$previousTokenHash
            $env:OCF_LOG = Join-Path $FleetLogDir 'bootstrap-tunnel.log'
            try {
                $tunnelProcess = Start-FleetBackgroundPowerShell -Script $tunnelChild `
                    -Label 'Cloudflare tunnel service installation' `
                    -OutLog (Join-Path $FleetLogDir 'bootstrap-tunnel.out.log') `
                    -ErrLog (Join-Path $FleetLogDir 'bootstrap-tunnel.err.log')
            } catch {
                Write-FleetLog "Could not start the background tunnel install ($($_.Exception.Message)); it will run inline after WARP." 'WARN' -LogFile $bootstrapLog
                $tunnelProcess = $null
            } finally {
                Remove-Item Env:\OCF_COMMON, Env:\OCF_CLOUDFLARED, Env:\OCF_TUNNEL_TOKEN,
                    Env:\OCF_PREVIOUS_TOKEN_HASH, Env:\OCF_LOG -ErrorAction SilentlyContinue
            }
        }
    }
    Invoke-FleetWarpSetup -WarpCli $warpCli

    $privoxyService = Get-Service -Name 'Privoxy' -ErrorAction SilentlyContinue
    if ($privoxyService) {
        Write-FleetLog 'An existing Privoxy service was found; disabling it to avoid a port 8118 conflict. The fleet task will own Privoxy.' 'WARN' -LogFile $bootstrapLog
        Stop-Service -Name $privoxyService.Name -Force -ErrorAction SilentlyContinue
        Set-Service -Name $privoxyService.Name -StartupType Disabled -ErrorAction SilentlyContinue
    }

    # A server left over from a previous install keeps its old environment and
    # plugin even after files change. Restart only when something it loaded
    # actually changed; an unchanged re-run leaves the service alone.
    if ($serviceConfigChanged -or $pluginChanged) {
        Write-FleetLog 'Runtime files changed; recycling any running OpenCode service...'
        Stop-FleetProcessByCommandLine -Pattern 'serve\s+--service'
        Start-Sleep -Milliseconds 500
    } else {
        Write-FleetLog 'OpenCode runtime files are unchanged; skipping the early recycle.' 'OK' -LogFile $bootstrapLog
    }

    # Configure SSH and the tunnel before the watchdog starts, so the watchdog
    # cannot race a service that bootstrap is still installing or replacing.
    if ($script:Config.EnableSsh) {
        Enable-FleetSsh -UserHome $script:Config.OpenCodeHome -ListenAddress ([string]$script:Config.SshListenAddress)
    }

    if ($script:Config.EnableTunnel) {
        $tunnelOk = $false
        if ($tunnelProcess) {
            Write-FleetLog 'Waiting for the background Cloudflare tunnel installation...'
            $tunnelExited = Wait-FleetProcessExit -Process $tunnelProcess -TimeoutSeconds 300
            $tunnelCode = $null
            if ($tunnelExited) { $tunnelCode = $tunnelProcess.ExitCode }
            $tunnelService = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
            $tunnelOk = ($tunnelExited -and $tunnelCode -eq 0 -and $tunnelService -and ($tunnelService.Status -eq 'Running'))
            if (-not $tunnelOk) {
                $tunnelErr = Join-Path $FleetLogDir 'bootstrap-tunnel.err.log'
                $detail = ''
                if (Test-Path -LiteralPath $tunnelErr) {
                    $detail = ((Get-Content -LiteralPath $tunnelErr -Tail 4 -ErrorAction SilentlyContinue) -join ' ').Trim()
                }
                $tunnelOutcome = if ($null -ne $tunnelCode) { 'exit {0}' -f $tunnelCode } else { 'timeout' }
                Write-FleetLog ("Background tunnel setup did not finish cleanly ({0}). {1}Retrying inline." -f $tunnelOutcome, $(if ($detail) { $detail + ' ' } else { '' })) 'WARN'
                $tunnelOk = Enable-FleetTunnel -Cloudflared $cloudflared -Token $token -PreviousTokenHash '' -LogFile $bootstrapLog
            }
        } else {
            $tunnelOk = Enable-FleetTunnel -Cloudflared $cloudflared -Token $token -PreviousTokenHash $previousTokenHash -LogFile $bootstrapLog
        }
        if (-not $tunnelOk) {
            Write-FleetLog 'Remote access is not active. The proxy and OpenCode still work locally.' 'WARN' -LogFile $bootstrapLog
        }
    }

    Write-FleetLog 'Registering/starting scheduled tasks...'
    $taskArgs = @{
        ConfigPath = $FleetStatePath
        Start      = $true
    }
    if ($RunAtStartup) {
        if (-not $UserPassword) {
            $UserPassword = Read-Host -AsSecureString "Windows password for $($script:Config.OpenCodeUser) (used by Task Scheduler, not stored by this script)"
        }
        $taskArgs['RunAtStartup'] = $true
        $taskArgs['UserPassword'] = $UserPassword
    }
    & (Join-Path $PSScriptRoot 'install-tasks.ps1') @taskArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Task registration failed with exit code $LASTEXITCODE."
    }

    # Give the supervisors a bounded head start instead of a fixed sleep.
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        if ((Test-FleetTcpPort -Port $FleetProxyPort -TimeoutMs 300) -and
            (Test-FleetTcpPort -Port ([int]$script:Config.OpenCodePort) -TimeoutMs 300)) { break }
        Start-Sleep -Milliseconds 500
    }
    Write-FleetLog 'Running verification...'
    & (Join-Path $FleetBin 'verify.ps1') -ConfigPath $FleetStatePath
    $verifyExit = $LASTEXITCODE

    Write-Host ''
    Write-FleetLog ("=== OpenCode Fleet bootstrap finished in {0:N1}s ===" -f $bootstrapWatch.Elapsed.TotalSeconds) 'OK' -LogFile $bootstrapLog
    Write-Host ''
    Write-Host 'OpenCode Fleet is installed.' -ForegroundColor Green
    Write-Host ("  Machine:       {0}" -f $machineName)
    Write-Host ("  OpenCode:      http://127.0.0.1:{0}" -f $script:Config.OpenCodePort)
    Write-Host ("  Proxy:         http://127.0.0.1:8118 -> WARP 127.0.0.1:40000")
    Write-Host ("  User:          {0}" -f $script:Config.OpenCodeUser)
    Write-Host ("  State:         {0}" -f $FleetStatePath)
    Write-Host ("  Logs:          {0}" -f $FleetLogDir)
    Write-Host ("  Verify:        powershell -ExecutionPolicy Bypass -File `"{0}`" -ConfigPath `"{1}`"" -f (Join-Path $FleetBin 'verify.ps1'), $FleetStatePath)
    if ($script:Config.EnableTunnel -and $script:Config.TunnelHostname) {
        Write-Host ("  Web:           https://{0}" -f $script:Config.TunnelHostname)
    }
    if ($script:Config.EnableSsh) {
        Write-Host '  SSH:           key-only; localhost listener by default (reach it through the tunnel).'
    }
    Write-Host ''
    Write-Host 'Next steps:'
    Write-Host '  1. Sign in to OpenCode if this machine is new: opencode auth login'
    Write-Host '  2. If using Cloudflare Access, enable Access once in the Zero Trust dashboard and create the fleet app.'
    Write-Host '  3. Reboot once and run verify.ps1 to confirm autostart and self-healing.'
    if ($verifyExit -ne 0) {
        Write-Host ''
        Write-Host 'Verification reported failures. Check the output above and the log file.' -ForegroundColor Yellow
    }
    exit 0
} catch {
    Write-FleetLog ("Bootstrap failed after {0:N1}s: {1}" -f $bootstrapWatch.Elapsed.TotalSeconds, $_.Exception.Message) 'ERROR' -LogFile $bootstrapLog
    Write-FleetLog $_.ScriptStackTrace 'ERROR' -LogFile $bootstrapLog
    Write-Host ''
    Write-Host "Bootstrap failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "See $bootstrapLog for details." -ForegroundColor Yellow
    exit 1
}
