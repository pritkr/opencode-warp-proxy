#requires -Version 5.1
# Shared helpers for the OpenCode Fleet Windows bundle.
# Dot-source this file from the other scripts.

$FleetRoot       = Join-Path $env:ProgramData 'OpenCodeFleet'
$FleetBin        = Join-Path $FleetRoot 'bin'
$FleetPayload    = Join-Path $FleetRoot 'payload'
$FleetConfigDir  = Join-Path $FleetRoot 'config'
$FleetLogDir     = Join-Path $FleetRoot 'logs'
$FleetStatePath  = Join-Path $FleetRoot 'state.json'
$FleetConfigPath = Join-Path $FleetConfigDir 'fleet.json'

$FleetWatchdogTask = 'OpenCodeFleet Watchdog'
$FleetOpenCodeTask = 'OpenCodeFleet OpenCode'
$FleetPrivoxyTask  = 'OpenCodeFleet Privoxy'

$FleetProxyPort  = 8118
$FleetWarpPort   = 40000
$FleetLogMaxBytes = 5MB

# Minimal/32-bit Windows installs may not define ProgramFiles(x86); the
# candidate lists below would otherwise throw when Join-Path sees a null base.
if (-not ${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} = $env:ProgramFiles }

function Get-FleetTimestamp {
    (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
}

function Write-FleetLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR')][string]$Level = 'INFO',
        [string]$LogFile,
        [switch]$NoConsole
    )

    if (-not $LogFile) {
        $LogFile = Join-Path $FleetLogDir 'bootstrap.log'
    }

    $line = '[{0}] [{1}] {2}' -f (Get-FleetTimestamp), $Level, $Message
    try {
        $dir = Split-Path -Parent $LogFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt $FleetLogMaxBytes)) {
            Move-Item -LiteralPath $LogFile -Destination ($LogFile + '.1') -Force
        }
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText($LogFile, $line + "`r`n", $utf8)
    } catch {
        # Logging must never take the caller down.
    }

    if (-not $NoConsole) {
        switch ($Level) {
            'ERROR' { Write-Host $line -ForegroundColor Red }
            'WARN'  { Write-Host $line -ForegroundColor Yellow }
            'OK'    { Write-Host $line -ForegroundColor Green }
            default { Write-Host $line }
        }
    }
}

function Test-FleetAdmin {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-FleetAdmin {
    if (-not (Test-FleetAdmin)) {
        throw 'This script must run from an elevated PowerShell window.'
    }
}

function Resolve-FleetPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Base = (Get-Location).Path
    )
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if (-not [System.IO.Path]::IsPathRooted($expanded)) {
        $expanded = Join-Path $Base $expanded
    }
    return [System.IO.Path]::GetFullPath($expanded)
}

function Get-FleetUserProfile {
    param([string]$User)

    $current = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $User -or $User -ieq $current) {
        return $env:USERPROFILE
    }

    $sam = ($User -split '\\')[-1]
    if ($sam -match '@') {
        $sam = ($sam -split '@')[0]
    }

    $candidates = @(
        (Join-Path 'C:\Users' $sam),
        (Join-Path $env:SystemDrive ('Users\' + $sam))
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    throw "Could not resolve the profile directory for '$User'. Run bootstrap while logged in as that user, or set OpenCodeHome explicitly."
}

function Get-FleetConfig {
    param([string]$Path)

    $defaults = [ordered]@{
        MachineName             = $env:COMPUTERNAME
        OpenCodePort            = 4096
        OpenCodeHostname        = '127.0.0.1'
        OpenCodeUser            = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        OpenCodeHome            = $env:USERPROFILE
        EnableSsh               = $true
        SshListenAddress        = '127.0.0.1'
        SshAuthorizedKeysFile   = ''
        EnableTunnel            = $false
        TunnelHostname          = ''
        SshHostname             = ''
        TunnelTokenFile         = ''
        WatchdogIntervalSeconds = 60
        LogMaxBytes             = 5242880
    }

    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try {
            $json = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        } catch {
            throw "Could not parse config '$Path': $($_.Exception.Message)"
        }
        foreach ($property in $json.PSObject.Properties) {
            if (-not $defaults.Contains($property.Name)) {
                throw "Unknown fleet config key '$($property.Name)' in '$Path'."
            }
            $defaults[$property.Name] = $property.Value
        }
    }

    # Normalize types once so a quoted "false" or "4096" cannot silently become
    # a truthy boolean or a string that breaks later casts.
    try {
        foreach ($key in @('MachineName', 'OpenCodeHostname', 'OpenCodeUser', 'OpenCodeHome',
                'SshListenAddress', 'SshAuthorizedKeysFile', 'TunnelHostname', 'SshHostname', 'TunnelTokenFile')) {
            $defaults[$key] = [string]$defaults[$key]
        }
        $defaults['OpenCodePort'] = [int]$defaults['OpenCodePort']
        $defaults['WatchdogIntervalSeconds'] = [int]$defaults['WatchdogIntervalSeconds']
        $defaults['LogMaxBytes'] = [long]$defaults['LogMaxBytes']
        foreach ($key in @('EnableSsh', 'EnableTunnel')) {
            if ($defaults[$key] -isnot [bool]) {
                $defaults[$key] = [System.Convert]::ToBoolean($defaults[$key])
            }
        }
    } catch {
        throw "Invalid fleet config value in '$Path': $($_.Exception.Message)"
    }

    return [pscustomobject]$defaults
}

function Get-FleetState {
    param([string]$Path = $FleetStatePath)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    # A half-written or corrupted state file must read as "missing" so every
    # caller (supervisor, watchdog, verify) takes its recovery path instead of
    # crashing on a parse error.
    try {
        return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Write-FleetText {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text
    )
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # Write beside the target and move it into place so a crash or a full disk
    # cannot leave a half-written state/config file behind.
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $temp = $Path + '.' + $PID + '.tmp'
    try {
        [System.IO.File]::WriteAllText($temp, $Text, $utf8)
        Move-Item -LiteralPath $temp -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $temp) {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-FleetJson {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Object,
        [int]$Depth = 20
    )
    $json = ($Object | ConvertTo-Json -Depth $Depth) + "`n"
    if (Test-Path -LiteralPath $Path) {
        try {
            if ([System.IO.File]::ReadAllText($Path) -ceq $json) { return $false }
        } catch {
        }
    }
    Write-FleetText -Path $Path -Text $json
    return $true
}

function Get-FleetSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-FleetSha256Text {
    param([string]$Text = '')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$Text)
        return ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Copy-FleetFile {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination,
        [switch]$UnixLineEndings
    )
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "Missing source file: $Source"
    }
    $dir = Split-Path -Parent $Destination
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # Return $true only when the destination actually changed, so bootstrap can
    # skip restarting a running service for files it did not touch.
    if ($UnixLineEndings) {
        $text = [System.IO.File]::ReadAllText($Source)
        $text = $text -replace "`r`n", "`n"
        if (Test-Path -LiteralPath $Destination) {
            $existing = [System.IO.File]::ReadAllText($Destination)
            if ($existing -ceq $text) { return $false }
        }
        Write-FleetText -Path $Destination -Text $text
        return $true
    }

    $sourceHash = Get-FleetSha256 -Path $Source
    $destHash = Get-FleetSha256 -Path $Destination
    if ($sourceHash -and $destHash -and ($sourceHash -eq $destHash)) {
        return $false
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
    $destHash = Get-FleetSha256 -Path $Destination
    if ($sourceHash -and $destHash -and ($sourceHash -ne $destHash)) {
        throw "Hash mismatch after copying $Source to $Destination"
    }
    return $true
}

function Set-FleetPrivateAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$Directory
    )
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    try {
        if ($Directory) {
            & icacls.exe $Path /inheritance:r /grant:r "$identity`:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        } else {
            & icacls.exe $Path /inheritance:r /grant:r "$identity`:F" '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
        }
        if ($LASTEXITCODE -ne 0) {
            Write-FleetLog "Could not set ACL on $Path (icacls exit $LASTEXITCODE)." 'WARN'
        }
    } catch {
        Write-FleetLog "Could not set ACL on $Path : $($_.Exception.Message)" 'WARN'
    }
}

function Grant-FleetUsers {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('Read', 'Modify')][string]$Access = 'Read',
        [switch]$Directory
    )
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $rights = if ($Access -eq 'Modify') { 'M' } else { 'RX' }
    try {
        if ($Directory) {
            & icacls.exe $Path /grant:r "*S-1-5-32-545:(OI)(CI)$rights" | Out-Null
        } else {
            & icacls.exe $Path /grant:r "*S-1-5-32-545:$rights" | Out-Null
        }
        if ($LASTEXITCODE -ne 0) {
            Write-FleetLog "Could not grant Users $Access on $Path (icacls exit $LASTEXITCODE)." 'WARN'
        }
    } catch {
        Write-FleetLog "Could not grant Users $Access on $Path : $($_.Exception.Message)" 'WARN'
    }
}

function Get-FleetWingetPath {
    $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @()
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'WindowsApps\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\winget.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Test-FleetWingetPackage {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Winget
    )
    $output = & $Winget list --id $Id --exact --source winget --accept-source-agreements 2>&1
    if ($LASTEXITCODE -ne 0) { return $false }
    return (($output | Out-String) -match [regex]::Escape($Id))
}

function Install-FleetWingetPackage {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [string]$Name = $Id
    )

    $winget = Get-FleetWingetPath
    if (-not $winget) {
        throw 'winget was not found. Install App Installer / winget before running bootstrap.'
    }

    # Callers check the executable first, so skip winget's 2-5 second list
    # query. If install fails, the list query below distinguishes a package
    # that did install from one that did not.
    Write-FleetLog "Installing $Name ($Id) with winget..."
    & $winget install --id $Id --exact --source winget --silent --accept-package-agreements --accept-source-agreements
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        if (Test-FleetWingetPackage -Id $Id -Winget $winget) {
            Write-FleetLog "Installed: $Name ($Id)" 'OK'
            return
        }
        throw "winget failed to install $Name ($Id) (exit code $exitCode)."
    }
    Write-FleetLog "Installed: $Name ($Id)" 'OK'
}

function Install-FleetWingetPackageSet {
    param(
        # Empty is valid: an unchanged re-run has nothing to install. A
        # mandatory empty array would fail parameter binding.
        [AllowNull()][AllowEmptyCollection()][object[]]$Packages,
        [int]$MaxConcurrent = 4
    )

    if (-not $Packages -or @($Packages).Count -eq 0) { return }

    if ($Packages.Count -eq 1 -or $MaxConcurrent -le 1) {
        foreach ($package in $Packages) {
            Install-FleetWingetPackage -Id $package.Id -Name $package.Name
        }
        return
    }

    $winget = Get-FleetWingetPath
    if (-not $winget) {
        throw 'winget was not found. Install App Installer / winget before running bootstrap.'
    }

    Write-FleetLog ("Installing {0} packages with up to {1} concurrent downloads: {2}" -f
        $Packages.Count, $MaxConcurrent, (($Packages | ForEach-Object { $_.Id }) -join ', '))

    $pending = New-Object System.Collections.Queue
    foreach ($package in $Packages) { $pending.Enqueue($package) }
    $running = @{}
    $failed = New-Object System.Collections.ArrayList

    while ($pending.Count -gt 0 -or $running.Count -gt 0) {
        while ($running.Count -lt $MaxConcurrent -and $pending.Count -gt 0) {
            $package = $pending.Dequeue()
            $safe = [regex]::Replace([string]$package.Id, '[^A-Za-z0-9._-]', '_')
            $outLog = Join-Path $FleetLogDir ("winget-{0}.out.log" -f $safe)
            $errLog = Join-Path $FleetLogDir ("winget-{0}.err.log" -f $safe)
            $arguments = @(
                'install',
                '--id', [string]$package.Id,
                '--exact',
                '--source', 'winget',
                '--silent',
                '--accept-package-agreements',
                '--accept-source-agreements'
            )
            # Run each package as its own winget process so downloads overlap.
            # MSI installers can still serialize or return 1618; any package that
            # does not land is retried sequentially below, which is exactly the
            # old behavior.
            try {
                $process = Start-Process -FilePath $winget -ArgumentList $arguments -PassThru -NoNewWindow `
                    -RedirectStandardOutput $outLog -RedirectStandardError $errLog
            } catch {
                Write-FleetLog ("Could not start winget for {0} ({1}): {2} Queued for a sequential retry." -f
                    $package.Name, $package.Id, $_.Exception.Message) 'WARN'
                [void]$failed.Add($package)
                continue
            }
            $running[$process.Id] = [pscustomobject]@{
                Package   = $package
                Process   = $process
                OutLog    = $outLog
                ErrLog    = $errLog
                StartedAt = Get-Date
            }
        }

        Start-Sleep -Milliseconds 500
        foreach ($id in @($running.Keys)) {
            $item = $running[$id]
            if (-not $item.Process.HasExited) {
                # A wedged MSI/network download must not stall an unattended
                # bootstrap forever; kill it and let the sequential retry decide.
                if (((Get-Date) - $item.StartedAt).TotalSeconds -lt 900) { continue }
                $running.Remove($id)
                Write-FleetLog ("winget timed out for {0} ({1}); stopping it and queuing a sequential retry." -f
                    $item.Package.Name, $item.Package.Id) 'WARN'
                try {
                    & taskkill.exe /PID $item.Process.Id /T /F 2>&1 | Out-Null
                } catch {
                }
                try { if (-not $item.Process.HasExited) { $item.Process.Kill() } } catch { }
                [void]$failed.Add($item.Package)
                continue
            }
            $exitCode = $item.Process.ExitCode
            $running.Remove($id)
            if ($exitCode -eq 0 -or (Test-FleetWingetPackage -Id $item.Package.Id -Winget $winget)) {
                Write-FleetLog ("Installed: {0} ({1})" -f $item.Package.Name, $item.Package.Id) 'OK'
            } else {
                Write-FleetLog ("winget failed for {0} ({1}) with exit {2}; queued for a sequential retry." -f
                    $item.Package.Name, $item.Package.Id, $exitCode) 'WARN'
                [void]$failed.Add($item.Package)
            }
        }
    }

    foreach ($package in $failed) {
        Write-FleetLog ("Retrying {0} ({1}) sequentially..." -f $package.Name, $package.Id) 'WARN'
        Install-FleetWingetPackage -Id $package.Id -Name $package.Name
    }
}

function Invoke-FleetCloudflared {
    param([string]$Cloudflared, [string[]]$Arguments)
    # Windows PowerShell 5.1 turns native stderr into an error record; keep the
    # installer's own exit code instead of failing on a warning line.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Cloudflared @Arguments 2>&1 | Out-String
        return @{ ExitCode = $LASTEXITCODE; Output = $output }
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Enable-FleetTunnel {
    param(
        [string]$Cloudflared,
        [string]$Token,
        [string]$PreviousTokenHash = '',
        [string]$LogFile = ''
    )
    if (-not $Cloudflared -or -not (Test-Path -LiteralPath $Cloudflared)) {
        throw 'cloudflared.exe not found.'
    }
    if (-not $Token) {
        Write-FleetLog 'Tunnel enabled but no token was supplied; skipping cloudflared.' 'WARN' -LogFile $LogFile
        return $false
    }

    $tokenHash = Get-FleetSha256Text -Text $Token
    $service = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
    if ($service -and $PreviousTokenHash -and $PreviousTokenHash -eq $tokenHash) {
        # The service already stores this token. A stopped service only needs a
        # start, not an uninstall/reinstall cycle that briefly drops the tunnel.
        if ($service.Status -ne 'Running') {
            Write-FleetLog 'Starting the existing cloudflared service (token unchanged)...'
            Start-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
            $deadline = (Get-Date).AddSeconds(15)
            do {
                Start-Sleep -Milliseconds 500
                $service = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
                if ($service -and $service.Status -eq 'Running') { break }
            } while ((Get-Date) -lt $deadline)
        }
        if ($service -and $service.Status -eq 'Running') {
            Write-FleetLog 'cloudflared is already installed with the current tunnel token.' 'OK' -LogFile $LogFile
            return $true
        }
        Write-FleetLog 'cloudflared has the current token but did not start; reinstalling it.' 'WARN' -LogFile $LogFile
    }

    if ($service) {
        Write-FleetLog 'Replacing the cloudflared Windows service...' -LogFile $LogFile
        Invoke-FleetCloudflared -Cloudflared $Cloudflared -Arguments @('service', 'uninstall') | Out-Null
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
        }
    } else {
        Write-FleetLog 'Installing the cloudflared Windows service...' -LogFile $LogFile
    }

    $install = Invoke-FleetCloudflared -Cloudflared $Cloudflared -Arguments @('service', 'install', $Token)
    if ($install.ExitCode -ne 0) {
        Write-FleetLog "cloudflared service install failed (exit $($install.ExitCode))." 'ERROR' -LogFile $LogFile
        return $false
    }
    Set-Service -Name 'Cloudflared' -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $service = Get-Service -Name 'Cloudflared' -ErrorAction SilentlyContinue
        if ($service -and $service.Status -eq 'Running') { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    if (-not $service -or $service.Status -ne 'Running') {
        Write-FleetLog 'cloudflared service did not reach the running state.' 'WARN' -LogFile $LogFile
        return $false
    }
    Write-FleetLog 'cloudflared service installed and running.' 'OK' -LogFile $LogFile
    return $true
}

function Resolve-FleetExecutable {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [string[]]$Candidates = @()
    )
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Resolve-FleetGitBash {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Git\bin\bash.exe'),
        (Join-Path $env:ProgramFiles 'Git\usr\bin\bash.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Git\bin\bash.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Git\bin\bash.exe')
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    # A bare bash.exe on PATH is often WSL, which cannot see Windows temp paths
    # or run this bundle. Derive Git Bash from git.exe instead of trusting PATH.
    $git = Get-Command 'git.exe' -ErrorAction SilentlyContinue
    if ($git) {
        $gitDir = Split-Path -Parent $git.Source
        foreach ($candidate in @(
            (Join-Path $gitDir 'bash.exe'),
            (Join-Path (Split-Path -Parent $gitDir) 'bin\bash.exe'),
            (Join-Path (Split-Path -Parent $gitDir) 'usr\bin\bash.exe')
        )) {
            if (Test-Path -LiteralPath $candidate) {
                return (Resolve-Path -LiteralPath $candidate).Path
            }
        }
    }
    return $null
}

function Resolve-FleetPrivoxy {
    return Resolve-FleetExecutable -Name 'privoxy.exe' -Candidates @(
        (Join-Path $env:ProgramFiles 'Privoxy\privoxy.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Privoxy\privoxy.exe')
    )
}

function Resolve-FleetWarpCli {
    return Resolve-FleetExecutable -Name 'warp-cli.exe' -Candidates @(
        (Join-Path $env:ProgramFiles 'Cloudflare\Cloudflare WARP\warp-cli.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Cloudflare\Cloudflare WARP\warp-cli.exe')
    )
}

function Resolve-FleetCloudflared {
    return Resolve-FleetExecutable -Name 'cloudflared.exe' -Candidates @(
        (Join-Path $env:ProgramFiles 'cloudflared\cloudflared.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'cloudflared\cloudflared.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\cloudflared.exe')
    )
}

function Resolve-FleetOpenCode {
    param([string]$UserHome = $env:USERPROFILE)
    return Resolve-FleetExecutable -Name 'opencode.exe' -Candidates @(
        (Join-Path $UserHome '.opencode\bin\opencode.exe'),
        (Join-Path $UserHome 'AppData\Local\Microsoft\WinGet\Links\opencode.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\opencode.exe')
    )
}

function Resolve-FleetBun {
    param([string]$UserHome = $env:USERPROFILE)
    return Resolve-FleetExecutable -Name 'bun.exe' -Candidates @(
        (Join-Path $UserHome '.bun\bin\bun.exe'),
        (Join-Path $env:USERPROFILE '.bun\bin\bun.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\bun.exe'),
        (Join-Path $env:ProgramFiles 'Bun\bun.exe')
    )
}

function Test-FleetTcpPort {
    param(
        [string]$HostName = '127.0.0.1',
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 1200
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($async)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Wait-FleetTcpPort {
    param(
        [string]$HostName = '127.0.0.1',
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutSeconds = 30
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-FleetTcpPort -HostName $HostName -Port $Port) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Wait-FleetTaskIdle {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$TimeoutSeconds = 10
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if (-not $task -or $task.State -ne 'Running') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Wait-FleetProcessExit {
    # A hidden child can wedge (Windows Update, a slow Cloudflare edge). An
    # unattended bootstrap must not wait forever, so cap the wait, stop the
    # child tree, and let the caller fall back to its inline path.
    param(
        [System.Diagnostics.Process]$Process,
        [int]$TimeoutSeconds = 300
    )
    if (-not $Process) { return $true }
    try {
        if ($Process.HasExited) { return $true }
        if ($Process.WaitForExit([Math]::Max(1, $TimeoutSeconds) * 1000)) { return $true }
    } catch {
        # A broken/terminated process object must not be reported as a clean
        # exit; callers read ExitCode only after a true result.
        try { return [bool]$Process.HasExited } catch { return $false }
    }
    Write-FleetLog ("Process {0} did not exit within {1}s; stopping it." -f $Process.Id, $TimeoutSeconds) 'WARN'
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $taskkill = Get-Command taskkill.exe -ErrorAction SilentlyContinue
        if ($taskkill) {
            & taskkill.exe /PID $Process.Id /T /F 2>&1 | Out-Null
        }
    } catch {
    } finally {
        $ErrorActionPreference = $previous
    }
    # taskkill above is Windows-only; kill the tracked process directly as the
    # fallback and wait only for that kill to take effect.
    try { if (-not $Process.HasExited) { $Process.Kill() } } catch { }
    try { [void]$Process.WaitForExit(5000) } catch { }
    return $false
}
function Get-FleetHttpText {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [string]$Proxy = '',
        [int]$TimeoutSec = 5
    )
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $params = @{
            Uri             = $Url
            UseBasicParsing = $true
            TimeoutSec      = $TimeoutSec
            ErrorAction     = 'Stop'
        }
        if ($Proxy) { $params.Proxy = $Proxy }
        $response = Invoke-WebRequest @params
        return $response.Content
    } catch {
        return $null
    }
}

function Test-FleetHttpBasic {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'The password is read from the local OpenCode service state and used only for a loopback health check.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'The password is read from the local OpenCode service state and used only for a loopback health check.')]
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [string]$User = 'opencode',
        [string]$Password = '',
        [int]$TimeoutSec = 3
    )
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        # Use a raw request so a machine-wide/corporate proxy can never intercept
        # a loopback health check. Invoke-WebRequest has no way to disable that in
        # Windows PowerShell 5.1.
        $request = [System.Net.HttpWebRequest]::Create($Url)
        $request.Proxy = $null
        $request.Timeout = $TimeoutSec * 1000
        $request.Method = 'GET'
        if ($Password) {
            $pair = '{0}:{1}' -f $User, $Password
            $b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
            $request.Headers['Authorization'] = 'Basic ' + $b64
        }
        $response = $request.GetResponse()
        try {
            return ([int]$response.StatusCode -eq 200)
        } finally {
            $response.Close()
        }
    } catch {
        return $false
    }
}

function Get-FleetOpenCodeRuntime {
    param([Parameter(Mandatory = $true)][string]$UserHome)
    $statePath = Join-Path $UserHome '.local\state\opencode\service.json'
    if (-not (Test-Path -LiteralPath $statePath)) { return $null }
    try {
        $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        return [pscustomobject]@{
            Path     = $statePath
            Url      = $state.url
            Password = $state.password
            Pid      = $state.pid
        }
    } catch {
        return $null
    }
}

function Test-FleetOpenCodeHealth {
    param([Parameter(Mandatory = $true)]$State)
    $runtime = Get-FleetOpenCodeRuntime -UserHome $State.OpenCodeHome
    if (-not $runtime -or -not $runtime.Url) { return $false }
    $base = ([string]$runtime.Url).TrimEnd('/')
    return Test-FleetHttpBasic -Url ($base + '/api/info') -User 'opencode' -Password ([string]$runtime.Password)
}

function New-FleetRandomToken {
    param([int]$Bytes = 32)
    $buffer = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($buffer)
    } finally {
        $rng.Dispose()
    }
    return [Convert]::ToBase64String($buffer).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Stop-FleetProcessByCommandLine {
    param([Parameter(Mandatory = $true)][string]$Pattern)
    $processes = Get-CimInstance Win32_Process -Filter "Name='opencode.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -match $Pattern) }
    foreach ($process in $processes) {
        try {
            Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
        } catch {
            Write-FleetLog "Could not stop opencode.exe PID $($process.ProcessId): $($_.Exception.Message)" 'WARN'
        }
    }
}
