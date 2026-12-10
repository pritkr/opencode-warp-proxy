#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Hostname,
    [string]$SshHostname = '',
    [string]$TokenFile = (Join-Path $env:ProgramData 'OpenCodeFleet\config\tunnel.token')
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\common.ps1')

if (-not (Test-FleetAdmin)) {
    throw 'Run provision-tunnel.ps1 from an elevated PowerShell window so it can write the token under C:\ProgramData\OpenCodeFleet.'
}

$cloudflared = Resolve-FleetCloudflared
if (-not $cloudflared) {
    throw 'cloudflared.exe not found. Install it with: winget install --id Cloudflare.cloudflared -e'
}

function Invoke-Cloudflared {
    param([string[]]$Arguments)
    $output = & $cloudflared @Arguments 2>&1
    return @{ ExitCode = $LASTEXITCODE; Output = ($output | Out-String) }
}

$list = Invoke-Cloudflared -Arguments @('tunnel', 'list', '--output', 'json')
$exists = $false
if ($list.ExitCode -eq 0) {
    try {
        $parsed = $list.Output | ConvertFrom-Json
        $exists = [bool](@($parsed) | Where-Object { $_.name -eq $Name })
    } catch {
        # Older cloudflared builds do not support --output json; fall through.
    }
}
if (-not $exists) {
    $text = (Invoke-Cloudflared -Arguments @('tunnel', 'list')).Output
    $exists = $text -match [regex]::Escape($Name)
}

if ($exists) {
    Write-Host "Tunnel '$Name' already exists; reusing it." -ForegroundColor Green
} else {
    Write-Host "Creating tunnel '$Name'..." -ForegroundColor Cyan
    $create = Invoke-Cloudflared -Arguments @('tunnel', 'create', $Name)
    if ($create.ExitCode -ne 0) {
        throw "cloudflared could not create the tunnel. Run 'cloudflared tunnel login' first, or set TUNNEL_ORIGIN_CERT.`n$($create.Output)"
    }
    Write-Host $create.Output
}

Write-Host "Routing $Hostname to tunnel '$Name'..." -ForegroundColor Cyan
$route = Invoke-Cloudflared -Arguments @('tunnel', 'route', 'dns', $Name, $Hostname)
if ($route.ExitCode -ne 0) {
    Write-Host "DNS route was not created (it may already exist): $($route.Output.Trim())" -ForegroundColor Yellow
}

if ($SshHostname) {
    Write-Host "Routing $SshHostname to tunnel '$Name'..." -ForegroundColor Cyan
    $sshRoute = Invoke-Cloudflared -Arguments @('tunnel', 'route', 'dns', $Name, $SshHostname)
    if ($sshRoute.ExitCode -ne 0) {
        Write-Host "SSH DNS route was not created (it may already exist): $($sshRoute.Output.Trim())" -ForegroundColor Yellow
    }
}

$tokenResult = Invoke-Cloudflared -Arguments @('tunnel', 'token', $Name)
if ($tokenResult.ExitCode -ne 0 -or -not $tokenResult.Output.Trim()) {
    throw "Could not read the tunnel token.`n$($tokenResult.Output)"
}

$dir = Split-Path -Parent $TokenFile
if ($dir -and -not (Test-Path -LiteralPath $dir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}
Write-FleetText -Path $TokenFile -Text ($tokenResult.Output.Trim() + "`n")
Set-FleetPrivateAcl -Path $TokenFile
Write-Host "Token written to $TokenFile" -ForegroundColor Green

Write-Host ''
Write-Host 'Next: add public hostnames to the tunnel in Zero Trust -> Networks -> Tunnels:' -ForegroundColor Cyan
Write-Host ("  {0}  ->  http://127.0.0.1:4096" -f $Hostname)
if ($SshHostname) {
    Write-Host ("  {0}  ->  ssh://127.0.0.1:22" -f $SshHostname)
}
Write-Host ''
Write-Host 'Then enable Access once in Zero Trust -> Settings, and create an application/policy for those hostnames.'
Write-Host 'Finally install the Windows bundle with:'
Write-Host ("  .\bootstrap.ps1 -ConfigPath .\fleet.json -TunnelTokenFile `"{0}`"" -f $TokenFile)
exit 0
