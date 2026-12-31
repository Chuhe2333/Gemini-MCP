<#
.SYNOPSIS
    Apply the de-risked Windows-MCP configuration to the current user profile.

.DESCRIPTION
    - Backs up any existing %USERPROFILE%\.windows-mcp\config.toml
    - Installs de-risk\config.toml as the hardened configuration
    - Restricts %USERPROFILE%\.windows-mcp ACL to the current user (best effort)
    - Generates a personalized %USERPROFILE%\.windows-mcp\mcp-client-config.json
    - Does NOT install a scheduled task or network listener

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\de-risk\harden.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipAcl
)

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$configSrc = Join-Path $scriptDir 'config.toml'
$clientConfigSrc = Join-Path $scriptDir 'mcp-client-config.json'

if (-not (Test-Path $configSrc)) {
    throw "Missing hardened config source: $configSrc"
}

$configDir = Join-Path $env:USERPROFILE '.windows-mcp'
New-Item -ItemType Directory -Path $configDir -Force | Out-Null

$configDst = Join-Path $configDir 'config.toml'
if (Test-Path $configDst) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backup = Join-Path $configDir "config.toml.bak.$stamp"
    Copy-Item -Path $configDst -Destination $backup -Force
    Write-Host "Backed up existing config to: $backup"
}

Copy-Item -Path $configSrc -Destination $configDst -Force
Write-Host "Installed hardened config: $configDst"

# Best-effort ACL hardening: limit the config directory (and thus secrets/audit logs) to the current user.
if (-not $SkipAcl) {
    try {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = Get-Acl -Path $configDir
        $acl.SetAccessRuleProtection($true, $false)
        $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $currentUser,
            'FullControl',
            'ContainerInherit,ObjectInherit',
            'None',
            'Allow'
        )
        $acl.AddAccessRule($rule)
        Set-Acl -Path $configDir -AclObject $acl
        Write-Host "Restricted ACL on $configDir to current user."
    }
    catch {
        Write-Warning "Could not restrict ACL on ${configDir}: $($_.Exception.Message)"
    }
}

if (Test-Path $clientConfigSrc) {
    $clientConfigDst = Join-Path $configDir 'mcp-client-config.json'
    $content = Get-Content -Path $clientConfigSrc -Raw -Encoding UTF8
    $content = $content.Replace('<USER>', $env:USERNAME)
    Set-Content -Path $clientConfigDst -Value $content -Encoding UTF8
    Write-Host "Generated personalized client config: $clientConfigDst"
}

Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Merge the 'mcpServers.windows-mcp' entry from $configDir\mcp-client-config.json into your MCP client config."
Write-Host "  2. Restart your MCP client."
Write-Host "  3. Run windows-mcp serve --config `"$configDst`" --help only if you need to inspect CLI flags."
Write-Host ""
Write-Host "Do NOT run 'windows-mcp install' unless you need a login-persistent background server."
Write-Host "Never use --allow-insecure-remote or expose HTTP transports without TLS + auth + IP allowlist."
