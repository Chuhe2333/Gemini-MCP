param(
    [string]$Domain = "",
    [int]$Port = 8000,
    [switch]$Force,
    [switch]$DryRun,
    [switch]$ShowSecrets
)

$ErrorActionPreference = "Stop"

function New-RandomHex([int]$ByteCount) {
    $bytes = New-Object byte[] $ByteCount
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
}

function New-RandomUrlSafe([int]$ByteCount) {
    $bytes = New-Object byte[] $ByteCount
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}

$BaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$CredPath = Join-Path $BaseDir "oauth-credentials.json"
$TomlPath = Join-Path $BaseDir "remote.toml"

$Existing = @{}
if ((Test-Path $CredPath) -and (-not $Force)) {
    $parsed = Get-Content -Path $CredPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $parsed.PSObject.Properties) {
        $Existing[$p.Name] = [string]$p.Value
    }
}

$ExistingTomlKey = ""
if ((Test-Path $TomlPath) -and (-not $Force)) {
    $tomlText = Get-Content -Path $TomlPath -Raw -Encoding UTF8
    if ($tomlText -match '(?m)^\s*auth_key\s*=\s*"([^"]*)"') {
        $ExistingTomlKey = $Matches[1].Trim()
    }
}

$CleanDomain = ($Domain -replace "^https?://", "").TrimEnd("/")
if ($CleanDomain) {
    $Issuer = "https://$CleanDomain"
} elseif ($Existing.ContainsKey("issuer") -and $Existing["issuer"].Trim()) {
    $Issuer = $Existing["issuer"].Trim().TrimEnd("/")
} else {
    $Issuer = "https://mcp.example.com"
}
$McpUrl = "$Issuer/mcp"

$Generators = [ordered]@{
    oauth_client_id     = { "gemini-mcp-$(New-RandomHex 8)" }
    oauth_client_secret = { New-RandomUrlSafe 32 }
    admin_password      = { New-RandomUrlSafe 18 }
    signing_secret      = { New-RandomUrlSafe 48 }
    upstream_auth_key   = { New-RandomUrlSafe 32 }
}

$CredObj = [ordered]@{
    issuer  = $Issuer
    mcp_url = $McpUrl
}

$Preserved = @()
$Generated = @()

foreach ($key in $Generators.Keys) {
    $cur = if ($Existing.ContainsKey($key)) { $Existing[$key].Trim() } else { "" }
    if ((-not $Force) -and (-not $cur) -and ($key -eq "upstream_auth_key") -and $ExistingTomlKey) {
        $cur = $ExistingTomlKey
    }
    if ((-not $Force) -and $cur) {
        $CredObj[$key] = $cur
        $Preserved += $key
    } else {
        $CredObj[$key] = & $Generators[$key]
        $Generated += $key
    }
}

$TomlAuthKey = if ((-not $Force) -and $ExistingTomlKey) { $ExistingTomlKey } else { $CredObj["upstream_auth_key"] }
$TomlWillWrite = $Force -or (-not (Test-Path $TomlPath)) -or (-not $ExistingTomlKey)

if ($DryRun) {
    Write-Host "[DRY RUN] No files were written." -ForegroundColor Yellow
    Write-Host "  issuer      : $Issuer"
    Write-Host "  mcp_url     : $McpUrl"
    Write-Host "  port        : $Port"
    Write-Host "  preserved   : $(if ($Preserved.Count) { $Preserved -join ', ' } else { '(none)' })"
    Write-Host "  generated   : $(if ($Generated.Count) { $Generated -join ', ' } else { '(none)' })"
    Write-Host "  remote.toml : $(if ($TomlWillWrite) { 'would write' } else { 'preserved (existing non-empty auth_key)' })"
    exit 0
}

$CredObj | ConvertTo-Json -Depth 2 | Set-Content -Path $CredPath -Encoding UTF8
if ($TomlWillWrite) {
    @"
[server]
transport = "streamable-http"
host = "127.0.0.1"
port = $Port
stateless_http = true
auth_key = "$TomlAuthKey"
"@ | Set-Content -Path $TomlPath -Encoding UTF8
}

Write-Host "[OK] Completed without overwriting existing non-empty secrets (git-ignored):" -ForegroundColor Green
Write-Host "  preserved   : $(if ($Preserved.Count) { $Preserved -join ', ' } else { '(none)' })"
Write-Host "  generated   : $(if ($Generated.Count) { $Generated -join ', ' } else { '(none)' })"
Write-Host "  remote.toml : $(if ($TomlWillWrite) { 'written' } else { 'preserved (existing non-empty auth_key)' })"
Write-Host "  issuer      : $Issuer"
Write-Host "  mcp_url     : $McpUrl"
Write-Host "  port        : $Port"
Write-Host "  Worker secret bindings (only set missing ones unless rotating):"
Write-Host "    OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, ADMIN_PASSWORD, SIGNING_SECRET, UPSTREAM_AUTH_KEY"

if ($ShowSecrets -and $Generated.Count -gt 0) {
    Write-Host "`n--- Newly Generated Values ONLY (DO NOT COMMIT) ---" -ForegroundColor Yellow
    foreach ($k in $Generated) { Write-Host "${k}: $($CredObj[$k])" }
}
