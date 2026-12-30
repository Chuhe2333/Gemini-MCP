#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"

$TargetDir = if ($PSScriptRoot) { $PSScriptRoot } else { "C:\Program Files\Gemini-MCP" }
$StartCmd  = Join-Path $TargetDir "start-remote.cmd"
$LogFile   = Join-Path $TargetDir "fix-port-8000.log"
$Port      = 8000

Start-Transcript -Path $LogFile -Force | Out-Null

Write-Host "=== 1. Stop old process/service on port $Port ===" -ForegroundColor Cyan
$conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
foreach ($c in $conns) {
    $ownerPid = $c.OwningProcess
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerPid" -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Host "Port $Port owner: PID=$ownerPid Name=$($proc.Name) Cmd=$($proc.CommandLine)" -ForegroundColor Yellow
        $svc = Get-CimInstance Win32_Service -Filter "ProcessId=$ownerPid" -ErrorAction SilentlyContinue
        if ($svc) {
            Write-Host "Stopping & disabling service: $($svc.Name) ($($svc.DisplayName))" -ForegroundColor Yellow
            Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
        }
        if ($proc.ParentProcessId) {
            $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ParentProcessId)" -ErrorAction SilentlyContinue
            if ($parent -and $parent.CommandLine -match '\.windows-mcp|start-remote|windows-mcp|nssm') {
                Write-Host "Stopping parent process: PID=$($parent.ProcessId) Name=$($parent.Name)" -ForegroundColor Yellow
                Stop-Process -Id $parent.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
        Stop-Process -Id $ownerPid -Force -ErrorAction SilentlyContinue
    }
}

Start-Sleep -Seconds 2

Write-Host "=== 2. Start Gemini-MCP Scheduled Task ===" -ForegroundColor Cyan
$tasks = Get-ScheduledTask | Where-Object {
    ($_.TaskName -eq "Gemini-MCP") -or
    (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ' -match 'Gemini-MCP')
}
if ($tasks) {
    foreach ($t in $tasks) {
        Write-Host "Starting task: $($t.TaskPath)$($t.TaskName)" -ForegroundColor Cyan
        Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath
    }
} else {
    Write-Host "No Gemini-MCP task found, launching directly: $StartCmd" -ForegroundColor Yellow
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$StartCmd`"" -WorkingDirectory $TargetDir -WindowStyle Hidden
}

Start-Sleep -Seconds 4

Write-Host "=== 3. Verify 127.0.0.1:$Port ===" -ForegroundColor Cyan
$newConn = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($newConn) {
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($newConn.OwningProcess)" -ErrorAction SilentlyContinue
    Write-Host "OK! Listening on 127.0.0.1:$Port PID=$($newConn.OwningProcess)" -ForegroundColor Green
    Write-Host "CommandLine: $($p.CommandLine)" -ForegroundColor Green
} else {
    Write-Host "NOT listening on 127.0.0.1:$Port yet. Check remote.error.log." -ForegroundColor Red
}

Write-Host "`n=== Tail remote.error.log ===" -ForegroundColor Cyan
Get-Content (Join-Path $TargetDir "remote.error.log") -Tail 15 -ErrorAction SilentlyContinue

Stop-Transcript | Out-Null
Pause
