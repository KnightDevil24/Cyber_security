<#
.SYNOPSIS
    One-click launcher for the PC Cybersecurity Lab:
    1. Verifies Docker Desktop is running and starts Grafana, Loki, Promtail, n8n, and terminal-control-mcp.
    2. Starts live TShark packet metadata capture in a background window (if TShark is installed).
    3. Runs the live Python traffic & log analyzer in the current terminal.
#>

param(
    [string]$WebhookUrl = "http://localhost:5678/webhook/pc-alert",
    [switch]$NoWebhook
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "=== Checking Docker Desktop ===" -ForegroundColor Cyan
$dockerReady = $false
try {
    docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $dockerReady = $true }
} catch {}

if (-not $dockerReady) {
    Write-Host "Docker Desktop is not running. Attempting to start Docker Desktop..." -ForegroundColor Yellow
    $dockerExe = @(
        "$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe",
        "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($dockerExe) {
        Start-Process $dockerExe
        Write-Host "Waiting up to 60s for Docker engine..." -ForegroundColor Yellow
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Seconds 2
            docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $dockerReady = $true; break }
        }
    }
}

if ($dockerReady) {
    Write-Host "Starting Docker lab stack (Loki, Promtail, Grafana, n8n, terminal-control-mcp)..." -ForegroundColor Green
    docker compose up -d
    Write-Host "Grafana: http://localhost:3000  |  n8n: http://localhost:5678" -ForegroundColor Green
} else {
    Write-Warning "Docker Desktop is not ready yet. Live local Python monitoring will still run and log to logs\pc-security-events.jsonl."
}

$tsharkInstalled = (Get-Command tshark -ErrorAction SilentlyContinue) -or (Test-Path "C:\Program Files\Wireshark\tshark.exe")
if ($tsharkInstalled) {
    Write-Host "Launching live TShark metadata capture in a separate window..." -ForegroundColor Cyan
    Start-Process powershell -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $ScriptDir "capture-live.ps1"), "-Mode", "metadata"
} else {
    Write-Warning "TShark is not installed yet. Run .\setup-hardening-and-capture.ps1 as Administrator for full packet capture + Sysmon."
}

Write-Host "`nStarting live PC traffic & log analyzer (Ctrl+C to stop)..." -ForegroundColor Cyan
if ($NoWebhook) {
    python .\analyze-live.py --all-connections
} else {
    python .\analyze-live.py --all-connections --webhook $WebhookUrl
}
