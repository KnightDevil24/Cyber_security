<#
.SYNOPSIS
    Installs live packet capture & deep telemetry tools (Wireshark/TShark + Npcap, Sysmon)
    and applies non-destructive Windows security hardening & audit logging.

.DESCRIPTION
    Run this script in an ELEVATED (Administrator) PowerShell terminal:
      Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
      .\setup-hardening-and-capture.ps1
#>

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogsDir   = Join-Path $ScriptDir "logs"
$PcapDir   = Join-Path $LogsDir "pcap"
$ToolsDir  = Join-Path $ScriptDir "tools"

New-Item -ItemType Directory -Force -Path $LogsDir, $PcapDir, $ToolsDir | Out-Null

Write-Host "=== [1/5] Installing Wireshark / TShark (includes Npcap for live packet capture) ===" -ForegroundColor Cyan
if (-not (Get-Command tshark -ErrorAction SilentlyContinue) -and -not (Test-Path "C:\Program Files\Wireshark\tshark.exe")) {
    winget install --id WiresharkFoundation.Wireshark -e --accept-package-agreements --accept-source-agreements
} else {
    Write-Host "Wireshark/TShark already installed." -ForegroundColor Green
}

Write-Host "`n=== [2/5] Installing Sysinternals Sysmon + SwiftOnSecurity Config ===" -ForegroundColor Cyan
$sysmonSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
if (-not $sysmonSvc) {
    $sysmonZip = Join-Path $ToolsDir "Sysmon.zip"
    $sysmonDir = Join-Path $ToolsDir "Sysmon"
    $sysmonCfg = Join-Path $ToolsDir "sysmonconfig-export.xml"

    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $sysmonZip
    Expand-Archive -Path $sysmonZip -DestinationPath $sysmonDir -Force

    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile $sysmonCfg

    $sysmonExe = Join-Path $sysmonDir "Sysmon64.exe"
    & $sysmonExe -accepteula -i $sysmonCfg
    Write-Host "Sysmon64 installed with SwiftOnSecurity baseline config." -ForegroundColor Green
} else {
    Write-Host "Sysmon64 is already installed and running ($($sysmonSvc.Status))." -ForegroundColor Green
}

Write-Host "`n=== [3/5] Hardening Windows Defender Firewall & Enabling Traffic Logging ===" -ForegroundColor Cyan
$fwLogDir = "$env:SystemRoot\System32\LogFiles\Firewall"
if (-not (Test-Path $fwLogDir)) {
    New-Item -ItemType Directory -Force -Path $fwLogDir | Out-Null
}

# Enable firewall on all profiles and log both dropped & allowed connections
Set-NetFirewallProfile -Profile Domain,Private,Public `
    -Enabled True `
    -DefaultInboundAction Block `
    -DefaultOutboundAction Allow `
    -LogAllowed True `
    -LogBlocked True `
    -LogMaxSizeKilobytes 32767 `
    -LogFileName "$fwLogDir\pfirewall.log"

Write-Host "Firewall enabled on all profiles with allowed/blocked logging at $fwLogDir\pfirewall.log" -ForegroundColor Green

Write-Host "`n=== [4/5] Hardening Audit Policies (Process Command-Line & PowerShell Logging) ===" -ForegroundColor Cyan
# Enable Process Creation / Termination auditing + command line inclusion (Event ID 4688)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:enable | Out-Null

$auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $auditKey)) { New-Item -Path $auditKey -Force | Out-Null }
Set-ItemProperty -Path $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord

# Enable PowerShell Script Block Logging (Event ID 4104) & Module Logging (Event ID 4103)
$psScriptBlockKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (-not (Test-Path $psScriptBlockKey)) { New-Item -Path $psScriptBlockKey -Force | Out-Null }
Set-ItemProperty -Path $psScriptBlockKey -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

$psModuleKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
if (-not (Test-Path $psModuleKey)) { New-Item -Path $psModuleKey -Force | Out-Null }
Set-ItemProperty -Path $psModuleKey -Name "EnableModuleLogging" -Value 1 -Type DWord

Write-Host "Process command-line auditing and PowerShell Script Block logging enabled." -ForegroundColor Green

Write-Host "`n=== [5/5] Hardening SMBv1 & LLMNR / NetBIOS Exposure ===" -ForegroundColor Cyan
# Disable legacy SMBv1 if present
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null

# Disable LLMNR (reduces local network credential poisoning / Responder attacks)
$dnsPolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
if (-not (Test-Path $dnsPolicyKey)) { New-Item -Path $dnsPolicyKey -Force | Out-Null }
Set-ItemProperty -Path $dnsPolicyKey -Name "EnableMulticast" -Value 0 -Type DWord

Write-Host "SMBv1 and LLMNR disabled." -ForegroundColor Green

Write-Host "`n=== [6/6] Hardening PC Remote Access & Defender Protection ===" -ForegroundColor Cyan
# Disable Remote Registry service to prevent remote registry tampering
$remReg = Get-Service -Name "RemoteRegistry" -ErrorAction SilentlyContinue
if ($remReg) {
    Stop-Service -Name "RemoteRegistry" -Force -ErrorAction SilentlyContinue
    Set-Service -Name "RemoteRegistry" -StartupType Disabled -ErrorAction SilentlyContinue
}

# Enforce Network Level Authentication (NLA) if RDP is used
$rdpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
if (Test-Path $rdpKey) {
    Set-ItemProperty -Path $rdpKey -Name "UserAuthentication" -Value 1 -Type DWord
}

# Ensure Windows Defender Real-Time Monitoring & Network Protection are enabled
Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue

Write-Host "Remote Registry disabled, RDP NLA enforced, and Defender Network Protection enabled." -ForegroundColor Green
Write-Host "`nSetup complete! Open a new terminal so 'tshark' is on PATH, then run .\start-lab.ps1" -ForegroundColor Yellow
