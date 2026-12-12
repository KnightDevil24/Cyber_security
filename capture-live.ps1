<#
.SYNOPSIS
    Starts live packet capture on the active Windows network interface using TShark.

.PARAMETER Mode
    "metadata" (default): Streams live DNS, HTTP, TLS SNI, and TCP SYN metadata to logs\tshark-live.jsonl for Grafana/Loki & analyze-live.py.
    "pcap": Saves full rotating PCAPNG ring-buffer files (5 x 50 MB) to logs\pcap\.

.PARAMETER Interface
    Optional TShark interface index or name. If omitted, auto-detects the default-route interface.
#>

param(
    [ValidateSet("metadata", "pcap")]
    [string]$Mode = "metadata",
    [string]$Interface = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogsDir   = Join-Path $ScriptDir "logs"
$PcapDir   = Join-Path $LogsDir "pcap"
New-Item -ItemType Directory -Force -Path $LogsDir, $PcapDir | Out-Null

$tshark = (Get-Command tshark -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $tshark -and (Test-Path "C:\Program Files\Wireshark\tshark.exe")) {
    $tshark = "C:\Program Files\Wireshark\tshark.exe"
}
if (-not $tshark) {
    Write-Error "tshark.exe not found. Run .\setup-hardening-and-capture.ps1 as Administrator first."
    exit 1
}

if (-not $Interface) {
    $defaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1
    if ($defaultRoute) {
        $adapter = Get-NetAdapter -InterfaceIndex $defaultRoute.InterfaceIndex -ErrorAction SilentlyContinue
        if ($adapter) {
            Write-Host "Auto-detected active adapter: $($adapter.Name) ($($adapter.InterfaceDescription))" -ForegroundColor Cyan
            # Match adapter description in tshark -D output
            $ifList = & $tshark -D
            $match = $ifList | Where-Object { $_ -like "*$($adapter.InterfaceGuid)*" -or $_ -like "*$($adapter.Name)*" } | Select-Object -First 1
            if ($match -match "^(\d+)\.") {
                $Interface = $Matches[1]
            }
        }
    }
}

if (-not $Interface) {
    Write-Host "Available TShark interfaces:" -ForegroundColor Yellow
    & $tshark -D
    $Interface = Read-Host "Enter interface number to capture on"
}

Write-Host "Starting TShark on interface [$Interface] in '$Mode' mode. Press Ctrl+C to stop." -ForegroundColor Green

if ($Mode -eq "pcap") {
    $outFile = Join-Path $PcapDir "capture.pcapng"
    & $tshark -i $Interface -b filesize:50000 -b files:5 -w $outFile
} else {
    $jsonOut = Join-Path $LogsDir "tshark-live.jsonl"
    # Extract lightweight traffic metadata (timestamps, IPs, ports, DNS queries, TLS SNI, HTTP host)
    & $tshark -i $Interface -l -n `
        -Y "dns.qry.name || tls.handshake.extensions_server_name || http.host || tcp.flags.syn == 1" `
        -T ek `
        -e frame.time_epoch `
        -e ip.src -e ip.dst `
        -e tcp.srcport -e tcp.dstport `
        -e udp.srcport -e udp.dstport `
        -e dns.qry.name `
        -e tls.handshake.extensions_server_name `
        -e http.host |
        ForEach-Object {
            if ($_ -and $_ -notmatch '^\{"index"') {
                Add-Content -Path $jsonOut -Value $_ -Encoding UTF8
            }
        }
}
