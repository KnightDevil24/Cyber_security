#!/usr/bin/env python3
"""
Live Windows PC Log, Connection & Traffic Analyzer.

Monitors:
  1. Live Windows TCP/Listening connections & owning process paths (Get-NetTCPConnection)
  2. Windows Defender Firewall log (pfirewall.log)
  3. Live TShark metadata stream (logs/tshark-live.jsonl)
  4. Windows Sysmon events (if installed)

Outputs normalized JSONL events to logs/pc-security-events.jsonl (for Promtail/Loki/Grafana)
and optionally forwards HIGH/CRITICAL alerts to an n8n webhook for automated AI triage.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
OUTPUT_JSONL = LOGS_DIR / "pc-security-events.jsonl"
TSHARK_JSONL = LOGS_DIR / "tshark-live.jsonl"
FIREWALL_LOG = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "LogFiles" / "Firewall" / "pfirewall.log"

SUSPICIOUS_PORTS = {23, 445, 1337, 3389, 4444, 5555, 5900, 6667, 8443, 9001, 31337}
SUSPICIOUS_PATH_FRAGMENTS = ("\\appdata\\local\\temp\\", "\\users\\public\\", "\\programdata\\")
COMMON_SAFE_LISTEN_PORTS = {80, 135, 443, 3000, 3100, 5678, 5353, 5355, 7680}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_event(event: dict, webhook_url: str | None = None, quiet: bool = False) -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_JSONL.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")

    if not quiet:
        level = event.get("level", "INFO")
        color = "\033[91m" if level in ("HIGH", "CRITICAL") else ("\033[93m" if level == "MEDIUM" else "\033[96m")
        reset = "\033[0m"
        print(f"{color}[{level}] [{event.get('source')}] {event.get('summary')}{reset}")

    if webhook_url and level in ("HIGH", "CRITICAL"):
        try:
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(event).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=3)
        except Exception as exc:
            print(f"[WARN] Failed to send alert to n8n webhook: {exc}", file=sys.stderr)


def poll_live_connections(seen_conns: set[tuple]) -> list[dict]:
    """Queries live TCP established & listening sockets with owning process info."""
    ps_cmd = (
        "$procs = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { "
        "$procs[$_.Id] = @{ Name = $_.ProcessName; Path = $_.Path } }; "
        "Get-NetTCPConnection -State Listen,Established -ErrorAction SilentlyContinue | "
        "ForEach-Object { $p = $procs[[int]$_.OwningProcess]; "
        "[PSCustomObject]@{ State=$_.State.ToString(); LocalAddress=$_.LocalAddress; "
        "LocalPort=$_.LocalPort; RemoteAddress=$_.RemoteAddress; RemotePort=$_.RemotePort; "
        "PID=$_.OwningProcess; Process=if($p){$p.Name}else{'unknown'}; Path=if($p){$p.Path}else{''} } } | "
        "ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = res.stdout.strip()
        if not out:
            return []
        data = json.loads(out)
        if isinstance(data, dict):
            data = [data]
    except Exception:
        return []

    events = []
    for c in data:
        state = c.get("State", "")
        laddr = c.get("LocalAddress", "")
        lport = int(c.get("LocalPort") or 0)
        raddr = c.get("RemoteAddress", "")
        rport = int(c.get("RemotePort") or 0)
        proc = c.get("Process", "unknown")
        path = (c.get("Path") or "").lower()

        sig = (state, laddr, lport, raddr, rport, proc)
        if sig in seen_conns:
            continue
        seen_conns.add(sig)

        level = "INFO"
        if any(frag in path for frag in SUSPICIOUS_PATH_FRAGMENTS):
            level = "HIGH"
            summary = f"Process in sensitive path ({proc}: {path}) -> {state} {laddr}:{lport} -> {raddr}:{rport}"
        elif state == "Listen" and laddr in ("0.0.0.0", "::") and lport not in COMMON_SAFE_LISTEN_PORTS:
            level = "MEDIUM"
            summary = f"Exposed wildcard listener {proc} (PID {c.get('PID')}) on {laddr}:{lport}"
        elif rport in SUSPICIOUS_PORTS or lport in SUSPICIOUS_PORTS:
            level = "HIGH"
            summary = f"Sensitive port activity ({proc}): {laddr}:{lport} -> {raddr}:{rport}"
        else:
            summary = f"{state} {proc} (PID {c.get('PID')}): {laddr}:{lport} -> {raddr}:{rport}"

        events.append({
            "timestamp": utc_now(),
            "source": "net-socket",
            "event_type": f"tcp-{state.lower()}",
            "level": level,
            "process": proc,
            "pid": c.get("PID"),
            "local": f"{laddr}:{lport}",
            "remote": f"{raddr}:{rport}",
            "summary": summary,
        })
    return events


def parse_firewall_line(line: str, blocked_counts: Counter) -> dict | None:
    if not line or line.startswith("#"):
        return None
    parts = line.strip().split()
    if len(parts) < 8:
        return None
    date_s, time_s, action, proto, src_ip, dst_ip, src_port, dst_port = parts[:8]
    try:
        dport = int(dst_port)
    except ValueError:
        dport = 0

    level = "INFO"
    summary = f"FW {action} {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"

    if action.upper() == "DROP":
        blocked_counts[src_ip] += 1
        if blocked_counts[src_ip] >= 10:
            level = "HIGH"
            summary = f"Repeated blocked traffic ({blocked_counts[src_ip]}x) from {src_ip} to port {dst_port}"
        elif dport in SUSPICIOUS_PORTS:
            level = "MEDIUM"
            summary = f"Blocked connection to sensitive port {dst_port} from {src_ip}"
    elif dport in SUSPICIOUS_PORTS:
        level = "HIGH"
        summary = f"Allowed traffic on sensitive/suspicious port {dst_port}: {src_ip} -> {dst_ip}:{dst_port}"

    return {
        "timestamp": utc_now(),
        "source": "windows-firewall",
        "event_type": "firewall",
        "level": level,
        "action": action,
        "protocol": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "log_time": f"{date_s} {time_s}",
        "summary": summary,
    }


def parse_tshark_line(line: str) -> dict | None:
    try:
        raw = json.loads(line)
    except json.JSONDecodeError:
        return None

    layers = raw.get("layers", raw)
    if not isinstance(layers, dict):
        return None

    def first(key: str) -> str:
        val = layers.get(key)
        if isinstance(val, list) and val:
            return str(val[0])
        return str(val) if val else ""

    src_ip = first("ip_src") or first("ip.src")
    dst_ip = first("ip_dst") or first("ip.dst")
    dport_s = first("tcp_dstport") or first("tcp.dstport") or first("udp_dstport") or first("udp.dstport")
    dns_q = first("dns_qry_name") or first("dns.qry.name")
    tls_sni = first("tls_handshake_extensions_server_name") or first("tls.handshake.extensions_server_name")
    http_host = first("http_host") or first("http.host")

    try:
        dport = int(dport_s) if dport_s else 0
    except ValueError:
        dport = 0

    level = "INFO"
    summary_parts = [f"{src_ip} -> {dst_ip}:{dport_s or '?'}"]
    if dns_q:
        summary_parts.append(f"DNS={dns_q}")
    if tls_sni:
        summary_parts.append(f"SNI={tls_sni}")
    if http_host:
        summary_parts.append(f"HTTP={http_host}")

    if dport in SUSPICIOUS_PORTS:
        level = "HIGH"

    return {
        "timestamp": utc_now(),
        "source": "tshark",
        "event_type": "packet-metadata",
        "level": level,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dport_s,
        "dns_query": dns_q,
        "tls_sni": tls_sni,
        "http_host": http_host,
        "summary": " | ".join(summary_parts),
    }


def poll_sysmon_events(since_seconds: int = 10) -> list[dict]:
    """Polls recent Sysmon NetworkConnect (ID 3), ProcessCreate (ID 1), and DNSQuery (ID 22) events."""
    ps_cmd = (
        f"$start = (Get-Date).AddSeconds(-{since_seconds}); "
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,22; StartTime=$start} "
        "-ErrorAction SilentlyContinue | Select-Object Id, TimeCreated, Message | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
        )
        out = res.stdout.strip()
        if not out:
            return []
        data = json.loads(out)
        if isinstance(data, dict):
            data = [data]
    except Exception:
        return []

    events = []
    for item in data:
        msg = item.get("Message", "")
        eid = item.get("Id")
        msg_lower = msg.lower()
        level = "INFO"
        if any(frag in msg_lower for frag in SUSPICIOUS_PATH_FRAGMENTS):
            level = "HIGH"
        elif eid == 3 and any(f"destinationport: {p}" in msg_lower for p in SUSPICIOUS_PORTS):
            level = "HIGH"

        first_line = msg.splitlines()[0] if msg else f"Sysmon Event {eid}"
        events.append({
            "timestamp": utc_now(),
            "source": "sysmon",
            "event_type": f"sysmon-{eid}",
            "level": level,
            "event_id": eid,
            "summary": f"Sysmon ID {eid}: {first_line}",
            "details": msg[:1200],
        })
    return events


def tail_file(path: Path, pos: int) -> tuple[list[str], int]:
    if not path.exists():
        return [], pos
    try:
        size = path.stat().st_size
        if size < pos:
            pos = 0
        with path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(pos)
            lines = f.readlines()
            new_pos = f.tell()
        return lines, new_pos
    except PermissionError:
        return [], pos


def run_cycle(
    fw_pos: int,
    ts_pos: int,
    blocked_counts: Counter,
    seen_sysmon: deque,
    seen_conns: set[tuple],
    webhook_url: str | None,
    log_all_conns: bool = False,
) -> tuple[int, int]:
    for ev in poll_live_connections(seen_conns):
        if log_all_conns or ev["level"] != "INFO":
            write_event(ev, webhook_url)

    fw_lines, fw_pos = tail_file(FIREWALL_LOG, fw_pos)
    for line in fw_lines:
        ev = parse_firewall_line(line, blocked_counts)
        if ev and ev["level"] != "INFO":
            write_event(ev, webhook_url)

    ts_lines, ts_pos = tail_file(TSHARK_JSONL, ts_pos)
    for line in ts_lines:
        ev = parse_tshark_line(line)
        if ev:
            write_event(ev, webhook_url)

    for ev in poll_sysmon_events(since_seconds=10):
        sig = (ev.get("event_id"), ev.get("details", "")[:120])
        if sig not in seen_sysmon:
            seen_sysmon.append(sig)
            if ev["level"] != "INFO":
                write_event(ev, webhook_url)

    return fw_pos, ts_pos


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Windows PC Traffic & Log Analyzer")
    parser.add_argument("--webhook", default=None, help="Optional n8n webhook URL for HIGH/CRITICAL alerts")
    parser.add_argument("--poll-interval", type=int, default=5, help="Polling interval in seconds (default: 5)")
    parser.add_argument("--once", action="store_true", help="Run one snapshot audit cycle and exit")
    parser.add_argument("--all-connections", action="store_true", help="Also log INFO-level live TCP connections")
    args = parser.parse_args()

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    fw_pos = FIREWALL_LOG.stat().st_size if FIREWALL_LOG.exists() else 0
    ts_pos = TSHARK_JSONL.stat().st_size if TSHARK_JSONL.exists() else 0
    blocked_counts: Counter = Counter()
    seen_sysmon: deque = deque(maxlen=200)
    seen_conns: set[tuple] = set()

    print(f"Monitoring started. Writing normalized logs to: {OUTPUT_JSONL}")
    print(f"Firewall log: {FIREWALL_LOG} ({'found' if FIREWALL_LOG.exists() else 'not found / run setup script'})")
    print(f"TShark stream: {TSHARK_JSONL} ({'found' if TSHARK_JSONL.exists() else 'waiting for capture-live.ps1'})")
    if args.webhook:
        print(f"Forwarding HIGH/CRITICAL alerts to: {args.webhook}")

    try:
        while True:
            fw_pos, ts_pos = run_cycle(
                fw_pos,
                ts_pos,
                blocked_counts,
                seen_sysmon,
                seen_conns,
                args.webhook,
                log_all_conns=args.all_connections or args.once,
            )
            if args.once:
                break
            time.sleep(args.poll_interval)
    except KeyboardInterrupt:
        print("\nStopped live monitor.")


if __name__ == "__main__":
    main()
