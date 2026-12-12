# Personal PC Cybersecurity Lab: Step-by-Step Course & Guide

Welcome to your **Personal PC Cybersecurity Lab**. This guide explains—in plain, simple English—how your lab protects your Windows PC, monitors live network traffic, analyzes security logs, and automates alerts using **Wireshark/TShark**, **Sysmon**, **Python**, **Loki + Promtail**, **Grafana**, **n8n**, and **Terminal Control MCP**.

---

## Module 1: How Your Lab Works

| Component | Simple Analogy | What It Actually Does |
| :--- | :--- | :--- |
| **Wireshark / TShark + Npcap** | **Security Camera at the Gate** | Captures live network packets entering and leaving your PC (DNS lookups, website SNI names, IPs, ports). |
| **Windows Firewall & Sysmon** | **Door & Window Sensors** | Records which programs open connections, what commands run, and which outside IPs are blocked. |
| **Python Live Analyzer (`analyze-live.py`)** | **Security Guard on Duty** | Reads all live connections, firewall logs, packet metadata, and Sysmon events every 5 seconds, flagging suspicious activity. |
| **Promtail & Loki** | **Filing Cabinet** | Promtail reads `logs/pc-security-events.jsonl` and stores it inside Loki for fast searching. |
| **Grafana (`localhost:3000`)** | **Control Room Monitor** | Displays live charts, alert counters, listening ports, and firewall drops in one visual dashboard. |
| **n8n (`localhost:5678`)** | **Automated Assistant** | Receives `HIGH` and `CRITICAL` alerts via webhook so you can enrich IPs, summarize threats with AI, or send notifications. |
| **Terminal Control MCP** | **AI Sandbox Terminal** | Lets your AI assistant run commands safely inside an isolated Docker container with access to your lab folder. |

```mermaid
flowchart LR
    PC["Windows PC (Firewall, Sysmon, Sockets, TShark)"] --> PY["Python Analyzer (analyze-live.py)"]
    PY --> JSONL["Log File (logs/pc-security-events.jsonl)"]
    JSONL --> PT["Promtail (Log Shipper)"]
    PT --> LK["Loki (Log Database)"]
    LK --> GF["Grafana Dashboard (localhost:3000)"]
    PY -- "HIGH / CRITICAL Alerts" --> N8N["Existing n8n (localhost:5678)"]
```

---

## Module 2: Step 1 — Harden Your PC & Install Capture Tools (One-Time Admin Setup)

1. Open **Windows PowerShell as Administrator**.
2. Run:
   ```powershell
   cd %USERPROFILE%\Downloads\Cyber_security
   powershell -ExecutionPolicy Bypass -File .\setup-hardening-and-capture.ps1
   ```
3. Close that Administrator window when finished so your normal terminal picks up `tshark`.

What this configures:
1. Installs **Wireshark / TShark + Npcap** for live packet capture.
2. Installs **Sysmon (`Sysmon64`)** with the SwiftOnSecurity baseline configuration.
3. Enables **Windows Defender Firewall** on all profiles with allowed/dropped logging (`pfirewall.log`).
4. Enables **Process Command-Line Auditing** (Event ID 4688) and **PowerShell Script Block Logging** (Event ID 4104).
5. Disables **SMBv1** and **LLMNR** to reduce local network attack surface.
6. Disables **Remote Registry**, enforces **RDP NLA**, and ensures **Defender Real-Time & Network Protection** are enabled.

---

## Module 3: Step 2 — Start Live Traffic & Log Monitoring

In a normal PowerShell or Command Prompt window:
```powershell
cd %USERPROFILE%\Downloads\Cyber_security
.\start-lab.bat
```
- Starts Docker Desktop (if needed) and runs `docker compose up -d` for **Loki**, **Promtail**, and **Grafana**.
- Launches `capture-live.ps1` in `metadata` mode (streams DNS, TLS SNI, HTTP hosts, and TCP SYN metadata to `logs/tshark-live.jsonl`).
- Runs `analyze-live.py` to flag exposed `0.0.0.0` listeners, suspicious ports (`23`, `445`, `1337`, `3389`, `4444`, `5555`, `5900`, `6667`, `9001`, `31337`), processes running from temp/public paths, and repeated firewall drops.

---

## Module 4: Step 3 — Use Grafana & n8n

- **Grafana:** Open `http://localhost:3000` (`admin` / `cyberlab-change-me`, change password on first login) → **Dashboards → PC Security → PC Live Traffic & Security Monitor**.
- **n8n:** Open `http://localhost:5678`, create a **Webhook** trigger (`POST`, path `pc-alert`) to receive `HIGH`/`CRITICAL` alerts from `analyze-live.py`, summarize them with an AI node, and send notifications (keep automated actions in human-approval mode).

---

## Module 5: Quick Troubleshooting

- **`running scripts is disabled`:** Use `.\start-lab.bat` or `powershell -ExecutionPolicy Bypass -File .\start-lab.ps1`.
- **Grafana not loading:** Ensure Docker Desktop is running, then run `docker compose up -d` and `docker compose ps`.
- **No `tshark` or `pfirewall.log` data:** Run `setup-hardening-and-capture.ps1` once as Administrator, then open a new terminal.
- **Stop cleanly:** Press `Ctrl+C` in the analyzer/capture windows and run `docker compose stop`.
