# PC Live Traffic, Log Analysis & Hardening Lab

A lightweight, local Windows security monitoring and hardening stack combining **Wireshark/TShark + Npcap**, **Sysmon**, **Windows Firewall & Audit Hardening**, **Python live anomaly detection**, and **Dockerized Grafana + Loki + n8n**.

## Files in This Folder
- `setup-hardening-and-capture.ps1` — Elevated setup script (installs TShark/Npcap & Sysmon, enables firewall logging, PowerShell Script Block logging, command-line auditing, and disables SMBv1/LLMNR).
- `capture-live.ps1` — Captures live network metadata (`metadata` mode) or rotating PCAPNG ring-buffer files (`pcap` mode).
- `analyze-live.py` — Real-time Python analyzer tailing `pfirewall.log`, `logs/tshark-live.jsonl`, and Sysmon events, writing normalized JSONL to `logs/pc-security-events.jsonl` and optionally alerting an n8n webhook.
- `docker-compose.yml`, `promtail-config.yml`, `grafana-datasources.yml` — Localhost-bound (`127.0.0.1`) log ingestion (`Loki`/`Promtail`), dashboarding (`Grafana`), and `terminal-control-mcp` (`docker.io/knightdevil2/terminal_control:latest`), wired to your existing `n8n` on `http://localhost:5678`.

## Quick Start

### 1. Install Tools & Harden Your PC (Run as Administrator)
Open **PowerShell as Administrator** and run:
```powershell
cd %USERPROFILE%\Downloads\Cyber_security
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup-hardening-and-capture.ps1
```

### 2. Start the Log Analysis & Automation Stack
Start **Docker Desktop**, then in a normal terminal run:
```powershell
cd %USERPROFILE%\Downloads\Cyber_security
docker compose up -d
```
- **Grafana:** http://localhost:3000 (default user `admin`, password `cyberlab-change-me` — change on first login; query `{job="pc-monitor"}` in Explore)
- **n8n:** http://localhost:5678
- **Terminal Control MCP (`docker.io/knightdevil2/terminal_control:latest`):** Configured both in `docker-compose.yml` (`cyberlab-terminal-mcp`) and in `%USERPROFILE%\.gemini\config\mcp_config.json` (`terminal-control`) over `stdio` with `<REPO_DIR>` mounted at `/workspace`.

### 3. Start Live Packet Capture & Traffic Analysis
In **Terminal 1** (normal or Admin PowerShell):
```powershell
.\capture-live.ps1
```
*(Or `.\capture-live.ps1 -Mode pcap` for full rotating 5 x 50 MB PCAPNG captures in `logs\pcap\`.)*

In **Terminal 2**:
```powershell
python .\analyze-live.py
```
To forward `HIGH`/`CRITICAL` alerts to an n8n webhook:
```powershell
python .\analyze-live.py --webhook http://localhost:5678/webhook/pc-alert
```

## CyberSecOps AI Agent Architecture (n8n + Gemini)
This workspace also includes a modular **CyberSecOps Multi-Agent System** deployed to local n8n (`http://localhost:5678`), featuring an Orchestrator Agent and 6 specialized sub-workflows (Log Analysis, Check Point Troubleshooting, Vulnerability Management, Deep Research, Network & VPN Specialist, and Incident/Diagram/Report).

- **Full Architecture & Setup Guide:** [docs/CYBERSECOPS_AGENT_ARCHITECTURE.md](docs/CYBERSECOPS_AGENT_ARCHITECTURE.md)
- **Word Documentation:** [docs/CyberSecOps_AI_Agent_Documentation.docx](docs/CyberSecOps_AI_Agent_Documentation.docx)
- **n8n Workflow Generator & Deployer:** `n8n-workflows/build_cybersecops_n8n.py` and `n8n-workflows/deploy_to_n8n.py`
- **Local Log Bridge for n8n:** `python .\tools\cybersecops_log_bridge.py` (`http://localhost:8765/logs/recent`)
