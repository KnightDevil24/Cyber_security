# CyberSecOps AI Agent Architecture (n8n + Google Gemini)

A modular, multi-agent CyberSecOps orchestration system deployed on local **n8n** (`http://localhost:5678`), powered by **Google Gemini** (`models/gemini-2.5-flash`) with a **deterministic offline fallback**, and integrated with the local **PC Live Traffic & Hardening Lab** (`logs/`).

## Architecture Overview

```mermaid
flowchart TD
    UI["User Interface (n8n Chat / Webhook API / Teams / Slack)"] --> NORM["Normalize & Validate Input"]
    NORM -->|400 Invalid| R400["Respond 400 Bad Request"]
    NORM -->|Valid| ORCH["Orchestrator Agent (Intent Detection, Routing, Session Memory)"]

    ORCH --> LOG["Log Analysis Agent + Local Lab Bridge (:8765)"]
    ORCH --> TS["Check Point Troubleshooting Agent (SK / Docs / CVE / NIST / MITRE)"]
    ORCH --> VULN["Vulnerability Management Agent"]
    ORCH --> RES["Deep Research Agent"]
    ORCH --> NET["Network Traffic Flow & VPN Specialist Agent"]
    ORCH --> INC["Incident, Flow Diagram & Report Agent"]

    ORCH -->|Gemini Unavailable / Error| FB["Deterministic Offline Router"]
    ORCH --> R200["Respond 200 JSON"]
    FB --> R200
```

## Deployed n8n Workflows

| Workflow Name | n8n Workflow ID | Role | Status |
|---|---|---|---|
| `CyberSecOps - Orchestrator Agent` | `dVfDjdBvCJPKfRzX` | Chat Trigger, `POST /webhook/cybersecops-agent`, Gemini AI Agent, Session Memory, Offline Fallback | Draft (needs `googlePalmApi` credential) |
| `CyberSecOps - Log Analysis Agent` | `v6KhAL2z6Uhof4Bv` | Parses Check Point, Syslog, Windows/Linux, SIEM & local lab logs | Active |
| `CyberSecOps - Check Point Troubleshooting Agent` | `TsZPZvO5ayUc8DWE` | Strict trusted-source troubleshooting (Problem, Root Cause, Fix, SK, Risk, Verification) | Active |
| `CyberSecOps - Vulnerability Management Agent` | `On7OjWgeyd87HZKE` | CVE & Check Point R8x.xx Jumbo Take correlation | Active |
| `CyberSecOps - Deep Research Agent` | `Pe5Mbvdx3RjRr0xa` | Executive Summary, Vendor Recommendations, Best Practices, Docs & SKs | Active |
| `CyberSecOps - Network & VPN Specialist Agent` | `j7dUcqGIVslQv4jK` | Packet flow (`Source -> Firewall -> NAT -> IPS -> Anti-Bot -> Destination`) & VPN IKE Phase 1/2 | Active |
| `CyberSecOps - Incident, Diagram & Report Agent` | `7xv441l01PV9f5UM` | ASCII Flow Diagrams, Incident Timelines, MITRE ATT&CK Mapping (`T1078`, `T1190`) | Active |
| `CyberSecOps - Error Handler` | `2KYs6BVgSvnXY4sF` | Global `errorWorkflow` for structured error capture | Active |

## Specialized Agents & Strict Rules

### Knowledge Sources Priority
All agents enforce the following strict source hierarchy and **never invent fixes, SK numbers, or CVEs**:
1. Check Point SecureKnowledge (SK)
2. Check Point Official Documentation
3. Check Point Release Notes
4. Check Point Security Advisories
5. NIST
6. MITRE ATT&CK
7. CVE / NVD
8. Microsoft Security Documentation
9. Cisco Security Documentation
10. Palo Alto Documentation

### Troubleshooting Output Contract
Every Check Point troubleshooting response includes:
- **Problem**
- **Root Cause**
- **Fix**
- **Official SK**
- **Risk**
- **Verification Steps** (e.g., `cpwd_admin list`, `fw stat`, `vpn tu`, `vpn debug trunc`, `cpstat vpn`)

## Local Workspace Files
- `n8n-workflows/build_cybersecops_n8n.py` — Generates all 8 workflow JSON files (`00-error-handler.json` .. `07-orchestrator-agent.json`).
- `n8n-workflows/deploy_to_n8n.py` — Idempotently creates/updates and activates workflows on `http://localhost:5678/api/v1`.
- `tools/cybersecops_log_bridge.py` — Read-only HTTP bridge on port `8765` (`http://host.docker.internal:8765/logs/recent`) serving recent records from `logs/pc-security-events.jsonl` and `logs/tshark-live.jsonl` to Dockerized n8n.

## Setup & Usage

### 1. Activate the Orchestrator in n8n
1. Open `http://localhost:5678/workflow/dVfDjdBvCJPKfRzX`.
2. Double-click **Google Gemini Chat Model** and select/create your **Google Gemini (PaLM) API** (`googlePalmApi`) credential.
3. Save and toggle **Active / Publish**.

### 2. Start the Local Log Bridge (Optional, for Live Lab Logs)
```powershell
python .\tools\cybersecops_log_bridge.py
```

### 3. Query via Webhook API
```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://localhost:5678/webhook/cybersecops-agent" `
  -ContentType "application/json" `
  -Body '{"query":"VPN tunnel down between sites","sessionId":"soc-test-1"}'
```

### 4. Re-deploying Workflow Changes
```powershell
python .\n8n-workflows\build_cybersecops_n8n.py
python .\n8n-workflows\deploy_to_n8n.py
```
