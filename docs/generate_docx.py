#!/usr/bin/env python3
"""Generate CyberSecOps_AI_Agent_Documentation.docx from project architecture."""

from pathlib import Path
from docx import Document
from docx.shared import Pt

OUT_PATH = Path(__file__).resolve().parent / "CyberSecOps_AI_Agent_Documentation.docx"


def add_bullets(doc: Document, items: list[str]) -> None:
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def main() -> None:
    doc = Document()

    title = doc.add_heading("CyberSecOps AI Agent Architecture", level=0)
    p = doc.add_paragraph(
        "Multi-Agent Security Operations & Check Point Troubleshooting System "
        "deployed on local n8n (http://localhost:5678) with Google Gemini and "
        "deterministic offline fallback."
    )
    p.runs[0].italic = True

    doc.add_heading("1. System Overview", level=1)
    doc.add_paragraph(
        "The CyberSecOps AI Agent system uses an Orchestrator-Worker architecture "
        "in n8n. User queries arrive via the n8n Chat UI or the REST Webhook API "
        "(POST /webhook/cybersecops-agent), are normalized and validated, and are "
        "routed by the Orchestrator Agent to six specialized sub-workflow agents."
    )

    doc.add_heading("2. Deployed n8n Workflows", level=1)
    table = doc.add_table(rows=1, cols=4)
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    hdr[0].text = "Workflow Name"
    hdr[1].text = "Workflow ID"
    hdr[2].text = "Role"
    hdr[3].text = "Status"

    rows_data = [
        ("CyberSecOps - Orchestrator Agent", "dVfDjdBvCJPKfRzX", "Chat/Webhook entry, Gemini AI Agent, Memory, Offline Fallback", "Draft (needs googlePalmApi cred)"),
        ("CyberSecOps - Log Analysis Agent", "v6KhAL2z6Uhof4Bv", "Check Point/Syslog/SIEM & local lab log analysis", "Active"),
        ("CyberSecOps - Check Point Troubleshooting Agent", "TsZPZvO5ayUc8DWE", "Trusted-source Check Point SK/Docs troubleshooting", "Active"),
        ("CyberSecOps - Vulnerability Management Agent", "On7OjWgeyd87HZKE", "CVE, NVD & Check Point R8x.xx Jumbo Take correlation", "Active"),
        ("CyberSecOps - Deep Research Agent", "Pe5Mbvdx3RjRr0xa", "Security & Check Point architecture research", "Active"),
        ("CyberSecOps - Network & VPN Specialist Agent", "j7dUcqGIVslQv4jK", "Packet flow & Check Point VPN (IKE Phase 1/2, NAT-T)", "Active"),
        ("CyberSecOps - Incident, Diagram & Report Agent", "7xv441l01PV9f5UM", "Flow diagrams, Incident Timelines & MITRE ATT&CK", "Active"),
        ("CyberSecOps - Error Handler", "2KYs6BVgSvnXY4sF", "Global errorWorkflow handler", "Active"),
    ]
    for name, wid, role, status in rows_data:
        row = table.add_row().cells
        row[0].text = name
        row[1].text = wid
        row[2].text = role
        row[3].text = status

    doc.add_heading("3. Knowledge Sources Priority & Strict Rules", level=1)
    doc.add_paragraph(
        "The Check Point Troubleshooting & Research agents strictly enforce trusted "
        "vendor and standards sources and never invent fixes, SK numbers, or CVEs:"
    )
    add_bullets(
        doc,
        [
            "1. Check Point SecureKnowledge (SK)",
            "2. Check Point Official Documentation",
            "3. Check Point Release Notes",
            "4. Check Point Security Advisories",
            "5. NIST & MITRE ATT&CK & CVE/NVD",
            "6. Microsoft, Cisco, and Palo Alto Official Security Documentation",
        ],
    )
    doc.add_paragraph(
        "Every troubleshooting output follows the structured contract: "
        "Problem, Root Cause, Fix, Official SK, Risk, and Verification Steps."
    )

    doc.add_heading("4. Workspace Files & Local Log Integration", level=1)
    add_bullets(
        doc,
        [
            "n8n-workflows/build_cybersecops_n8n.py — Generates all 8 workflow JSON files.",
            "n8n-workflows/deploy_to_n8n.py — Deploys and updates workflows via n8n REST API.",
            "tools/cybersecops_log_bridge.py — Read-only HTTP bridge on port 8765 exposing logs/pc-security-events.jsonl and logs/tshark-live.jsonl to Docker n8n.",
            "docs/CYBERSECOPS_AGENT_ARCHITECTURE.md — GitHub Markdown architecture & runbook.",
        ],
    )

    doc.add_heading("5. Activation & Quick Test", level=1)
    add_bullets(
        doc,
        [
            "Open http://localhost:5678/workflow/dVfDjdBvCJPKfRzX in n8n.",
            "Select or create a Google Gemini (PaLM) API credential on the 'Google Gemini Chat Model' node.",
            "Save and activate/publish the Orchestrator workflow.",
            "Optional: Run 'python .\\tools\\cybersecops_log_bridge.py' for live local lab log ingestion.",
            "Send a POST request to http://localhost:5678/webhook/cybersecops-agent with {\"query\": \"VPN tunnel down between sites\", \"sessionId\": \"soc-test-1\"}.",
        ],
    )

    for p in doc.paragraphs:
        for r in p.runs:
            r.font.size = Pt(10.5)

    doc.save(OUT_PATH)
    print(f"Generated {OUT_PATH}")


if __name__ == "__main__":
    main()
