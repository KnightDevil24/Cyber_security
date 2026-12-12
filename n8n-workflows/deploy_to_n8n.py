#!/usr/bin/env python3
"""Deploy CyberSecOps Multi-Agent workflows to local n8n (http://localhost:5678)."""

import json
import os
from pathlib import Path
import urllib.request
import urllib.error

from build_cybersecops_n8n import build_orchestrator

DIR = Path(__file__).resolve().parent
N8N_URL = os.environ.get("N8N_API_URL", "http://localhost:5678").rstrip("/")
N8N_API_KEY = os.environ.get("N8N_API_KEY", "")


def api_call(method: str, path: str, payload: dict | None = None) -> dict:
    url = f"{N8N_URL}/api/v1{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "X-N8N-API-KEY": N8N_API_KEY,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {err_body}") from e


def upsert_workflow(wf_data: dict, existing_by_name: dict[str, str]) -> str:
    name = wf_data["name"]
    clean_payload = {
        "name": wf_data["name"],
        "nodes": wf_data["nodes"],
        "connections": wf_data["connections"],
        "settings": wf_data.get("settings", {"executionOrder": "v1"}),
    }
    if name in existing_by_name:
        wf_id = existing_by_name[name]
        api_call("PUT", f"/workflows/{wf_id}", clean_payload)
        print(f"Updated: {name} (id={wf_id})")
        return wf_id
    res = api_call("POST", "/workflows", clean_payload)
    wf_id = res["id"]
    print(f"Created: {name} (id={wf_id})")
    return wf_id


def activate_workflow(wf_id: str, name: str) -> None:
    try:
        api_call("POST", f"/workflows/{wf_id}/activate", {})
        print(f"Activated: {name} (id={wf_id})")
    except Exception as exc:
        print(f"Warning: could not activate {name} (id={wf_id}): {exc}")


def main() -> None:
    if not N8N_API_KEY:
        raise RuntimeError("Set N8N_API_KEY environment variable before running deploy_to_n8n.py.")
    existing = api_call("GET", "/workflows?limit=100").get("data", [])
    existing_by_name = {w["name"]: w["id"] for w in existing}

    # 1. Deploy Error Handler first and activate it
    err_wf = json.loads((DIR / "00-error-handler.json").read_text(encoding="utf-8"))
    err_id = upsert_workflow(err_wf, existing_by_name)
    activate_workflow(err_id, err_wf["name"])

    # 2. Deploy 6 Specialized Agent sub-workflows
    sub_map = {
        "log": "01-log-analysis-agent.json",
        "troubleshoot": "02-checkpoint-troubleshooting-agent.json",
        "vuln": "03-vulnerability-management-agent.json",
        "research": "04-deep-research-agent.json",
        "netvpn": "05-network-vpn-specialist-agent.json",
        "incident": "06-incident-diagram-report-agent.json",
    }
    sub_ids: dict[str, str] = {}
    for key, fname in sub_map.items():
        wf = json.loads((DIR / fname).read_text(encoding="utf-8"))
        wf.setdefault("settings", {})["errorWorkflow"] = err_id
        wf_id = upsert_workflow(wf, existing_by_name)
        sub_ids[key] = wf_id
        activate_workflow(wf_id, wf["name"])

    # 3. Build, save, deploy, and activate Orchestrator Agent with real IDs
    orch = build_orchestrator(sub_ids, err_id)
    (DIR / "07-orchestrator-agent.json").write_text(json.dumps(orch, indent=2), encoding="utf-8")
    orch_id = upsert_workflow(orch, existing_by_name)
    activate_workflow(orch_id, orch["name"])

    print("\nDeployment complete!")
    print(f"Orchestrator URL: {N8N_URL}/workflow/{orch_id}")
    print(f"Webhook API:      {N8N_URL}/webhook/cybersecops-agent")


if __name__ == "__main__":
    main()
